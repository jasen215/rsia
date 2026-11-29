//! Session search request and result vocabulary (p79 §3).
//!
//! Search is the only way back to history that is no longer in the model
//! context, so results annotate every hit with the surface it lives on.

use serde::{Deserialize, Serialize};

use crate::{AgentId, DomainError, MessageId, MessageRole, SessionId, Timestamp};

/// Page size when the caller does not ask for one.
pub const DEFAULT_PAGE_LIMIT: u16 = 20;
/// Largest page a caller may request.
pub const MAX_PAGE_LIMIT: u16 = 100;
/// Messages before and after the anchor when scrolling.
pub const DEFAULT_SCROLL_WINDOW: u16 = 10;
/// Largest scroll window a caller may request.
pub const MAX_SCROLL_WINDOW: u16 = 50;
/// Messages from each end when reading a whole session.
pub const DEFAULT_READ_HEAD_TAIL: usize = 20;
/// Largest head/tail slice a caller may request.
pub const MAX_READ_HEAD_TAIL: usize = 200;
/// A single hit's snippet is capped here; longer messages are truncated.
pub const MAX_SNIPPET_BYTES: usize = 32 * 1024;

/// The four ways to look at history. The wire form is internally tagged by
/// `mode`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SearchMode {
    /// Full-text discovery across messages.
    Discovery {
        /// The FTS query; blank queries are rejected.
        query: String,
        /// Whether archived sessions are visible to this query.
        #[serde(default)]
        include_archived: bool,
    },
    /// A window of messages around one anchor, in log order.
    Scroll {
        /// The session to read.
        session_id: SessionId,
        /// The anchor message; a missing anchor is `NotFound_`.
        around: MessageId,
        /// Messages before and after the anchor; 1..=`MAX_SCROLL_WINDOW`.
        window: u16,
    },
    /// A whole session, or its head and tail when `head_tail` is set.
    Read {
        /// The session to read.
        session_id: SessionId,
        /// Messages from each end; `None` means `DEFAULT_READ_HEAD_TAIL`,
        /// otherwise 1..=`MAX_READ_HEAD_TAIL`.
        head_tail: Option<usize>,
    },
    /// The visible session list, newest indexed message per session.
    Browse {
        /// Whether archived sessions are visible to this query.
        #[serde(default)]
        include_archived: bool,
    },
}

impl SearchMode {
    /// A scroll with the default window.
    pub fn scroll(session_id: SessionId, around: MessageId) -> Self {
        Self::Scroll {
            session_id,
            around,
            window: DEFAULT_SCROLL_WINDOW,
        }
    }

    /// A read with the default head/tail.
    pub fn read(session_id: SessionId) -> Self {
        Self::Read {
            session_id,
            head_tail: None,
        }
    }

    /// Field-level checks only. Whether `agent_id` owns the session is the
    /// store's decision.
    pub fn validate(&self) -> Result<(), DomainError> {
        match self {
            Self::Discovery { query, .. } => {
                if query.trim().is_empty() {
                    return Err(DomainError::validation(
                        "query",
                        "search query must not be empty",
                    ));
                }
            }
            Self::Scroll { window, .. } => {
                if *window == 0 || *window > MAX_SCROLL_WINDOW {
                    return Err(DomainError::validation(
                        "window",
                        "scroll window must be between 1 and MAX_SCROLL_WINDOW",
                    ));
                }
            }
            Self::Read { head_tail, .. } => {
                if head_tail
                    .is_some_and(|head_tail| head_tail == 0 || head_tail > MAX_READ_HEAD_TAIL)
                {
                    return Err(DomainError::validation(
                        "head_tail",
                        "read head_tail must be between 1 and MAX_READ_HEAD_TAIL",
                    ));
                }
            }
            Self::Browse { .. } => {}
        }
        Ok(())
    }
}

/// Whether a hit is in the current projection or was shadowed by an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HitSurface {
    /// The message is in the current surface.
    Current,
    /// The message was removed from the model context by `shadow_reason`.
    Shadowed,
}

/// The event kind that shadowed a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowReason {
    /// A reset dropped the message.
    Reset,
    /// A branch moved past the message.
    Branch,
    /// A compaction replaced the message.
    Compaction,
}

/// One search result. `score` is Discovery's raw BM25 score (negative is
/// better here, per SQLite); `truncated` marks a snippet cut at
/// `MAX_SNIPPET_BYTES`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    /// The message this hit identifies.
    pub message_id: MessageId,
    /// The session the message belongs to.
    pub session_id: SessionId,
    /// The message author role.
    pub role: MessageRole,
    /// A prefix of the message text, at most `MAX_SNIPPET_BYTES`.
    pub snippet: String,
    /// When the message was created.
    pub created_at: Timestamp,
    /// The message source, used for ordering (subagent and cron are demoted).
    pub source: String,
    /// Discovery's raw BM25 score; always `0.0` outside Discovery.
    pub score: f32,
    /// The message's log sequence within its session.
    pub seq: u64,
    /// Whether the message is current or shadowed.
    pub surface: HitSurface,
    /// The shadowing event kind; `None` when `surface` is `Current`.
    pub shadow_reason: Option<ShadowReason>,
    /// Whether `snippet` was cut at `MAX_SNIPPET_BYTES`.
    pub truncated: bool,
}

/// One page of search results.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchPage {
    /// The hits in this page.
    pub hits: Vec<SearchHit>,
    /// The offset of the next page; `None` on the last page or for Scroll and
    /// Read, which return one page.
    pub next_offset: Option<u32>,
    /// The highest `seq` the index covers; `None` for cross-session modes.
    pub indexed_through_seq: Option<u64>,
    /// The mode's total: matched messages (Discovery), visible sessions
    /// (Browse), all session messages (Read), or this page's hit count
    /// (Scroll).
    pub total: u64,
}

/// A search call: who is asking, how, and which page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchRequest {
    /// The agent whose sessions may be read; cross-agent search is forbidden.
    pub agent_id: AgentId,
    /// The search mode.
    pub mode: SearchMode,
    /// The page offset; zero-based.
    pub offset: u32,
    /// The page size; 1..=`MAX_PAGE_LIMIT`.
    pub limit: u16,
}

impl SearchRequest {
    /// A request for the first page at the default size.
    pub fn new(agent_id: AgentId, mode: SearchMode) -> Self {
        Self {
            agent_id,
            mode,
            offset: 0,
            limit: DEFAULT_PAGE_LIMIT,
        }
    }

    /// Field-level checks, including the mode's own rules.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.limit == 0 || self.limit > MAX_PAGE_LIMIT {
            return Err(DomainError::validation(
                "limit",
                "page limit must be between 1 and MAX_PAGE_LIMIT",
            ));
        }
        self.mode.validate()
    }
}
