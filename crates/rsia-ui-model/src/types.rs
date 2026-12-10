//! The shared semantic projection of a session (spec 60.0 §4).
//!
//! These types carry facts and transcript nodes only. They contain no
//! terminal widths, colours, or scroll positions, so the TUI, the headless
//! frame, and the Web mapping all consume the same model.

use rsia_protocol::{
    AgentId, AttachmentId, CandidateRef, ReceiptId, SessionId, Timestamp, ToolCallId, TurnId,
    WorkspaceId,
};
use serde::{Deserialize, Serialize};

/// One consistent first page of the transcript projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiPage {
    pub session_id: SessionId,
    pub agent_id: AgentId,
    pub workspace_id: WorkspaceId,
    pub title: String,
    /// The security profile the session was created with, when one was requested.
    pub security_profile: Option<String>,
    /// The last seq covered by this consistent read; events resume at `last_seq + 1`.
    pub last_seq: u64,
    /// The most recent page of nodes in ascending seq order.
    pub nodes: Vec<UiNode>,
    pub facts: UiFacts,
    /// Whether older nodes exist before this page.
    pub has_more: bool,
    /// Exclusive upper bound for the next older page.
    pub next_before_seq: Option<u64>,
}

impl UiPage {
    /// Clear the transcript so a replay can rebuild it.
    ///
    /// Node identity, facts, the watermark, and the paging flags all belong to
    /// the discarded projection (spec 60.8 §3.7 rule 5).
    pub fn clear_transcript(&mut self) {
        self.nodes.clear();
        self.facts = UiFacts::default();
        self.last_seq = 0;
        self.has_more = false;
        self.next_before_seq = None;
    }
}

/// A stable node identity, opaque to the UI.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct UiNodeId(pub String);

impl std::fmt::Display for UiNodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// An attachment referenced by a user message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiAttachment {
    pub attachment_id: AttachmentId,
    pub name: String,
    pub mime: String,
    pub size_bytes: u64,
}

/// An assistant message failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiError {
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

/// One semantic node in the transcript projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiNode {
    pub id: UiNodeId,
    pub seq: u64,
    pub turn_id: Option<TurnId>,
    pub created_at: Timestamp,
    pub revision: u32,
    pub kind: UiNodeKind,
}

/// One semantic transcript node kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiNodeKind {
    UserMessage {
        text: String,
        /// The producer carried by `SessionMessage.source.producer`.
        producer: String,
        attachments: Vec<UiAttachment>,
    },
    AssistantMessage {
        blocks: Vec<UiBlock>,
        streaming: bool,
        error: Option<UiError>,
    },
    ToolCall {
        call_id: ToolCallId,
        parent_call_id: Option<ToolCallId>,
        tool: String,
        args_summary: String,
        status: ToolStatus,
        elapsed_ms: Option<u64>,
        result_summary: String,
        truncated: bool,
        receipt: Option<ReceiptId>,
    },
    BashExecution {
        command: String,
        output_tail: String,
        exit_code: Option<i32>,
        cancelled: bool,
        truncated: bool,
        full_output_path: Option<String>,
    },
    Command {
        text: String,
        status: CommandStatus,
    },
    Compaction {
        summary: String,
        tokens_before: u64,
        custom_instructions: Option<String>,
    },
    Notice {
        level: NoticeLevel,
        text: String,
    },
    /// A kind this build does not know; the original type name survives so the
    /// UI can show a placeholder without dropping the surrounding nodes.
    Unsupported {
        kind: String,
    },
}

/// One assistant message block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiBlock {
    Text(String),
    Reasoning(String),
}

/// Tool call lifecycle, including the forward-compatible `Unknown` state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    Queued,
    Preparing,
    Running,
    Ok,
    Failed,
    Denied,
    Timeout,
    Cancelled,
    Unknown,
}

impl ToolStatus {
    /// The frozen wire spelling, also used for compact status glyphs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Preparing => "preparing",
            Self::Running => "running",
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Denied => "denied",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        }
    }

    /// Whether this state ends the card's lifecycle (spec 61.3 §3.2 rule S3).
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Ok | Self::Failed | Self::Denied | Self::Timeout | Self::Cancelled
        )
    }
}

/// Slash-command status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandStatus {
    Running,
    Ok,
    Failed,
}

/// Notice severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeLevel {
    Info,
    Warning,
    Error,
}

/// The live session facts carried alongside a page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiFacts {
    pub model: Option<UiModel>,
    pub active_turn: Option<TurnId>,
    pub todo: Option<TodoView>,
    pub usage: Option<UsageView>,
    pub pending_interaction: Option<InteractionView>,
    /// The last routed turn's preference and commitment.
    pub route: Option<RouteStatus>,
}

/// The route a turn preferred and the candidate it actually committed to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteStatus {
    /// The first candidate the frozen plan named.
    pub preferred: CandidateRef,
    /// The candidate that produced the first delta, when one did.
    pub committed: Option<CandidateRef>,
    /// Whether the committed candidate differs from the preferred one.
    pub degraded: bool,
}

/// The model the active session is using.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiModel {
    pub provider: String,
    pub id: String,
    pub effort: Option<String>,
}

/// The p57 todo list mirrored without re-projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoView {
    /// Mirrors `TodoList.version`; rewinding may lower it.
    pub version: u64,
    pub items: Vec<TodoItemView>,
    /// Mirrors `TodoList.fingerprint`; the UI never recomputes it.
    pub fingerprint: String,
}

/// One todo item; v1 has no item id, so `content` is the identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoItemView {
    pub content: String,
    pub status: TodoStatus,
}

/// Todo status spellings shared with p57.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TodoStatus {
    Pending,
    InProgress,
    Completed,
    Cancelled,
}

impl TodoStatus {
    /// The frozen p57 spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// One scope's cache counters. Only present when read and prompt are both known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheCountsView {
    /// The provider-reported cache read tokens.
    pub read_tokens: u64,
    /// The provider-reported cache write tokens; None = unreported, 0 = reported zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_tokens: Option<u64>,
    /// The cache-inclusive prompt total, from TurnUsage.budget.tokens_in.
    pub prompt_tokens: u64,
}

impl CacheCountsView {
    /// None when read is unknown or prompt is 0, so "unknown" never becomes 0%.
    #[must_use]
    pub fn new(
        read_tokens: Option<u64>,
        write_tokens: Option<u64>,
        prompt_tokens: u64,
    ) -> Option<Self> {
        let read_tokens = read_tokens?;
        (prompt_tokens > 0).then_some(Self {
            read_tokens,
            write_tokens,
            prompt_tokens,
        })
    }

    /// An integer percentage from 0 to 100. Read above prompt clamps to 100%;
    /// a zero prompt returns None.
    #[must_use]
    pub fn hit_percent(&self) -> Option<u8> {
        if self.prompt_tokens == 0 {
            return None;
        }
        let read = self.read_tokens.min(self.prompt_tokens);
        let percent = u128::from(read) * 100 / u128::from(self.prompt_tokens);
        u8::try_from(percent.min(100)).ok()
    }
}

/// The two scopes of a cache hit rate. They are independent and never fall back
/// to each other.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheUsageView {
    /// The session.ui_page SessionUsage snapshot; None when unknown or when a
    /// turn in the session is estimated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<CacheCountsView>,
    /// The most recently completed turn; None when that turn reported no cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<CacheCountsView>,
}

/// Token and cost counters shown in the status bar.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageView {
    pub context_tokens: Option<u64>,
    pub context_window: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cached_tokens: Option<u64>,
    pub cost_micros: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheUsageView>,
    /// Output tokens of the most recent model call; live-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_output_tokens: Option<u64>,
    /// Wall time of the most recent model call; live-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_wall_time_ms: Option<u64>,
}

/// A pending approval or other interaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionView {
    pub id: String,
    pub title: String,
    pub detail: String,
    pub options: Vec<InteractionOption>,
    /// Whether a persistent rule may let this approval run without a prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_remember: Option<bool>,
    /// Whether a session grant may let this approval run without a prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_remember_session: Option<bool>,
    /// The rules the approval UI may offer to persist.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggestions: Vec<rsia_protocol::ApprovalSuggestionView>,
    /// The operation type and target the approval surface renders (spec 45.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<rsia_protocol::ApprovalDisplayView>,
}

/// One selectable interaction option.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionOption {
    pub id: String,
    pub label: String,
    pub tone: Option<InteractionTone>,
}

/// The visual weight an interaction option asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractionTone {
    Normal,
    Danger,
}

/// One incremental update to the shared model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UiDelta {
    NodeUpsert { node: UiNode },
    FactsPatch { patch: UiFactsPatch },
    Reset { page: UiPage },
}

/// A per-slot facts update; untouched slots stay `Unchanged`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiFactsPatch {
    pub model: UiPatch<UiModel>,
    pub active_turn: UiPatch<TurnId>,
    pub todo: UiPatch<TodoView>,
    pub usage: UiPatch<UsageView>,
    pub pending_interaction: UiPatch<InteractionView>,
    pub route: UiPatch<RouteStatus>,
}

/// One field replacement: leave it, set it, or clear it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum UiPatch<T> {
    #[default]
    Unchanged,
    Set(T),
    Clear,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facts_patch_defaults_every_slot_to_unchanged() {
        let patch = UiFactsPatch::default();
        assert_eq!(patch.model, UiPatch::Unchanged);
        assert_eq!(patch.active_turn, UiPatch::Unchanged);
        assert_eq!(patch.todo, UiPatch::Unchanged);
        assert_eq!(patch.usage, UiPatch::Unchanged);
        assert_eq!(patch.pending_interaction, UiPatch::Unchanged);
        assert_eq!(patch, UiFactsPatch::default());
    }

    #[test]
    fn a_facts_patch_round_trips_through_json() {
        let patch = UiFactsPatch {
            usage: UiPatch::Set(UsageView {
                output_tokens: Some(7),
                ..UsageView::default()
            }),
            todo: UiPatch::Clear,
            ..UiFactsPatch::default()
        };
        let json = serde_json::to_string(&patch).unwrap();
        let back: UiFactsPatch = serde_json::from_str(&json).unwrap();
        assert_eq!(back, patch);
    }
}
