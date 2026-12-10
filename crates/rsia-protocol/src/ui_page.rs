//! The `session.ui_page` wire shapes (spec 60.0 §4 and §5).
//!
//! These types are the protocol mirror of the shared UI projection. They carry
//! session facts and semantic nodes only: no rendered rows, terminal widths,
//! colours, or scroll positions.

use serde::de::Error as _;
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::{
    AgentId, AttachmentId, CandidateRef, ReceiptId, SessionId, Timestamp, ToolCallId, TurnId,
    WorkspaceId,
};

/// The `session.ui_page` result: one consistent first page plus live facts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiPageWire {
    pub session_id: SessionId,
    pub agent_id: AgentId,
    pub workspace_id: WorkspaceId,
    pub title: String,
    /// The security profile the session was created with, when one was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_profile: Option<String>,
    /// The last seq covered by this consistent read.
    pub last_seq: u64,
    /// Nodes in ascending seq order.
    pub nodes: Vec<UiNodeWire>,
    pub facts: UiFactsWire,
    pub has_more: bool,
    /// Exclusive upper bound for the next older page.
    pub next_before_seq: Option<u64>,
}

/// One semantic node in the transcript projection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiNodeWire {
    pub id: String,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<TurnId>,
    pub created_at: Timestamp,
    pub revision: u32,
    pub kind: UiNodeKindWire,
}

/// An attachment referenced by a user message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiAttachmentWire {
    pub attachment_id: AttachmentId,
    pub name: String,
    pub mime: String,
    pub size_bytes: u64,
}

/// An assistant message failure carried by the transcript.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiErrorWire {
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

/// The live session facts carried alongside a page.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct UiFactsWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<UiModelWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_turn: Option<TurnId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub todo: Option<TodoViewWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<UsageViewWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_interaction: Option<InteractionViewWire>,
    /// The last routed turn's preference and commitment (spec 124 §5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<RouteStatusWire>,
}

/// The route a turn preferred and the candidate it actually committed to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteStatusWire {
    /// The first candidate the frozen plan named.
    pub preferred: CandidateRef,
    /// The candidate that produced the first delta, when one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed: Option<CandidateRef>,
    /// Whether the committed candidate differs from the preferred one.
    pub degraded: bool,
}

/// The model the active session is using.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiModelWire {
    pub provider: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
}

/// The p57 todo list mirrored without re-projection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TodoViewWire {
    pub version: u64,
    pub items: Vec<TodoItemViewWire>,
    pub fingerprint: String,
}

/// One todo item; v1 has no item id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TodoItemViewWire {
    pub content: String,
    pub status: TodoStatusWire,
}

/// Todo status spellings shared with p57.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TodoStatusWire {
    Pending,
    InProgress,
    Completed,
    Cancelled,
}

/// The largest todo array `todo.updated` carries.
pub const TODO_NOTIFICATION_MAX_ITEMS: usize = 32;

/// The largest serialized todo array `todo.updated` carries, in bytes.
pub const TODO_NOTIFICATION_MAX_BYTES: usize = 16 * 1024;

/// Build the `todo.updated` payload (spec 60.0 §5).
///
/// The three required fields are always emitted. `todos` is carried only when
/// `item_count` matches the array length and the array stays within both
/// published bounds; otherwise the payload stays the three-field shape every
/// older client already understands. This helper never adds or removes ids and
/// never recomputes the fingerprint.
pub fn todo_notification_payload(
    version: u64,
    fingerprint: &str,
    item_count: usize,
    todos: Option<&Value>,
) -> Value {
    let mut payload = serde_json::json!({
        "version": version,
        "fingerprint": fingerprint,
        "item_count": item_count,
    });
    if let Some(value) = todos
        && let Some(items) = value.as_array()
        && item_count == items.len()
        && items.len() <= TODO_NOTIFICATION_MAX_ITEMS
        && serde_json::to_vec(value).is_ok_and(|bytes| bytes.len() <= TODO_NOTIFICATION_MAX_BYTES)
    {
        payload["todos"] = value.clone();
    }
    payload
}

/// Token and cost counters shown in the status bar.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageViewWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_micros: Option<u64>,
    /// Scoped prompt-cache counters, appended after the frozen counters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheUsageWire>,
}

/// Prompt-cache counters for one scope (spec 2026-12-04 p207 §3.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheCountsWire {
    pub read_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_tokens: Option<u64>,
    pub prompt_tokens: u64,
}

/// Session- and turn-scoped prompt-cache counters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheUsageWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<CacheCountsWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<CacheCountsWire>,
}

/// A pending approval or other interaction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InteractionViewWire {
    pub id: String,
    pub title: String,
    pub detail: String,
    pub options: Vec<InteractionOptionWire>,
    /// Whether a persistent rule may let this approval run without a prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_remember: Option<bool>,
    /// Whether a session grant may let this approval run without a prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_remember_session: Option<bool>,
    /// The rules the approval UI may offer to persist.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggestions: Vec<crate::methods::permissions::ApprovalSuggestionView>,
    /// The operation type and target for the approval surface (spec 45.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<crate::ApprovalDisplayView>,
}

/// One selectable interaction option.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InteractionOptionWire {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tone: Option<InteractionToneWire>,
}

/// The visual weight an interaction option asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractionToneWire {
    Normal,
    Danger,
}

/// An assistant message block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiBlockWire {
    Text { text: String },
    Reasoning { text: String },
}

/// Tool call lifecycle, including the forward-compatible `Unknown` state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatusWire {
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

impl<'de> Deserialize<'de> for ToolStatusWire {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Ok(match value.as_str() {
            "queued" => Self::Queued,
            "preparing" => Self::Preparing,
            "running" => Self::Running,
            "ok" => Self::Ok,
            "failed" => Self::Failed,
            "denied" => Self::Denied,
            "timeout" => Self::Timeout,
            "cancelled" => Self::Cancelled,
            _ => Self::Unknown,
        })
    }
}

/// Slash-command status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandStatusWire {
    Running,
    Ok,
    Failed,
}

/// Notice severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeLevelWire {
    Info,
    Warning,
    Error,
}

macro_rules! known_node_kinds {
    ($( $variant:ident { $( $field:ident : $ty:ty ),* $(,)? } ),* $(,)?) => {
        /// One semantic transcript node kind.
        #[derive(Debug, Clone, PartialEq)]
        pub enum UiNodeKindWire {
            $( $variant { $( $field: $ty ),* }, )*
            /// A kind this build does not know; only the type name survives.
            Unsupported { kind: String },
        }

        /// The known kinds, used only to drive tagged serialization and
        /// deserialization. `Unsupported` deliberately has no counterpart.
        #[derive(Debug, Serialize, Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum KnownNodeKind {
            $( $variant { $( $field: $ty ),* }, )*
        }

        impl KnownNodeKind {
            fn into_wire(self) -> UiNodeKindWire {
                match self {
                    $( Self::$variant { $( $field ),* } => UiNodeKindWire::$variant { $( $field ),* }, )*
                }
            }
        }

        impl UiNodeKindWire {
            fn as_known(&self) -> Option<KnownNodeKind> {
                Some(match self {
                    $( Self::$variant { $( $field ),* } => KnownNodeKind::$variant {
                        $( $field: $field.clone() ),*
                    }, )*
                    Self::Unsupported { .. } => return None,
                })
            }
        }
    };
}

known_node_kinds! {
    UserMessage {
        text: String,
        producer: String,
        attachments: Vec<UiAttachmentWire>,
    },
    AssistantMessage {
        blocks: Vec<UiBlockWire>,
        streaming: bool,
        error: Option<UiErrorWire>,
    },
    ToolCall {
        call_id: ToolCallId,
        parent_call_id: Option<ToolCallId>,
        tool: String,
        args_summary: String,
        status: ToolStatusWire,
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
        status: CommandStatusWire,
    },
    Compaction {
        summary: String,
        tokens_before: u64,
        custom_instructions: Option<String>,
    },
    Notice {
        level: NoticeLevelWire,
        text: String,
    },
}

impl Serialize for UiNodeKindWire {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Unsupported { kind } => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("type", kind)?;
                map.end()
            }
            known => known
                .as_known()
                .expect("every non-Unsupported variant has a known shadow")
                .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for UiNodeKindWire {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        match KnownNodeKind::deserialize(&value) {
            Ok(known) => Ok(known.into_wire()),
            Err(error) => {
                let reason = error.to_string();
                if reason.starts_with("unknown variant") {
                    let kind = value
                        .get("type")
                        .and_then(Value::as_str)
                        .ok_or_else(|| D::Error::custom(&reason))?;
                    Ok(Self::Unsupported {
                        kind: kind.to_string(),
                    })
                } else {
                    Err(D::Error::custom(reason))
                }
            }
        }
    }
}
