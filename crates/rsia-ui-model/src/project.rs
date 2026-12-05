//! Pure transcript-node construction shared by the daemon page projection and
//! the client [`crate::Mapper`] (spec 60.8 §4).
//!
//! Every rule that decides a node id, a truncated summary, or a tool-card shape
//! lives here exactly once. The daemon feeds [`MessageView`] values built from
//! committed events; the client feeds values built from `message.created`
//! payloads. Neither side re-implements the text or the byte caps.

use rsia_protocol::{
    ApprovalStatus, ContentBlock, ContextForm, Event, EventId, MessageId, MessageRole,
    PROVIDER_RETRY_KIND, SessionEvent, SessionMessage, Timestamp, ToolCallId, TurnEndReason,
    TurnId,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{NoticeLevel, ToolStatus, UiAttachment, UiBlock, UiNode, UiNodeId, UiNodeKind};

/// The longest `args_summary` the projection keeps, in bytes.
pub const ARGS_SUMMARY_MAX_BYTES: usize = 512;
/// The longest tool result summary or bash output tail, in bytes.
pub const RESULT_SUMMARY_MAX_BYTES: usize = 4096;
/// The longest `notice.appended.text`, in bytes.
pub const NOTICE_TEXT_MAX_BYTES: usize = 4096;
/// The longest `compaction.created.summary`, in bytes.
pub const COMPACTION_SUMMARY_MAX_BYTES: usize = 8192;

/// The identity of one committed event, as seen by a node constructor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeStamp {
    pub seq: u64,
    pub event_id: EventId,
    pub turn_id: Option<TurnId>,
    pub created_at: Timestamp,
}

/// The bash-specific part of a tool result view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BashResultView {
    pub output_tail: String,
    pub exit_code: Option<i32>,
    pub cancelled: bool,
}

/// The precomputed tool result carried by `message.created` (role `tool`).
///
/// A message that carries megabytes of output is reduced to this bounded view
/// before it enters a notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolResultView {
    pub summary: String,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bash: Option<BashResultView>,
}

/// The message fields a node constructor reads.
#[derive(Debug, Clone, Copy)]
pub struct MessageView<'a> {
    pub id: MessageId,
    pub role: MessageRole,
    pub content: &'a [ContentBlock],
    pub producer: &'a str,
    pub form: Option<ContextForm>,
    pub tool_call_id: Option<ToolCallId>,
    pub is_error: bool,
}

impl<'a> From<&'a SessionMessage> for MessageView<'a> {
    fn from(message: &'a SessionMessage) -> Self {
        Self {
            id: message.id,
            role: message.role,
            content: &message.content,
            producer: &message.source.producer,
            form: message.source.form,
            tool_call_id: message.tool_call_id,
            is_error: message.is_error,
        }
    }
}

/// Build the user node, or `None` for the runtime-context snapshot.
pub fn project_user(
    nodes: &mut Vec<UiNode>,
    view: &MessageView<'_>,
    stamp: NodeStamp,
) -> Option<usize> {
    if view.role != MessageRole::User || view.form == Some(ContextForm::Snapshot) {
        return None;
    }
    let node = UiNode {
        id: UiNodeId(format!("message:{}", view.id)),
        seq: stamp.seq,
        turn_id: stamp.turn_id,
        created_at: stamp.created_at,
        revision: 1,
        kind: UiNodeKind::UserMessage {
            text: joined_text(view.content, "\n"),
            producer: view.producer.to_string(),
            attachments: attachments(view.content),
        },
    };
    Some(upsert_user(nodes, node))
}

/// Build the assistant bubble and one card per tool call.
pub fn project_assistant(nodes: &mut Vec<UiNode>, view: &MessageView<'_>, stamp: NodeStamp) {
    let mut blocks = Vec::new();
    let mut answer = String::new();
    let mut answer_slot = None;
    let mut tool_calls = Vec::new();
    for block in view.content {
        match block {
            // A reasoning tail can land between two streamed text chunks. The
            // answer stays one block, at the position of the first fragment.
            ContentBlock::Text { text } => {
                if answer_slot.is_none() {
                    answer_slot = Some(blocks.len());
                    blocks.push(UiBlock::Text(String::new()));
                }
                answer.push_str(text);
            }
            ContentBlock::Reasoning { text, .. } => blocks.push(UiBlock::Reasoning(text.clone())),
            ContentBlock::ToolCall { id, name, args } => {
                tool_calls.push((*id, name.clone(), args.clone()));
            }
            _ => {}
        }
    }
    if let Some(slot) = answer_slot {
        blocks[slot] = UiBlock::Text(answer);
    }

    // A tool-call-only message is represented by its cards; an empty assistant
    // bubble would only duplicate them.
    if !blocks.is_empty() {
        let id = format!("message:{}", view.id);
        let revision = next_revision(nodes, &id);
        let node = UiNode {
            id: UiNodeId(id.clone()),
            seq: stamp.seq,
            turn_id: stamp.turn_id,
            created_at: stamp.created_at,
            revision,
            kind: UiNodeKind::AssistantMessage {
                blocks,
                streaming: false,
                // `is_error` says "this message is not a complete product"
                // (spec 38.0); it carries no reason. A failed turn is explained
                // once, by the `turn.end` notice (spec 61.9).
                error: None,
            },
        };
        replace_node(nodes, node);
    }

    for (call_id, name, args) in tool_calls {
        let id = format!("call:{call_id}");
        // An existing card already owns this call: a later `tool.call`,
        // `tool.result`, or tool message may have advanced its status and
        // revision. The assistant replay must not roll either back.
        if nodes.iter().any(|node| node.id.0 == id) {
            continue;
        }
        let kind = if name == "bash" {
            UiNodeKind::BashExecution {
                command: bash_command(&args),
                output_tail: String::new(),
                exit_code: None,
                cancelled: false,
                truncated: false,
                full_output_path: None,
            }
        } else {
            let args_summary = crate::tool::args_summary(&name, &args);
            UiNodeKind::ToolCall {
                call_id,
                parent_call_id: None,
                tool: name,
                args_summary,
                status: ToolStatus::Queued,
                elapsed_ms: None,
                result_summary: String::new(),
                truncated: false,
                receipt: None,
            }
        };
        nodes.push(UiNode {
            id: UiNodeId(id),
            seq: stamp.seq,
            turn_id: stamp.turn_id,
            created_at: stamp.created_at,
            revision: 1,
            kind,
        });
    }
}

/// Build the node for a `role=tool` message.
pub fn project_tool_message(
    nodes: &mut Vec<UiNode>,
    view: &MessageView<'_>,
    stamp: NodeStamp,
) -> Option<usize> {
    let call_id = view.tool_call_id?;
    let result = tool_result_view(view.content);
    project_tool_result(nodes, call_id, view.is_error, &result, stamp)
}

/// Update or create the card for one tool result.
pub fn project_tool_result(
    nodes: &mut Vec<UiNode>,
    call_id: ToolCallId,
    is_error: bool,
    result: &ToolResultView,
    stamp: NodeStamp,
) -> Option<usize> {
    let id = format!("call:{call_id}");
    let status = result_status(is_error);
    if let Some(index) = nodes.iter().position(|node| node.id.0 == id) {
        let existing = &mut nodes[index];
        match &mut existing.kind {
            UiNodeKind::ToolCall {
                status: node_status,
                result_summary,
                truncated,
                ..
            } => {
                // A terminal card keeps its status; only a non-terminal card
                // accepts a new result (spec 61.3 §3.1 rule 5 / §3.2 rule S3).
                if !node_status.is_terminal() || *node_status == status {
                    *node_status = status;
                    *result_summary = result.summary.clone();
                    *truncated = result.truncated;
                }
            }
            UiNodeKind::BashExecution {
                output_tail,
                exit_code,
                cancelled,
                truncated,
                ..
            } => {
                if let Some(bash) = &result.bash {
                    *output_tail = bash.output_tail.clone();
                    *exit_code = bash.exit_code;
                    *cancelled = bash.cancelled;
                }
                *truncated = result.truncated;
            }
            _ => return None,
        }
        existing.revision = existing.revision.saturating_add(1);
        return Some(index);
    }

    // The call card never arrived (mid-turn attach, dropped `tool.call`). Keep
    // the result visible as a standalone card instead of dropping it.
    nodes.push(UiNode {
        id: UiNodeId(id),
        seq: stamp.seq,
        turn_id: stamp.turn_id,
        created_at: stamp.created_at,
        revision: 1,
        kind: UiNodeKind::ToolCall {
            call_id,
            parent_call_id: None,
            tool: String::new(),
            args_summary: String::new(),
            status,
            elapsed_ms: None,
            result_summary: result.summary.clone(),
            truncated: result.truncated,
            receipt: None,
        },
    });
    Some(nodes.len() - 1)
}

/// Build a compaction node; the summary is capped here so both callers agree.
#[must_use]
pub fn compaction_node(stamp: NodeStamp, summary: &str, tokens_before: u64) -> UiNode {
    UiNode {
        id: UiNodeId(format!("compaction:{}", stamp.event_id)),
        seq: stamp.seq,
        turn_id: stamp.turn_id,
        created_at: stamp.created_at,
        revision: 1,
        kind: UiNodeKind::Compaction {
            summary: truncate_bytes(summary, COMPACTION_SUMMARY_MAX_BYTES).0,
            tokens_before,
            custom_instructions: None,
        },
    }
}

/// Build a display notice node at `level`.
#[must_use]
pub fn notice_node_with(stamp: NodeStamp, level: NoticeLevel, text: String) -> UiNode {
    UiNode {
        id: UiNodeId(format!("event:{}", stamp.event_id)),
        seq: stamp.seq,
        turn_id: stamp.turn_id,
        created_at: stamp.created_at,
        revision: 1,
        kind: UiNodeKind::Notice { level, text },
    }
}

/// Build an informational display notice node.
#[must_use]
pub fn notice_node(stamp: NodeStamp, text: String) -> UiNode {
    notice_node_with(stamp, NoticeLevel::Info, text)
}

/// The notice level a custom event kind is rendered at.
#[must_use]
pub(crate) fn notice_level(kind: &str) -> NoticeLevel {
    if kind == PROVIDER_RETRY_KIND {
        NoticeLevel::Warning
    } else {
        NoticeLevel::Info
    }
}

/// Project an ordered event log into transcript nodes.
///
/// This is the daemon's whole projection rule; the client reaches the same
/// nodes through the notification mapping in [`crate::Mapper`].
#[derive(Debug, Default)]
pub struct TranscriptProjector {
    nodes: Vec<UiNode>,
    current_turn: Option<TurnId>,
}

impl TranscriptProjector {
    /// An empty projection.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Project one committed event.
    pub fn push(&mut self, event: &Event) {
        match &event.event {
            SessionEvent::TurnStart { turn_id, .. } => self.current_turn = Some(*turn_id),
            SessionEvent::TurnEnd {
                reason, error_code, ..
            } => {
                // The notice belongs to the turn that just ended: take the stamp
                // before clearing the cursor.
                if *reason == TurnEndReason::Failed {
                    let text = error_code.map_or_else(
                        || "turn failed: unknown".to_string(),
                        |code| format!("turn failed: {}", code.as_str()),
                    );
                    self.nodes.push(notice_node_with(
                        NodeStamp {
                            seq: event.seq,
                            event_id: event.id,
                            turn_id: self.current_turn,
                            created_at: event.created_at,
                        },
                        NoticeLevel::Error,
                        text,
                    ));
                }
                self.current_turn = None;
            }
            SessionEvent::Message(message) => {
                let stamp = NodeStamp {
                    seq: event.seq,
                    event_id: event.id,
                    turn_id: self.current_turn,
                    created_at: event.created_at,
                };
                let view = MessageView::from(message);
                match message.role {
                    MessageRole::User => {
                        project_user(&mut self.nodes, &view, stamp);
                    }
                    MessageRole::Assistant => {
                        project_assistant(&mut self.nodes, &view, stamp);
                    }
                    MessageRole::Tool => {
                        project_tool_message(&mut self.nodes, &view, stamp);
                    }
                    MessageRole::System | MessageRole::Developer => {}
                }
            }
            SessionEvent::Compaction {
                summary,
                tokens_before,
                ..
            } => self.nodes.push(compaction_node(
                NodeStamp {
                    seq: event.seq,
                    event_id: event.id,
                    turn_id: self.current_turn,
                    created_at: event.created_at,
                },
                summary,
                *tokens_before,
            )),
            SessionEvent::Approval {
                approval_id,
                status,
                ..
            } => {
                if *status == ApprovalStatus::Expired {
                    let id = approval_id.to_string();
                    let short = &id[..8];
                    self.nodes.push(notice_node_with(
                        NodeStamp {
                            seq: event.seq,
                            event_id: event.id,
                            turn_id: self.current_turn,
                            created_at: event.created_at,
                        },
                        NoticeLevel::Warning,
                        format!("approval {short} expired before an answer; the tool was not run"),
                    ));
                }
            }
            SessionEvent::Custom {
                kind,
                payload,
                display,
            } if *display => {
                self.nodes.push(notice_node_with(
                    NodeStamp {
                        seq: event.seq,
                        event_id: event.id,
                        turn_id: self.current_turn,
                        created_at: event.created_at,
                    },
                    notice_level(kind),
                    notice_text(kind, payload),
                ));
            }
            SessionEvent::Header(_)
            | SessionEvent::ContextBuilt { .. }
            | SessionEvent::Branch { .. }
            | SessionEvent::Reset { .. }
            | SessionEvent::Permission { .. }
            | SessionEvent::Memory { .. }
            | SessionEvent::Rewind { .. }
            | SessionEvent::Plan { .. }
            | SessionEvent::Hook { .. }
            | SessionEvent::FileChanged { .. }
            | SessionEvent::AgentMessage { .. }
            | SessionEvent::Custom { .. } => {}
        }
    }

    /// Finish the projection, resolving tool cards that never saw a result.
    #[must_use]
    pub fn finish(mut self, active_turn: Option<TurnId>) -> Vec<UiNode> {
        for node in &mut self.nodes {
            let UiNodeKind::ToolCall { status, .. } = &node.kind else {
                continue;
            };
            if *status != ToolStatus::Queued {
                continue;
            }
            let running = active_turn
                .is_some_and(|active| node.turn_id.is_none_or(|node_turn| node_turn == active));
            let UiNodeKind::ToolCall { status, .. } = &mut node.kind else {
                continue;
            };
            *status = if running {
                ToolStatus::Running
            } else {
                ToolStatus::Unknown
            };
        }
        crate::reducer::sort_nodes(&mut self.nodes);
        self.nodes
    }
}

/// The text of a user message: Text blocks joined by `separator`.
#[must_use]
pub fn joined_text(content: &[ContentBlock], separator: &str) -> String {
    content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(separator)
}

/// The first Text block's text.
#[must_use]
pub fn first_text(content: &[ContentBlock]) -> Option<&str> {
    content.iter().find_map(|block| match block {
        ContentBlock::Text { text } => Some(text.as_str()),
        _ => None,
    })
}

/// The attachments a user message shows.
#[must_use]
pub fn attachments(content: &[ContentBlock]) -> Vec<UiAttachment> {
    content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Image { mime, blob } => Some(UiAttachment {
                attachment_id: rsia_protocol::AttachmentId::new(),
                name: format!("image-{}.{}", short_hash(blob.as_str()), extension(mime)),
                mime: mime.clone(),
                size_bytes: 0,
            }),
            ContentBlock::File { name, mime, .. } => Some(UiAttachment {
                attachment_id: rsia_protocol::AttachmentId::new(),
                name: name.clone(),
                mime: mime.clone(),
                size_bytes: 0,
            }),
            _ => None,
        })
        .collect()
}

/// The precomputed result view for one tool message's content.
#[must_use]
pub fn tool_result_view(content: &[ContentBlock]) -> ToolResultView {
    let text = first_text(content).unwrap_or("");
    let (summary, truncated) = truncate_bytes(text, RESULT_SUMMARY_MAX_BYTES);
    // Only an object-shaped result carries the bash fields. A plain or
    // non-object JSON body keeps the summary alone.
    let bash = serde_json::from_str::<Value>(text)
        .ok()
        .filter(Value::is_object)
        .map(|value| {
            let output = value.get("output").and_then(Value::as_str).unwrap_or(text);
            let (output_tail, _) = truncate_tail_bytes(output, RESULT_SUMMARY_MAX_BYTES);
            BashResultView {
                output_tail,
                exit_code: value
                    .get("exit_code")
                    .and_then(Value::as_i64)
                    .and_then(|code| i32::try_from(code).ok()),
                cancelled: false,
            }
        });
    ToolResultView {
        summary,
        truncated,
        bash,
    }
}

/// The command a bash tool call runs.
#[must_use]
pub fn bash_command(args: &Value) -> String {
    if let Some(command) = args.get("command").and_then(Value::as_str) {
        return command.to_string();
    }
    if let Some(argv) = args.get("argv").and_then(Value::as_array) {
        return argv
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" ");
    }
    String::new()
}

/// The page and notification spelling of one displayable custom notice.
#[must_use]
pub fn notice_text(kind: &str, payload: &Value) -> String {
    let text = payload
        .get("message")
        .and_then(Value::as_str)
        .or_else(|| payload.get("text").and_then(Value::as_str))
        .map_or_else(|| format!("{kind}: {payload}"), str::to_owned);
    truncate_bytes(&text, NOTICE_TEXT_MAX_BYTES).0
}

/// The status one tool message implies.
pub(crate) fn result_status(is_error: bool) -> ToolStatus {
    if is_error {
        ToolStatus::Failed
    } else {
        ToolStatus::Ok
    }
}

/// Keep at most `max` bytes, ending on a char boundary.
#[must_use]
pub fn truncate_bytes(value: &str, max: usize) -> (String, bool) {
    if value.len() <= max {
        return (value.to_string(), false);
    }
    let end = value
        .char_indices()
        .map(|(index, _)| index)
        .take_while(|index| *index <= max)
        .last()
        .unwrap_or(0);
    (value[..end].to_string(), true)
}

/// Keep at most the last `max` bytes, starting on a char boundary.
#[must_use]
pub fn truncate_tail_bytes(value: &str, max: usize) -> (String, bool) {
    if value.len() <= max {
        return (value.to_string(), false);
    }
    let start = value
        .char_indices()
        .map(|(index, _)| index)
        .find(|index| value.len() - index <= max)
        .unwrap_or(value.len());
    (value[start..].to_string(), true)
}

fn short_hash(hash: &str) -> &str {
    hash.get(..12).unwrap_or(hash)
}

fn extension(mime: &str) -> &str {
    match mime {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        _ => "bin",
    }
}

fn next_revision(nodes: &[UiNode], id: &str) -> u32 {
    nodes
        .iter()
        .find(|node| node.id.0 == id)
        .map_or(1, |node| node.revision.saturating_add(1))
}

fn replace_node(nodes: &mut Vec<UiNode>, node: UiNode) {
    match nodes.iter_mut().find(|existing| existing.id == node.id) {
        Some(existing) => *existing = node,
        None => nodes.push(node),
    }
}

/// Insert a user node, dropping an equal-or-newer revision in place.
///
/// Returns the retained index either way: a replayed user message still has to
/// tell the caller that its id exists so a pending draft can be cleared.
fn upsert_user(nodes: &mut Vec<UiNode>, node: UiNode) -> usize {
    match nodes.iter().position(|existing| existing.id == node.id) {
        Some(index) => {
            if nodes[index].revision < node.revision {
                nodes[index] = node;
            }
            index
        }
        None => {
            nodes.push(node);
            nodes.len() - 1
        }
    }
}
