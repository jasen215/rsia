//! Decoding from the `session.ui_page` wire mirror into the shared model.
//!
//! The protocol module is re-exported so consumers can name the wire types
//! from one place. Conversion is lossless for every known kind; an unknown
//! kind becomes [`UiNodeKind::Unsupported`] with its original type name.

pub use rsia_protocol::ui_page::*;

use crate::types::{
    CacheCountsView, CacheUsageView, CommandStatus, InteractionOption, InteractionTone,
    InteractionView, NoticeLevel, TodoItemView, TodoStatus, TodoView, ToolStatus, UiAttachment,
    UiBlock, UiError, UiFacts, UiModel, UiNode, UiNodeId, UiNodeKind, UiPage, UsageView,
};

/// A wire value that cannot be represented in the shared model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiDecodeError {
    /// The wire field that failed, for example `node.id` or `node.kind`.
    pub kind: &'static str,
    /// A human-readable explanation.
    pub reason: String,
}

impl UiDecodeError {
    fn new(kind: &'static str, reason: impl Into<String>) -> Self {
        Self {
            kind,
            reason: reason.into(),
        }
    }
}

impl std::fmt::Display for UiDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.reason)
    }
}

impl std::error::Error for UiDecodeError {}

/// Decode a wire page into the shared model.
///
/// Nodes keep their wire order, which the daemon guarantees is ascending by
/// `seq`. The first malformed node aborts the page instead of silently
/// dropping content.
pub fn from_wire(page: UiPageWire) -> Result<UiPage, UiDecodeError> {
    let nodes = page
        .nodes
        .into_iter()
        .map(decode_node)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(UiPage {
        session_id: page.session_id,
        agent_id: page.agent_id,
        workspace_id: page.workspace_id,
        title: page.title,
        security_profile: page.security_profile,
        last_seq: page.last_seq,
        nodes,
        facts: page.facts.into(),
        has_more: page.has_more,
        next_before_seq: page.next_before_seq,
    })
}

fn decode_node(node: UiNodeWire) -> Result<UiNode, UiDecodeError> {
    if node.id.trim().is_empty() {
        return Err(UiDecodeError::new("node.id", "node id is empty"));
    }
    Ok(UiNode {
        id: UiNodeId(node.id),
        seq: node.seq,
        turn_id: node.turn_id,
        created_at: node.created_at,
        revision: node.revision,
        kind: node.kind.try_into()?,
    })
}

impl TryFrom<UiNodeKindWire> for UiNodeKind {
    type Error = UiDecodeError;

    fn try_from(kind: UiNodeKindWire) -> Result<Self, Self::Error> {
        Ok(match kind {
            UiNodeKindWire::UserMessage {
                text,
                producer,
                attachments,
            } => UiNodeKind::UserMessage {
                text,
                producer,
                attachments: attachments.into_iter().map(UiAttachment::from).collect(),
            },
            UiNodeKindWire::AssistantMessage {
                blocks,
                streaming,
                error,
            } => UiNodeKind::AssistantMessage {
                blocks: blocks.into_iter().map(UiBlock::from).collect(),
                streaming,
                error: error.map(UiError::from),
            },
            UiNodeKindWire::ToolCall {
                call_id,
                parent_call_id,
                tool,
                args_summary,
                status,
                elapsed_ms,
                result_summary,
                truncated,
                receipt,
            } => {
                // An orphan tool result has no call name to copy; the daemon's
                // projection now produces this shape deliberately (spec 60.8
                // §4), so it must decode like any other card.
                UiNodeKind::ToolCall {
                    call_id,
                    parent_call_id,
                    tool,
                    args_summary,
                    status: status.into(),
                    elapsed_ms,
                    result_summary,
                    truncated,
                    receipt,
                }
            }
            UiNodeKindWire::BashExecution {
                command,
                output_tail,
                exit_code,
                cancelled,
                truncated,
                full_output_path,
            } => UiNodeKind::BashExecution {
                command,
                output_tail,
                exit_code,
                cancelled,
                truncated,
                full_output_path,
            },
            UiNodeKindWire::Command { text, status } => UiNodeKind::Command {
                text,
                status: status.into(),
            },
            UiNodeKindWire::Compaction {
                summary,
                tokens_before,
                custom_instructions,
            } => UiNodeKind::Compaction {
                summary,
                tokens_before,
                custom_instructions,
            },
            UiNodeKindWire::Notice { level, text } => UiNodeKind::Notice {
                level: level.into(),
                text,
            },
            UiNodeKindWire::Unsupported { kind } => UiNodeKind::Unsupported { kind },
        })
    }
}

impl From<UiAttachmentWire> for UiAttachment {
    fn from(wire: UiAttachmentWire) -> Self {
        Self {
            attachment_id: wire.attachment_id,
            name: wire.name,
            mime: wire.mime,
            size_bytes: wire.size_bytes,
        }
    }
}

impl From<UiErrorWire> for UiError {
    fn from(wire: UiErrorWire) -> Self {
        Self {
            code: wire.code,
            message: wire.message,
            retryable: wire.retryable,
        }
    }
}

impl From<UiBlockWire> for UiBlock {
    fn from(wire: UiBlockWire) -> Self {
        match wire {
            UiBlockWire::Text { text } => Self::Text(text),
            UiBlockWire::Reasoning { text } => Self::Reasoning(text),
        }
    }
}

impl From<ToolStatusWire> for ToolStatus {
    fn from(wire: ToolStatusWire) -> Self {
        match wire {
            ToolStatusWire::Queued => Self::Queued,
            ToolStatusWire::Preparing => Self::Preparing,
            ToolStatusWire::Running => Self::Running,
            ToolStatusWire::Ok => Self::Ok,
            ToolStatusWire::Failed => Self::Failed,
            ToolStatusWire::Denied => Self::Denied,
            ToolStatusWire::Timeout => Self::Timeout,
            ToolStatusWire::Cancelled => Self::Cancelled,
            ToolStatusWire::Unknown => Self::Unknown,
        }
    }
}

impl From<CommandStatusWire> for CommandStatus {
    fn from(wire: CommandStatusWire) -> Self {
        match wire {
            CommandStatusWire::Running => Self::Running,
            CommandStatusWire::Ok => Self::Ok,
            CommandStatusWire::Failed => Self::Failed,
        }
    }
}

impl From<NoticeLevelWire> for NoticeLevel {
    fn from(wire: NoticeLevelWire) -> Self {
        match wire {
            NoticeLevelWire::Info => Self::Info,
            NoticeLevelWire::Warning => Self::Warning,
            NoticeLevelWire::Error => Self::Error,
        }
    }
}

impl From<TodoStatusWire> for TodoStatus {
    fn from(wire: TodoStatusWire) -> Self {
        match wire {
            TodoStatusWire::Pending => Self::Pending,
            TodoStatusWire::InProgress => Self::InProgress,
            TodoStatusWire::Completed => Self::Completed,
            TodoStatusWire::Cancelled => Self::Cancelled,
        }
    }
}

impl From<InteractionToneWire> for InteractionTone {
    fn from(wire: InteractionToneWire) -> Self {
        match wire {
            InteractionToneWire::Normal => Self::Normal,
            InteractionToneWire::Danger => Self::Danger,
        }
    }
}

impl From<UiModelWire> for UiModel {
    fn from(wire: UiModelWire) -> Self {
        Self {
            provider: wire.provider,
            id: wire.id,
            effort: wire.effort,
        }
    }
}

impl From<TodoItemViewWire> for TodoItemView {
    fn from(wire: TodoItemViewWire) -> Self {
        Self {
            content: wire.content,
            status: wire.status.into(),
        }
    }
}

impl From<TodoViewWire> for TodoView {
    fn from(wire: TodoViewWire) -> Self {
        Self {
            version: wire.version,
            items: wire.items.into_iter().map(TodoItemView::from).collect(),
            fingerprint: wire.fingerprint,
        }
    }
}

impl From<UsageViewWire> for UsageView {
    fn from(wire: UsageViewWire) -> Self {
        Self {
            context_tokens: wire.context_tokens,
            context_window: wire.context_window,
            output_tokens: wire.output_tokens,
            cached_tokens: wire.cached_tokens,
            cost_micros: wire.cost_micros,
            cache: wire.cache.as_ref().and_then(CacheUsageView::from_wire),
            step_output_tokens: None,
            step_wall_time_ms: None,
        }
    }
}

impl From<CacheCountsView> for CacheCountsWire {
    fn from(view: CacheCountsView) -> Self {
        Self {
            read_tokens: view.read_tokens,
            write_tokens: view.write_tokens,
            prompt_tokens: view.prompt_tokens,
        }
    }
}

impl From<CacheUsageView> for CacheUsageWire {
    fn from(view: CacheUsageView) -> Self {
        Self {
            session: view.session.map(Into::into),
            turn: view.turn.map(Into::into),
        }
    }
}

impl CacheCountsView {
    /// Decode one scope's counters, rejecting a zero prompt count as unknown
    /// rather than a 0% hit rate.
    pub fn from_wire(wire: &CacheCountsWire) -> Option<Self> {
        Self::new(
            Some(wire.read_tokens),
            wire.write_tokens,
            wire.prompt_tokens,
        )
    }
}

impl CacheUsageView {
    /// Decode both scopes, dropping the wrapper entirely when neither scope
    /// survives.
    pub fn from_wire(wire: &CacheUsageWire) -> Option<Self> {
        let session = wire.session.as_ref().and_then(CacheCountsView::from_wire);
        let turn = wire.turn.as_ref().and_then(CacheCountsView::from_wire);
        (session.is_some() || turn.is_some()).then_some(Self { session, turn })
    }
}

impl From<InteractionOptionWire> for InteractionOption {
    fn from(wire: InteractionOptionWire) -> Self {
        Self {
            id: wire.id,
            label: wire.label,
            tone: wire.tone.map(InteractionTone::from),
        }
    }
}

impl From<InteractionViewWire> for InteractionView {
    fn from(wire: InteractionViewWire) -> Self {
        Self {
            id: wire.id,
            title: wire.title,
            detail: wire.detail,
            options: wire
                .options
                .into_iter()
                .map(InteractionOption::from)
                .collect(),
            can_remember: wire.can_remember,
            can_remember_session: wire.can_remember_session,
            suggestions: wire.suggestions,
            display: wire.display,
        }
    }
}

impl From<UiFactsWire> for UiFacts {
    fn from(wire: UiFactsWire) -> Self {
        Self {
            model: wire.model.map(UiModel::from),
            active_turn: wire.active_turn,
            todo: wire.todo.map(TodoView::from),
            usage: wire.usage.map(UsageView::from),
            pending_interaction: wire.pending_interaction.map(InteractionView::from),
            route: wire.route.map(crate::types::RouteStatus::from),
        }
    }
}

impl From<RouteStatusWire> for crate::types::RouteStatus {
    fn from(wire: RouteStatusWire) -> Self {
        Self {
            preferred: wire.preferred,
            committed: wire.committed,
            degraded: wire.degraded,
        }
    }
}

/// Encode one model node as its wire mirror.
///
/// The daemon builds nodes through [`crate::project`] and sends them through
/// `session.ui_page`; the client decodes them with [`from_wire`]. Round-trip is
/// lossless for every known kind.
#[must_use]
pub fn to_wire(node: UiNode) -> UiNodeWire {
    UiNodeWire {
        id: node.id.0,
        seq: node.seq,
        turn_id: node.turn_id,
        created_at: node.created_at,
        revision: node.revision,
        kind: to_wire_kind(node.kind),
    }
}

fn to_wire_kind(kind: UiNodeKind) -> UiNodeKindWire {
    match kind {
        UiNodeKind::UserMessage {
            text,
            producer,
            attachments,
        } => UiNodeKindWire::UserMessage {
            text,
            producer,
            attachments: attachments.into_iter().map(to_wire_attachment).collect(),
        },
        UiNodeKind::AssistantMessage {
            blocks,
            streaming,
            error,
        } => UiNodeKindWire::AssistantMessage {
            blocks: blocks.into_iter().map(to_wire_block).collect(),
            streaming,
            error: error.map(to_wire_error),
        },
        UiNodeKind::ToolCall {
            call_id,
            parent_call_id,
            tool,
            args_summary,
            status,
            elapsed_ms,
            result_summary,
            truncated,
            receipt,
        } => UiNodeKindWire::ToolCall {
            call_id,
            parent_call_id,
            tool,
            args_summary,
            status: to_wire_status(status),
            elapsed_ms,
            result_summary,
            truncated,
            receipt,
        },
        UiNodeKind::BashExecution {
            command,
            output_tail,
            exit_code,
            cancelled,
            truncated,
            full_output_path,
        } => UiNodeKindWire::BashExecution {
            command,
            output_tail,
            exit_code,
            cancelled,
            truncated,
            full_output_path,
        },
        UiNodeKind::Command { text, status } => UiNodeKindWire::Command {
            text,
            status: match status {
                CommandStatus::Running => CommandStatusWire::Running,
                CommandStatus::Ok => CommandStatusWire::Ok,
                CommandStatus::Failed => CommandStatusWire::Failed,
            },
        },
        UiNodeKind::Compaction {
            summary,
            tokens_before,
            custom_instructions,
        } => UiNodeKindWire::Compaction {
            summary,
            tokens_before,
            custom_instructions,
        },
        UiNodeKind::Notice { level, text } => UiNodeKindWire::Notice {
            level: match level {
                NoticeLevel::Info => NoticeLevelWire::Info,
                NoticeLevel::Warning => NoticeLevelWire::Warning,
                NoticeLevel::Error => NoticeLevelWire::Error,
            },
            text,
        },
        UiNodeKind::Unsupported { kind } => UiNodeKindWire::Unsupported { kind },
    }
}

fn to_wire_attachment(attachment: UiAttachment) -> UiAttachmentWire {
    UiAttachmentWire {
        attachment_id: attachment.attachment_id,
        name: attachment.name,
        mime: attachment.mime,
        size_bytes: attachment.size_bytes,
    }
}

fn to_wire_error(error: UiError) -> UiErrorWire {
    UiErrorWire {
        code: error.code,
        message: error.message,
        retryable: error.retryable,
    }
}

fn to_wire_block(block: UiBlock) -> UiBlockWire {
    match block {
        UiBlock::Text(text) => UiBlockWire::Text { text },
        UiBlock::Reasoning(text) => UiBlockWire::Reasoning { text },
    }
}

fn to_wire_status(status: ToolStatus) -> ToolStatusWire {
    match status {
        ToolStatus::Queued => ToolStatusWire::Queued,
        ToolStatus::Preparing => ToolStatusWire::Preparing,
        ToolStatus::Running => ToolStatusWire::Running,
        ToolStatus::Ok => ToolStatusWire::Ok,
        ToolStatus::Failed => ToolStatusWire::Failed,
        ToolStatus::Denied => ToolStatusWire::Denied,
        ToolStatus::Timeout => ToolStatusWire::Timeout,
        ToolStatus::Cancelled => ToolStatusWire::Cancelled,
        ToolStatus::Unknown => ToolStatusWire::Unknown,
    }
}
