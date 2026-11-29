//! Notice payloads and the runtime-side notifier facade.
//!
//! The engine keeps the daemon's call shape by passing these payloads to a
//! [`Notifier`], which lowers them to the primitive [`TurnNoticeSink`] port.

use crate::TurnNoticeSink;
use rsia_core::turn::SessionBudgetDimension;
use rsia_protocol::{
    ErrorCode, FinishReasonView, MessageId, SessionId, Timestamp, ToolCallId, TurnEndReason,
    TurnId, TurnUsage,
};

/// One coalesced slice of assistant text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaNotice {
    /// The session the message belongs to.
    pub session_id: SessionId,
    /// The open turn.
    pub turn_id: TurnId,
    /// The assistant message being streamed.
    pub message_id: MessageId,
    /// The frame's revision within its message.
    pub revision: u32,
    /// The byte offset of `text` in the visible message.
    pub offset: u64,
    /// The text this frame carries.
    pub text: String,
    /// The instant the frame was created.
    pub created_at: Timestamp,
}

/// The assistant message was persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageCompletedNotice {
    /// The session the message belongs to.
    pub session_id: SessionId,
    /// The turn that produced it.
    pub turn_id: TurnId,
    /// The persisted message.
    pub message_id: MessageId,
    /// The message event's committed sequence.
    pub seq: u64,
    /// The message event's committed instant.
    pub created_at: Timestamp,
    /// What the turn consumed so far.
    pub usage: TurnUsage,
    /// The provider's stop reason, when it carries information.
    pub finish_reason: Option<FinishReasonView>,
    /// The estimated prompt tokens for the model call that produced it.
    pub context_tokens: Option<u64>,
}

/// The turn closed; `turn.end` is committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnFinishedNotice {
    /// The session the turn belongs to.
    pub session_id: SessionId,
    /// The turn that closed.
    pub turn_id: TurnId,
    /// The `turn.end` event's committed sequence.
    pub seq: u64,
    /// The `turn.end` event's committed instant.
    pub created_at: Timestamp,
    /// Why the turn ended.
    pub reason: TurnEndReason,
    /// What the turn consumed, when it reached a model call.
    pub usage: Option<TurnUsage>,
    /// The persisted assistant message, when one was written.
    pub output_message_id: Option<MessageId>,
    /// The provider's stop reason, when it carries information.
    pub finish_reason: Option<FinishReasonView>,
    /// The failure class, when the turn failed.
    pub error_code: Option<ErrorCode>,
}

/// One tool call the model asked for, after the assistant message is durable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallNotice {
    /// The session the call belongs to.
    pub session_id: SessionId,
    /// The open turn.
    pub turn_id: TurnId,
    /// The call being dispatched.
    pub tool_call_id: ToolCallId,
    /// The frozen tool id the call resolved to, or the wire name.
    pub tool_id: String,
    /// The canonical, scrubbed argument preview.
    pub args_preview: String,
    /// The assistant message event's committed sequence.
    pub seq: u64,
    /// The instant the notice was built.
    pub created_at: Timestamp,
}

/// One tool result, after its `role=Tool` message is durable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolResultNotice {
    /// The session the result belongs to.
    pub session_id: SessionId,
    /// The open turn.
    pub turn_id: TurnId,
    /// The call this result answers.
    pub tool_call_id: ToolCallId,
    /// Whether the output describes a tool-level failure.
    pub is_error: bool,
    /// The tool message event's committed sequence.
    pub seq: u64,
    /// The instant the notice was built.
    pub created_at: Timestamp,
}

/// Lowers notice payloads to the primitive port.
pub struct Notifier<'a> {
    sink: &'a dyn TurnNoticeSink,
}

impl<'a> Notifier<'a> {
    /// Wrap one notice sink.
    #[must_use]
    pub fn new(sink: &'a dyn TurnNoticeSink) -> Self {
        Self { sink }
    }

    /// Report one coalesced slice of assistant text.
    pub fn delta(&self, notice: &DeltaNotice) {
        self.sink.delta(
            notice.session_id,
            notice.turn_id,
            notice.message_id,
            notice.revision,
            notice.offset,
            &notice.text,
            notice.created_at,
        );
    }

    /// Report that the assistant message is durable.
    pub fn message_completed(&self, notice: &MessageCompletedNotice) {
        self.sink.message_completed(
            notice.session_id,
            notice.turn_id,
            notice.message_id,
            notice.seq,
            notice.created_at,
            &notice.usage,
            notice.finish_reason,
            notice.context_tokens,
        );
    }

    /// Report that the turn is durable.
    pub fn turn_finished(&self, notice: &TurnFinishedNotice) {
        self.sink.turn_finished(
            notice.session_id,
            notice.turn_id,
            notice.seq,
            notice.created_at,
            notice.reason,
            notice.usage.as_ref(),
            notice.output_message_id,
            notice.finish_reason,
            notice.error_code,
        );
    }

    /// Report one Session budget dimension that crossed its threshold.
    pub fn session_warning(
        &self,
        session: SessionId,
        seq: u64,
        created_at: Timestamp,
        dimension: SessionBudgetDimension,
        used: u64,
        limit: u64,
    ) {
        self.sink
            .session_warning(session, seq, created_at, dimension, used, limit);
    }

    /// Report that one tool call was dispatched.
    pub fn tool_call(&self, notice: &ToolCallNotice) {
        self.sink.tool_call(
            notice.session_id,
            notice.turn_id,
            notice.tool_call_id,
            &notice.tool_id,
            &notice.args_preview,
            notice.seq,
            notice.created_at,
        );
    }

    /// Report that one tool result is durable.
    pub fn tool_result(&self, notice: &ToolResultNotice) {
        self.sink.tool_result(
            notice.session_id,
            notice.turn_id,
            notice.tool_call_id,
            notice.is_error,
            notice.seq,
            notice.created_at,
        );
    }
}
