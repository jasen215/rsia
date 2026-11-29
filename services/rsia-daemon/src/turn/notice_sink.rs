//! The transient-notification adapter (spec 44.2 §3.3).

use rsia_core::turn::SessionBudgetDimension;
use rsia_protocol::{
    ErrorCode, FinishReasonView, MessageId, SessionId, Timestamp, ToolCallId, TurnEndReason,
    TurnId, TurnUsage,
};
use rsia_provider::secret::SecretScrubber;
use rsia_runtime::TurnNoticeSink;

use crate::turn::notify::{
    DeltaNotice, MessageCompletedNotice, SessionWarningNotice, ToolCallNotice, ToolResultNotice,
    TurnNotifier,
};
use crate::turn::session_warning::SessionWarningTracker;

/// The longest `tool.call` argument preview, in bytes.
pub(crate) const ARGS_PREVIEW_BYTES: usize = 512;

/// Delivers engine notices through the daemon notifier.
pub struct DaemonNoticeSink<'a> {
    notifier: &'a dyn TurnNotifier,
    scrubber: &'a SecretScrubber,
    warnings: &'a SessionWarningTracker,
}

impl<'a> DaemonNoticeSink<'a> {
    /// Bind the adapter to the notifier, scrubber, and warning dedupe state.
    #[must_use]
    pub fn new(
        notifier: &'a dyn TurnNotifier,
        scrubber: &'a SecretScrubber,
        warnings: &'a SessionWarningTracker,
    ) -> Self {
        Self {
            notifier,
            scrubber,
            warnings,
        }
    }
}

/// Scrubs a canonical argument object and caps it at one line of 512 bytes.
fn preview(scrubber: &SecretScrubber, canonical: &str) -> String {
    let scrubbed = scrubber.scrub(canonical);
    let one_line = scrubbed.replace(['\n', '\r'], " ");
    if one_line.len() <= ARGS_PREVIEW_BYTES {
        return one_line;
    }
    // Reserve the ellipsis inside the documented cap.
    let mut end = ARGS_PREVIEW_BYTES.saturating_sub(3);
    while !one_line.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &one_line[..end])
}

impl TurnNoticeSink for DaemonNoticeSink<'_> {
    fn delta(
        &self,
        session: SessionId,
        turn: TurnId,
        message: MessageId,
        revision: u32,
        offset: u64,
        text: &str,
        created_at: Timestamp,
    ) {
        self.notifier.delta(&DeltaNotice {
            session_id: session,
            turn_id: turn,
            message_id: message,
            revision,
            offset,
            text: text.to_owned(),
            created_at,
        });
    }

    fn message_completed(
        &self,
        session: SessionId,
        turn: TurnId,
        message: MessageId,
        seq: u64,
        created_at: Timestamp,
        usage: &TurnUsage,
        finish_reason: Option<FinishReasonView>,
        context_tokens: Option<u64>,
    ) {
        self.notifier.message_completed(&MessageCompletedNotice {
            session_id: session,
            turn_id: turn,
            message_id: message,
            seq,
            created_at,
            usage: usage.clone(),
            finish_reason,
            context_tokens,
        });
    }

    fn tool_call(
        &self,
        session: SessionId,
        turn: TurnId,
        call: ToolCallId,
        tool_id: &str,
        args: &str,
        seq: u64,
        created_at: Timestamp,
    ) {
        self.notifier.tool_call(&ToolCallNotice {
            session_id: session,
            turn_id: turn,
            tool_call_id: call,
            tool_id: tool_id.to_owned(),
            args_preview: preview(self.scrubber, args),
            seq,
            created_at,
        });
    }

    fn tool_result(
        &self,
        session: SessionId,
        turn: TurnId,
        call: ToolCallId,
        is_error: bool,
        seq: u64,
        created_at: Timestamp,
    ) {
        self.notifier.tool_result(&ToolResultNotice {
            session_id: session,
            turn_id: turn,
            tool_call_id: call,
            is_error,
            seq,
            created_at,
        });
    }

    fn session_warning(
        &self,
        session: SessionId,
        seq: u64,
        created_at: Timestamp,
        dimension: SessionBudgetDimension,
        used: u64,
        limit: u64,
    ) {
        let Some(warning) = self.warnings.evaluate(session, dimension, limit, used) else {
            return;
        };
        self.notifier.session_warning(&SessionWarningNotice {
            session_id: session,
            seq,
            created_at,
            warning,
        });
    }

    fn turn_finished(
        &self,
        _session: SessionId,
        _turn: TurnId,
        _seq: u64,
        _created_at: Timestamp,
        _reason: TurnEndReason,
        _usage: Option<&TurnUsage>,
        _output_message_id: Option<MessageId>,
        _finish_reason: Option<FinishReasonView>,
        _error_code: Option<ErrorCode>,
    ) {
        // `turn.finished` is announced by the session writer's event announcer;
        // re-sending it here would duplicate the frame (spec 60.8 §3.1).
    }
}
