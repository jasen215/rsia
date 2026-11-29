//! Desktop notifications for the approval modal (spec 60.24).
//!
//! Presentation only: the notifier writes one terminal sequence and never
//! touches session facts, the event log, the approval decision, or the model
//! context.

use std::env;
use std::io::Write;

use rsia_protocol::{ApprovalDisplayView, ApprovalKind, NotificationEnvelope};
use serde_json::Value;

use crate::terminal::tmux_passthrough;

/// The fixed body prefix.
pub const APPROVAL_PREFIX: &str = "Approval requested: ";
/// The longest target the body carries, in chars.
pub const APPROVAL_TARGET_MAX_CHARS: usize = 30;

/// Which terminal sequence carries the notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Osc9,
    Bell,
    TmuxPassthrough,
}

#[must_use]
pub fn select_backend(tmux: Option<&str>, term_program: Option<&str>) -> Backend {
    if tmux.is_some_and(|value| !value.is_empty()) {
        Backend::TmuxPassthrough
    } else if term_program == Some("Apple_Terminal") {
        Backend::Bell
    } else {
        Backend::Osc9
    }
}

#[must_use]
pub fn backend_from_env() -> Backend {
    let tmux = env::var("TMUX").ok();
    let term_program = env::var("TERM_PROGRAM").ok();
    select_backend(tmux.as_deref(), term_program.as_deref())
}

#[must_use]
pub fn sequence(backend: Backend, message: &str) -> String {
    match backend {
        Backend::Osc9 => format!("\x1b]9;{message}\x07"),
        Backend::Bell => "\x07".to_owned(),
        Backend::TmuxPassthrough => tmux_passthrough(&format!("\x1b]9;{message}\x07")),
    }
}

#[must_use]
pub fn sanitize(text: &str) -> String {
    text.chars().filter(|ch| !ch.is_control()).collect()
}

#[must_use]
pub fn approval_message(payload: &Value, display: Option<&ApprovalDisplayView>) -> String {
    if let Some(display) = display {
        let target: String = sanitize(&display.target)
            .chars()
            .take(APPROVAL_TARGET_MAX_CHARS)
            .collect();
        if !target.trim().is_empty() {
            let truncated = ApprovalDisplayView {
                action: display.action,
                target,
            };
            return format!("{APPROVAL_PREFIX}{}", truncated.line());
        }
    }
    format!("{APPROVAL_PREFIX}{}", kind_text(payload))
}

fn kind_text(payload: &Value) -> &'static str {
    match payload
        .get("kind")
        .and_then(|value| serde_json::from_value::<ApprovalKind>(value.clone()).ok())
    {
        Some(ApprovalKind::Tool) => "tool call",
        Some(ApprovalKind::Plan) => "plan",
        Some(ApprovalKind::Network) => "network",
        Some(ApprovalKind::Other) | None => "approval",
    }
}

/// Writes at most the first approval of each pending batch.
pub struct ApprovalNotifier<W: Write> {
    enabled: bool,
    backend: Backend,
    failed: bool,
    writer: W,
}

impl<W: Write> ApprovalNotifier<W> {
    #[must_use]
    pub fn new(enabled: bool, backend: Backend, writer: W) -> Self {
        Self {
            enabled,
            backend,
            failed: false,
            writer,
        }
    }

    /// One observation of the pending approval state around one envelope.
    ///
    /// `was_pending` is the state before the envelope was applied, `pending`
    /// the state after. `request` is the live `approval.requested` payload and
    /// its projected display, `None` while replaying and for every other
    /// frame. Returns whether it wrote.
    pub fn observe(
        &mut self,
        was_pending: bool,
        pending: bool,
        request: Option<(&Value, Option<&ApprovalDisplayView>)>,
    ) -> bool {
        if was_pending || !pending || !self.enabled || self.failed {
            return false;
        }
        match request {
            Some((payload, display)) => self.write(payload, display),
            None => false,
        }
    }

    fn write(&mut self, payload: &Value, display: Option<&ApprovalDisplayView>) -> bool {
        let bytes = sequence(self.backend, &approval_message(payload, display));
        match self
            .writer
            .write_all(bytes.as_bytes())
            .and_then(|()| self.writer.flush())
        {
            Ok(()) => true,
            Err(error) => {
                self.failed = true;
                tracing::warn!(%error, "approval notification disabled after a write failure");
                false
            }
        }
    }
}

/// Applies one session envelope to the notifier.
///
/// Only a live `approval.requested` may open a batch. The pending edge is
/// derived from the page facts around each envelope, so a page snapshot that
/// replaces `pending_interaction` cannot leave stale batch state.
pub fn observe_envelope<W: Write>(
    notifier: &mut ApprovalNotifier<W>,
    was_pending: bool,
    pending: bool,
    display: Option<&ApprovalDisplayView>,
    replaying: bool,
    envelope: &NotificationEnvelope,
) -> bool {
    let request = (!replaying && envelope.method == "approval.requested")
        .then_some((&envelope.payload, display));
    notifier.observe(was_pending, pending, request)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(display: Option<(&str, &str)>, kind: Option<&str>) -> serde_json::Value {
        let mut value = serde_json::json!({});
        if let Some((action, target)) = display {
            value["display"] = serde_json::json!({ "action": action, "target": target });
        }
        if let Some(kind) = kind {
            value["kind"] = serde_json::Value::String(kind.to_owned());
        }
        value
    }

    fn envelope(method: &str) -> NotificationEnvelope {
        NotificationEnvelope::session(
            method,
            "1.0",
            rsia_protocol::EventId::new(),
            rsia_protocol::SessionId::new(),
            1,
            rsia_protocol::Timestamp::from_millis(0),
            payload(Some(("run_command", "ls")), None),
        )
    }

    fn notifier() -> ApprovalNotifier<Vec<u8>> {
        ApprovalNotifier::new(true, Backend::Osc9, Vec::new())
    }

    fn display_of(payload: &serde_json::Value) -> Option<ApprovalDisplayView> {
        payload
            .get("display")
            .and_then(|value| serde_json::from_value(value.clone()).ok())
    }

    fn message(payload: &serde_json::Value) -> String {
        let display = display_of(payload);
        approval_message(payload, display.as_ref())
    }

    #[test]
    fn the_tmux_variable_wins_over_apple_terminal() {
        assert_eq!(
            select_backend(Some("/tmp/tmux-501/default,1,0"), Some("Apple_Terminal")),
            Backend::TmuxPassthrough
        );
        assert_eq!(select_backend(None, Some("Apple_Terminal")), Backend::Bell);
        assert_eq!(
            select_backend(Some(""), Some("Apple_Terminal")),
            Backend::Bell
        );
        assert_eq!(select_backend(None, Some("iTerm.app")), Backend::Osc9);
        assert_eq!(select_backend(None, None), Backend::Osc9);
    }

    #[test]
    fn the_sequences_match_the_reference_bytes() {
        assert_eq!(sequence(Backend::Osc9, "hi"), "\u{1b}]9;hi\u{7}");
        assert_eq!(sequence(Backend::Bell, "hi"), "\u{7}");
        assert_eq!(
            sequence(Backend::TmuxPassthrough, "hi"),
            "\u{1b}Ptmux;\u{1b}\u{1b}]9;hi\u{7}\u{1b}\\"
        );
        assert_eq!(
            sequence(Backend::TmuxPassthrough, "a\u{1b}b"),
            "\u{1b}Ptmux;\u{1b}\u{1b}]9;a\u{1b}\u{1b}b\u{7}\u{1b}\\"
        );
    }

    #[test]
    fn the_message_names_the_action_and_target() {
        assert_eq!(
            message(&payload(Some(("run_command", "cargo test")), None)),
            "Approval requested: run_command cargo test"
        );
    }

    #[test]
    fn control_characters_never_reach_the_sequence() {
        let message = message(&payload(
            Some(("write_file", "a\u{1b}]0;pwn\u{7}\nb")),
            None,
        ));
        assert!(!message.contains('\u{1b}'));
        assert!(!message.contains('\u{7}'));
        assert!(!message.contains('\n'));
        assert_eq!(message, "Approval requested: write_file a]0;pwnb");
    }

    #[test]
    fn the_target_stops_at_thirty_chars() {
        let target = "审".repeat(31);
        let message = message(&payload(Some(("call_tool", &target)), None));
        assert_eq!(
            message,
            format!("Approval requested: call_tool {}", "审".repeat(30))
        );
        assert_eq!(
            message.chars().count(),
            "Approval requested: call_tool ".chars().count() + 30
        );
    }

    #[test]
    fn a_missing_display_falls_back_to_the_kind() {
        assert_eq!(
            message(&payload(None, Some("tool"))),
            "Approval requested: tool call"
        );
        assert_eq!(
            message(&payload(None, Some("plan"))),
            "Approval requested: plan"
        );
        assert_eq!(
            message(&payload(None, Some("network"))),
            "Approval requested: network"
        );
        assert_eq!(
            message(&payload(None, None)),
            "Approval requested: approval"
        );
        assert_eq!(
            message(&payload(Some(("run_command", "\u{1b}\u{7}")), Some("tool"))),
            "Approval requested: tool call"
        );
    }

    #[test]
    fn the_projected_display_is_authoritative() {
        let payload = payload(Some(("run_command", "ls")), Some("tool"));
        assert_eq!(
            approval_message(&payload, None),
            "Approval requested: tool call",
            "the payload's display is not decoded a second time"
        );
    }

    #[test]
    fn a_disabled_notifier_writes_nothing() {
        let mut notifier = ApprovalNotifier::new(false, Backend::Osc9, Vec::new());
        let payload = payload(Some(("run_command", "ls")), None);
        assert!(!notifier.observe(false, true, Some((&payload, None))));
        assert!(notifier.writer.is_empty());
    }

    #[test]
    fn one_batch_writes_one_notification() {
        let mut notifier = notifier();
        let first = payload(Some(("run_command", "ls")), None);
        let second = payload(Some(("run_command", "pwd")), None);
        let first_display = display_of(&first);
        let second_display = display_of(&second);
        assert!(notifier.observe(false, true, Some((&first, first_display.as_ref()))));
        assert!(!notifier.observe(true, true, Some((&second, second_display.as_ref()))));
        assert_eq!(
            notifier.writer,
            sequence(Backend::Osc9, &message(&first)).into_bytes()
        );
    }

    #[test]
    fn a_cleared_pending_state_starts_a_new_batch() {
        let mut notifier = notifier();
        let first = payload(Some(("run_command", "ls")), None);
        let second = payload(Some(("run_command", "pwd")), None);
        let first_display = display_of(&first);
        let second_display = display_of(&second);
        assert!(notifier.observe(false, true, Some((&first, first_display.as_ref()))));
        assert!(!notifier.observe(true, false, None));
        assert!(notifier.observe(false, true, Some((&second, second_display.as_ref()))));
        let expected: Vec<u8> = [
            sequence(Backend::Osc9, &message(&first)),
            sequence(Backend::Osc9, &message(&second)),
        ]
        .concat()
        .into_bytes();
        assert_eq!(notifier.writer, expected);
    }

    #[test]
    fn a_live_request_after_a_page_replacement_notifies() {
        let mut notifier = notifier();
        let first = payload(Some(("run_command", "ls")), None);
        let second = payload(Some(("run_command", "pwd")), None);
        let first_display = display_of(&first);
        let second_display = display_of(&second);
        assert!(notifier.observe(false, true, Some((&first, first_display.as_ref()))));
        // The page snapshot drops `pending_interaction` without an envelope.
        // The next live request is a new batch and must notify.
        assert!(notifier.observe(false, true, Some((&second, second_display.as_ref()))));
        let expected: Vec<u8> = [
            sequence(Backend::Osc9, &message(&first)),
            sequence(Backend::Osc9, &message(&second)),
        ]
        .concat()
        .into_bytes();
        assert_eq!(notifier.writer, expected);
    }

    #[test]
    fn a_replayed_pending_approval_consumes_the_batch_without_writing() {
        let mut notifier = notifier();
        let payload = payload(Some(("run_command", "ls")), None);
        let display = display_of(&payload);
        assert!(!notifier.observe(false, true, None));
        assert!(!notifier.observe(true, true, Some((&payload, display.as_ref()))));
        assert!(notifier.writer.is_empty());
    }

    struct FailingWriter {
        calls: usize,
    }

    impl std::io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            self.calls += 1;
            Err(std::io::Error::other("boom"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_write_failure_disables_the_run() {
        let first = payload(Some(("run_command", "ls")), None);
        let display = display_of(&first);
        let mut notifier = ApprovalNotifier::new(true, Backend::Osc9, FailingWriter { calls: 0 });
        assert!(!notifier.observe(false, true, Some((&first, display.as_ref()))));
        assert!(notifier.failed);
        assert!(!notifier.observe(true, false, None));
        assert!(!notifier.observe(false, true, Some((&first, display.as_ref()))));
        assert_eq!(notifier.writer.calls, 1);
    }

    #[test]
    fn only_a_live_request_opens_a_batch() {
        let mut notifier = notifier();
        let request = envelope("approval.requested");
        let display = display_of(&request.payload);
        assert!(!observe_envelope(
            &mut notifier,
            false,
            true,
            display.as_ref(),
            true,
            &request
        ));
        assert!(notifier.writer.is_empty());
        assert!(!observe_envelope(
            &mut notifier,
            true,
            false,
            None,
            false,
            &envelope("approval.decided")
        ));
        assert!(observe_envelope(
            &mut notifier,
            false,
            true,
            display.as_ref(),
            false,
            &request
        ));
        assert!(!notifier.writer.is_empty());
    }
}
