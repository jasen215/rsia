//! Completion notice for a resident process session (spec 52.7 §3 rules 3, 6
//! and 7).
//!
//! The notice reaches the model only through the owner Session's event log: a
//! `kernel:shell.session` `Message` with [`ContextForm::Notice`]. This module
//! renders its secret-free text; the daemon builds and appends the event.

use rsia_protocol::ContextForm;

use super::render::status_token;
use super::types::SessionStatus;

/// The producer every completion notice carries (spec 52.7 §3 rule 3).
///
/// The `kernel:` prefix keeps it out of substantive user messages and out of
/// the goal sequence (spec 57 rule 13).
pub const SESSION_NOTICE_PRODUCER: &str = "kernel:shell.session";

/// The context form a completion notice carries (spec 52.7 §3 rule 3): a
/// kernel-appended session message that needs no model reply.
pub const SESSION_NOTICE_FORM: ContextForm = ContextForm::Notice;

/// The most characters the notice's tail summary keeps (spec 52.7 §3 rule 3).
pub const NOTICE_TAIL_LIMIT_CHARS: usize = 500;
/// The fixed line prefix a handed-off session's notice carries (spec 52.9 §3
/// rule 8).
pub const HANDOFF_NOTICE_LINE_PREFIX: &str =
    "Handed off to you by a subagent before it finished. Purpose: ";

/// One completion notice before it is wrapped in a `SessionMessage` (spec
/// 52.7 §3 rule 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionNotice {
    /// The process session that ended.
    pub session_id: String,
    /// The final session status.
    pub status: SessionStatus,
    /// The redacted launch command summary.
    pub command_summary: String,
    /// The redacted tail summary, already cut to
    /// [`NOTICE_TAIL_LIMIT_CHARS`] characters with a leading `...`.
    pub tail: String,
    /// The redacted handoff purpose, when a subagent handed the session over
    /// (spec 52.9 §3 rule 8); `claim_due_notices_for` fills it from the
    /// record's stored note.
    pub handoff_note: Option<String>,
}

/// Cuts an already-redacted output to the notice's tail summary (spec 52.7
/// §3 rule 3): at most [`NOTICE_TAIL_LIMIT_CHARS`] characters, keeping the end
/// with a leading `...` when it was truncated.
#[must_use]
pub fn tail_excerpt(redacted: &str) -> String {
    let trimmed = redacted.trim_end();
    let count = trimmed.chars().count();
    if count <= NOTICE_TAIL_LIMIT_CHARS {
        return trimmed.to_owned();
    }
    let skip = count - NOTICE_TAIL_LIMIT_CHARS;
    let tail: String = trimmed.chars().skip(skip).collect();
    format!("...{tail}")
}

/// Renders the model-visible text of one completion notice (spec 52.7 §3
/// rule 3).
#[must_use]
pub fn render_session_notice(notice: &SessionNotice) -> String {
    let mut lines = vec![
        format!(
            "Session {} {}.",
            notice.session_id,
            status_token(&notice.status)
        ),
        format!("Command: {}", notice.command_summary),
    ];
    if !notice.tail.is_empty() {
        lines.push("Last output:".to_owned());
        lines.push(notice.tail.clone());
    }
    if let Some(note) = notice.handoff_note.as_deref()
        && !note.is_empty()
    {
        lines.push(format!("{HANDOFF_NOTICE_LINE_PREFIX}{note}"));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::shell::session::TerminationReason;

    fn notice(tail: &str) -> SessionNotice {
        SessionNotice {
            session_id: "ps-1".to_owned(),
            status: SessionStatus::Exited { exit_code: 1 },
            command_summary: "make test".to_owned(),
            tail: tail.to_owned(),
            handoff_note: None,
        }
    }

    #[test]
    fn a_notice_renders_the_session_status_command_and_tail() {
        assert_eq!(
            render_session_notice(&notice("two lines\nfailed")),
            "Session ps-1 exited:1.\nCommand: make test\nLast output:\ntwo lines\nfailed"
        );
    }

    #[test]
    fn an_empty_tail_omits_the_output_block() {
        assert_eq!(
            render_session_notice(&notice("")),
            "Session ps-1 exited:1.\nCommand: make test"
        );
    }

    #[test]
    fn a_terminated_notice_uses_the_list_status_token() {
        let mut terminated = notice("");
        terminated.status = SessionStatus::Terminated {
            reason: TerminationReason::Timeout,
        };
        assert_eq!(
            render_session_notice(&terminated),
            "Session ps-1 terminated:timeout.\nCommand: make test"
        );
    }

    #[test]
    fn a_handoff_note_is_only_rendered_when_present() {
        let mut handed = notice("out");
        handed.handoff_note = Some("run the dev server".to_owned());
        assert_eq!(
            render_session_notice(&handed),
            "Session ps-1 exited:1.\nCommand: make test\nLast output:\nout\nHanded off to you by a subagent before it finished. Purpose: run the dev server"
        );
        // An empty note renders nothing.
        handed.handoff_note = Some(String::new());
        assert_eq!(
            render_session_notice(&handed),
            "Session ps-1 exited:1.\nCommand: make test\nLast output:\nout"
        );
    }

    #[test]
    fn the_tail_keeps_only_the_last_500_characters_with_an_ellipsis() {
        let text = format!("{}end", "x".repeat(600));
        let excerpt = tail_excerpt(&text);
        assert_eq!(excerpt.chars().count(), 503);
        assert!(excerpt.starts_with("..."));
        assert!(excerpt.ends_with("end"));
        // Exactly at the limit is unchanged.
        let exact = "y".repeat(NOTICE_TAIL_LIMIT_CHARS);
        assert_eq!(tail_excerpt(&exact), exact);
        // Multi-byte characters are cut by character, not byte.
        let multi = format!("{}é", "中".repeat(600));
        let excerpt = tail_excerpt(&multi);
        assert_eq!(excerpt.chars().count(), 503);
        assert!(excerpt.ends_with('é'));
    }
}
