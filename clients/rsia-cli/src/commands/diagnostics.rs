//! `--verbose` stderr diagnostics for the streaming commands.
//!
//! Diagnostics never touch stdout: they exist so an operator can see which
//! socket, session, turn, and connection state the CLI is working with while
//! the model text keeps the data stream clean.

use std::io::Write;
use std::path::Path;

use rsia_client::ResumeStatus;
use rsia_protocol::{NotificationEnvelope, SessionId, TurnId};
use serde_json::Value;

/// The verbose gate and the fixed `rsia: ` line shapes (feature 25.3 §3.7).
pub struct Diagnostics {
    verbose: bool,
}

impl Diagnostics {
    /// Build a diagnostics sink for one command invocation.
    #[must_use]
    pub fn new(verbose: bool) -> Self {
        Self { verbose }
    }

    /// The status line for `status`.
    #[must_use]
    pub fn line_for_status(status: &ResumeStatus) -> String {
        match status {
            ResumeStatus::Connecting => "connection=connecting".to_string(),
            ResumeStatus::Attached => "connection=attached".to_string(),
            ResumeStatus::Reconnecting {
                attempt,
                next_delay,
            } => format!(
                "connection=reconnecting attempt={attempt} delay_ms={}",
                next_delay.as_millis()
            ),
            ResumeStatus::Failed { reason } => format!("connection=failed reason={reason}"),
            ResumeStatus::Closed => "connection=closed".to_string(),
        }
    }

    /// Report the resolved socket path.
    pub fn socket(&self, path: &Path) {
        self.emit(|| format!("socket={}", path.display()));
    }

    /// Report the session the command selected.
    pub fn session(&self, id: SessionId) {
        self.emit(|| format!("session={id}"));
    }

    /// Report the turn id the daemon accepted.
    pub fn turn(&self, id: TurnId) {
        self.emit(|| format!("turn={id}"));
    }

    /// Report one connection/resume state.
    pub fn status(&self, status: &ResumeStatus) {
        self.emit(|| Self::line_for_status(status));
    }

    /// Report a notification whose method has a diagnostic line.
    pub fn observe(&self, envelope: &NotificationEnvelope) {
        if envelope.method == "daemon.warning" {
            self.warning(&envelope.payload);
        }
    }

    /// Report a `daemon.warning` payload without failing on a missing field.
    pub fn warning(&self, payload: &Value) {
        let code = payload
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let message = payload.get("message").and_then(Value::as_str).unwrap_or("");
        self.emit(|| format!("daemon warning code={code} message={message}"));
    }

    /// Report that the user interrupted and the CLI asked to cancel the turn.
    pub fn interrupt(&self, id: TurnId) {
        self.emit(|| format!("interrupt=cancel turn={id}"));
    }

    fn emit(&self, line: impl FnOnce() -> String) {
        if self.verbose {
            // A closed or full stderr must not turn a completed command into a
            // failure; the diagnostic is best effort (spec 25.3 §5).
            let _ = writeln!(std::io::stderr().lock(), "rsia: {}", line());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Diagnostics;
    use rsia_client::ResumeStatus;

    #[test]
    fn status_mapping_covers_every_variant() {
        assert_eq!(
            Diagnostics::line_for_status(&ResumeStatus::Connecting),
            "connection=connecting"
        );
        assert_eq!(
            Diagnostics::line_for_status(&ResumeStatus::Attached),
            "connection=attached"
        );
        assert_eq!(
            Diagnostics::line_for_status(&ResumeStatus::Closed),
            "connection=closed"
        );
        assert_eq!(
            Diagnostics::line_for_status(&ResumeStatus::Failed {
                reason: "budget".into()
            }),
            "connection=failed reason=budget"
        );
    }

    #[test]
    fn reconnecting_names_attempt_and_delay() {
        let line = Diagnostics::line_for_status(&ResumeStatus::Reconnecting {
            attempt: 2,
            next_delay: std::time::Duration::from_millis(250),
        });
        assert_eq!(line, "connection=reconnecting attempt=2 delay_ms=250");
    }
}
