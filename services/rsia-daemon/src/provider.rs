//! The daemon's provider diagnostics sink.

use std::sync::Arc;

use rsia_protocol::LogSource;
use rsia_provider::diagnostics::{DiagnosticEvent, DiagnosticOutcome, ProviderDiagnostics};
use rsia_provider::secret::SecretScrubber;
use rsia_storage::LogRecord;

use crate::log::{DaemonLog, LogLevel};

/// Writes provider diagnostics through the one daemon log.
pub struct DaemonDiagnostics {
    log: Arc<DaemonLog>,
    scrubber: SecretScrubber,
}

impl DaemonDiagnostics {
    /// Wrap the process log.
    #[must_use]
    pub fn new(log: Arc<DaemonLog>) -> Self {
        Self {
            log,
            scrubber: SecretScrubber::new(),
        }
    }
}

impl ProviderDiagnostics for DaemonDiagnostics {
    fn record(&self, event: DiagnosticEvent) {
        let DiagnosticEvent {
            provider_id,
            model,
            status,
            attempt,
            elapsed_ms,
            body_excerpt,
            parse_failures,
            dropped_tool_calls,
            finish_reason,
            turn_id,
            outcome,
            saw_done,
        } = event;
        let turn = turn_id.map_or_else(|| "-".to_owned(), |id| id.to_string());
        let (outcome_text, code) = match outcome {
            DiagnosticOutcome::Ok => ("ok", None),
            DiagnosticOutcome::Cancelled => ("cancelled", None),
            DiagnosticOutcome::Failed { code } => ("failed", Some(code)),
        };
        let body = body_excerpt.map(|excerpt| excerpt.replace(['\n', '\r'], " "));
        let mut raw = format!(
            "provider id={provider_id} model={model} turn={turn} attempt={attempt} elapsed_ms={elapsed_ms} outcome={outcome_text}"
        );
        if let Some(code) = code {
            raw.push_str(&format!(" code={}", code.as_str()));
        }
        if let Some(status) = status {
            raw.push_str(&format!(" status={status}"));
        }
        raw.push_str(&format!(
            " saw_done={saw_done} finish_reason={} parse_failures={parse_failures} dropped={dropped_tool_calls}",
            finish_reason.as_deref().unwrap_or("-")
        ));
        if let Some(body) = &body {
            raw.push_str(&format!(" body={body}"));
        }
        let line = self.scrubber.scrub(&raw);
        self.log.line(&line);

        let level = if code.is_some() || parse_failures > 0 {
            LogLevel::Warn
        } else {
            LogLevel::Info
        };
        let mut record = LogRecord::new(level, LogSource::Provider, "provider.call", line)
            .field("provider_id", provider_id)
            .field("model", model)
            .field("turn", turn)
            .field("attempt", attempt)
            .field("elapsed_ms", elapsed_ms)
            .field("outcome", outcome_text)
            .field("saw_done", saw_done)
            .field("parse_failures", parse_failures)
            .field("dropped_tool_calls", dropped_tool_calls);
        if let Some(code) = code {
            record = record.field("code", code.as_str());
        }
        if let Some(status) = status {
            record = record.field("status", status);
        }
        if let Some(reason) = finish_reason {
            record = record.field("finish_reason", reason);
        }
        if let Some(body) = body {
            record = record.field("body", body);
        }
        self.log.record(record);
    }
}

#[cfg(test)]
mod tests {
    use super::DaemonDiagnostics;
    use crate::log::DaemonLog;
    use crate::log_record::last_record;
    use rsia_protocol::{ErrorCode, TurnId};
    use rsia_provider::diagnostics::{DiagnosticEvent, DiagnosticOutcome, ProviderDiagnostics};
    use std::sync::Arc;

    /// A temp log directory kept alive for the test, plus its log.
    fn temp_log() -> (tempfile::TempDir, Arc<DaemonLog>) {
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(DaemonLog::open(dir.path()).unwrap());
        (dir, log)
    }

    /// One diagnostic event carrying the fields every test shares.
    fn event(outcome: DiagnosticOutcome) -> DiagnosticEvent {
        DiagnosticEvent {
            provider_id: "p".into(),
            model: "m".into(),
            status: None,
            attempt: 0,
            elapsed_ms: 5,
            body_excerpt: None,
            parse_failures: 0,
            dropped_tool_calls: 0,
            finish_reason: None,
            turn_id: None,
            outcome,
            saw_done: false,
        }
    }

    /// Records one event and returns the flushed log text.
    fn recorded(log: &Arc<DaemonLog>, event: DiagnosticEvent) -> String {
        DaemonDiagnostics::new(Arc::clone(log)).record(event);
        log.flush();
        std::fs::read_to_string(log.path()).unwrap()
    }

    #[test]
    fn the_provider_line_renders_finish_reason() {
        let (_dir, log) = temp_log();
        let mut event = event(DiagnosticOutcome::Ok);
        event.status = Some(200);
        event.elapsed_ms = 7;
        event.finish_reason = Some("length".into());
        event.saw_done = true;
        let text = recorded(&log, event);
        assert!(text.contains("status=200"), "{text}");
        assert!(text.contains("finish_reason=length"), "{text}");
        assert!(!text.contains("body="), "{text}");
        let record = last_record(log.records_dir());
        assert_eq!(record["source"], "provider");
        assert_eq!(record["level"], "info");
        assert_eq!(record["category"], "provider.call");
        assert_eq!(record["fields"]["provider_id"], "p");
        assert_eq!(record["fields"]["model"], "m");
        assert_eq!(record["fields"]["status"], 200);
        assert_eq!(record["fields"]["finish_reason"], "length");
        assert!(record["fields"].get("body").is_none(), "{record}");
    }

    #[test]
    fn a_failed_provider_call_is_a_warn_record_without_optional_fields() {
        let (_dir, log) = temp_log();
        let mut event = event(DiagnosticOutcome::Failed {
            code: ErrorCode::InternalError,
        });
        event.attempt = 2;
        event.elapsed_ms = 30;
        recorded(&log, event);
        let record = last_record(log.records_dir());
        assert_eq!(record["level"], "warn");
        assert_eq!(record["fields"]["attempt"], 2);
        assert!(record["fields"].get("status").is_none(), "{record}");
        assert!(record["fields"].get("finish_reason").is_none(), "{record}");
    }

    #[test]
    fn a_failed_attempt_line_has_fixed_order_and_code() {
        let (_dir, log) = temp_log();
        let turn = TurnId::new();
        let mut event = event(DiagnosticOutcome::Failed {
            code: ErrorCode::ProviderStreamInterrupted,
        });
        event.turn_id = Some(turn);
        let text = recorded(&log, event);
        let expected = format!(
            "provider id=p model=m turn={turn} attempt=0 elapsed_ms=5 outcome=failed code=provider_stream_interrupted saw_done=false finish_reason=- parse_failures=0 dropped=0"
        );
        assert!(text.contains(&expected), "{text}");
        let record = last_record(log.records_dir());
        assert_eq!(record["level"], "warn");
        assert_eq!(record["fields"]["outcome"], "failed");
        assert_eq!(record["fields"]["code"], "provider_stream_interrupted");
        assert_eq!(record["fields"]["turn"], turn.to_string());
        assert_eq!(record["fields"]["saw_done"], false);
    }

    #[test]
    fn an_ok_attempt_has_no_code() {
        let (_dir, log) = temp_log();
        let mut event = event(DiagnosticOutcome::Ok);
        event.status = Some(200);
        event.elapsed_ms = 7;
        event.finish_reason = Some("stop".into());
        event.saw_done = true;
        let text = recorded(&log, event);
        assert!(text.contains("outcome=ok"), "{text}");
        assert!(!text.contains("code="), "{text}");
        let record = last_record(log.records_dir());
        assert_eq!(record["level"], "info");
    }

    #[test]
    fn a_cancelled_attempt_is_info_without_a_code() {
        let (_dir, log) = temp_log();
        let mut event = event(DiagnosticOutcome::Cancelled);
        event.elapsed_ms = 7;
        let text = recorded(&log, event);
        assert!(text.contains("outcome=cancelled"), "{text}");
        assert!(!text.contains("code="), "{text}");
        let record = last_record(log.records_dir());
        assert_eq!(record["level"], "info");
    }

    #[test]
    fn a_successful_line_carries_the_dropped_count() {
        let (_dir, log) = temp_log();
        let mut event = event(DiagnosticOutcome::Ok);
        event.status = Some(200);
        event.elapsed_ms = 7;
        event.finish_reason = Some("length".into());
        event.saw_done = true;
        event.dropped_tool_calls = 2;
        let text = recorded(&log, event);
        assert!(
            text.contains("saw_done=true finish_reason=length parse_failures=0 dropped=2"),
            "{text}"
        );
        let record = last_record(log.records_dir());
        assert_eq!(record["level"], "info");
        assert_eq!(record["fields"]["dropped_tool_calls"], 2);
    }

    #[test]
    fn a_body_excerpt_is_scrubbed() {
        let (_dir, log) = temp_log();
        let mut event = event(DiagnosticOutcome::Failed {
            code: ErrorCode::ProviderUnavailable,
        });
        event.status = Some(500);
        event.body_excerpt = Some("secret=sk-live-123".into());
        let text = recorded(&log, event);
        assert!(text.contains("body="), "{text}");
        assert!(!text.contains("sk-live-123"), "{text}");
        let record = last_record(log.records_dir());
        let body = record["fields"]["body"].as_str().expect("body field");
        assert!(!body.contains("sk-live-123"), "{body}");
    }

    #[test]
    fn a_failed_line_renders_the_body_excerpt_on_one_line() {
        let (_dir, log) = temp_log();
        let mut event = event(DiagnosticOutcome::Failed {
            code: ErrorCode::ProviderDecodeError,
        });
        event.body_excerpt = Some("line one\nline two".into());
        let text = recorded(&log, event);
        assert!(text.contains("body=line one line two"), "{text}");
        assert!(!text.contains("line one\nline two"), "{text}");
        let record = last_record(log.records_dir());
        assert_eq!(record["fields"]["body"], "line one line two");
    }
}
