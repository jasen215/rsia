use std::sync::{Mutex, PoisonError};

use rsia_extension::{RetryFailure, RetryRecorder};
use rsia_protocol::ErrorCode;

const MESSAGE_MAX_BYTES: usize = 1024;

/// One model call's retry count and last recorded failure.
#[derive(Clone)]
pub(crate) struct RetrySummary {
    pub(crate) attempts: u32,
    pub(crate) provider_id: String,
    pub(crate) model: String,
    pub(crate) code: ErrorCode,
    pub(crate) status: Option<u16>,
}

/// The per-call recorder the provider layers write into.
#[derive(Default)]
pub(crate) struct RetryAccumulator {
    summary: Mutex<Option<RetrySummary>>,
}

impl RetryAccumulator {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn summary(&self) -> Option<RetrySummary> {
        self.summary
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl RetryRecorder for RetryAccumulator {
    fn scheduled(&self, failure: &RetryFailure<'_>) {
        let mut summary = self.summary.lock().unwrap_or_else(PoisonError::into_inner);
        match summary.as_mut() {
            Some(current) => {
                current.attempts = current.attempts.saturating_add(1);
                current.provider_id = failure.provider_id.to_owned();
                current.model = failure.model.to_owned();
                current.code = failure.code;
                current.status = failure.status;
            }
            None => {
                *summary = Some(RetrySummary {
                    attempts: 1,
                    provider_id: failure.provider_id.to_owned(),
                    model: failure.model.to_owned(),
                    code: failure.code,
                    status: failure.status,
                });
            }
        }
    }
}

pub(crate) fn notice_message(summary: &RetrySummary) -> String {
    let noun = if summary.attempts == 1 {
        "retry"
    } else {
        "retries"
    };
    let mut message = format!(
        "provider scheduled {} {noun}; last failure: {}",
        summary.attempts,
        summary.code.as_str()
    );
    if let Some(status) = summary.status {
        message.push_str(&format!(" (HTTP {status})"));
    }
    message.push_str(&format!(" from {}/{}", summary.provider_id, summary.model));
    truncate_utf8(&one_line(&message), MESSAGE_MAX_BYTES).to_owned()
}

fn one_line(text: &str) -> String {
    text.chars()
        .map(|character| match character {
            '\n' | '\r' => ' ',
            other => other,
        })
        .collect()
}

fn truncate_utf8(value: &str, max: usize) -> &str {
    if value.len() <= max {
        return value;
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_summary_is_absent_until_a_retry_is_scheduled() {
        let accumulator = RetryAccumulator::new();
        assert!(accumulator.summary().is_none());
    }

    #[test]
    fn each_scheduled_retry_increments_and_replaces_the_last_failure() {
        let accumulator = RetryAccumulator::new();
        accumulator.scheduled(&failure("a", "model-a", Some(429)));
        accumulator.scheduled(&failure("b", "model-b", None));
        let summary = accumulator.summary().expect("a summary");
        assert_eq!(summary.attempts, 2);
        assert_eq!(summary.provider_id, "b");
        assert_eq!(summary.model, "model-b");
        assert_eq!(summary.status, None);
    }

    #[test]
    fn the_message_is_single_line_and_at_most_1024_bytes() {
        let summary = RetrySummary {
            attempts: 1,
            provider_id: "p\nq".into(),
            model: "m".into(),
            code: ErrorCode::ProviderUnavailable,
            status: Some(429),
        };
        let message = notice_message(&summary);
        assert!(!message.contains('\n'));
        assert!(message.contains("p q"));
        assert!(message.len() <= 1024);

        let long = RetrySummary {
            provider_id: "é".repeat(2_000),
            ..summary
        };
        let message = notice_message(&long);
        assert!(message.len() <= 1024);
        assert!(
            message.len() > 1000,
            "the long value is truncated near the cap"
        );
        assert!(
            message.ends_with('é'),
            "truncation stops on a character boundary"
        );
    }

    #[test]
    fn a_single_retry_uses_the_singular_noun() {
        let summary = RetrySummary {
            attempts: 1,
            provider_id: "p".into(),
            model: "m".into(),
            code: ErrorCode::ProviderUnavailable,
            status: Some(429),
        };
        assert!(notice_message(&summary).contains("scheduled 1 retry;"));
    }

    fn failure<'a>(provider_id: &'a str, model: &'a str, status: Option<u16>) -> RetryFailure<'a> {
        RetryFailure {
            provider_id,
            model,
            code: ErrorCode::ProviderUnavailable,
            status,
        }
    }
}
