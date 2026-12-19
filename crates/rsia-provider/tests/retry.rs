#![allow(dead_code, unused_imports)]
//! Retry statuses, backoff, `Retry-After`, and cancellation (spec 32 rules 22;
//! AC-4, AC-5).

use std::time::{Duration, SystemTime};

use rsia_core::config::{Compat, ModelSpec, ProviderConfig, RetryPolicy, Timeouts};
use rsia_extension::{CancelToken, ProviderError, ProviderFailure};
use rsia_protocol::ErrorCode;
use rsia_provider::diagnostics::NoDiagnostics;
use rsia_provider::exchange::open_stream;
use rsia_provider::retry::{
    backoff_delay, is_retryable_status, parse_retry_after, provider_error_for_status,
    replayable_stream_failure,
};
use rsia_provider::transport::HttpRequest;
use rsia_testkit::sse::{ScriptedChunk, ScriptedResponse, ScriptedTransport};

#[path = "support/retry_log.rs"]
mod retry_log;

use retry_log::{RetryLog, RetryRecord};

fn policy() -> RetryPolicy {
    RetryPolicy::default()
}

fn config() -> ProviderConfig {
    ProviderConfig {
        provider_id: "p".into(),
        kind: "openai_compatible".into(),
        base_url: "https://example.test/v1".into(),
        models: vec![ModelSpec {
            model: "m".into(),
            label: None,
            context_window: 4096,
            max_output_tokens: 512,
            capabilities: None,
            reasoning: None,
        }],
        secret_ref: None,
        oauth: None,
        native_compaction: None,
        compat: Compat::default(),
        timeouts: Timeouts::default(),
        retry: policy(),
    }
}

fn config_with_retry(retry: RetryPolicy) -> ProviderConfig {
    let mut config = config();
    config.retry = retry;
    config
}

fn request() -> HttpRequest {
    HttpRequest {
        method: "POST",
        url: "https://example.test/v1/chat/completions".into(),
        headers: vec![],
        body: b"{}".to_vec(),
    }
}

fn status_response(status: u16) -> ScriptedResponse {
    ScriptedResponse::json(status, "{}")
}

#[test]
fn the_status_table_is_the_spec_table() {
    for status in [408, 409, 429, 500, 502, 503, 529] {
        assert!(is_retryable_status(status));
    }
    for status in [400, 401, 402, 403, 404, 413, 422] {
        assert!(!is_retryable_status(status));
    }
    assert_eq!(
        provider_error_for_status(401),
        Some(ProviderError::Classified {
            failure: ProviderFailure::Auth,
            retry_after_ms: None,
        })
    );
    assert_eq!(
        provider_error_for_status(403),
        Some(ProviderError::Classified {
            failure: ProviderFailure::Auth,
            retry_after_ms: None,
        })
    );
    assert_eq!(
        provider_error_for_status(402),
        Some(ProviderError::Classified {
            failure: ProviderFailure::Rejected,
            retry_after_ms: None,
        })
    );
    assert_eq!(
        provider_error_for_status(422),
        Some(ProviderError::Classified {
            failure: ProviderFailure::Rejected,
            retry_after_ms: None,
        })
    );
    assert_eq!(
        provider_error_for_status(429),
        Some(ProviderError::Classified {
            failure: ProviderFailure::RateLimited,
            retry_after_ms: None,
        })
    );
    assert_eq!(
        provider_error_for_status(500),
        Some(ProviderError::Classified {
            failure: ProviderFailure::ServerError,
            retry_after_ms: None,
        })
    );
}

#[test]
fn transport_failures_and_stream_errors_are_replayable() {
    for error in [
        ProviderError::StreamInterrupted,
        ProviderError::ProviderTimeout,
        ProviderError::StreamError,
    ] {
        assert!(replayable_stream_failure(&error), "{error:?}");
    }
    for error in [
        ProviderError::DecodeError,
        ProviderError::OutputCap,
        ProviderError::Aborted,
        ProviderError::Classified {
            failure: ProviderFailure::ServerError,
            retry_after_ms: None,
        },
    ] {
        assert!(!replayable_stream_failure(&error), "{error:?}");
    }
}

#[test]
fn provider_backoff_delegates_to_the_shared_policy() {
    let mut policy = policy();
    for (base, max, jitter) in [(500, 30_000, 0.5), (100, 250, 0.0), (10, 1_000, 1.0)] {
        policy.base_delay_ms = base;
        policy.max_delay_ms = max;
        policy.jitter_ratio = jitter;
        for attempt in [0, 1, 20, u32::MAX] {
            for unit in [0.0, 0.5, 1.0] {
                assert_eq!(
                    backoff_delay(&policy, attempt, unit),
                    policy.backoff_delay(attempt, unit)
                );
            }
        }
    }
}

#[test]
fn backoff_is_exponential_capped_and_jittered() {
    let policy = RetryPolicy {
        max_retries: 10,
        base_delay_ms: 500,
        max_delay_ms: 30_000,
        jitter_ratio: 0.5,
        max_retry_after_ms: 60_000,
        stream_replays: 1,
    };
    assert_eq!(backoff_delay(&policy, 0, 0.0), Duration::from_millis(250));
    assert_eq!(backoff_delay(&policy, 0, 1.0), Duration::from_millis(750));
    assert_eq!(
        backoff_delay(&policy, 20, 0.5),
        Duration::from_millis(30_000)
    );
}

#[test]
fn retry_after_seconds_ms_and_http_date_are_understood() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    assert_eq!(
        parse_retry_after(&[("retry-after".into(), "2".into())], now),
        Some(Duration::from_secs(2))
    );
    assert_eq!(
        parse_retry_after(
            &[
                ("retry-after".into(), "1".into()),
                ("retry-after-ms".into(), "1500".into()),
            ],
            now
        ),
        Some(Duration::from_millis(1500))
    );
    assert_eq!(
        parse_retry_after(
            &[("retry-after".into(), "Thu, 01 Jan 1970 00:00:00 GMT".into())],
            now
        ),
        Some(Duration::ZERO)
    );
    assert_eq!(
        parse_retry_after(&[("retry-after".into(), "nonsense".into())], now),
        None
    );
}

#[tokio::test(start_paused = true)]
async fn five_hundred_is_attempted_max_retries_plus_one_times() {
    let transport = ScriptedTransport::new((0..4).map(|_| status_response(500)).collect());
    let cancel = CancelToken::new();
    let error = open_stream(
        &transport,
        &request(),
        &config(),
        &cancel,
        &NoDiagnostics,
        "p",
        "m",
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(
        error,
        ProviderError::Classified {
            failure: ProviderFailure::ServerError,
            retry_after_ms: None,
        }
    );
    assert_eq!(transport.request_count(), 4);
}

#[tokio::test(start_paused = true)]
async fn retry_after_120_fails_without_waiting_or_retrying() {
    let log = RetryLog::default();
    let transport = ScriptedTransport::new(vec![
        ScriptedResponse::json(429, "{}").with_header("retry-after", "120"),
    ]);
    let cancel = CancelToken::new();
    let started = tokio::time::Instant::now();
    let error = open_stream(
        &transport,
        &request(),
        &config(),
        &cancel,
        &NoDiagnostics,
        "p",
        "m",
        None,
        None,
        None,
        None,
        None,
        Some(&log),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error,
        ProviderError::Classified {
            failure: ProviderFailure::RateLimited,
            retry_after_ms: Some(120_000),
        }
    );
    assert_eq!(transport.request_count(), 1);
    assert!(log.events().is_empty(), "an over-long hint is not a retry");
    assert_eq!(started.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn a_transport_error_is_retried_then_unavailable() {
    let transport = ScriptedTransport::new(Vec::new());
    let cancel = CancelToken::new();
    let error = open_stream(
        &transport,
        &request(),
        &config(),
        &cancel,
        &NoDiagnostics,
        "p",
        "m",
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(
        error,
        ProviderError::Classified {
            failure: ProviderFailure::Connect,
            retry_after_ms: None,
        }
    );
    assert_eq!(transport.request_count(), 4);
}

#[tokio::test(start_paused = true)]
async fn a_408_exhausted_is_a_timeout() {
    let transport = ScriptedTransport::new((0..4).map(|_| status_response(408)).collect());
    let cancel = CancelToken::new();
    let error = open_stream(
        &transport,
        &request(),
        &config(),
        &cancel,
        &NoDiagnostics,
        "p",
        "m",
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(error, ProviderError::ProviderTimeout);
    assert_eq!(transport.request_count(), 4);
}

#[tokio::test(start_paused = true)]
async fn cancellation_during_backoff_returns_aborted() {
    let transport = ScriptedTransport::new(vec![status_response(500)]);
    let cancel = CancelToken::new();
    let child = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        child.cancel();
    });
    let error = open_stream(
        &transport,
        &request(),
        &config(),
        &cancel,
        &NoDiagnostics,
        "p",
        "m",
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(error, ProviderError::Aborted);
    assert_eq!(transport.request_count(), 1);
}

#[tokio::test]
async fn a_non_sse_success_is_a_decode_error() {
    let transport = ScriptedTransport::new(vec![ScriptedResponse::json(200, "{}")]);
    let cancel = CancelToken::new();
    let error = open_stream(
        &transport,
        &request(),
        &config(),
        &cancel,
        &NoDiagnostics,
        "p",
        "m",
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(error, ProviderError::DecodeError);
}

#[tokio::test]
async fn an_sse_success_returns_the_response() {
    let transport = ScriptedTransport::new(vec![ScriptedResponse::sse(
        200,
        vec![ScriptedChunk::Bytes(b"data: {}".to_vec())],
    )]);
    let cancel = CancelToken::new();
    let (response, attempt) = open_stream(
        &transport,
        &request(),
        &config(),
        &cancel,
        &NoDiagnostics,
        "p",
        "m",
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(attempt, 0);
}

#[tokio::test(start_paused = true)]
async fn a_429_retry_is_recorded_with_its_status() {
    let log = RetryLog::default();
    let transport = ScriptedTransport::new(vec![
        ScriptedResponse::json(429, r#"{"error":{"message":"rate limit reached"}}"#),
        ScriptedResponse::sse(
            200,
            vec![ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec())],
        ),
    ]);
    let (response, _) = open_stream(
        &transport,
        &request(),
        &config(),
        &CancelToken::new(),
        &NoDiagnostics,
        "p",
        "m",
        None,
        None,
        None,
        None,
        None,
        Some(&log),
    )
    .await
    .expect("the retry succeeds");
    assert_eq!(response.status, 200);
    assert_eq!(
        log.events(),
        vec![RetryRecord {
            provider_id: "p".into(),
            model: "m".into(),
            code: ErrorCode::ProviderUnavailable,
            status: Some(429),
        }]
    );
}

#[tokio::test(start_paused = true)]
async fn a_non_retryable_status_records_nothing() {
    let log = RetryLog::default();
    let transport = ScriptedTransport::new(vec![status_response(400)]);
    let _ = open_stream(
        &transport,
        &request(),
        &config(),
        &CancelToken::new(),
        &NoDiagnostics,
        "p",
        "m",
        None,
        None,
        None,
        None,
        None,
        Some(&log),
    )
    .await
    .unwrap_err();
    assert!(log.events().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_retry_that_would_wait_past_the_deadline_records_nothing() {
    let log = RetryLog::default();
    let mut config = config();
    config.timeouts.total_ms = 10;
    config.retry = RetryPolicy {
        base_delay_ms: 60_000,
        max_delay_ms: 60_000,
        jitter_ratio: 0.0,
        ..RetryPolicy::default()
    };
    let transport = ScriptedTransport::new(vec![status_response(500)]);
    let _ = open_stream(
        &transport,
        &request(),
        &config,
        &CancelToken::new(),
        &NoDiagnostics,
        "p",
        "m",
        None,
        None,
        None,
        None,
        None,
        Some(&log),
    )
    .await
    .unwrap_err();
    assert!(
        log.events().is_empty(),
        "a wait past the deadline is not a retry"
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_retry_budget_records_only_the_scheduled_retries() {
    let log = RetryLog::default();
    let transport = ScriptedTransport::new((0..4).map(|_| status_response(500)).collect());
    let _ = open_stream(
        &transport,
        &request(),
        &config(),
        &CancelToken::new(),
        &NoDiagnostics,
        "p",
        "m",
        None,
        None,
        None,
        None,
        None,
        Some(&log),
    )
    .await
    .unwrap_err();
    assert_eq!(log.events().len(), 3);
    assert!(log.events().iter().all(|record| {
        record.code == ErrorCode::ProviderUnavailable && record.status == Some(500)
    }));
}

#[tokio::test(start_paused = true)]
async fn an_abort_during_backoff_keeps_the_scheduled_retry() {
    let log = RetryLog::default();
    let config = config_with_retry(RetryPolicy {
        base_delay_ms: 60_000,
        max_delay_ms: 60_000,
        jitter_ratio: 0.0,
        ..RetryPolicy::default()
    });
    let transport = ScriptedTransport::new(vec![status_response(500)]);
    let cancel = CancelToken::new();
    let token = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1)).await;
        token.cancel();
    });
    let error = open_stream(
        &transport,
        &request(),
        &config,
        &cancel,
        &NoDiagnostics,
        "p",
        "m",
        None,
        None,
        None,
        None,
        None,
        Some(&log),
    )
    .await
    .unwrap_err();
    assert_eq!(error, ProviderError::Aborted);
    assert_eq!(log.events().len(), 1);
}
