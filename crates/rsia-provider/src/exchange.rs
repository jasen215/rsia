//! One HTTP exchange with deadlines, retries, and redacted diagnostics.

use std::time::{Duration, SystemTime};

use futures_util::StreamExt;
use rsia_core::config::ProviderConfig;
use rsia_core::context::model_limits::{
    MAX_WINDOW, MIN_HEADER_WINDOW, ModelLimitsObserver, ModelRoute, ObservedHeaders,
};
use rsia_extension::{CancelToken, ProviderError, ProviderFailure, RetryFailure, RetryRecorder};
use rsia_protocol::TurnId;
use tokio::time::Instant;

use crate::diagnostics::{DiagnosticEvent, DiagnosticOutcome, ProviderDiagnostics};
use crate::request::RequestShape;
use crate::retry::{
    backoff_delay, is_retryable_status, jitter_unit, parse_retry_after, provider_error_for_status,
};
use crate::transport::{ByteStream, HttpRequest, HttpResponse, Transport};

const EXCERPT_LIMIT: usize = 4 * 1024;

/// Truncates `text` to [`EXCERPT_LIMIT`] bytes without splitting a character.
pub(crate) fn truncate_excerpt(text: &str) -> String {
    if text.len() <= EXCERPT_LIMIT {
        return text.to_string();
    }
    let mut end = EXCERPT_LIMIT;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// Whether a status and its body mark a context overflow, not a bad request.
fn is_context_overflow(status: u16, excerpt: &str) -> bool {
    status == 400 && crate::classify::classify_overflow(excerpt)
}

/// Whether a status and its body mark an exhausted quota, not a transient
/// rate limit.
fn is_quota_exceeded(status: u16, excerpt: &str) -> bool {
    status == 429 && crate::classify::classify_quota(excerpt)
}

/// Send one request, retrying connection and retryable `HTTP` failures before
/// the first event.
///
/// Every attempt ends with one diagnostic: a failure or a cancellation. A
/// success returns the response and the zero-based attempt that opened it.
///
/// # Errors
///
/// Returns the mapped [`ProviderError`]. Cancellation returns `Aborted`.
#[allow(clippy::too_many_arguments)]
pub async fn open_stream(
    transport: &dyn Transport,
    request: &HttpRequest,
    config: &ProviderConfig,
    cancel: &CancelToken,
    diagnostics: &dyn ProviderDiagnostics,
    provider_id: &str,
    model: &str,
    turn_id: Option<TurnId>,
    secret_for_redaction: Option<&str>,
    retry_override: Option<&rsia_core::config::RetryPolicy>,
    observer: Option<&dyn ModelLimitsObserver>,
    shape: Option<&RequestShape>,
    retries: Option<&dyn RetryRecorder>,
) -> Result<(HttpResponse, u32), ProviderError> {
    let policy = retry_override.unwrap_or(&config.retry);
    let total = Instant::now() + Duration::from_millis(config.timeouts.total_ms);
    let mut attempt = 0u32;
    loop {
        let started = Instant::now();
        let connect = (started + Duration::from_millis(config.timeouts.connect_ms)).min(total);
        let outcome = tokio::select! {
            _ = cancel.cancelled() => {
                let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                record_cancelled(
                    diagnostics, provider_id, model, turn_id, attempt, elapsed_ms, shape,
                );
                return Err(ProviderError::Aborted);
            }
            result = tokio::time::timeout_at(connect, transport.send(request.clone())) => result,
        };
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match outcome {
            Err(_) => {
                let failure = ProviderError::ProviderTimeout;
                record_failure(
                    diagnostics,
                    provider_id,
                    model,
                    turn_id,
                    None,
                    attempt,
                    elapsed_ms,
                    &failure,
                    None,
                    shape,
                );
                if Instant::now() >= total || attempt >= policy.max_retries {
                    return Err(failure);
                }
                match sleep_before_retry(policy, attempt, total, cancel, None, || {
                    record_scheduled(retries, provider_id, model, &failure, None);
                })
                .await?
                {
                    true => attempt += 1,
                    false => return Err(ProviderError::ProviderTimeout),
                }
            }
            Ok(Err(_)) => {
                let failure = ProviderError::Classified {
                    failure: ProviderFailure::Connect,
                    retry_after_ms: None,
                };
                record_failure(
                    diagnostics,
                    provider_id,
                    model,
                    turn_id,
                    None,
                    attempt,
                    elapsed_ms,
                    &failure,
                    None,
                    shape,
                );
                if Instant::now() >= total || attempt >= policy.max_retries {
                    return Err(failure);
                }
                match sleep_before_retry(policy, attempt, total, cancel, None, || {
                    record_scheduled(retries, provider_id, model, &failure, None);
                })
                .await?
                {
                    true => attempt += 1,
                    false => return Err(ProviderError::ProviderTimeout),
                }
            }
            Ok(Ok(mut response)) => {
                observe_response_headers(config, model, &response.headers, observer);
                if (200..300).contains(&response.status) {
                    if is_event_stream(&response.headers) {
                        return Ok((response, attempt));
                    }
                    let excerpt = read_excerpt(&mut response.body, secret_for_redaction).await;
                    let failure = ProviderError::DecodeError;
                    record_failure(
                        diagnostics,
                        provider_id,
                        model,
                        turn_id,
                        Some(response.status),
                        attempt,
                        elapsed_ms,
                        &failure,
                        Some(excerpt),
                        shape,
                    );
                    return Err(failure);
                }
                let excerpt = read_excerpt(&mut response.body, secret_for_redaction).await;
                let status = response.status;
                if is_context_overflow(status, &excerpt) {
                    let failure = ProviderError::ContextOverflow;
                    record_failure(
                        diagnostics,
                        provider_id,
                        model,
                        turn_id,
                        Some(status),
                        attempt,
                        elapsed_ms,
                        &failure,
                        Some(excerpt),
                        shape,
                    );
                    return Err(failure);
                }
                // A quota is never retried on the same candidate: waiting
                // cannot restore a balance, so leaving the retry loop is the
                // only way to make "zero retries" true for a 429 that
                // `is_retryable_status` still admits.
                if is_quota_exceeded(status, &excerpt) {
                    let failure = ProviderError::Classified {
                        failure: ProviderFailure::QuotaExceeded,
                        retry_after_ms: None,
                    };
                    record_failure(
                        diagnostics,
                        provider_id,
                        model,
                        turn_id,
                        Some(status),
                        attempt,
                        elapsed_ms,
                        &failure,
                        Some(excerpt),
                        shape,
                    );
                    return Err(failure);
                }
                let failure =
                    provider_error_for_status(status).unwrap_or(ProviderError::Classified {
                        failure: ProviderFailure::Rejected,
                        retry_after_ms: None,
                    });
                record_failure(
                    diagnostics,
                    provider_id,
                    model,
                    turn_id,
                    Some(status),
                    attempt,
                    elapsed_ms,
                    &failure,
                    Some(excerpt),
                    shape,
                );
                if !is_retryable_status(status) {
                    return Err(failure);
                }
                // One parse serves both the exhausted-budget and the
                // over-long-hint exits; each call re-reads the clock.
                let retry_after_hint = retry_after_ms(&response.headers);
                if attempt >= policy.max_retries {
                    return Err(exhaustion_error(status, retry_after_hint));
                }
                let retry_after = parse_retry_after(&response.headers, SystemTime::now());
                if retry_after
                    .is_some_and(|delay| delay.as_millis() > u128::from(policy.max_retry_after_ms))
                {
                    return Err(exhaustion_error(status, retry_after_hint));
                }
                match sleep_before_retry(policy, attempt, total, cancel, retry_after, || {
                    record_scheduled(retries, provider_id, model, &failure, Some(status));
                })
                .await?
                {
                    true => attempt += 1,
                    false => return Err(ProviderError::ProviderTimeout),
                }
            }
        }
    }
}

/// Reports one response's limit headers to the observer, when configured.
///
/// Observation ignores the status: an error response still reports the
/// model's limits. A header that is configured and present but unparsable or
/// out of range is named in [`ObservedHeaders::invalid`] instead of a value.
fn observe_response_headers(
    config: &ProviderConfig,
    model: &str,
    headers: &[(String, String)],
    observer: Option<&dyn ModelLimitsObserver>,
) {
    let Some(observer) = observer else {
        return;
    };
    let compat = &config.compat;
    let mut observed = ObservedHeaders::default();
    if let Some(name) = compat.context_window_header.as_deref()
        && let Some(value) = header_value(headers, name)
    {
        match parse_header_count(value) {
            Some(window) => observed.context_window = Some(window),
            None => observed.invalid.push("context_window"),
        }
    }
    if let Some(name) = compat.max_completion_tokens_header.as_deref()
        && let Some(value) = header_value(headers, name)
    {
        match parse_header_count(value) {
            Some(tokens) => observed.max_completion_tokens = Some(tokens),
            None => observed.invalid.push("max_completion_tokens"),
        }
    }
    if let Some(name) = compat.models_etag_header.as_deref()
        && let Some(value) = header_value(headers, name)
    {
        observed.models_etag = Some(value.to_string());
    }
    if observed == ObservedHeaders::default() {
        return;
    }
    let route = ModelRoute::new(
        &config.provider_id,
        &config.base_url,
        model,
        config.secret_ref.as_deref(),
    );
    observer.observe_headers(&route, observed);
}

/// The value of the first header matching `name`, case-insensitively.
fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// Parses a token-count header, accepting only the shared window range.
fn parse_header_count(value: &str) -> Option<u32> {
    value
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|tokens| (MIN_HEADER_WINDOW..=MAX_WINDOW).contains(tokens))
}

/// Records one retry that is about to wait or switch.
fn record_scheduled(
    retries: Option<&dyn RetryRecorder>,
    provider_id: &str,
    model: &str,
    failure: &ProviderError,
    status: Option<u16>,
) {
    let (Some(recorder), Some(code)) = (retries, failure.error_code()) else {
        return;
    };
    recorder.scheduled(&RetryFailure {
        provider_id,
        model,
        code,
        status,
    });
}

async fn sleep_before_retry(
    policy: &rsia_core::config::RetryPolicy,
    attempt: u32,
    total: Instant,
    cancel: &CancelToken,
    retry_after: Option<Duration>,
    on_wait: impl FnOnce(),
) -> Result<bool, ProviderError> {
    let delay = retry_after.unwrap_or_else(|| backoff_delay(policy, attempt, jitter_unit()));
    let wake = Instant::now() + delay;
    if wake >= total {
        return Ok(false);
    }
    on_wait();
    tokio::select! {
        _ = cancel.cancelled() => Err(ProviderError::Aborted),
        _ = tokio::time::sleep_until(wake) => Ok(true),
    }
}

/// The parsed `Retry-After` as whole milliseconds, when the header is valid.
fn retry_after_ms(headers: &[(String, String)]) -> Option<u64> {
    parse_retry_after(headers, SystemTime::now())
        .and_then(|delay| u64::try_from(delay.as_millis()).ok())
}

/// The error a retryable status ends with once retrying stops.
///
/// Both exits share it: an exhausted retry budget and a `Retry-After` the
/// policy refuses to wait out. The class stays routable either way, so the
/// routing layer can still switch candidates.
fn exhaustion_error(status: u16, retry_after_ms: Option<u64>) -> ProviderError {
    match status {
        408 => ProviderError::ProviderTimeout,
        429 | 529 => ProviderError::Classified {
            failure: ProviderFailure::RateLimited,
            retry_after_ms,
        },
        _ => ProviderError::Classified {
            failure: ProviderFailure::ServerError,
            retry_after_ms,
        },
    }
}

fn is_event_stream(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type")
            && value
                .split(';')
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("text/event-stream"))
    })
}

async fn read_excerpt(body: &mut ByteStream, secret: Option<&str>) -> String {
    let mut bytes = Vec::new();
    while bytes.len() < EXCERPT_LIMIT {
        let Some(item) = body.next().await else {
            break;
        };
        let Ok(chunk) = item else {
            break;
        };
        bytes.extend_from_slice(&chunk);
    }
    bytes.truncate(EXCERPT_LIMIT);
    let text = String::from_utf8_lossy(&bytes).into_owned();
    redact(&text, secret)
}

/// Replaces the configured secret with `[redacted]` in one excerpt.
pub(crate) fn redact(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(secret) if !secret.is_empty() => text.replace(secret, "[redacted]"),
        _ => text.to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn record_failure(
    diagnostics: &dyn ProviderDiagnostics,
    provider_id: &str,
    model: &str,
    turn_id: Option<TurnId>,
    status: Option<u16>,
    attempt: u32,
    elapsed_ms: u64,
    failure: &ProviderError,
    body_excerpt: Option<String>,
    shape: Option<&RequestShape>,
) {
    diagnostics.record(DiagnosticEvent {
        provider_id: provider_id.to_string(),
        model: model.to_string(),
        status,
        attempt,
        elapsed_ms,
        body_excerpt,
        parse_failures: 0,
        dropped_tool_calls: 0,
        finish_reason: None,
        turn_id,
        outcome: DiagnosticOutcome::Failed {
            code: failure
                .error_code()
                .expect("only Aborted has no code, and a cancellation is recorded separately"),
        },
        saw_done: false,
        request_shape: shape.cloned(),
    });
}

fn record_cancelled(
    diagnostics: &dyn ProviderDiagnostics,
    provider_id: &str,
    model: &str,
    turn_id: Option<TurnId>,
    attempt: u32,
    elapsed_ms: u64,
    shape: Option<&RequestShape>,
) {
    diagnostics.record(DiagnosticEvent {
        provider_id: provider_id.to_string(),
        model: model.to_string(),
        status: None,
        attempt,
        elapsed_ms,
        body_excerpt: None,
        parse_failures: 0,
        dropped_tool_calls: 0,
        finish_reason: None,
        turn_id,
        outcome: DiagnosticOutcome::Cancelled,
        saw_done: false,
        request_shape: shape.cloned(),
    });
}

#[cfg(test)]
mod tests {
    use super::{EXCERPT_LIMIT, truncate_excerpt};

    #[test]
    fn an_excerpt_at_the_limit_is_kept_whole() {
        let text = "a".repeat(EXCERPT_LIMIT);
        assert_eq!(truncate_excerpt(&text), text);
    }

    #[test]
    fn an_excerpt_over_the_limit_stops_on_a_character_boundary() {
        let text = "世".repeat(EXCERPT_LIMIT);
        let excerpt = truncate_excerpt(&text);
        assert_eq!(excerpt.len(), EXCERPT_LIMIT - 1);
        assert!(text.starts_with(&excerpt));
    }
}
