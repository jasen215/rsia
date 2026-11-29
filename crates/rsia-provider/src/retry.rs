//! Status classification, backoff, and `Retry-After` (spec 32 rules 21-22).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsia_core::config::RetryPolicy;
use rsia_extension::{ProviderError, ProviderFailure};

/// Whether a stream failure is safe to replay on the same candidate.
#[must_use]
pub fn replayable_stream_failure(error: &ProviderError) -> bool {
    matches!(
        error,
        ProviderError::StreamInterrupted | ProviderError::ProviderTimeout
    )
}

/// Whether a status may be retried before any delta was pushed.
#[must_use]
pub fn is_retryable_status(status: u16) -> bool {
    matches!(status, 408 | 409 | 429 | 529) || (500..=599).contains(&status)
}

/// The C4 error a terminal status maps to.
///
/// Every mapped status is a `Classified` failure: the routing layer decides
/// whether another candidate may succeed. `408` stays `ProviderTimeout`
/// because the exchange already exhausted its deadline.
#[must_use]
pub fn provider_error_for_status(status: u16) -> Option<ProviderError> {
    let classified = |failure| ProviderError::Classified {
        failure,
        retry_after_ms: None,
    };
    match status {
        401 | 403 => Some(classified(ProviderFailure::Auth)),
        408 => Some(ProviderError::ProviderTimeout),
        402 | 400 | 404 | 409 | 413 | 422 => Some(classified(ProviderFailure::Rejected)),
        429 | 529 => Some(classified(ProviderFailure::RateLimited)),
        500..=599 => Some(classified(ProviderFailure::ServerError)),
        _ => None,
    }
}

/// `min(base * 2^attempt, max)` scaled by the jitter factor.
#[must_use]
pub fn backoff_delay(policy: &RetryPolicy, attempt: u32, unit: f64) -> Duration {
    let unit = unit.clamp(0.0, 1.0);
    let exponential = u128::from(policy.base_delay_ms)
        .saturating_mul(1u128 << attempt.min(63))
        .min(u128::from(policy.max_delay_ms));
    let factor = 1.0 - policy.jitter_ratio + 2.0 * policy.jitter_ratio * unit;
    let millis = (exponential as f64 * factor).round() as u64;
    Duration::from_millis(millis)
}

/// A fresh jitter sample in `[0, 1)`.
#[must_use]
pub fn jitter_unit() -> f64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.subsec_nanos())
        .unwrap_or(0);
    f64::from(nanos) / 1_000_000_000.0
}

/// Parse `retry-after-ms` first, then seconds, then an IMF-fixdate.
#[must_use]
pub fn parse_retry_after(headers: &[(String, String)], now: SystemTime) -> Option<Duration> {
    let find = |name: &str| {
        headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim())
    };
    if let Some(value) = find("retry-after-ms")
        && let Ok(millis) = value.parse::<u64>()
    {
        return Some(Duration::from_millis(millis));
    }
    let value = find("retry-after")?;
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let at = parse_imf_fixdate(value)?;
    Some(at.duration_since(now).unwrap_or(Duration::ZERO))
}

fn parse_imf_fixdate(value: &str) -> Option<SystemTime> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    if parts.len() != 6 || parts[5] != "GMT" {
        return None;
    }
    let day: u32 = parts[1].parse().ok()?;
    let month = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    let time: Vec<&str> = parts[4].split(':').collect();
    if time.len() != 3 {
        return None;
    }
    let hour: u64 = time[0].parse().ok()?;
    let minute: u64 = time[1].parse().ok()?;
    let second: u64 = time[2].parse().ok()?;
    let days = days_from_civil(year, month, day);
    let seconds = days * 86_400 + i64::try_from(hour * 3_600 + minute * 60 + second).ok()?;
    let seconds = u64::try_from(seconds).ok()?;
    Some(UNIX_EPOCH + Duration::from_secs(seconds))
}

/// Days from 1970-01-01 for a proleptic Gregorian date (Howard Hinnant).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}
