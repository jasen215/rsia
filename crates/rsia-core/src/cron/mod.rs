//! The cron rule kernel and the entry sugar (p130 §3.1, §4.5).
//!
//! The protocol and storage carry only the three kernel forms [`CronRule`]
//! names: an absolute `at`, a fixed `every`, and a five-field `cron`. The
//! `after`, `daily`, and `weekly` sugar exists only at the tool and CLI
//! boundaries, where it is lowered to one of those forms before validation.
//!
//! [`validate_rule`] is the create/edit path: it additionally requires an
//! `at` in the future and a `cron` with at least one future occurrence.
//! [`compile_rule`] is the tick path: a stored row only has to be parseable,
//! because a job whose next occurrence has passed is still complete, not
//! invalid.

mod rule;
pub mod shell;

use jiff::Timestamp as JiffTimestamp;
use rsia_protocol::{CronRule, Timestamp};

pub use rule::{
    CompiledRule, CronRuleError, CronSpec, compile_rule, parse_time_zone, validate_rule,
};

/// The archive cap per stream, in bytes; delivery and excerpts are smaller.
pub const SHELL_ARCHIVE_MAX_BYTES: usize = 1_048_576;

/// The SIGTERM-to-SIGKILL grace a cron shell run uses.
pub const SHELL_TERMINATE_GRACE_MS: u64 = 5_000;

/// The five `cron_*` tool ids. A cron-sourced turn is hidden from all of them
/// so an unattended run cannot create, change, or delete schedules.
pub const CRON_TOOL_IDS: &[&str] = &[
    "cron.create",
    "cron.list",
    "cron.get",
    "cron.update",
    "cron.delete",
];

/// The model-facing names of the same five tools.
pub const CRON_TOOL_NAMES: &[&str] = &[
    "cron_create",
    "cron_list",
    "cron_get",
    "cron_update",
    "cron_delete",
];

/// Tool ids an isolated cron run may not see: the cron surface, the two task
/// tools that would let it manipulate its parent, and the goal tools that
/// would let an unattended run change the session's objective.
pub const CRON_ISOLATED_EXCLUDED_IDS: &[&str] = &[
    "cron.create",
    "cron.list",
    "cron.get",
    "cron.update",
    "cron.delete",
    "task.delegate",
    "task.complete",
    crate::tools::goal::GOAL_CREATE_ID,
    crate::tools::goal::GOAL_READ_ID,
    crate::tools::goal::GOAL_UPDATE_ID,
];

/// Tool id prefixes an isolated cron run may not see.
pub const CRON_ISOLATED_EXCLUDED_PREFIXES: &[&str] = &["channel.", "approval."];

/// The smallest gap between two fires of the same job, so a retry cannot spin.
pub const MIN_FIRE_GAP_MS: i64 = 2_000;

/// The fallback misfire grace, also used when a rule has no next occurrence.
pub const MAX_MISFIRE_GRACE_MS: i64 = 7_200_000;

/// The most occurrences `latest_at_or_before` will scan before giving up.
pub const MAX_CATCH_UP_SCAN: u32 = 100_000;

/// The largest accepted `after_seconds`, one year.
pub const SUGAR_AFTER_MAX_SECONDS: u64 = 31_536_000;

/// Lower `after_seconds` to an absolute `at` in UTC.
///
/// The window is one second to one year. The stored instant is formatted by
/// `jiff` as RFC 3339 with a `Z` offset.
pub fn sugar_after(now: Timestamp, seconds: u64) -> Result<CronRule, CronRuleError> {
    if !(1..=SUGAR_AFTER_MAX_SECONDS).contains(&seconds) {
        return Err(CronRuleError::new(
            "after_seconds",
            format!("must be between 1 and {SUGAR_AFTER_MAX_SECONDS}"),
        ));
    }
    let millis = i64::try_from(seconds)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000))
        .and_then(|millis| now.as_millis().checked_add(millis))
        .ok_or_else(|| CronRuleError::new("after_seconds", "is too far in the future"))?;
    let at = JiffTimestamp::from_millisecond(millis)
        .map_err(|_| CronRuleError::new("after_seconds", "is not a representable instant"))?
        .to_string();
    Ok(CronRule::At { at })
}

/// Format Unix milliseconds as RFC 3339 UTC, for CLI text output.
///
/// Returns `None` when the value is not a representable instant.
#[must_use]
pub fn rfc3339(millis: i64) -> Option<String> {
    JiffTimestamp::from_millisecond(millis)
        .ok()
        .map(|instant| instant.to_string())
}

/// Lower a daily wall-clock time to `M H * * *`.
///
/// `HH:mm:ss` and `HH:mm` are accepted; the kernel has minute resolution, so
/// the seconds component, when present, must be zero.
pub fn daily_expression(time: &str) -> Result<String, CronRuleError> {
    let (hour, minute) = parse_wall_clock(time)?;
    Ok(format!("{minute} {hour} * * *"))
}

/// Lower a weekly day list and wall-clock time to `M H * * D`.
///
/// Days are comma-separated `mon`..`sun` names or `0`..`6` numbers. The output
/// is sorted and deduplicated, so equivalent inputs produce one expression.
pub fn weekly_expression(days: &str, time: &str) -> Result<String, CronRuleError> {
    let (hour, minute) = parse_wall_clock(time)?;
    let mut ordinals = Vec::new();
    for day in days.split(',') {
        let day = day.trim().to_ascii_lowercase();
        let ordinal = match day.as_str() {
            "sun" => 0,
            "mon" => 1,
            "tue" => 2,
            "wed" => 3,
            "thu" => 4,
            "fri" => 5,
            "sat" => 6,
            "" => {
                return Err(CronRuleError::new(
                    "day_of_week",
                    "has an empty day; expected `mon`..`sun` or `0`..`6`",
                ));
            }
            other => other.parse::<u8>().map_err(|_| {
                CronRuleError::new(
                    "day_of_week",
                    format!("`{other}` is not `mon`..`sun` or `0`..`6`"),
                )
            })?,
        };
        if ordinal > 6 {
            return Err(CronRuleError::new(
                "day_of_week",
                format!("`{ordinal}` is out of range 0..=6"),
            ));
        }
        ordinals.push(ordinal);
    }
    ordinals.sort_unstable();
    ordinals.dedup();
    let days = ordinals
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    Ok(format!("{minute} {hour} * * {days}"))
}

/// Parse `HH:mm` or `HH:mm:ss` into an hour and a minute.
fn parse_wall_clock(time: &str) -> Result<(u8, u8), CronRuleError> {
    let bad = || {
        CronRuleError::new(
            "time",
            format!("`{time}` is not an `HH:mm` or `HH:mm:ss` wall-clock time"),
        )
    };
    let parts: Vec<&str> = time.trim().split(':').collect();
    if !(2..=3).contains(&parts.len()) || parts.iter().any(|part| part.len() > 2) {
        return Err(bad());
    }
    let mut numbers = parts.iter().map(|part| {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(bad());
        }
        part.parse::<u8>().map_err(|_| bad())
    });
    let hour = numbers.next().ok_or_else(bad)??;
    let minute = numbers.next().ok_or_else(bad)??;
    let second = numbers.next().transpose()?.unwrap_or(0);
    if hour > 23 || minute > 59 || second != 0 {
        return Err(bad());
    }
    Ok((hour, minute))
}

#[cfg(test)]
mod tests {
    use super::rfc3339;

    #[test]
    fn rfc3339_formats_a_known_instant_and_rejects_an_out_of_range_one() {
        assert_eq!(
            rfc3339(1_793_232_000_000).as_deref(),
            Some("2026-10-29T00:00:00Z")
        );
        assert_eq!(rfc3339(i64::MAX), None);
    }
}
