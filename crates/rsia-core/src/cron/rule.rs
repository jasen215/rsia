//! The compiled cron rule: field parsing, occurrence lookup, and the
//! scheduling arithmetic the tick and catch-up paths share (p130 §4.1-§4.5).
//!
//! The expression grammar is the five-field POSIX/Vixie subset the spec
//! allows: no seconds, no `L`/`W`/`#`/`?`, no month or weekday names, and no
//! `@daily`-style macros. Day-of-month and day-of-week combine with the Vixie
//! OR rule only when both are restricted; a literal `*` or `*/n` on a field is
//! a star and leaves that field's sibling to decide alone.

use std::fmt;
use std::str::FromStr;

use jiff::Timestamp as JiffTimestamp;
use jiff::civil;
use jiff::tz::{AmbiguousOffset, TimeZone};
use rsia_protocol::{CronRule, Timestamp};

use super::{MAX_CATCH_UP_SCAN, MAX_MISFIRE_GRACE_MS, MIN_FIRE_GAP_MS};

/// How many local dates a search walks before declaring the expression dead.
const SEARCH_DAYS: u32 = 9 * 366;

/// A rule that passed validation, ready to answer occurrence questions.
#[derive(Debug, Clone)]
pub enum CompiledRule {
    /// One absolute instant; it fires at most once.
    At { at_ms: i64 },
    /// A fixed interval anchored at the scheduled occurrence.
    Every { every_ms: i64 },
    /// A five-field wall-clock expression in one time zone.
    Cron { spec: CronSpec, zone: TimeZone },
}

impl CompiledRule {
    /// The first occurrence strictly later than `after_ms`.
    pub fn next_after(&self, after_ms: i64) -> Option<i64> {
        match self {
            Self::At { at_ms } => (*at_ms > after_ms).then_some(*at_ms),
            // The anchor is the scheduled occurrence; `advance_after_fire`
            // owns the late-fire arithmetic.
            Self::Every { every_ms } => after_ms.checked_add(*every_ms),
            Self::Cron { spec, zone } => spec.next_after(zone, after_ms),
        }
    }

    /// The occurrence after `scheduled_at` fired at `now`.
    ///
    /// `at` never advances. `every` keeps at least [`MIN_FIRE_GAP_MS`] between
    /// the fire and the next scheduled instant, skipping stale steps. `cron`
    /// starts one second before `now` so an occurrence exactly on the current
    /// minute boundary is not skipped, while an occurrence already committed
    /// at `scheduled_at` is not selected again.
    pub fn advance_after_fire(&self, scheduled_at: i64, now: i64) -> Option<i64> {
        match self {
            Self::At { .. } => None,
            Self::Every { every_ms } => {
                if *every_ms <= 0 {
                    return None;
                }
                let every = i128::from(*every_ms);
                let earliest = i128::from(now) + i128::from(MIN_FIRE_GAP_MS);
                let scheduled = i128::from(scheduled_at);
                let next = scheduled + every;
                let next = if next >= earliest {
                    next
                } else {
                    // The smallest k >= 1 with scheduled + k * every >= earliest.
                    let gap = earliest - scheduled;
                    let steps = (gap + every - 1) / every;
                    scheduled + steps.max(1) * every
                };
                i64::try_from(next).ok()
            }
            Self::Cron { spec, zone } => {
                let after = scheduled_at.max(now.saturating_sub(1_000));
                spec.next_after(zone, after)
            }
        }
    }

    /// The most recent occurrence at or before `now`.
    ///
    /// `at` returns its committed instant. `every` snaps back to the anchor.
    /// `cron` walks forward from `scheduled_at`, and if the walk exceeds
    /// [`MAX_CATCH_UP_SCAN`] it returns `scheduled_at` rather than a guess.
    pub fn latest_at_or_before(&self, scheduled_at: i64, now: i64) -> i64 {
        match self {
            Self::At { .. } => scheduled_at,
            Self::Every { every_ms } => {
                if *every_ms <= 0 {
                    return scheduled_at;
                }
                let every = i128::from(*every_ms);
                let elapsed = i128::from(now) - i128::from(scheduled_at);
                let steps = elapsed.div_euclid(every);
                i64::try_from(i128::from(scheduled_at) + steps * every).unwrap_or(scheduled_at)
            }
            Self::Cron { spec, zone } => {
                let mut latest = scheduled_at;
                let mut cursor = scheduled_at;
                for _ in 0..MAX_CATCH_UP_SCAN {
                    let Some(next) = spec.next_after(zone, cursor) else {
                        return latest;
                    };
                    if next > now {
                        return latest;
                    }
                    latest = next;
                    cursor = next;
                }
                scheduled_at
            }
        }
    }

    /// The approximate period used to pick a misfire grace.
    ///
    /// `every` reports its interval and `cron` its next gap; a rule with no
    /// next occurrence, like `at`, reports [`MAX_MISFIRE_GRACE_MS`]. The
    /// daemon uses `MISFIRE_GRACE_SECONDS` for one-shot jobs instead.
    pub fn period_hint(&self, scheduled_at: i64) -> i64 {
        match self {
            Self::At { .. } => MAX_MISFIRE_GRACE_MS,
            Self::Every { every_ms } => *every_ms,
            Self::Cron { spec, zone } => spec
                .next_after(zone, scheduled_at)
                .map_or(MAX_MISFIRE_GRACE_MS, |next| {
                    next.saturating_sub(scheduled_at).max(1)
                }),
        }
    }
}

/// A rejected rule, naming the input field that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronRuleError {
    /// The offending field: `at`, `every_seconds`, `expression`, `time_zone`,
    /// a cron field name (`minute`..`day_of_week`), or a sugar field.
    pub field: &'static str,
    /// A human-readable explanation.
    pub message: String,
}

impl CronRuleError {
    /// The protocol error code every rule failure maps to.
    pub const fn code(&self) -> &'static str {
        "cron_invalid_rule"
    }

    pub(crate) fn new(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            field,
            message: message.into(),
        }
    }
}

impl fmt::Display for CronRuleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for CronRuleError {}

/// Resolve an IANA zone name to a [`TimeZone`].
///
/// The create/edit, tick, and deployment-config paths all share this one
/// predicate, so they agree on which names are legal.
///
/// # Errors
///
/// Returns a `time_zone` [`CronRuleError`] when `name` is not a known IANA
/// zone.
pub fn parse_time_zone(name: &str) -> Result<TimeZone, CronRuleError> {
    TimeZone::get(name).map_err(|error| {
        CronRuleError::new("time_zone", format!("is not a known IANA zone: {error}"))
    })
}

/// Compile a stored row without requiring a future occurrence.
///
/// `at` only has to parse; `every` has to meet its floor and fit in
/// milliseconds; `cron` has to parse and name a real zone. This is the tick
/// path, where a completed or overdue row is still a valid row.
pub fn compile_rule(rule: &CronRule) -> Result<CompiledRule, CronRuleError> {
    match rule {
        CronRule::At { at } => {
            let instant = JiffTimestamp::from_str(at).map_err(|error| {
                CronRuleError::new(
                    "at",
                    format!("must be RFC 3339 with an explicit offset: {error}"),
                )
            })?;
            Ok(CompiledRule::At {
                at_ms: instant.as_millisecond(),
            })
        }
        CronRule::Every { every_seconds } => {
            if *every_seconds < 60 {
                return Err(CronRuleError::new(
                    "every_seconds",
                    "must be at least 60 seconds",
                ));
            }
            let every_ms = i64::try_from(*every_seconds)
                .ok()
                .and_then(|seconds| seconds.checked_mul(1_000))
                .ok_or_else(|| {
                    CronRuleError::new("every_seconds", "is too large to represent in milliseconds")
                })?;
            Ok(CompiledRule::Every { every_ms })
        }
        CronRule::Cron {
            expression,
            time_zone,
        } => {
            let spec = CronSpec::parse(expression)?;
            let zone = parse_time_zone(time_zone)?;
            Ok(CompiledRule::Cron { spec, zone })
        }
    }
}

/// Compile a create/edit candidate, requiring it to be able to fire again.
///
/// On top of [`compile_rule`], an `at` must be strictly later than `now` and
/// a `cron` must have at least one occurrence after `now` within the search
/// window. A stored row uses [`compile_rule`] instead.
pub fn validate_rule(rule: &CronRule, now: Timestamp) -> Result<CompiledRule, CronRuleError> {
    let compiled = compile_rule(rule)?;
    match &compiled {
        CompiledRule::At { at_ms } if *at_ms <= now.as_millis() => Err(CronRuleError::new(
            "at",
            "must be later than the creation time",
        )),
        CompiledRule::Cron { spec, zone } if spec.next_after(zone, now.as_millis()).is_none() => {
            Err(CronRuleError::new(
                "day_of_month",
                "the expression never matches",
            ))
        }
        _ => Ok(compiled),
    }
}

/// A parsed five-field expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CronSpec {
    minutes: FieldSet,
    hours: FieldSet,
    days: FieldSet,
    months: FieldSet,
    weekdays: FieldSet,
    dom_star: bool,
    dow_star: bool,
}

impl CronSpec {
    /// Parse `minute hour day-of-month month day-of-week`.
    pub fn parse(expression: &str) -> Result<Self, CronRuleError> {
        let fields: Vec<&str> = expression.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(CronRuleError::new(
                "expression",
                format!("expected 5 fields, found {}", fields.len()),
            ));
        }
        Ok(Self {
            minutes: parse_field(fields[0], MINUTE)?,
            hours: parse_field(fields[1], HOUR)?,
            days: parse_field(fields[2], DAY_OF_MONTH)?,
            months: parse_field(fields[3], MONTH)?,
            weekdays: parse_field(fields[4], DAY_OF_WEEK)?,
            dom_star: is_star(fields[2]),
            dow_star: is_star(fields[4]),
        })
    }

    /// The first occurrence strictly later than `after_ms` in `zone`.
    ///
    /// A local time in a DST gap is skipped. A local time in a fold fires
    /// once, at the earlier of the two instants; once that instant has
    /// passed, the later instant is not a second fire.
    pub fn next_after(&self, zone: &TimeZone, after_ms: i64) -> Option<i64> {
        let after = JiffTimestamp::from_millisecond(after_ms).ok()?;
        let mut date = after.to_zoned(zone.clone()).date();
        for _ in 0..SEARCH_DAYS {
            if self.months.contains(i64::from(date.month()))
                && self.date_matches(date)
                && let Some(instant) = self.next_time_on(zone, date, after_ms)
            {
                return Some(instant);
            }
            date = date.tomorrow().ok()?;
        }
        None
    }

    /// The Vixie day rule: a star field defers to its sibling, otherwise the
    /// two restrictions OR together.
    fn date_matches(&self, date: civil::Date) -> bool {
        let dom_ok = self.days.contains(i64::from(date.day()));
        let dow_ok = self
            .weekdays
            .contains(i64::from(date.weekday().to_sunday_zero_offset()));
        match (self.dom_star, self.dow_star) {
            (true, true) => true,
            (false, false) => dom_ok || dow_ok,
            (true, false) => dow_ok,
            (false, true) => dom_ok,
        }
    }

    /// The first matching wall-clock time on one local date that resolves to
    /// an instant strictly later than `after_ms`.
    fn next_time_on(&self, zone: &TimeZone, date: civil::Date, after_ms: i64) -> Option<i64> {
        for hour in self.hours.values() {
            for minute in self.minutes.values() {
                let local = date.at(hour as i8, minute as i8, 0, 0);
                let instant = match zone.to_ambiguous_zoned(local).offset() {
                    // The wall clock skipped this local time.
                    AmbiguousOffset::Gap { .. } => continue,
                    AmbiguousOffset::Unambiguous { offset } => offset.to_timestamp(local),
                    // The wall clock repeated this local time; only the
                    // earlier instant is a fire.
                    AmbiguousOffset::Fold { before, .. } => before.to_timestamp(local),
                };
                let Ok(instant) = instant else { continue };
                if instant.as_millisecond() > after_ms {
                    return Some(instant.as_millisecond());
                }
            }
        }
        None
    }
}

/// A 60-bit set of field values, indexed by value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FieldSet(u64);

impl FieldSet {
    const fn empty() -> Self {
        Self(0)
    }

    fn insert(&mut self, value: i64) {
        self.0 |= 1 << value;
    }

    fn contains(self, value: i64) -> bool {
        self.0 & (1 << value) != 0
    }

    /// Set members in ascending order.
    fn values(self) -> impl Iterator<Item = i64> {
        (0..64).filter(move |value| self.0 & (1 << value) != 0)
    }
}

/// The bounds and name of one cron field.
#[derive(Clone, Copy)]
struct FieldBounds {
    name: &'static str,
    min: i64,
    max: i64,
    /// Day-of-week accepts `7` and folds it to Sunday (`0`).
    fold_seven: bool,
}

const MINUTE: FieldBounds = FieldBounds {
    name: "minute",
    min: 0,
    max: 59,
    fold_seven: false,
};

const HOUR: FieldBounds = FieldBounds {
    name: "hour",
    min: 0,
    max: 23,
    fold_seven: false,
};

const DAY_OF_MONTH: FieldBounds = FieldBounds {
    name: "day_of_month",
    min: 1,
    max: 31,
    fold_seven: false,
};

const MONTH: FieldBounds = FieldBounds {
    name: "month",
    min: 1,
    max: 12,
    fold_seven: false,
};

const DAY_OF_WEEK: FieldBounds = FieldBounds {
    name: "day_of_week",
    min: 0,
    max: 7,
    fold_seven: true,
};

impl FieldBounds {
    fn error(self, message: impl Into<String>) -> CronRuleError {
        CronRuleError::new(self.name, message)
    }
}

/// Parse a comma-separated field segment into its value set.
fn parse_field(text: &str, bounds: FieldBounds) -> Result<FieldSet, CronRuleError> {
    let mut set = FieldSet::empty();
    for item in text.split(',') {
        parse_item(item, bounds, &mut set)?;
    }
    Ok(set)
}

/// Parse one `a`, `*`, `*/n`, `a-b`, or `a-b/n` item into `set`.
fn parse_item(text: &str, bounds: FieldBounds, set: &mut FieldSet) -> Result<(), CronRuleError> {
    let (base, step) = match text.split_once('/') {
        Some((base, step)) => {
            if base.is_empty() || step.is_empty() || step.contains('/') {
                return Err(bounds.error(format!("`{text}` is not a valid step")));
            }
            (base, Some(parse_step(step, bounds)?))
        }
        None => (text, None),
    };

    let (start, end) = if base == "*" {
        (bounds.min, bounds.max)
    } else if let Some((start, end)) = base.split_once('-') {
        let start = parse_value(start, bounds)?;
        let end = parse_value(end, bounds)?;
        if start > end {
            return Err(bounds.error(format!("`{text}` is a reversed range")));
        }
        (start, end)
    } else {
        if step.is_some() {
            return Err(bounds.error(format!("`{text}` needs a range or `*` before the step")));
        }
        let value = parse_value(base, bounds)?;
        (value, value)
    };

    let step = step.unwrap_or(1);
    let mut value = start;
    while value <= end {
        set.insert(fold(value, bounds));
        // Field maxima are at most 59, so saturation terminates the walk even
        // for a grammar-valid huge step instead of overflowing.
        value = value.saturating_add(step);
    }
    Ok(())
}

/// Parse a non-zero step; a step is not bounded by the field width.
fn parse_step(text: &str, bounds: FieldBounds) -> Result<i64, CronRuleError> {
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(bounds.error(format!("`{text}` is not a step size")));
    }
    let step: i64 = text
        .parse()
        .map_err(|_| bounds.error(format!("`{text}` is not a representable step size")))?;
    if step < 1 {
        return Err(bounds.error("a step must be at least 1"));
    }
    Ok(step)
}

/// Parse one in-range value.
fn parse_value(text: &str, bounds: FieldBounds) -> Result<i64, CronRuleError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(bounds.error(format!("`{text}` is not a number")));
    }
    let value: i64 = text
        .parse()
        .map_err(|_| bounds.error(format!("`{text}` is out of range")))?;
    if !(bounds.min..=bounds.max).contains(&value) {
        return Err(bounds.error(format!(
            "`{value}` is out of range {}..={}",
            bounds.min, bounds.max
        )));
    }
    Ok(value)
}

/// Fold day-of-week `7` to Sunday `0`.
fn fold(value: i64, bounds: FieldBounds) -> i64 {
    if bounds.fold_seven && value == 7 {
        0
    } else {
        value
    }
}

/// Whether a whole segment is `*` or `*/n`, the only forms that count as a
/// star for the day-of-month/day-of-week rule.
fn is_star(text: &str) -> bool {
    if text == "*" {
        return true;
    }
    let Some(rest) = text.strip_prefix("*/") else {
        return false;
    };
    !rest.is_empty()
        && rest.bytes().all(|byte| byte.is_ascii_digit())
        && rest.parse::<i64>().is_ok_and(|step| step >= 1)
}
