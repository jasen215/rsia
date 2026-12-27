//! A millisecond-precision timestamp.
//!
//! Spec 15 uses `Timestamp` without defining it. This feature fixes the wire
//! representation as Unix milliseconds so the idempotency window and event
//! ordering share one integer type.

use serde::{Deserialize, Serialize};

/// Unix time in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Timestamp(pub i64);

impl Timestamp {
    /// A timestamp from Unix milliseconds.
    pub const fn from_millis(millis: i64) -> Self {
        Self(millis)
    }

    /// Unix milliseconds.
    pub const fn as_millis(self) -> i64 {
        self.0
    }

    /// Add a millisecond duration, or `None` on overflow.
    pub fn checked_add_millis(self, millis: i64) -> Option<Self> {
        self.0.checked_add(millis).map(Self)
    }

    /// The timestamp as RFC 3339 UTC, truncated to whole seconds.
    ///
    /// Civil-from-days (Howard Hinnant) keeps this dependency-free so both the
    /// protocol and its clients format the same instant the same way.
    #[must_use]
    pub fn rfc3339_utc(self) -> String {
        let seconds = self.0.div_euclid(1000);
        let days = seconds.div_euclid(86_400);
        let seconds_of_day = seconds.rem_euclid(86_400);
        let shifted = days + 719_468;
        let era = shifted.div_euclid(146_097);
        let day_of_era = shifted.rem_euclid(146_097);
        let year_of_era =
            (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let year = year_of_era + era * 400;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let shifted_month = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
        let month = if shifted_month < 10 {
            shifted_month + 3
        } else {
            shifted_month - 9
        };
        let year = if month <= 2 { year + 1 } else { year };
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            seconds_of_day / 3600,
            (seconds_of_day % 3600) / 60,
            seconds_of_day % 60
        )
    }
}

#[cfg(test)]
mod tests {
    use super::Timestamp;

    #[test]
    fn timestamp_is_a_bare_millisecond_integer() {
        let ts = Timestamp::from_millis(1_793_232_000_000);
        assert_eq!(ts.as_millis(), 1_793_232_000_000);
        assert_eq!(serde_json::to_string(&ts).unwrap(), "1793232000000");
        assert_eq!(
            serde_json::from_str::<Timestamp>("1793232000000").unwrap(),
            ts
        );
    }

    #[test]
    fn rfc3339_utc_formats_known_instants() {
        assert_eq!(
            Timestamp::from_millis(0).rfc3339_utc(),
            "1970-01-01T00:00:00Z"
        );
        assert_eq!(
            Timestamp::from_millis(1_793_232_000_999).rfc3339_utc(),
            "2026-10-29T00:00:00Z"
        );
        assert_eq!(
            Timestamp::from_millis(951_782_400_000).rfc3339_utc(),
            "2000-02-29T00:00:00Z"
        );
        assert_eq!(
            Timestamp::from_millis(1_709_164_800_000).rfc3339_utc(),
            "2024-02-29T00:00:00Z"
        );
    }

    #[test]
    fn timestamp_addition_checks_overflow() {
        assert_eq!(
            Timestamp::from_millis(1).checked_add_millis(2),
            Some(Timestamp::from_millis(3))
        );
        assert_eq!(Timestamp::from_millis(i64::MAX).checked_add_millis(1), None);
    }
}
