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
    fn timestamp_addition_checks_overflow() {
        assert_eq!(
            Timestamp::from_millis(1).checked_add_millis(2),
            Some(Timestamp::from_millis(3))
        );
        assert_eq!(Timestamp::from_millis(i64::MAX).checked_add_millis(1), None);
    }
}
