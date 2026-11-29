//! The injectable clock the approval broker waits against (spec 45 §3,
//! rule 11).

use rsia_extension::SeamFuture;
use rsia_protocol::Timestamp;

/// The clock the approval broker waits against.
///
/// A pure seam so the deadline path is testable without a real timer: `now`
/// reports the current instant and `sleep_until` resolves once `now` reaches
/// `deadline`.
pub trait PolicyClock: Send + Sync {
    /// The current instant.
    fn now(&self) -> Timestamp;

    /// Resolves once `now` reaches `deadline`.
    fn sleep_until(&self, deadline: Timestamp) -> SeamFuture<'_, ()>;
}

/// The absolute approval deadline: `now + timeout_ms`, capped by the turn
/// deadline when one is set.
#[must_use]
pub fn deadline_for(
    now: Timestamp,
    timeout_ms: u64,
    turn_deadline: Option<Timestamp>,
) -> Timestamp {
    let approval = add_millis_saturating(now, timeout_ms);
    match turn_deadline {
        Some(turn) => approval.min(turn),
        None => approval,
    }
}

/// `now + millis`, saturating at the maximum representable instant.
#[must_use]
pub(crate) fn add_millis_saturating(now: Timestamp, millis: u64) -> Timestamp {
    let millis = i64::try_from(millis).unwrap_or(i64::MAX);
    now.checked_add_millis(millis)
        .unwrap_or_else(|| Timestamp::from_millis(i64::MAX))
}
