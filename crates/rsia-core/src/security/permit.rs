//! The original-request one-shot permit store (spec 316.1 §3.2 rule 2, §3.3).
//!
//! [`PermitStore`] is the approval broker's in-memory record of
//! [`OneShotPermit`]s. It owns only the permit lifecycle: `Issued` →
//! `Consumed | Revoked | Expired`, one transition each. It never touches
//! [`super::SecurityPublication`]: issuing, consuming and revoking a permit
//! never advances `policy_epoch` and never enters a `GrantSnapshot`, because a
//! permit binds one original request and grants nothing to any other request.
//!
//! Terminal states (`Consumed`, `Revoked`, `Expired`) are tombstones kept
//! until `expires_at` so 317.1 can report which terminal state refused a
//! retry. They authorize nothing.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rsia_protocol::ids::RequestId;
use rsia_protocol::security::{OneShotPermit, PermitState, PolicyDigest, RequestDigest};
use rsia_protocol::{ApprovalId, Timestamp};

/// The proof that one permit reached its single `Issued → Consumed`
/// transition (316.1 §3.2 rule 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Consumed;

/// Why a permit operation was refused (fail closed; the record is unchanged
/// except on the one successful transition).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermitError {
    /// The permit's `expires_at` is not after `now` (316.1 §3.3 rule 2).
    Expired,
    /// `issue` was handed a permit that is not in `PermitState::Issued`.
    NotIssued,
    /// One `request_id` already records a different permit.
    Conflict(RequestId),
    /// No permit carries this `request_id` (including a mismatched
    /// `request_id`, which selects a different record or none at all).
    NotFound,
    /// The permit is bound to a different `approval_id`, `request_digest` or
    /// `policy_digest`.
    Mismatch,
    /// The permit was already consumed.
    Consumed,
    /// The permit was revoked.
    Revoked,
}

impl std::fmt::Display for PermitError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Expired => formatter.write_str("permit expired"),
            Self::NotIssued => formatter.write_str("permit is not in the issued state"),
            Self::Conflict(request_id) => write!(formatter, "permit conflict for {request_id}"),
            Self::NotFound => formatter.write_str("permit not found"),
            Self::Mismatch => formatter.write_str("permit does not match the request"),
            Self::Consumed => formatter.write_str("permit already consumed"),
            Self::Revoked => formatter.write_str("permit revoked"),
        }
    }
}

impl std::error::Error for PermitError {}

/// The approval broker's one-shot permit store (316.1 §3.2 rule 2).
pub struct PermitStore {
    permits: Mutex<HashMap<RequestId, OneShotPermit>>,
}

impl PermitStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            permits: Mutex::new(HashMap::new()),
        }
    }

    /// Record one newly issued permit (316.1 §3.3 rule 2).
    ///
    /// Issuing the same permit again is idempotent; the same `request_id` with
    /// any other content is a conflict. A permit whose deadline is not after
    /// `now` is refused rather than recorded, so a store never holds a permit
    /// that could not be consumed.
    ///
    /// # Errors
    ///
    /// - [`PermitError::NotIssued`] when `permit.state` is not `Issued`;
    /// - [`PermitError::Expired`] when `permit.expires_at <= now`;
    /// - [`PermitError::Conflict`] when `request_id` records another permit.
    pub fn issue(&self, permit: OneShotPermit, now: Timestamp) -> Result<(), PermitError> {
        if permit.state != PermitState::Issued {
            return Err(PermitError::NotIssued);
        }
        if permit.expires_at <= now {
            return Err(PermitError::Expired);
        }
        let mut permits = lock(&self.permits);
        match permits.get(&permit.request_id) {
            Some(existing) if *existing == permit => Ok(()),
            Some(_) => Err(PermitError::Conflict(permit.request_id)),
            None => {
                permits.insert(permit.request_id, permit);
                Ok(())
            }
        }
    }

    /// Perform the single `Issued → Consumed` transition (316.1 §3.2 rule 2).
    ///
    /// Every dimension is verified under the one lock before the state moves,
    /// so a mismatch or a terminal state leaves the record untouched. A
    /// `request_id` is never matched by digest equality: only the recorded
    /// permit's own `request_id` can be consumed.
    ///
    /// # Errors
    ///
    /// - [`PermitError::NotFound`] when no permit carries `request_id`;
    /// - [`PermitError::Consumed`], [`PermitError::Revoked`] or
    ///   [`PermitError::Expired`] when the record is already terminal or past
    ///   its deadline;
    /// - [`PermitError::Mismatch`] when `approval_id`, `request_digest` or
    ///   `policy_digest` differs from the issued permit.
    pub fn consume(
        &self,
        approval_id: &ApprovalId,
        request_id: &RequestId,
        request_digest: &RequestDigest,
        policy_digest: &PolicyDigest,
        now: Timestamp,
    ) -> Result<Consumed, PermitError> {
        let mut permits = lock(&self.permits);
        let Some(permit) = permits.get_mut(request_id) else {
            return Err(PermitError::NotFound);
        };
        match permit.state {
            PermitState::Consumed => return Err(PermitError::Consumed),
            PermitState::Revoked => return Err(PermitError::Revoked),
            PermitState::Expired => return Err(PermitError::Expired),
            PermitState::Issued => {}
        }
        if permit.expires_at <= now {
            return Err(PermitError::Expired);
        }
        if permit.approval_id != *approval_id
            || permit.request_id != *request_id
            || permit.request_digest != *request_digest
            || permit.policy_digest != *policy_digest
        {
            return Err(PermitError::Mismatch);
        }
        permit.state = PermitState::Consumed;
        Ok(Consumed)
    }

    /// Revoke one issued permit, leaving a `Revoked` tombstone.
    ///
    /// Returns whether a tombstone was written: a missing record or a record
    /// that already reached a terminal state is left as it is.
    pub fn revoke(&self, request_id: &RequestId) -> bool {
        let mut permits = lock(&self.permits);
        let Some(permit) = permits.get_mut(request_id) else {
            return false;
        };
        if permit.state != PermitState::Issued {
            return false;
        }
        permit.state = PermitState::Revoked;
        true
    }

    /// Sweep the store at `now`.
    ///
    /// An `Issued` permit whose deadline has passed becomes `Expired`, and a
    /// record is dropped once now is strictly past its deadline, so a
    /// tombstone is observable at `expires_at` and gone after it. Returns how
    /// many permits were marked `Expired` by this sweep.
    pub fn expire_due(&self, now: Timestamp) -> usize {
        let mut permits = lock(&self.permits);
        let mut expired_now = 0usize;
        permits.retain(|_, permit| {
            if permit.state == PermitState::Issued && permit.expires_at <= now {
                permit.state = PermitState::Expired;
                expired_now += 1;
            }
            permit.expires_at >= now
        });
        expired_now
    }

    /// The permit recorded for `request_id`, if any.
    ///
    /// An `Issued` permit past its deadline is reported as `Expired` without
    /// waiting for [`Self::expire_due`]; a terminal record reports the state
    /// it reached. A read never mutates the store.
    #[must_use]
    pub fn lookup(&self, request_id: &RequestId, now: Timestamp) -> Option<OneShotPermit> {
        let permit = lock(&self.permits).get(request_id).cloned()?;
        if permit.state == PermitState::Issued && permit.expires_at <= now {
            return Some(OneShotPermit {
                state: PermitState::Expired,
                ..permit
            });
        }
        Some(permit)
    }
}

impl Default for PermitStore {
    fn default() -> Self {
        Self::new()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
