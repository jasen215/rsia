//! Abort causes and the shared cancellation cell (p39 turn cancel and budget
//! abort).
//!
//! An [`AbortCause`] is the ranked reason a turn was asked to stop, and an
//! [`AbortCell`] is a cloneable slot that records the highest-ranked cause so
//! far while driving the shared [`CancelToken`]. These are pure, runtime-free
//! types: the daemon registry and the turn loop share one cell, and later
//! tasks attach per-turn cancellation and budget checkpoints to it.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use rsia_extension::{CancelFuture, CancelToken};
use rsia_protocol::TurnEndReason;

/// Why a turn was asked to stop, ranked so a shared cell keeps the strongest.
///
/// The ranks encode precedence: `Estop` (emergency stop) outranks `Shutdown`,
/// which outranks a budget signal, which outranks a user cancellation. The
/// ordering is a product contract, not a convenience: a cell that races two
/// causes must converge on the one with the higher rank.
///
/// The declaration order is rank order (`UserCancel` lowest, `Estop` highest),
/// matching [`AbortCause::rank`] and the encoded slot values in
/// [`AbortCause::from_encoded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbortCause {
    UserCancel,
    BudgetExceeded,
    Shutdown,
    Estop,
}

impl AbortCause {
    /// The precedence rank: `Estop` 3, `Shutdown` 2, `BudgetExceeded` 1,
    /// `UserCancel` 0.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            AbortCause::UserCancel => 0,
            AbortCause::BudgetExceeded => 1,
            AbortCause::Shutdown => 2,
            AbortCause::Estop => 3,
        }
    }

    /// Decodes an encoded cause slot: `0` is "no cause", otherwise `rank + 1`.
    ///
    /// The inverse of [`AbortCause::rank`], kept beside it so the encode and
    /// decode knowledge live together: a change to one must update the other.
    #[must_use]
    pub const fn from_encoded(encoded: u8) -> Option<AbortCause> {
        match encoded {
            0 => None,
            1 => Some(AbortCause::UserCancel),
            2 => Some(AbortCause::BudgetExceeded),
            3 => Some(AbortCause::Shutdown),
            4 => Some(AbortCause::Estop),
            // A value beyond the ranks is impossible from `raise`; treat it as
            // no cause.
            _ => None,
        }
    }

    /// The `turn.end` reason this cause maps to.
    ///
    /// Only `BudgetExceeded` keeps its own attribution; every other cause
    /// reports `Cancelled`.
    #[must_use]
    pub const fn end_reason(self) -> TurnEndReason {
        match self {
            AbortCause::BudgetExceeded => TurnEndReason::BudgetExceeded,
            AbortCause::UserCancel | AbortCause::Estop | AbortCause::Shutdown => {
                TurnEndReason::Cancelled
            }
        }
    }
}

/// The shared state one [`AbortCell`] points at.
#[derive(Debug)]
struct AbortInner {
    token: CancelToken,
    /// Encoded cause slot: `0` is "no cause", otherwise `rank + 1`.
    cause: AtomicU8,
}

/// A cloneable slot for the highest-ranked abort cause plus a shared token.
///
/// Clones share one `Arc<AbortInner>`, so a cause raised through any clone is
/// visible through every clone, and cancelling the token once aborts every
/// in-flight call that holds it.
#[derive(Debug, Clone)]
pub struct AbortCell {
    inner: Arc<AbortInner>,
}

impl AbortCell {
    /// Creates a cell with no cause and an uncancelled token.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(AbortInner {
                token: CancelToken::new(),
                cause: AtomicU8::new(0),
            }),
        }
    }

    /// Raises `cause`, keeping the higher-ranked cause and cancelling the token.
    ///
    /// The compare-exchange loop keeps the greater encoded rank (`rank + 1`);
    /// a losing raise leaves the slot alone. The token is cancelled on every
    /// raise, win or lose, because cancellation must not depend on which
    /// thread won the rank race, and [`CancelToken::cancel`] is idempotent.
    pub fn raise(&self, cause: AbortCause) {
        let encoded = cause.rank() + 1;
        let mut current = self.inner.cause.load(Ordering::Acquire);
        loop {
            if current >= encoded {
                break;
            }
            match self.inner.cause.compare_exchange_weak(
                current,
                encoded,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
        self.inner.token.cancel();
    }

    /// The highest-ranked cause raised so far, if any.
    #[must_use]
    pub fn cause(&self) -> Option<AbortCause> {
        AbortCause::from_encoded(self.inner.cause.load(Ordering::Acquire))
    }

    /// The shared cancellation token this cell drives.
    #[must_use]
    pub fn token(&self) -> CancelToken {
        self.inner.token.clone()
    }

    /// Resolves once any [`AbortCause`] has been raised through this cell.
    #[must_use]
    pub fn cancelled(&self) -> CancelFuture<'_> {
        self.inner.token.cancelled()
    }
}

impl Default for AbortCell {
    fn default() -> Self {
        Self::new()
    }
}
