//! Threshold dedupe for `session.warning` (spec 59 §5 rules 6-8).
//!
//! The state is in memory and keyed by `(session, dimension)` holding the last
//! limit that produced a warning. A changed limit clears the marker before the
//! threshold is checked, so A -> B -> A warns again and a limit that rises
//! without crossing can still warn when it later falls back.

use std::collections::HashMap;
use std::sync::Mutex;

use rsia_core::turn::{
    BudgetWarning, SessionBudgetDimension, WARNING_THRESHOLD_PERCENT, threshold_reached,
};
use rsia_protocol::SessionId;

use crate::sync::lock;

/// The in-memory dedupe state shared by every turn of a process.
#[derive(Debug, Default)]
pub struct SessionWarningTracker {
    warned: Mutex<HashMap<(SessionId, SessionBudgetDimension), u64>>,
}

impl SessionWarningTracker {
    /// An empty tracker. Restarting the process intentionally forgets it.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Decide whether this evaluation emits a warning.
    ///
    /// A non-alertable dimension never warns. The same limit warns once; any
    /// limit change clears the marker first, and a limit of `0` removes it.
    pub fn evaluate(
        &self,
        session: SessionId,
        dimension: SessionBudgetDimension,
        limit: u64,
        used: u64,
    ) -> Option<BudgetWarning> {
        if !dimension.alertable() {
            return None;
        }
        let mut warned = lock(&self.warned);
        let key = (session, dimension);
        if warned.get(&key) == Some(&limit) {
            return None;
        }
        if limit == 0 {
            warned.remove(&key);
            return None;
        }
        if !threshold_reached(used, limit) {
            // A changed limit must not suppress a later fall-back or an A->B->A
            // sequence, so the old marker is cleared even when nothing is sent.
            warned.remove(&key);
            return None;
        }
        warned.insert(key, limit);
        Some(BudgetWarning {
            dimension,
            used,
            limit,
            threshold_percent: WARNING_THRESHOLD_PERCENT,
        })
    }
}
