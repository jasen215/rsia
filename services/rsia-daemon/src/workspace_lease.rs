//! The daemon's production [`WriteLease`] adapter (spec 51).
//!
//! The adapter sits between the core filesystem tools and the SQLite lease
//! manager. The database is the only truth: the adapter only forwards each
//! operation and classifies the outcome for its callers.

use std::sync::Arc;

use rsia_core::tools::fs::{LeaseError as CoreLeaseError, WriteLease};
use rsia_core::turn::Clock;
use rsia_protocol::{SessionId, Timestamp, WorkspaceId};
use rsia_storage::{
    LeaseError as StoreLeaseError, LeaseManager, SqliteIndex, SqliteLeaseManager, WorkspaceLease,
};

/// The daemon's `WriteLease`: a thin, stateless wrapper over the lease manager.
///
/// The struct is `Send + Sync` and holds no mutable state of its own, so one
/// instance is shared behind an [`Arc`] by every turn.
pub struct WorkspaceLeases {
    manager: Arc<dyn LeaseManager>,
    clock: Arc<dyn Clock>,
}

impl WorkspaceLeases {
    /// An adapter over a shared index with the production lease lifetime.
    #[must_use]
    pub fn new(index: Arc<SqliteIndex>, clock: Arc<dyn Clock>) -> Self {
        Self::with_manager(Arc::new(SqliteLeaseManager::new(index)), clock)
    }

    /// An adapter over an injected manager.
    #[must_use]
    pub fn with_manager(manager: Arc<dyn LeaseManager>, clock: Arc<dyn Clock>) -> Self {
        Self { manager, clock }
    }

    /// Takes the write lease for `workspace` at `checkout_root` at `now`.
    ///
    /// # Errors
    ///
    /// Returns the manager's [`StoreLeaseError`] unchanged.
    pub fn acquire_at(
        &self,
        workspace: WorkspaceId,
        checkout_root: Option<&str>,
        session: SessionId,
        now: Timestamp,
    ) -> Result<WorkspaceLease, StoreLeaseError> {
        self.manager.acquire(workspace, checkout_root, session, now)
    }

    /// Releases whatever lease `session` holds.
    ///
    /// Returns the number of deleted rows; a session holding nothing is `Ok(0)`
    /// because the goal (the workspace is free) is already met.
    ///
    /// # Errors
    ///
    /// Returns [`StoreLeaseError::Unavailable`] when the backend cannot answer.
    pub fn release_session(&self, session: SessionId) -> Result<u64, StoreLeaseError> {
        self.manager.release_session(session)
    }

    /// Reclaims every expired lease.
    ///
    /// # Errors
    ///
    /// Returns [`StoreLeaseError::Unavailable`] when the backend cannot answer.
    pub fn reclaim(&self, now: Timestamp) -> Result<u64, StoreLeaseError> {
        self.manager.reclaim(now)
    }

    /// Deletes every lease row at daemon startup.
    ///
    /// # Errors
    ///
    /// Returns [`StoreLeaseError::Unavailable`] when the backend cannot answer.
    pub fn clear_on_startup(&self) -> Result<u64, StoreLeaseError> {
        self.manager.clear_on_startup()
    }
}

/// What one liveness sweep did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SweepReport {
    /// Live holders whose expiry moved forward.
    pub renewed: u64,
    /// Lease rows released because no turn was active, including rows already
    /// absent (`NotHolder`).
    pub released: u64,
    /// Expired rows deleted by the TTL fallback.
    pub reclaimed: u64,
    /// Holders whose row no longer names them.
    pub lost: u64,
    /// Backend operations that could not answer.
    pub failed: u64,
    /// Whether the pass panicked and was abandoned.
    pub panicked: bool,
    /// The first backend failure rendered for the log.
    pub detail: Option<String>,
}

impl SweepReport {
    fn fail(&mut self, error: &StoreLeaseError) {
        self.failed += 1;
        if self.detail.is_none() {
            self.detail = Some(error.to_string());
        }
    }
}

impl WorkspaceLeases {
    /// Sweeps the lease rows once, using the adapter's clock.
    pub fn sweep(&self, is_active: impl Fn(SessionId) -> bool) -> SweepReport {
        self.sweep_at(self.clock.now(), is_active)
    }

    /// Sweeps the lease rows once at `now`.
    ///
    /// The order is fixed: reclaim expired rows first (the TTL fallback), then
    /// renew every row with an active turn and release every row without one.
    /// A panic in one pass is caught and only that pass is abandoned; the
    /// database stays usable for the next pass.
    pub fn sweep_at(&self, now: Timestamp, is_active: impl Fn(SessionId) -> bool) -> SweepReport {
        let pass = std::panic::AssertUnwindSafe(|| self.sweep_inner(now, &is_active));
        match std::panic::catch_unwind(pass) {
            Ok(report) => report,
            Err(_) => SweepReport {
                panicked: true,
                detail: Some("panic in lease sweep pass".to_owned()),
                ..SweepReport::default()
            },
        }
    }

    /// Applies only the TTL fallback, leaving every live row alone.
    ///
    /// The daemon uses this when it has no liveness source: without evidence
    /// that a holder's turn ended, releasing its row would drop a lease a live
    /// session still holds.
    pub fn sweep_expired(&self) -> SweepReport {
        let mut report = SweepReport::default();
        match self.manager.reclaim(self.clock.now()) {
            Ok(reclaimed) => report.reclaimed = reclaimed,
            Err(error) => report.fail(&error),
        }
        report
    }

    fn sweep_inner(&self, now: Timestamp, is_active: &dyn Fn(SessionId) -> bool) -> SweepReport {
        let mut report = SweepReport::default();

        match self.manager.reclaim(now) {
            Ok(reclaimed) => report.reclaimed = reclaimed,
            Err(error) => report.fail(&error),
        }

        // Without a holder snapshot there is nothing to renew or release, so a
        // failed query ends the pass after recording the failure.
        let holders = match self.manager.holders() {
            Ok(holders) => holders,
            Err(error) => {
                report.fail(&error);
                return report;
            }
        };

        for lease in holders {
            if is_active(lease.session_id) {
                match self.manager.renew(lease.id, lease.session_id, now) {
                    Ok(_) => report.renewed += 1,
                    Err(StoreLeaseError::NotHolder) => report.lost += 1,
                    // `Busy` never reaches here from `renew`; mapping every
                    // other variant to a retryable failure keeps a backend
                    // problem from masquerading as a conflict.
                    Err(error) => report.fail(&error),
                }
            } else {
                match self.manager.release(lease.id, lease.session_id) {
                    Ok(()) | Err(StoreLeaseError::NotHolder) => report.released += 1,
                    Err(error) => report.fail(&error),
                }
            }
        }

        report
    }
}

impl WriteLease for WorkspaceLeases {
    fn acquire(
        &self,
        workspace: WorkspaceId,
        checkout_root: Option<&str>,
        session: SessionId,
    ) -> Result<(), CoreLeaseError> {
        self.acquire_at(workspace, checkout_root, session, self.clock.now())
            .map(|_| ())
            .map_err(|error| match error {
                StoreLeaseError::Busy {
                    holder_session_id,
                    expires_at,
                } => CoreLeaseError::Busy {
                    holder_session_id,
                    expires_at,
                },
                StoreLeaseError::Unavailable { detail } => CoreLeaseError::Unavailable { detail },
                // `acquire` never reports `NotHolder`; map it to a retryable
                // failure rather than inventing a conflict.
                StoreLeaseError::NotHolder => CoreLeaseError::Unavailable {
                    detail: "not holder".into(),
                },
            })
    }
}

/// Acquires the workspace lease in the delegation root's name.
///
/// A child never owns a lease row; every write in the tree resolves to the
/// root, so a sibling's `acquire` is idempotent and a third party sees `Busy`
/// for the whole parent turn (spec 87.2 §3.1).
pub struct RootLease {
    leases: Arc<WorkspaceLeases>,
    holder: SessionId,
}

impl RootLease {
    /// A lease adapter that always acquires for `holder`.
    #[must_use]
    pub fn new(leases: Arc<WorkspaceLeases>, holder: SessionId) -> Self {
        Self { leases, holder }
    }
}

impl WriteLease for RootLease {
    fn acquire(
        &self,
        workspace: WorkspaceId,
        checkout_root: Option<&str>,
        _session: SessionId,
    ) -> Result<(), CoreLeaseError> {
        self.leases.acquire(workspace, checkout_root, self.holder)
    }
}
