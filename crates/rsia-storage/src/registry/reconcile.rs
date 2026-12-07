//! Reconcile the projection rows with the authoritative files (spec 26 §3.1,
//! rule 16; plan Task 8; spec 28.2 §3.3).
//!
//! Agent rows are not reconciled: the published `[agents.<id>]` tables project
//! them (`Registry::project_agents`). This pass rebuilds `workspaces` from
//! `workspace_list.json` and reports session directories without a row.

use super::{ReconcileReport, RegistryError, RegistryService};
use rsia_protocol::WorkspaceListFile;

impl RegistryService {
    /// Run one reconciliation pass over workspaces and sessions.
    pub(crate) fn reconcile_scan(&self) -> Result<ReconcileReport, RegistryError> {
        // One pass holds the writer so a concurrent update cannot land between
        // reading a file and upserting its row.
        let _writer = self.lock_writer();
        let mut report = ReconcileReport::default();
        let file = self.recover_missing_workspace_list()?;
        self.reconcile_workspaces(&file, &mut report)?;
        self.reconcile_sessions(&mut report)?;
        report.unbound_sessions.sort();
        self.mark_reconciled();
        Ok(report)
    }

    /// Reconcile exactly once per process, and only when a read runs first.
    pub(crate) fn ensure_reconciled(&self) -> Result<(), RegistryError> {
        use std::sync::atomic::Ordering;
        if self.reconciled.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        if let Err(error) = self.reconcile_scan() {
            self.reconciled.store(false, Ordering::SeqCst);
            return Err(error);
        }
        Ok(())
    }

    /// Project the list recovery returned. Recovery has already read or
    /// rebuilt the file, so this pass only projects it; a corrupt file is an
    /// error and leaves the previous rows in place.
    fn reconcile_workspaces(
        &self,
        file: &WorkspaceListFile,
        report: &mut ReconcileReport,
    ) -> Result<(), RegistryError> {
        self.project_workspace_list(file)?;
        report.workspaces_upserted = u32::try_from(file.workspaces.len()).unwrap_or(u32::MAX);
        Ok(())
    }

    fn reconcile_sessions(&self, report: &mut ReconcileReport) -> Result<(), RegistryError> {
        let on_disk = self
            .store
            .sessions_on_disk()
            .map_err(RegistryError::Storage)?;
        for session in on_disk {
            let bound = self
                .index
                .with_connection(|conn| {
                    conn.query_row(
                        "SELECT count(*) FROM sessions WHERE id = ?1",
                        [session.to_string()],
                        |row| row.get::<_, i64>(0),
                    )
                })
                .map_err(super::db)?;
            if bound == 0 {
                report.unbound_sessions.push(session);
            }
        }
        Ok(())
    }
}
