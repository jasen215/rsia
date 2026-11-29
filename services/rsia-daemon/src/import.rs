//! The startup import step (spec 27.2 §3.2, §4 rule 2).
//!
//! The import itself lives in storage; this module owns the startup failure
//! mapping and the one summary log line.

use rsia_storage::registry::Registry;
use rsia_storage::{ImportReport, JsonlEventStore, SqliteIndex, import_session_rows};

use crate::error::StartupError;
use crate::log::DaemonLog;

/// Run the import after all recovery steps and before the socket binds.
///
/// A storage write failure is a startup failure; an unavailable registry is
/// reported inside the result and does not stop startup.
pub(crate) fn run_import(
    store: &JsonlEventStore,
    index: &SqliteIndex,
    registry: &dyn Registry,
    log: &DaemonLog,
) -> Result<ImportReport, StartupError> {
    let report =
        import_session_rows(store, index, registry).map_err(|source| StartupError::Recovery {
            step: "session_row_import",
            source,
        })?;
    log.line(&format!(
        "recovery step=session_row_import imported={} backfilled={} legacy_unbound={} \
         invalid_headers={} orphan_bindings={} missing_preset={} \
         missing_workspace_generation={} binding_conflicts={} read_errors={} \
         registry_unavailable={}",
        report.imported,
        report.backfilled,
        report.legacy_unbound.len(),
        report.invalid_headers.len(),
        report.orphan_bindings.len(),
        report.missing_preset.len(),
        report.missing_workspace_generation.len(),
        report.binding_conflicts.len(),
        report.read_errors.len(),
        report.registry_unavailable,
    ));
    Ok(report)
}
