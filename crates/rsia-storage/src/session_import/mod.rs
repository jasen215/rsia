//! Startup import of missing `sessions` rows from log headers (spec 27.2).
//!
//! The JSONL header is authoritative. This module rebuilds a missing row, and
//! `backfill` repairs `NULL` columns on an existing row, without rewriting any
//! log and without recomputing a prompt hash. It reads headers only for
//! sessions whose row is missing or has a `NULL` binding column.

mod backfill;
pub(crate) mod log;
mod validate;

use std::collections::BTreeSet;

use rusqlite::params;

use rsia_core::StorageError;
use rsia_protocol::{ClientId, SessionHeader, SessionId, Timestamp};

use crate::index::db_error;
use crate::registry::Registry;
use crate::{JsonlEventStore, SqliteIndex};

use backfill::plan_backfills;
use validate::{BindingCheck, check_binding};

/// What one import pass found and wrote. Every vector is de-duplicated by
/// session id and ordered by directory enumeration; it is used for logging and
/// for tests.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Rows inserted from a log header.
    pub imported: u32,
    /// Existing rows that gained at least one formerly `NULL` column.
    pub backfilled: u32,
    /// Old sessions with no binding: reported, never given a row.
    pub legacy_unbound: Vec<SessionId>,
    /// Headers that are missing, are not a `Header`, or mix binding fields.
    pub invalid_headers: Vec<SessionId>,
    /// Bindings whose agent or workspace does not exist.
    pub orphan_bindings: Vec<SessionId>,
    /// Bindings whose preset generation cannot be read.
    pub missing_preset: Vec<SessionId>,
    /// Bindings whose workspace generation definition cannot be read.
    pub missing_workspace_generation: Vec<SessionId>,
    /// Rows whose non-`NULL` value disagrees with the header or the hash.
    pub binding_conflicts: Vec<SessionId>,
    /// Logs that could not be read (I/O, torn tail, corruption, database).
    pub read_errors: Vec<SessionId>,
    /// The registry was unavailable; unvalidated sessions were skipped.
    pub registry_unavailable: bool,
}

/// One validated row ready to insert.
struct ImportRow {
    id: SessionId,
    header: SessionHeader,
    prompt_hash: String,
    last_seq: u64,
    last_active_at: Timestamp,
}

const INSERT_ROW: &str = "INSERT OR IGNORE INTO sessions \
     (id, agent_id, workspace_id, workspace_generation, client_id, preset_id, \
      preset_generation, preset_prompt_hash, format_version, parent_session_id, \
      status, last_seq, created_at, last_active_at, origin, security_profile) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'active', ?11, ?12, ?13, ?14, ?15)";

/// Rebuild missing rows and backfill `NULL` binding columns.
///
/// `Ok` with `registry_unavailable` set is a partial run: validated rows are
/// written and the rest wait for the next startup. A `StorageError` is a write
/// failure and must stop startup before `accept`.
pub fn import_session_rows(
    store: &JsonlEventStore,
    index: &SqliteIndex,
    registry: &dyn Registry,
) -> Result<ImportReport, StorageError> {
    let mut report = ImportReport::default();
    if let Err(error) = registry.reconcile() {
        tracing::warn!(%error, "session row import skipped: registry unavailable");
        report.registry_unavailable = true;
        log_summary(&report);
        return Ok(report);
    }

    let on_disk = store.sessions_on_disk()?;
    let existing: BTreeSet<SessionId> = index.session_ids()?.into_iter().collect();

    let mut rows = Vec::new();
    for id in on_disk.into_iter().filter(|id| !existing.contains(id)) {
        if report.registry_unavailable {
            break;
        }
        if let Some(row) = plan_missing_row(store, registry, id, &mut report) {
            rows.push(row);
        }
    }

    let updates = if report.registry_unavailable {
        Vec::new()
    } else {
        plan_backfills(store, index, registry, &existing, &mut report)?
    };

    write_rows(index, &rows, &updates, &mut report)?;
    log_summary(&report);
    Ok(report)
}

/// Plan one missing row, or record why it has none.
fn plan_missing_row(
    store: &JsonlEventStore,
    registry: &dyn Registry,
    id: SessionId,
    report: &mut ImportReport,
) -> Option<ImportRow> {
    let header = match log::read_header(store, id) {
        Ok(Some(header)) => header,
        Ok(None) => {
            report.invalid_headers.push(id);
            return None;
        }
        Err(error) => {
            tracing::warn!(%error, %id, "session header read failed");
            report.read_errors.push(id);
            return None;
        }
    };
    if header.validate_binding().is_err() {
        report.invalid_headers.push(id);
        return None;
    }
    if all_absent(&header) {
        report.legacy_unbound.push(id);
        return None;
    }
    let prompt_hash = match check_binding(registry, &header) {
        BindingCheck::Valid { prompt_hash } => prompt_hash,
        BindingCheck::InvalidHeader => {
            report.invalid_headers.push(id);
            return None;
        }
        BindingCheck::Orphan => {
            report.orphan_bindings.push(id);
            return None;
        }
        BindingCheck::MissingPreset => {
            report.missing_preset.push(id);
            return None;
        }
        BindingCheck::MissingWorkspaceGeneration => {
            report.missing_workspace_generation.push(id);
            return None;
        }
        BindingCheck::Unavailable => {
            report.registry_unavailable = true;
            return None;
        }
    };
    match log::scan_last_turn_end(store, id, header.created_at) {
        Ok((last_seq, last_active_at)) => Some(ImportRow {
            id,
            header,
            prompt_hash,
            last_seq,
            last_active_at,
        }),
        Err(error) => {
            tracing::warn!(%error, %id, "session log scan failed");
            report.read_errors.push(id);
            None
        }
    }
}

/// Whether every binding field is absent (a legacy header).
pub(super) fn all_absent(header: &SessionHeader) -> bool {
    header.agent_id.is_none()
        && header.workspace_id.is_none()
        && header.workspace_generation.is_none()
        && header.preset_id.is_none()
        && header.preset_generation.is_none()
}

fn write_rows(
    index: &SqliteIndex,
    rows: &[ImportRow],
    updates: &[backfill::Update],
    report: &mut ImportReport,
) -> Result<(), StorageError> {
    if rows.is_empty() && updates.is_empty() {
        return Ok(());
    }
    let conn = index.lock();
    let tx = conn.unchecked_transaction().map_err(db_error)?;
    for row in rows {
        let inserted = tx
            .execute(
                INSERT_ROW,
                params![
                    row.id.to_string(),
                    row.header
                        .agent_id
                        .as_ref()
                        .map(std::string::ToString::to_string),
                    row.header
                        .workspace_id
                        .as_ref()
                        .map(std::string::ToString::to_string),
                    row.header.workspace_generation.map(|value| value as i64),
                    ClientId::IMPORTED.to_string(),
                    row.header.preset_id.map(|id| id.to_string()),
                    row.header.preset_generation.map(|value| value as i64),
                    row.prompt_hash,
                    row.header.format_version as i64,
                    row.header.parent_session_id.map(|id| id.to_string()),
                    row.last_seq as i64,
                    row.header.created_at.as_millis(),
                    row.last_active_at.as_millis(),
                    &row.header.origin,
                    row.header.security_profile.as_deref(),
                ],
            )
            .map_err(db_error)?;
        report.imported += inserted as u32;
    }
    backfill::apply_updates(&tx, updates, report)?;
    tx.commit().map_err(db_error)
}

fn log_summary(report: &ImportReport) {
    tracing::info!(
        imported = report.imported,
        backfilled = report.backfilled,
        legacy_unbound = report.legacy_unbound.len(),
        invalid_headers = report.invalid_headers.len(),
        orphan_bindings = report.orphan_bindings.len(),
        missing_preset = report.missing_preset.len(),
        missing_workspace_generation = report.missing_workspace_generation.len(),
        binding_conflicts = report.binding_conflicts.len(),
        read_errors = report.read_errors.len(),
        registry_unavailable = report.registry_unavailable,
        "session row import"
    );
}
