//! Backfilling `NULL` binding columns on existing rows (spec 27.2 §3.2 steps
//! 7 to 9). Only rows that need a repair are opened.

use std::collections::BTreeSet;

use rusqlite::{Transaction, params};

use rsia_core::StorageError;
use rsia_protocol::{PresetRef, SessionHeader, SessionId};

use super::validate::{BindingCheck, check_binding};
use super::{ImportReport, all_absent, log};
use crate::index::{StoredBinding, db_error};
use crate::registry::Registry;
use crate::{JsonlEventStore, SqliteIndex};

/// One existing row to repair.
pub(super) enum Update {
    /// Fill only the `NULL` binding columns and hash.
    Partial(PartialUpdate),
    /// Fill only a `NULL` preset prompt hash on a fully bound row.
    Hash { id: SessionId, hash: String },
}

pub(super) struct PartialUpdate {
    id: SessionId,
    agent_id: String,
    workspace_id: String,
    workspace_generation: i64,
    preset_id: String,
    preset_generation: i64,
    prompt_hash: String,
    security_profile: Option<String>,
}

/// Backfill every existing row that needs it. Fully bound rows never open
/// their header.
pub(super) fn plan_backfills(
    store: &JsonlEventStore,
    index: &SqliteIndex,
    registry: &dyn Registry,
    existing: &BTreeSet<SessionId>,
    report: &mut ImportReport,
) -> Result<Vec<Update>, StorageError> {
    let mut updates = Vec::new();
    for &id in existing {
        let Some(stored) = index.session_binding(id)? else {
            continue;
        };
        if stored.is_fully_bound() {
            if let Some(update) = backfill_hash(registry, id, &stored, report) {
                updates.push(update);
            }
            if report.registry_unavailable {
                break;
            }
            continue;
        }
        if let Some(update) = plan_partial_row(store, registry, id, &stored, report) {
            updates.push(update);
        }
        if report.registry_unavailable {
            break;
        }
    }
    Ok(updates)
}

/// Fill a fully bound row's missing hash, or report a disagreement. Returns
/// the update to apply, or `None` when nothing changes or the registry failed.
fn backfill_hash(
    registry: &dyn Registry,
    id: SessionId,
    stored: &StoredBinding,
    report: &mut ImportReport,
) -> Option<Update> {
    let (Some(preset_id), Some(generation)) = (stored.preset_id, stored.preset_generation) else {
        report.invalid_headers.push(id);
        return None;
    };
    match registry.prompt_hash(PresetRef {
        preset_id,
        generation,
    }) {
        Ok(hash) => {
            if let Some(existing) = &stored.preset_prompt_hash {
                if existing != hash.as_str() {
                    report.binding_conflicts.push(id);
                }
                None
            } else {
                report.backfilled += 1;
                Some(Update::Hash {
                    id,
                    hash: hash.as_str().to_string(),
                })
            }
        }
        Err(crate::registry::RegistryError::Storage(error)) => {
            tracing::warn!(%error, %id, "registry unavailable during import");
            report.registry_unavailable = true;
            None
        }
        Err(error) => {
            tracing::warn!(%error, %id, "pinned preset generation missing");
            report.missing_preset.push(id);
            None
        }
    }
}

/// Plan a partial row: read and validate its header, then queue a `COALESCE`
/// update. Called only when at least one binding column is `NULL`.
fn plan_partial_row(
    store: &JsonlEventStore,
    registry: &dyn Registry,
    id: SessionId,
    stored: &StoredBinding,
    report: &mut ImportReport,
) -> Option<Update> {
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
        // A legacy row with no header binding: keep it, report nothing.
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
    if conflicts(stored, &header, &prompt_hash) {
        report.binding_conflicts.push(id);
        return None;
    }
    let (
        Some(agent_id),
        Some(workspace_id),
        Some(workspace_generation),
        Some(preset_id),
        Some(preset_generation),
    ) = (
        header.agent_id,
        header.workspace_id,
        header.workspace_generation,
        header.preset_id,
        header.preset_generation,
    )
    else {
        report.invalid_headers.push(id);
        return None;
    };
    report.backfilled += 1;
    Some(Update::Partial(PartialUpdate {
        id,
        agent_id: agent_id.to_string(),
        workspace_id: workspace_id.to_string(),
        workspace_generation: workspace_generation as i64,
        preset_id: preset_id.to_string(),
        preset_generation: preset_generation as i64,
        prompt_hash,
        security_profile: header.security_profile,
    }))
}

fn conflicts(stored: &StoredBinding, header: &SessionHeader, prompt_hash: &str) -> bool {
    let differs = |current: Option<u64>, next: Option<u64>| match (current, next) {
        (Some(current), Some(next)) => current != next,
        _ => false,
    };
    (stored.agent_id.is_some() && stored.agent_id != header.agent_id)
        || (stored.workspace_id.is_some() && stored.workspace_id != header.workspace_id)
        || differs(stored.workspace_generation, header.workspace_generation)
        || (stored.preset_id.is_some() && stored.preset_id != header.preset_id)
        || differs(stored.preset_generation, header.preset_generation)
        || header
            .security_profile
            .as_deref()
            .is_some_and(|next| stored.security_profile.as_deref() != Some(next))
        || stored
            .preset_prompt_hash
            .as_deref()
            .is_some_and(|current| current != prompt_hash)
}

const UPDATE_PARTIAL: &str = "UPDATE sessions SET \
       agent_id = COALESCE(agent_id, ?2), \
       workspace_id = COALESCE(workspace_id, ?3), \
       workspace_generation = COALESCE(workspace_generation, ?4), \
       preset_id = COALESCE(preset_id, ?5), \
       preset_generation = COALESCE(preset_generation, ?6), \
       preset_prompt_hash = COALESCE(preset_prompt_hash, ?7), \
       security_profile = COALESCE(security_profile, ?8) \
     WHERE id = ?1";

const UPDATE_HASH: &str = "UPDATE sessions SET preset_prompt_hash = ?2 \
     WHERE id = ?1 AND preset_prompt_hash IS NULL";

/// Apply every queued backfill in the caller's transaction.
pub(super) fn apply_updates(
    tx: &Transaction<'_>,
    updates: &[Update],
    report: &mut ImportReport,
) -> Result<(), StorageError> {
    for update in updates {
        let changed = match update {
            Update::Partial(row) => tx.execute(
                UPDATE_PARTIAL,
                params![
                    row.id.to_string(),
                    row.agent_id,
                    row.workspace_id,
                    row.workspace_generation,
                    row.preset_id,
                    row.preset_generation,
                    row.prompt_hash,
                    row.security_profile,
                ],
            ),
            Update::Hash { id, hash } => tx.execute(UPDATE_HASH, params![id.to_string(), hash]),
        }
        .map_err(db_error)?;
        if changed == 0 {
            // The row changed under us; the value was not written, so keep the
            // report honest.
            report.backfilled = report.backfilled.saturating_sub(1);
        }
    }
    Ok(())
}
