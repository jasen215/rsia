//! Path layout for registry records and the queries that decide whether an
//! archive may proceed (spec 26 §3.2 rule 10).

use std::path::PathBuf;

use rsia_core::StorageError;
use rsia_protocol::{SessionId, WorkspaceId};

use super::RegistryService;

/// The `turns.state` values that count as an active turn.
///
/// Feature 38 owns the state machine; until it lands these are the lowercase
/// names spec 26 §3.2 rule 10 lists, and the list must be re-checked against
/// feature 38 when it lands.
pub(crate) const ACTIVE_TURN_STATES: &[&str] = &[
    "pending",
    "building_context",
    "waiting_model",
    "waiting_tool",
    "waiting_approval",
];

impl RegistryService {
    /// `workspaces/<id>`.
    pub(crate) fn workspace_dir(&self, id: WorkspaceId) -> PathBuf {
        self.paths.workspaces.join(id.to_string())
    }

    /// `workspaces/<id>/generations`.
    pub(crate) fn workspace_generations_dir(&self, id: WorkspaceId) -> PathBuf {
        self.workspace_dir(id).join("generations")
    }

    /// `workspaces/<id>/generations/<generation>.json`.
    pub(crate) fn workspace_generation_file(&self, id: WorkspaceId, generation: u64) -> PathBuf {
        self.workspace_generations_dir(id)
            .join(format!("{generation}.json"))
    }
}

/// True when any turn of `session` is in one of [`ACTIVE_TURN_STATES`].
pub(crate) fn has_active_turn(
    index: &super::super::SqliteIndex,
    session: SessionId,
) -> Result<bool, StorageError> {
    let placeholders = ACTIVE_TURN_STATES
        .iter()
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(", ");
    let sql =
        format!("SELECT count(*) FROM turns WHERE session_id = ?1 AND state IN ({placeholders})");
    let session_id = session.to_string();
    let mut params: Vec<&dyn rusqlite::ToSql> = vec![&session_id];
    for state in ACTIVE_TURN_STATES {
        params.push(state);
    }
    index
        .with_connection(|conn| conn.query_row(&sql, params.as_slice(), |row| row.get::<_, i64>(0)))
        .map(|count| count > 0)
        .map_err(|error| StorageError::Database {
            detail: error.to_string(),
        })
}
