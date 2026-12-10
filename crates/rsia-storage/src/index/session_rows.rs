//! Read-only seams over the `sessions` row for the startup import (spec 27.2).
//!
//! The import needs only two facts: which sessions already have a row, and
//! whether that row's binding columns are present. It never updates a row here.

use rusqlite::{OptionalExtension, params};

use rsia_core::StorageError;
use rsia_protocol::{AgentId, PresetId, SessionId, WorkspaceId};

use super::{SqliteIndex, db_error};

/// The binding columns of one existing `sessions` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBinding {
    /// The pinned agent, or `NULL` in a partial row.
    pub agent_id: Option<AgentId>,
    /// The pinned workspace, or `NULL` in a partial row.
    pub workspace_id: Option<WorkspaceId>,
    /// The pinned workspace generation, or `NULL` in a partial row.
    pub workspace_generation: Option<u64>,
    /// The pinned preset, or `NULL` in a partial row.
    pub preset_id: Option<PresetId>,
    /// The pinned preset generation, or `NULL` in a partial row.
    pub preset_generation: Option<u64>,
    /// The pinned prompt hash, or `NULL` when it was never written.
    pub preset_prompt_hash: Option<String>,
    /// The requested security profile, or `NULL` when none was requested.
    pub security_profile: Option<String>,
}

impl StoredBinding {
    /// Whether all five binding columns are present. Such a row is never read
    /// from the log again.
    pub fn is_fully_bound(&self) -> bool {
        self.agent_id.is_some()
            && self.workspace_id.is_some()
            && self.workspace_generation.is_some()
            && self.preset_id.is_some()
            && self.preset_generation.is_some()
    }
}

impl SqliteIndex {
    /// Every session id with a row, in ascending order.
    pub fn session_ids(&self) -> Result<Vec<SessionId>, StorageError> {
        let conn = self.lock();
        let mut statement = conn
            .prepare("SELECT id FROM sessions ORDER BY id")
            .map_err(db_error)?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(db_error)?;
        let mut ids = Vec::new();
        for row in rows {
            let text = row.map_err(db_error)?;
            let id = SessionId::parse(&text).map_err(|_| StorageError::Database {
                detail: format!("sessions.id is not a session id: {text}"),
            })?;
            ids.push(id);
        }
        Ok(ids)
    }

    /// One row's binding columns, or `None` when the session has no row.
    pub fn session_binding(&self, id: SessionId) -> Result<Option<StoredBinding>, StorageError> {
        let conn = self.lock();
        conn.query_row(
            "SELECT agent_id, workspace_id, workspace_generation, preset_id, \
             preset_generation, preset_prompt_hash, security_profile FROM sessions WHERE id = ?1",
            params![id.to_string()],
            |row| {
                Ok(StoredBinding {
                    agent_id: optional_id::<AgentId>(row, 0)?,
                    workspace_id: optional_id::<WorkspaceId>(row, 1)?,
                    workspace_generation: optional_generation(row, 2)?,
                    preset_id: optional_id::<PresetId>(row, 3)?,
                    preset_generation: optional_generation(row, 4)?,
                    preset_prompt_hash: row.get::<_, Option<String>>(5)?,
                    security_profile: row.get::<_, Option<String>>(6)?,
                })
            },
        )
        .optional()
        .map_err(db_error)
    }
}

fn optional_id<T: UlidText>(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<T>> {
    let Some(text) = row.get::<_, Option<String>>(index)? else {
        return Ok(None);
    };
    T::parse_text(&text)
        .map(Some)
        .ok_or(rusqlite::Error::InvalidQuery)
}

fn optional_generation(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<u64>> {
    let Some(value) = row.get::<_, Option<i64>>(index)? else {
        return Ok(None);
    };
    u64::try_from(value)
        .map(Some)
        .map_err(|_| rusqlite::Error::InvalidQuery)
}

/// So `optional_id` can parse both identifier types without a macro.
trait UlidText: Sized {
    fn parse_text(text: &str) -> Option<Self>;
}

impl UlidText for AgentId {
    fn parse_text(text: &str) -> Option<Self> {
        AgentId::parse(text).ok()
    }
}

impl UlidText for WorkspaceId {
    fn parse_text(text: &str) -> Option<Self> {
        WorkspaceId::parse(text).ok()
    }
}

impl UlidText for PresetId {
    fn parse_text(text: &str) -> Option<Self> {
        PresetId::parse(text).ok()
    }
}
