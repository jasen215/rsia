//! Migration 0007: the `workspace_order` projection of `workspace_list.json`
//! (workspace-list design §3.3, §6.1).
//!
//! The JSON file is the only authority for list membership and order. This
//! table mirrors the array order so `workspace.list` is a single indexed read
//! instead of a file parse. The legacy `workspaces` columns stay in place:
//! migration 0007 only stops reading them, and the legacy migration still
//! needs old rows.

use rusqlite::Transaction;

use rsia_core::StorageError;

use super::{Migration, db_error};

/// Adds the workspace order projection.
pub struct Migration0007;

const MIGRATION_0007: &str = r#"
CREATE TABLE IF NOT EXISTS workspace_order (
    position INTEGER PRIMARY KEY,
    workspace_id TEXT NOT NULL UNIQUE
);
"#;

impl Migration for Migration0007 {
    fn version(&self) -> u32 {
        7
    }

    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch(MIGRATION_0007).map_err(db_error)
    }
}
