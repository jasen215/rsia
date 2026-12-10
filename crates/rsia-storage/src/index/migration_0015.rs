//! Migration 0015: the requested security profile of a session (spec 240.1).

use rusqlite::Transaction;

use rsia_core::StorageError;

use super::Migration;
use super::db_error;

const MIGRATION_0015: &str = r#"
ALTER TABLE sessions ADD COLUMN security_profile TEXT
    CHECK (security_profile IN ('read-only', 'workspace-write', 'danger-full-access'));
"#;

/// Adds the nullable requested-profile column.
pub struct Migration0015;

impl Migration for Migration0015 {
    fn version(&self) -> u32 {
        15
    }

    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch(MIGRATION_0015).map_err(db_error)
    }
}
