//! Independent per-workspace trust storage.
use super::{Migration, db_error};
use rsia_core::StorageError;
use rusqlite::Transaction;

pub struct Migration0016;
impl Migration for Migration0016 {
    fn version(&self) -> u32 {
        16
    }
    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch("CREATE TABLE workspace_trust (workspace_id TEXT PRIMARY KEY, trust TEXT NOT NULL CHECK (trust IN ('trusted','untrusted')), updated_at INTEGER NOT NULL);").map_err(db_error)
    }
}
