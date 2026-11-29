//! Migration 0010: the session sandbox snapshot (spec 146).
//!
//! Adds the nullable `sessions.sandbox_json` projection: the sandbox policy a
//! session resolved at creation, so later turns read the policy it was created
//! under rather than the preset file's current contents.

use rusqlite::Transaction;

use rsia_core::StorageError;

use super::{Migration, db_error};

const MIGRATION_0010: &str = "ALTER TABLE sessions ADD COLUMN sandbox_json TEXT;";

/// Adds the nullable `sessions.sandbox_json` column.
pub struct Migration0010;

impl Migration for Migration0010 {
    fn version(&self) -> u32 {
        10
    }

    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch(MIGRATION_0010).map_err(db_error)
    }
}
