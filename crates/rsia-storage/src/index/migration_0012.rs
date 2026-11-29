//! Migration 0012: the cron shell payload columns (spec 130.1 §3.1).
//!
//! The payload kind and its three fields are added in place. Every pre-0012
//! row keeps the defaults, so it reads back as an agent job with the wrapped
//! format and the 300-second timeout. The consistency rules between `prompt`
//! and the shell columns are repository invariants, not DDL constraints:
//! SQLite cannot add a table CHECK to an existing table.

use rusqlite::Transaction;

use rsia_core::StorageError;

use super::{Migration, db_error};

const MIGRATION_0012: &str = r#"
ALTER TABLE cron_jobs ADD COLUMN payload_kind TEXT NOT NULL DEFAULT 'agent';
ALTER TABLE cron_jobs ADD COLUMN shell_command TEXT;
ALTER TABLE cron_jobs ADD COLUMN shell_output_format TEXT NOT NULL DEFAULT 'wrapped';
ALTER TABLE cron_jobs ADD COLUMN shell_timeout_seconds INTEGER NOT NULL DEFAULT 300;
"#;

/// Adds the four shell payload columns to `cron_jobs`.
pub struct Migration0012;

impl Migration for Migration0012 {
    fn version(&self) -> u32 {
        12
    }

    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch(MIGRATION_0012).map_err(db_error)
    }
}
