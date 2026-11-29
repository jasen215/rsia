//! Migration 0005: add `workspace_leases.acquired_at` and keep one lease row
//! per workspace (spec 51 §3).
//!
//! Earlier versions allowed several live lease rows for one workspace. Here the
//! duplicate rows are collapsed to the one with the greatest expiry (a missing
//! expiry sorts last), then the workspace index becomes unique so a second live
//! lease for the same workspace is refused by the database itself. `acquired_at`
//! stays nullable so rows written before this migration survive; every new
//! insert writes it.

use rusqlite::Transaction;

use rsia_core::StorageError;

use super::{Migration, db_error};

/// Adds `acquired_at`, deduplicates `workspace_leases`, and makes the workspace
/// index unique.
pub struct Migration0005;

/// The SQL applied by migration 0005.
const MIGRATION_0005: &str = r#"
ALTER TABLE workspace_leases ADD COLUMN acquired_at INTEGER;
DROP INDEX idx_workspace_leases_workspace;
DELETE FROM workspace_leases
 WHERE workspace_id IS NOT NULL
   AND rowid NOT IN (
     SELECT keep.rowid FROM workspace_leases keep
      WHERE keep.rowid = (
        SELECT candidate.rowid FROM workspace_leases candidate
         WHERE candidate.workspace_id IS keep.workspace_id
         ORDER BY COALESCE(candidate.expires_at, -1) DESC, candidate.rowid DESC
         LIMIT 1
      )
   );
CREATE UNIQUE INDEX idx_workspace_leases_workspace
    ON workspace_leases(workspace_id);
"#;

impl Migration for Migration0005 {
    fn version(&self) -> u32 {
        5
    }

    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch(MIGRATION_0005).map_err(db_error)
    }
}
