//! Migration 0014: key the workspace write lease on `(workspace_id, checkout_root)`.
//!
//! Spec 51.2 §1.3 and §3.2 define the mutual-exclusion unit as a checkout, not a whole
//! workspace: two sessions may hold a write lease on different git worktrees
//! of the same workspace, but only one may hold it on the same checkout.
//! `checkout_root` is the canonical root reported by
//! [`rsia_core::git::checkout_root`]; the empty string is the fallback key for
//! a workspace that is not a git checkout, so the column is `NOT NULL DEFAULT ''`
//! rather than nullable. SQLite treats every `NULL` as distinct, which would
//! silently defeat the unique index.
//!
//! Every pre-existing row is backfilled with `''` by the `DEFAULT`, which cannot
//! collide: migration 0005 made `idx_workspace_leases_workspace` unique, so
//! before this migration each workspace had at most one lease row. The old
//! workspace-wide index is dropped and replaced by the scoped unique index.

use rusqlite::Transaction;

use rsia_core::StorageError;

use super::Migration;
use super::db_error;

const MIGRATION_0014: &str = r#"
ALTER TABLE workspace_leases ADD COLUMN checkout_root TEXT NOT NULL DEFAULT '';
DROP INDEX idx_workspace_leases_workspace;
CREATE UNIQUE INDEX idx_workspace_leases_scope
    ON workspace_leases(workspace_id, checkout_root);
"#;

/// Replaces the workspace-wide lease index with the checkout-scoped one.
pub struct Migration0014;

impl Migration for Migration0014 {
    fn version(&self) -> u32 {
        14
    }

    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch(MIGRATION_0014).map_err(db_error)
    }
}
