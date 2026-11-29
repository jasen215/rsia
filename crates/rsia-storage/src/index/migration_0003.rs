//! Migration 0003: the generation table, the capability column, and the
//! agent-scoped idempotency key (spec 27).

use rusqlite::Transaction;

use rsia_core::StorageError;

use super::{Migration, db_error};

/// Adds `workspace_generations`, `preset_generations.requested_capabilities`,
/// and rebuilds `idempotency_keys` with a `(agent_id, "key")` primary key so
/// the same key may be reused across agents.
pub struct Migration0003;

/// The SQL applied by migration 0003.
///
/// The idempotency table is rebuilt in place: the secondary index is dropped
/// first so its name can be reused after the rename, the old table is renamed
/// out of the way, a new table is created with `agent_id` in the primary key,
/// and existing rows are copied over, dropping any with a `NULL` agent.
const MIGRATION_0003: &str = r#"
CREATE TABLE workspace_generations (
    workspace_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    roots_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, generation)
);
ALTER TABLE preset_generations ADD COLUMN requested_capabilities TEXT NOT NULL DEFAULT '[]';
DROP INDEX IF EXISTS idx_idempotency_keys_expires;
ALTER TABLE idempotency_keys RENAME TO idempotency_keys_v1;
CREATE TABLE idempotency_keys (
    agent_id TEXT NOT NULL,
    "key" TEXT NOT NULL,
    method TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    result_hash TEXT NOT NULL,
    result_json TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, "key")
);
INSERT INTO idempotency_keys
    (agent_id, "key", method, request_hash, result_hash, result_json, expires_at)
  SELECT agent_id, "key", COALESCE(method, ''), '', COALESCE(result_hash, ''), 'null', COALESCE(expires_at, 0)
  FROM idempotency_keys_v1 WHERE agent_id IS NOT NULL;
DROP TABLE idempotency_keys_v1;
CREATE INDEX idx_idempotency_keys_expires ON idempotency_keys(expires_at);
"#;

impl Migration for Migration0003 {
    fn version(&self) -> u32 {
        3
    }

    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch(MIGRATION_0003).map_err(db_error)
    }
}
