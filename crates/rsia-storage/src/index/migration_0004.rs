//! Migration 0004: turn context rows, the `events_index` context id, and the
//! seeded permission presets (spec 37).
//!
//! The v1 `turn_contexts` table was an empty projection with no writer before
//! p37, so dropping and recreating it here loses no authoritative data; the
//! JSONL log is the authority and this table is rebuilt from it.

use rusqlite::Transaction;

use rsia_core::StorageError;

use super::{Migration, db_error};

/// Adds `events_index.turn_context_id`, replaces `turn_contexts` with the
/// immutable turn context row, and seeds the three permission presets.
pub struct Migration0004;

/// The SQL applied by migration 0004.
///
/// `events_index` gains a nullable context id column plus a supporting index.
/// The old `turn_contexts` table is dropped and recreated with the
/// `(id, session_id, turn_id, config_generation, payload, orphan, created_at)`
/// shape from spec 37; a unique `(session_id, turn_id)` index and a
/// `(session_id, created_at DESC)` scan index cover the read paths. The three
/// permission presets are idempotently seeded.
const MIGRATION_0004: &str = r#"
ALTER TABLE events_index ADD COLUMN turn_context_id TEXT;
CREATE INDEX idx_events_index_turn_context ON events_index(turn_context_id);
DROP TABLE turn_contexts;
CREATE TABLE turn_contexts (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    turn_id TEXT NOT NULL,
    config_generation INTEGER NOT NULL,
    payload TEXT NOT NULL,
    orphan INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_turn_contexts_session_turn ON turn_contexts(session_id, turn_id);
CREATE INDEX idx_turn_contexts_session_created ON turn_contexts(session_id, created_at DESC);
INSERT INTO permission_presets (name, sandbox, approval) VALUES
  ('read-only', 'read_only', 'ask'),
  ('workspace-write', 'workspace_write', 'ask'),
  ('danger-full-access', 'danger_full_access', 'never')
ON CONFLICT DO NOTHING;
"#;

impl Migration for Migration0004 {
    fn version(&self) -> u32 {
        4
    }

    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch(MIGRATION_0004).map_err(db_error)
    }
}
