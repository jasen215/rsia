//! Migration 0002: the columns and seed rows the registry needs (spec 26).

use rusqlite::Transaction;

use rsia_core::StorageError;

use super::{Migration, db_error};

/// Adds `sessions.archived_at`, `preset_generations.prompt_hash`, the two
/// `name_key` columns with their unique indexes, and seeds the builtin presets.
pub struct Migration0002;

/// The SQL applied by migration 0002.
///
/// The seed uses fixed ULIDs because `PresetId` is a ULID (spec 26 §3.3): the
/// logical names `standard` and `minimal` map onto them. `standard` is the
/// deployment default. Both rows are idempotent across re-opens.
const MIGRATION_0002: &str = r#"
ALTER TABLE sessions ADD COLUMN archived_at INTEGER;
ALTER TABLE preset_generations ADD COLUMN prompt_hash TEXT;
ALTER TABLE agents ADD COLUMN name_key TEXT;
ALTER TABLE agents ADD COLUMN avatar TEXT;
ALTER TABLE workspaces ADD COLUMN name_key TEXT;
CREATE UNIQUE INDEX idx_agents_name_key ON agents(name_key);
CREATE UNIQUE INDEX idx_workspaces_name_key ON workspaces(name_key);
INSERT INTO agent_presets (id, name, trust, status, current_generation, created_at, updated_at)
  VALUES
    ('01JCE7Y8Z6QK4M2N8V3T5B9X20', 'standard', 'builtin', 'active', 1, 0, 0),
    ('01JCE7Y8Z6QK4M2N8V3T5B9X21', 'minimal', 'builtin', 'active', 1, 0, 0)
  ON CONFLICT DO NOTHING;
INSERT INTO preset_generations (preset_id, generation, content_hash, manifest_hash, prompt_hash, status, created_at)
  VALUES
    ('01JCE7Y8Z6QK4M2N8V3T5B9X20', 1,
     'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
     'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
     'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
     'active', 0),
    ('01JCE7Y8Z6QK4M2N8V3T5B9X21', 1,
     '5fab6e32f283d71510531ce850df2690b8fb77437d36bfabbe8c4ac862f19df9',
     'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
     '5fab6e32f283d71510531ce850df2690b8fb77437d36bfabbe8c4ac862f19df9',
     'active', 0)
  ON CONFLICT DO NOTHING;
"#;

impl Migration for Migration0002 {
    fn version(&self) -> u32 {
        2
    }

    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch(MIGRATION_0002).map_err(db_error)
    }
}
