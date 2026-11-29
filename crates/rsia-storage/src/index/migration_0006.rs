//! Migration 0006: index the `turns` projection for Session-wide reads
//! (spec 59 §4 rule 4, §5 rule 3).
//!
//! Feature 59 is the first writer of `turns`, and every turn start, checkpoint,
//! rebuild, and archive gate reads it by `session_id`. Without these indexes a
//! longer Session makes each of those a full scan of an ever-growing table.

use rusqlite::Transaction;

use rsia_core::StorageError;

use super::{Migration, db_error};

/// Adds the Session lookup and ordering indexes.
pub struct Migration0006;

const MIGRATION_0006: &str = r#"
CREATE INDEX IF NOT EXISTS idx_turns_session_state
    ON turns(session_id, state);
CREATE INDEX IF NOT EXISTS idx_turns_session_idx
    ON turns(session_id, idx);
"#;

impl Migration for Migration0006 {
    fn version(&self) -> u32 {
        6
    }

    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch(MIGRATION_0006).map_err(db_error)
    }
}
