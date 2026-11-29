//! Migration 0013: rebuild `message_fts` and backfill every indexed message.
//!
//! The v1 table indexed the identity columns `session_id` and `role`, so a
//! search for a role name matched every message with that role. The rebuilt
//! table keeps both as `UNINDEXED` and indexes only `content_text`. Every
//! `session_messages` row is re-read and re-projected with [`content_text`],
//! keeping the FTS `rowid` equal to the message's `session_messages` `rowid`.
//!
//! A content row that fails to decode is a `StorageError::Database`, which
//! rolls the whole migration back instead of leaving a partial index.

use rusqlite::{Transaction, params};

use rsia_core::StorageError;
use rsia_protocol::ContentBlock;

use super::Migration;
use super::db_error;
use super::text::content_text;

const MIGRATION_0013: &str = r#"
DROP TABLE message_fts;
CREATE VIRTUAL TABLE message_fts USING fts5(
    session_id UNINDEXED,
    role UNINDEXED,
    content_text,
    tokenize = 'unicode61'
);
"#;

/// Rebuilds `message_fts` with unindexed identity columns and backfills it.
pub struct Migration0013;

impl Migration for Migration0013 {
    fn version(&self) -> u32 {
        13
    }

    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch(MIGRATION_0013).map_err(db_error)?;
        let mut stmt = tx
            .prepare("SELECT rowid, session_id, role, content_json FROM session_messages")
            .map_err(db_error)?;
        let mut rows = stmt.query([]).map_err(db_error)?;
        while let Some(row) = rows.next().map_err(db_error)? {
            let rowid: i64 = row.get(0).map_err(db_error)?;
            let session_id: String = row.get(1).map_err(db_error)?;
            let role: String = row.get(2).map_err(db_error)?;
            let content_json: String = row.get(3).map_err(db_error)?;
            let content: Vec<ContentBlock> =
                serde_json::from_str(&content_json).map_err(|error| StorageError::Database {
                    detail: format!("message_fts backfill for row {rowid}: {error}"),
                })?;
            tx.execute(
                "INSERT INTO message_fts (rowid, session_id, role, content_text) \
                 VALUES (?1, ?2, ?3, ?4)",
                params![rowid, session_id, role, content_text(&content)],
            )
            .map_err(db_error)?;
        }
        Ok(())
    }
}
