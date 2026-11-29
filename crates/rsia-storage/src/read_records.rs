//! The SQLite implementation of [`ReadRecordStore`] over the `file_reads` table
//! (spec 49 §3).
//!
//! One row per `(session_id, path)` holds the canonical path, the whole-file
//! hash the coverage applies to, the fixed v1 coverage object, and the last
//! update time. The row is an index over the authoritative JSONL logs, so a
//! failure here never changes the content a read returns; it only means the
//! write gate sees no baseline.

use std::sync::Arc;

use rsia_core::tools::fs::{ReadCoverage, ReadRecord, ReadRecordStore, ReadStoreError};
use rsia_protocol::{SessionId, Timestamp, WorkspaceId};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use crate::index::SqliteIndex;

/// A read-record store over a shared SQLite index handle.
#[derive(Debug)]
pub struct SqliteReadRecordStore {
    index: Arc<SqliteIndex>,
}

impl SqliteReadRecordStore {
    /// Build a store over an index that already carries migration 0001.
    #[must_use]
    pub fn new(index: Arc<SqliteIndex>) -> Self {
        Self { index }
    }
}

/// Map any backend failure to the flat [`ReadStoreError::Backend`] shape.
fn backend(detail: impl std::fmt::Display) -> ReadStoreError {
    ReadStoreError::Backend {
        detail: detail.to_string(),
    }
}

impl ReadRecordStore for SqliteReadRecordStore {
    fn get(
        &self,
        session: SessionId,
        canonical_path: &str,
    ) -> Result<Option<ReadRecord>, ReadStoreError> {
        let session_id = session.to_string();
        let row = self
            .index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT workspace_id, content_hash, ranges_json, read_at \
                     FROM file_reads WHERE session_id = ?1 AND path = ?2",
                    params![session_id, canonical_path],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, i64>(3)?,
                        ))
                    },
                )
                .optional()
            })
            .map_err(backend)?;

        let Some((workspace_id, content_hash, ranges_json, read_at)) = row else {
            return Ok(None);
        };

        let workspace_id = WorkspaceId::parse(&workspace_id)
            .map_err(|error| backend(format!("stored workspace_id {workspace_id}: {error}")))?;
        let coverage: ReadCoverage = serde_json::from_str(&ranges_json)
            .map_err(|error| backend(format!("stored ranges_json: {error}")))?;
        if coverage.version != 1 {
            return Err(backend(format!(
                "stored ranges_json has unsupported version {}",
                coverage.version
            )));
        }

        Ok(Some(ReadRecord {
            session_id: session,
            workspace_id,
            canonical_path: canonical_path.to_owned(),
            content_hash,
            coverage,
            read_at: Timestamp::from_millis(read_at),
        }))
    }

    fn upsert(&self, record: &ReadRecord) -> Result<(), ReadStoreError> {
        let ranges_json = serde_json::to_string(&record.coverage)
            .map_err(|error| backend(format!("serialize coverage: {error}")))?;
        let session_id = record.session_id.to_string();
        let workspace_id = record.workspace_id.to_string();
        self.index
            .with_connection(|conn| {
                conn.execute(
                    "INSERT INTO file_reads \
                     (session_id, workspace_id, path, content_hash, ranges_json, read_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                     ON CONFLICT(session_id, path) DO UPDATE SET \
                       workspace_id = excluded.workspace_id, \
                       content_hash = excluded.content_hash, \
                       ranges_json = excluded.ranges_json, \
                       read_at = excluded.read_at",
                    params![
                        session_id,
                        workspace_id,
                        record.canonical_path,
                        record.content_hash,
                        ranges_json,
                        record.read_at.as_millis(),
                    ],
                )
            })
            .map_err(backend)?;
        Ok(())
    }

    fn delete(&self, session: SessionId, canonical_path: &str) -> Result<(), ReadStoreError> {
        let session_id = session.to_string();
        self.index
            .with_connection(|conn| {
                conn.execute(
                    "DELETE FROM file_reads WHERE session_id = ?1 AND path = ?2",
                    params![session_id, canonical_path],
                )
            })
            .map_err(backend)?;
        Ok(())
    }

    fn delete_others(
        &self,
        workspace: WorkspaceId,
        canonical_path: &str,
        keep: SessionId,
    ) -> Result<Vec<SessionId>, ReadStoreError> {
        let workspace_id = workspace.to_string();
        let keep_id = keep.to_string();
        self.index
            .with_connection(|conn| delete_others_tx(conn, &workspace_id, canonical_path, &keep_id))
            .map_err(backend)?
    }
}

/// Deletes every other session's record for one path and returns the removed
/// ids.
///
/// Everything runs in one `IMMEDIATE` transaction, so the select and the
/// delete see the same snapshot and a concurrent writer waits. The stored ids
/// are parsed before the delete: a malformed id rolls back and surfaces as a
/// backend error instead of leaving rows deleted under an error.
fn delete_others_tx(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    canonical_path: &str,
    keep_id: &str,
) -> rusqlite::Result<Result<Vec<SessionId>, ReadStoreError>> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let sessions = {
        let mut statement = tx.prepare(
            "SELECT session_id FROM file_reads \
             WHERE workspace_id = ?1 AND path = ?2 AND session_id <> ?3",
        )?;
        let rows = statement.query_map(params![workspace_id, canonical_path, keep_id], |row| {
            row.get::<_, String>(0)
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    let parsed: Result<Vec<SessionId>, ReadStoreError> = sessions
        .iter()
        .map(|raw| {
            SessionId::parse(raw)
                .map_err(|error| backend(format!("stored session_id {raw}: {error}")))
        })
        .collect();
    if parsed.is_ok() {
        tx.execute(
            "DELETE FROM file_reads \
             WHERE workspace_id = ?1 AND path = ?2 AND session_id <> ?3",
            params![workspace_id, canonical_path, keep_id],
        )?;
        tx.commit()?;
    }
    Ok(parsed)
}
