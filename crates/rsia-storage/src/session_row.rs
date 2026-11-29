//! The online `sessions` row update written after `turn.end` (p38.0 §3.6).
//!
//! `turn.end` is appended and fsynced first; this update follows as a separate
//! write, never a transaction across the JSONL log and SQLite. The statement is
//! monotonic and idempotent, so a replay, a late write, or a crash between the
//! two steps is repaired by the next `session_row_import`, which rebuilds the
//! row from the last `turn.end` with the same rule.

use rusqlite::{OptionalExtension, params};

use rsia_core::StorageError;
use rsia_core::domain::SessionStatus;
use rsia_protocol::{SessionId, Timestamp};

use crate::SqliteIndex;
use crate::index::db_error;

/// `last_seq` and `last_active_at` move only forward.
const UPDATE_ROW: &str = "UPDATE sessions \
     SET last_seq = ?2, last_active_at = ?3 \
     WHERE id = ?1 AND (last_seq IS NULL OR last_seq <= ?2)";

/// The stored status of one session, or `None` when the row is absent.
///
/// The decode matches the registry's `session_from_row`: only the exact
/// text `"archived"` is archived, and every other stored value (including
/// `NULL` or an unknown status written by a newer build) is active. `None` is
/// therefore reserved for "no row", which the caller reports as `NotFound_`.
///
/// # Errors
///
/// Returns [`StorageError::Database`] when SQLite rejects the read.
pub fn session_status(
    index: &SqliteIndex,
    session_id: SessionId,
) -> Result<Option<SessionStatus>, StorageError> {
    let stored = index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT status FROM sessions WHERE id = ?1",
                params![session_id.to_string()],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()
        })
        .map_err(db_error)?;
    let Some(stored) = stored else {
        return Ok(None);
    };
    Ok(Some(match stored.as_deref() {
        Some("archived") => SessionStatus::Archived,
        _ => SessionStatus::Active,
    }))
}

/// Record that the `turn.end` at `seq` is durable.
///
/// Both columns come from the same event: `last_seq` is its `seq` and
/// `last_active_at` its `created_at`. A missing row is left missing, because
/// creating one is the import's job. Returns whether a row matched.
///
/// # Errors
///
/// Returns `StorageError::Database` when SQLite rejects the write. Callers log
/// it and keep the durable `turn.end`; they never roll it back.
pub fn record_turn_end(
    index: &SqliteIndex,
    session_id: SessionId,
    seq: u64,
    created_at: Timestamp,
) -> Result<bool, StorageError> {
    let seq = i64::try_from(seq).unwrap_or(i64::MAX);
    let changed = index
        .lock()
        .execute(
            UPDATE_ROW,
            params![session_id.to_string(), seq, created_at.as_millis()],
        )
        .map_err(db_error)?;
    Ok(changed > 0)
}
