//! The rebuild path: reconstruct the SQLite index from the authoritative JSONL
//! logs.
//!
//! Rebuild is the recovery surface for an index that missed writes (a failed
//! append hook, or events written before the index existed). It clears
//! `events_index`, `session_messages`, and `message_fts`, then replays every
//! on-disk session in one transaction, so a failed rebuild leaves the previous
//! index intact.
//!
//! `message_fts` has no trigger or cascade; any future path that deletes
//! `session_messages` rows outside this rebuild must delete the matching
//! `message_fts` rows too, or search will keep returning stale content.

use rusqlite::Connection;

use rsia_core::StorageError;

use super::db_error;
use super::write::write_event;
use crate::event_log::JsonlEventStore;

/// How many events one rebuild page reads at a time.
const REBUILD_PAGE: usize = 512;

/// Rebuild `events_index`, `session_messages`, and `message_fts` from the logs
/// under `store`.
///
/// The whole rebuild runs inside one transaction: the tables are cleared and
/// every session replayed before the transaction commits. A torn tail (or any
/// other failure) returns an error and drops the transaction, so the index that
/// existed before the call survives.
pub(super) fn rebuild(conn: &Connection, store: &JsonlEventStore) -> Result<(), StorageError> {
    let tx = conn.unchecked_transaction().map_err(db_error)?;
    tx.execute("DELETE FROM events_index", [])
        .map_err(db_error)?;
    tx.execute("DELETE FROM session_messages", [])
        .map_err(db_error)?;
    tx.execute("DELETE FROM message_fts", [])
        .map_err(db_error)?;
    for session in store.sessions_on_disk()? {
        let mut next = 1u64;
        loop {
            let page = store.replay_page(session, next, REBUILD_PAGE)?;
            if let Some(path) = page.torn_path {
                return Err(StorageError::TornTail { path });
            }
            let Some(last) = page.entries.last() else {
                break;
            };
            for entry in &page.entries {
                write_event(&tx, &entry.event, &entry.location)?;
            }
            next = last.event.seq + 1;
        }
    }
    tx.commit().map_err(db_error)
}
