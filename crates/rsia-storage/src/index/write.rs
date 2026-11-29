//! The index write path: persist one event, and its message, into SQLite.
//!
//! The JSONL log is authoritative; these rows are a rebuildable projection. A
//! single call writes the `events_index` row and, for message events, the
//! `session_messages` row and its `message_fts` row under the same `rowid`, all
//! inside the caller's transaction.

use rusqlite::{Connection, OptionalExtension, params};

use rsia_core::StorageError;
use rsia_protocol::{Event, SessionEvent};

use super::db_error;
use super::text::content_text;
use crate::LogLocation;

/// Insert (or replace) the index rows for `event` at `location`.
///
/// `events_index` always gets a row. `session_messages` and its matching
/// `message_fts` row get a row only when the event is a
/// [`SessionEvent::Message`]. Replacing an existing message deletes its previous
/// `message_fts` row first, so exactly one FTS row survives. The writes share
/// the caller's connection and, when called under a transaction, commit
/// together.
pub(crate) fn write_event(
    conn: &Connection,
    event: &Event,
    location: &LogLocation,
) -> Result<(), StorageError> {
    conn.execute(
        "INSERT OR REPLACE INTO events_index \
         (event_id, session_id, seq, kind, created_at, log_path, \"offset\", turn_context_id) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            event.id.to_string(),
            event.session_id.to_string(),
            event.seq as i64,
            event.kind().as_str(),
            event.created_at.as_millis(),
            location.path.to_string_lossy(),
            location.offset as i64,
            event.turn_context_id.map(|id| id.to_string()),
        ],
    )
    .map_err(db_error)?;
    let SessionEvent::Message(message) = &event.event else {
        return Ok(());
    };
    let content =
        serde_json::to_string(&message.content).map_err(|error| StorageError::Serialization {
            detail: error.to_string(),
        })?;
    let previous_rowid: Option<i64> = conn
        .query_row(
            "SELECT rowid FROM session_messages WHERE message_id = ?1",
            [message.id.to_string()],
            |row| row.get(0),
        )
        .optional()
        .map_err(db_error)?;
    if let Some(rowid) = previous_rowid {
        conn.execute("DELETE FROM message_fts WHERE rowid = ?1", [rowid])
            .map_err(db_error)?;
    }
    conn.execute(
        "INSERT OR REPLACE INTO session_messages \
         (message_id, session_id, seq, role, content_json, tool_call_id, is_error, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            message.id.to_string(),
            event.session_id.to_string(),
            event.seq as i64,
            message.role.as_str(),
            content,
            message.tool_call_id.map(|id| id.to_string()),
            if message.is_error { 1i64 } else { 0i64 },
            message.created_at.as_millis(),
        ],
    )
    .map_err(db_error)?;
    // The message insert above is the most recent insert on this connection;
    // no trigger writes another row between these two statements.
    let rowid = conn.last_insert_rowid();
    conn.execute(
        "INSERT INTO message_fts (rowid, session_id, role, content_text) \
         VALUES (?1, ?2, ?3, ?4)",
        params![
            rowid,
            event.session_id.to_string(),
            message.role.as_str(),
            content_text(&message.content),
        ],
    )
    .map_err(db_error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use rusqlite::OptionalExtension;

    use rsia_protocol::{EventId, SessionEvent, SessionId, Timestamp, TurnContextId};

    use super::super::SqliteIndex;
    use super::{Event, LogLocation, write_event};

    #[test]
    fn events_index_records_the_turn_context_id() {
        let index = SqliteIndex::open_in_memory().unwrap();
        let id = TurnContextId::new();
        let event = Event::new(
            EventId::new(),
            SessionId::new(),
            1,
            SessionEvent::Reset { reason: "x".into() },
            None,
            None,
            Timestamp::from_millis(1),
        )
        .unwrap()
        .with_turn_context(id);
        index.with_connection(|conn| {
            write_event(
                conn,
                &event,
                &LogLocation {
                    path: std::path::PathBuf::from("mem"),
                    offset: 1,
                },
            )
            .unwrap();
        });
        let stored: Option<String> = index.with_connection(|conn| {
            conn.query_row(
                "SELECT turn_context_id FROM events_index WHERE event_id = ?1",
                [event.id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .unwrap()
        });
        assert_eq!(stored.as_deref(), Some(id.to_string().as_str()));
    }
}
