//! The index query surface: reconstruct events and messages for one session.
//!
//! Every query locks the connection for the duration of the call and returns a
//! materialized projection. No method holds a second lock, so the read paths
//! never deadlock against the write path.

use std::path::PathBuf;

use rusqlite::{Connection, OptionalExtension, params};

use rsia_core::StorageError;
use rsia_protocol::{ContentBlock, DomainError, EventId, MessageId, SessionId, Timestamp};

use super::SqliteIndex;
use super::db_error;

/// One `events_index` row, reconstructed as the public projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedEvent {
    /// The event's identifier.
    pub event_id: EventId,
    /// The session the event belongs to.
    pub session_id: SessionId,
    /// The event's sequence within the session log.
    pub seq: u64,
    /// The stable wire kind, e.g. `"message"` or `"reset"`.
    pub kind: String,
    /// When the event was recorded.
    pub created_at: Timestamp,
    /// The segment file the line lives in.
    pub log_path: PathBuf,
    /// The byte offset where the line starts.
    pub offset: u64,
}

/// One `session_messages` row, reconstructed as the public projection.
#[derive(Debug, Clone, PartialEq)]
pub struct IndexedMessage {
    /// The message's identifier.
    pub message_id: MessageId,
    /// The session the message belongs to.
    pub session_id: SessionId,
    /// The event sequence this message was carried by.
    pub seq: u64,
    /// The message role as its stable wire name.
    pub role: String,
    /// The decoded content blocks.
    pub content: Vec<ContentBlock>,
    /// The tool call this message answers, when the role is `tool`.
    pub tool_call_id: Option<String>,
    /// Whether the message marks an error.
    pub is_error: bool,
    /// When the message was recorded.
    pub created_at: Timestamp,
}

/// Map an identifier parse failure onto the storage error surface.
fn id_error(error: DomainError) -> StorageError {
    StorageError::Database {
        detail: error.to_string(),
    }
}

/// Map a content parse failure onto the storage error surface.
fn content_error(error: serde_json::Error) -> StorageError {
    StorageError::Database {
        detail: error.to_string(),
    }
}

/// All indexed events for `session`, in `seq` order.
pub(crate) fn events(
    conn: &Connection,
    session: SessionId,
) -> Result<Vec<IndexedEvent>, StorageError> {
    let mut stmt = conn
        .prepare(
            "SELECT event_id, session_id, seq, kind, created_at, log_path, \"offset\" \
             FROM events_index WHERE session_id = ?1 ORDER BY seq",
        )
        .map_err(db_error)?;
    let rows = stmt
        .query_map(params![session.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })
        .map_err(db_error)?;
    let mut out = Vec::new();
    for row in rows {
        let (event_id, session_id, seq, kind, created_at, log_path, offset) =
            row.map_err(db_error)?;
        let seq = u64::try_from(seq).map_err(|_| StorageError::Database {
            detail: "negative seq".into(),
        })?;
        let offset = u64::try_from(offset).map_err(|_| StorageError::Database {
            detail: "negative offset".into(),
        })?;
        out.push(IndexedEvent {
            event_id: EventId::parse(&event_id).map_err(id_error)?,
            session_id: SessionId::parse(&session_id).map_err(id_error)?,
            seq,
            kind,
            created_at: Timestamp::from_millis(created_at),
            log_path: PathBuf::from(log_path),
            offset,
        });
    }
    Ok(out)
}

/// All indexed messages for `session`, in `seq` order.
pub(crate) fn messages(
    conn: &Connection,
    session: SessionId,
) -> Result<Vec<IndexedMessage>, StorageError> {
    let mut stmt = conn
        .prepare(
            "SELECT message_id, session_id, seq, role, content_json, tool_call_id, is_error, \
             created_at FROM session_messages WHERE session_id = ?1 ORDER BY seq",
        )
        .map_err(db_error)?;
    let rows = stmt
        .query_map(params![session.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })
        .map_err(db_error)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(to_message(row.map_err(db_error)?)?);
    }
    Ok(out)
}

/// The indexed message at `seq`, or `None` when no message sits there.
pub(crate) fn message_at(
    conn: &Connection,
    session: SessionId,
    seq: u64,
) -> Result<Option<IndexedMessage>, StorageError> {
    let row = conn
        .query_row(
            "SELECT message_id, session_id, seq, role, content_json, tool_call_id, is_error, \
             created_at FROM session_messages WHERE session_id = ?1 AND seq = ?2 LIMIT 1",
            params![session.to_string(), seq as i64],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            },
        )
        .optional()
        .map_err(db_error)?;
    row.map(to_message).transpose()
}

/// The indexed message with `id`, or `None` when it is not indexed.
pub(crate) fn message_by_id(
    conn: &Connection,
    id: MessageId,
) -> Result<Option<IndexedMessage>, StorageError> {
    let row = conn
        .query_row(
            "SELECT message_id, session_id, seq, role, content_json, tool_call_id, is_error, \
             created_at FROM session_messages WHERE message_id = ?1 LIMIT 1",
            params![id.to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            },
        )
        .optional()
        .map_err(db_error)?;
    row.map(to_message).transpose()
}

/// Decode one raw `session_messages` row tuple into [`IndexedMessage`].
fn to_message(
    (message_id, session_id, seq, role, content_json, tool_call_id, is_error, created_at): (
        String,
        String,
        i64,
        String,
        String,
        Option<String>,
        i64,
        i64,
    ),
) -> Result<IndexedMessage, StorageError> {
    Ok(IndexedMessage {
        message_id: MessageId::parse(&message_id).map_err(id_error)?,
        session_id: SessionId::parse(&session_id).map_err(id_error)?,
        seq: u64::try_from(seq).map_err(|_| StorageError::Database {
            detail: "negative seq".into(),
        })?,
        role,
        content: serde_json::from_str(&content_json).map_err(content_error)?,
        tool_call_id,
        is_error: is_error != 0,
        created_at: Timestamp::from_millis(created_at),
    })
}

impl SqliteIndex {
    /// All indexed events for `session`, in `seq` order.
    pub fn events(&self, session: SessionId) -> Result<Vec<IndexedEvent>, StorageError> {
        let conn = self.lock();
        events(&conn, session)
    }

    /// All indexed messages for `session`, in `seq` order.
    pub fn messages(&self, session: SessionId) -> Result<Vec<IndexedMessage>, StorageError> {
        let conn = self.lock();
        messages(&conn, session)
    }

    /// The indexed message at `seq`, or `None` when no message sits there.
    pub fn message_at(
        &self,
        session: SessionId,
        seq: u64,
    ) -> Result<Option<IndexedMessage>, StorageError> {
        let conn = self.lock();
        message_at(&conn, session, seq)
    }

    /// The indexed message with `id`, or `None` when it is not indexed.
    ///
    /// The outbox uses this to read the assistant body a finished turn produced.
    pub fn message_by_id(&self, id: MessageId) -> Result<Option<IndexedMessage>, StorageError> {
        let conn = self.lock();
        message_by_id(&conn, id)
    }
}
