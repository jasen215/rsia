//! The index query surface: reconstruct events and messages for one session.
//!
//! Every query locks the connection for the duration of the call and returns a
//! materialized projection. No method holds a second lock, so the read paths
//! never deadlock against the write path.

use std::path::PathBuf;

use rusqlite::{Connection, OptionalExtension, params};

use rsia_core::StorageError;
use rsia_protocol::{
    ContentBlock, DomainError, EventId, MessageId, SessionId, Timestamp, WorkspaceId,
};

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

    /// Sessions of `workspace` with an `approval` event in the inclusive window.
    ///
    /// `sessions.workspace_id`, `events_index.kind`, and
    /// `events_index.created_at` have no index, so this is one scan over
    /// `events_index` joined by the `sessions` primary key. It only names the
    /// sessions to replay; the caller reads their logs.
    pub fn approval_session_ids_in_window(
        &self,
        workspace: WorkspaceId,
        from: Timestamp,
        to: Timestamp,
    ) -> Result<Vec<SessionId>, StorageError> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT DISTINCT e.session_id FROM events_index e \
                 JOIN sessions s ON s.id = e.session_id \
                 WHERE s.workspace_id = ?1 AND e.kind = 'approval' \
                 AND e.created_at >= ?2 AND e.created_at <= ?3 \
                 ORDER BY e.session_id",
            )
            .map_err(db_error)?;
        let rows = statement
            .query_map(
                params![workspace.to_string(), from.as_millis(), to.as_millis()],
                |row| row.get::<_, String>(0),
            )
            .map_err(db_error)?;
        let mut sessions = Vec::new();
        for row in rows {
            let text = row.map_err(db_error)?;
            let session = SessionId::parse(&text).map_err(id_error)?;
            sessions.push(session);
        }
        Ok(sessions)
    }
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{SessionId, Timestamp, WorkspaceId};

    use super::SqliteIndex;

    fn session(text: &str) -> SessionId {
        SessionId::parse(text).expect("a valid session id")
    }

    fn workspace(text: &str) -> WorkspaceId {
        WorkspaceId::parse(text).expect("a valid workspace id")
    }

    fn seed(index: &SqliteIndex, sessions: &[(&str, &str)], events: &[(&str, i64, &str)]) {
        index.with_connection(|conn| {
            for (id, workspace_id) in sessions {
                conn.execute(
                    "INSERT INTO sessions (id, workspace_id) VALUES (?1, ?2)",
                    rusqlite::params![id, workspace_id],
                )
                .unwrap();
            }
            for (n, (session_id, created_at, kind)) in events.iter().enumerate() {
                conn.execute(
                    "INSERT INTO events_index \
                     (event_id, session_id, seq, kind, created_at, log_path, \"offset\") \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![
                        format!("evt-{n}"),
                        session_id,
                        i64::try_from(n).unwrap(),
                        kind,
                        created_at,
                        "/tmp/log",
                        i64::try_from(n).unwrap() * 10
                    ],
                )
                .unwrap();
            }
        });
    }

    #[test]
    fn approval_session_ids_in_window_filters_workspace_kind_and_time() {
        let index = SqliteIndex::open_in_memory().expect("in-memory index");
        let a = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let b = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
        let c = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
        let ws1 = "workspace-a";
        let ws2 = "workspace-b";
        seed(
            &index,
            &[(a, ws1), (b, ws1), (c, ws2)],
            &[
                (a, 100, "approval"),
                (c, 100, "approval"),
                (b, 100, "message"),
                (b, 50, "approval"),
                (b, 200, "approval"),
            ],
        );
        let found = index
            .approval_session_ids_in_window(
                workspace(ws1),
                Timestamp::from_millis(100),
                Timestamp::from_millis(150),
            )
            .expect("the query runs");
        assert_eq!(found, vec![session(a)]);
        // Both ends of the window are inclusive.
        let boundary = index
            .approval_session_ids_in_window(
                workspace(ws1),
                Timestamp::from_millis(50),
                Timestamp::from_millis(100),
            )
            .expect("the query runs");
        assert_eq!(boundary, vec![session(a), session(b)]);
    }

    #[test]
    fn approval_session_ids_in_window_returns_distinct_sessions_in_order() {
        let index = SqliteIndex::open_in_memory().expect("in-memory index");
        let a = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let b = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
        let ws = "workspace-a";
        seed(
            &index,
            &[(a, ws), (b, ws)],
            &[
                (b, 100, "approval"),
                (a, 120, "approval"),
                (a, 130, "approval"),
            ],
        );
        let found = index
            .approval_session_ids_in_window(
                workspace(ws),
                Timestamp::from_millis(100),
                Timestamp::from_millis(200),
            )
            .expect("the query runs");
        assert_eq!(found, vec![session(a), session(b)]);
        let empty = index
            .approval_session_ids_in_window(
                workspace(ws),
                Timestamp::from_millis(300),
                Timestamp::from_millis(400),
            )
            .expect("the query runs");
        assert!(empty.is_empty());
    }
}
