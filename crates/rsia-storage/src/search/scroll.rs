//! `Scroll`: a window of messages around one anchor, in log order.
//!
//! The session row, the anchor, the window rows, and the watermark are read
//! under one connection lock; content parsing and surface classification run
//! after the lock is released. An archived session stays readable by id, and a
//! session owned by another agent is indistinguishable from a missing one.

use rusqlite::{Connection, OptionalExtension, params};

use rsia_protocol::{DomainError, MessageId, SearchPage, SearchRequest, SessionId};

use super::SqliteSessionSearch;
use super::classify;
use super::query::{
    SessionRow, StoredMessage, collect_messages, decode_message, hit, internal, missing_anchor,
    visible_session, watermark,
};

/// Run one Scroll query.
pub(crate) fn run(
    search: &SqliteSessionSearch,
    request: &SearchRequest,
    session: SessionId,
    around: MessageId,
    window: u16,
) -> Result<SearchPage, DomainError> {
    // `search` validated the request, including the window bound.
    let agent = request.agent_id.as_str();
    let Loaded {
        row,
        rows,
        watermark,
    } = search
        .index
        .with_connection(|conn| load(conn, session, agent, around, window))?;
    let shadow = classify::load(&search.store, session)?;
    let source = row.origin.unwrap_or_default();
    let mut hits = Vec::with_capacity(rows.len());
    for row in rows {
        let decoded = decode_message(row)?;
        let (surface, shadow_reason) = shadow.classify(decoded.seq);
        hits.push(hit(
            decoded,
            session,
            source.clone(),
            0.0,
            surface,
            shadow_reason,
        ));
    }
    let total = hits.len() as u64;
    Ok(SearchPage {
        hits,
        next_offset: None,
        indexed_through_seq: watermark,
        total,
    })
}

struct Loaded {
    row: SessionRow,
    rows: Vec<StoredMessage>,
    watermark: Option<u64>,
}

/// Read the session row, the anchor, the window rows, and the watermark in one
/// lock.
fn load(
    conn: &Connection,
    session: SessionId,
    agent: &str,
    around: MessageId,
    window: u16,
) -> Result<Loaded, DomainError> {
    let row = visible_session(conn, session, agent)?;
    let anchor = anchor_seq(conn, session, around)?;
    let window = u64::from(window);
    let low = anchor.saturating_sub(window);
    let high = anchor.saturating_add(window);
    let rows = window_rows(conn, session, low, high)?;
    let watermark = watermark(conn, session)?;
    Ok(Loaded {
        row,
        rows,
        watermark,
    })
}

/// The anchor's `seq` when it belongs to `session`; a missing anchor and one
/// belonging to another session are both `NotFound_`.
fn anchor_seq(
    conn: &Connection,
    session: SessionId,
    around: MessageId,
) -> Result<u64, DomainError> {
    let seq: Option<i64> = conn
        .query_row(
            "SELECT seq FROM session_messages WHERE session_id = ?1 AND message_id = ?2",
            params![session.to_string(), around.to_string()],
            |row| row.get(0),
        )
        .optional()
        .map_err(internal)?;
    match seq {
        Some(seq) => u64::try_from(seq).map_err(|_| internal("negative seq in session_messages")),
        None => Err(missing_anchor()),
    }
}

fn window_rows(
    conn: &Connection,
    session: SessionId,
    low: u64,
    high: u64,
) -> Result<Vec<StoredMessage>, DomainError> {
    collect_messages(
        conn,
        "SELECT message_id, seq, role, content_json, created_at FROM session_messages \
         WHERE session_id = ?1 AND seq BETWEEN ?2 AND ?3 ORDER BY seq",
        params![session.to_string(), low as i64, high as i64],
    )
}
