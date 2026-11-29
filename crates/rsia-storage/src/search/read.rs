//! `Read`: one session's whole log, or its head and tail.
//!
//! The row lookups run inside one connection lock; parsing content and
//! building hits happen after the lock is released, so a large read never
//! blocks the index writer.

use rusqlite::{Connection, params};

use rsia_protocol::{DEFAULT_READ_HEAD_TAIL, DomainError, SearchPage, SearchRequest, SessionId};

use super::SqliteSessionSearch;
use super::classify;
use super::query::{
    SessionRow, StoredMessage, collect_messages, decode_message, hit, internal, visible_session,
    watermark,
};

/// Run one Read query.
pub(crate) fn run(
    search: &SqliteSessionSearch,
    request: &SearchRequest,
    session: SessionId,
    head_tail: Option<usize>,
) -> Result<SearchPage, DomainError> {
    // `search` validated the request, including the head/tail bound.
    let head_tail = head_tail.unwrap_or(DEFAULT_READ_HEAD_TAIL);
    let agent = request.agent_id.as_str();
    let Loaded {
        row,
        total,
        rows,
        watermark,
    } = search
        .index
        .with_connection(|conn| load(conn, session, agent, head_tail))?;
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
    Ok(SearchPage {
        hits,
        next_offset: None,
        indexed_through_seq: watermark,
        total,
    })
}

struct Loaded {
    row: SessionRow,
    total: u64,
    rows: Vec<StoredMessage>,
    watermark: Option<u64>,
}

/// Read the session row, the message total, the head/tail rows, and the
/// watermark in one lock.
fn load(
    conn: &Connection,
    session: SessionId,
    agent: &str,
    head_tail: usize,
) -> Result<Loaded, DomainError> {
    let row = visible_session(conn, session, agent)?;
    let total = total_messages(conn, session)?;
    let rows = if total <= (head_tail as u64).saturating_mul(2) {
        all_messages(conn, session)?
    } else {
        let mut rows = head_messages(conn, session, head_tail)?;
        let mut tail = tail_messages(conn, session, head_tail)?;
        tail.reverse();
        rows.append(&mut tail);
        rows
    };
    let watermark = watermark(conn, session)?;
    Ok(Loaded {
        row,
        total,
        rows,
        watermark,
    })
}

fn total_messages(conn: &Connection, session: SessionId) -> Result<u64, DomainError> {
    let total: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM session_messages WHERE session_id = ?1",
            params![session.to_string()],
            |row| row.get(0),
        )
        .map_err(internal)?;
    u64::try_from(total).map_err(|_| internal("negative message count"))
}

const SELECT: &str = "SELECT message_id, seq, role, content_json, created_at FROM session_messages";

fn all_messages(conn: &Connection, session: SessionId) -> Result<Vec<StoredMessage>, DomainError> {
    collect_messages(
        conn,
        &format!("{SELECT} WHERE session_id = ?1 ORDER BY seq"),
        params![session.to_string()],
    )
}

fn head_messages(
    conn: &Connection,
    session: SessionId,
    limit: usize,
) -> Result<Vec<StoredMessage>, DomainError> {
    collect_messages(
        conn,
        &format!("{SELECT} WHERE session_id = ?1 ORDER BY seq LIMIT ?2"),
        params![session.to_string(), limit as i64],
    )
}

fn tail_messages(
    conn: &Connection,
    session: SessionId,
    limit: usize,
) -> Result<Vec<StoredMessage>, DomainError> {
    collect_messages(
        conn,
        &format!("{SELECT} WHERE session_id = ?1 ORDER BY seq DESC LIMIT ?2"),
        params![session.to_string(), limit as i64],
    )
}
