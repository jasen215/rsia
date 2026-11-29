//! `Browse`: the agent's visible session list, one hit per session carrying
//! the newest indexed message.
//!
//! Session visibility is decided by the index projection: only the requesting
//! agent's sessions, archived sessions excluded unless asked for, and a NULL or
//! unknown status treated as active. The session page, the count, and each
//! session's latest message are read under one connection lock; content parsing
//! and surface classification run after the lock is released.

use rusqlite::{Connection, params};

use rsia_protocol::{DomainError, SearchPage, SearchRequest, SessionId};

use super::SqliteSessionSearch;
use super::classify;
use super::query::{StoredMessage, collect_messages, decode_message, hit, internal};

/// The visibility predicate both the count and the page query share.
const WHERE: &str = "WHERE agent_id = ?1 \
       AND (?2 = 1 OR COALESCE(status, 'active') != 'archived')";

/// One session from the page, with its latest indexed message when it has one.
struct SessionPage {
    id: String,
    origin: Option<String>,
    message: Option<StoredMessage>,
}

/// Run one Browse query.
pub(crate) fn run(
    search: &SqliteSessionSearch,
    request: &SearchRequest,
    include_archived: bool,
) -> Result<SearchPage, DomainError> {
    let agent = request.agent_id.as_str();
    let include_archived = i64::from(include_archived);
    let limit = i64::from(request.limit);
    let offset = i64::from(request.offset);

    let (total, sessions) = search.index.with_connection(|conn| {
        let total = count(conn, agent, include_archived)?;
        let sessions = page(conn, agent, include_archived, limit, offset)?;
        Ok::<_, DomainError>((total, sessions))
    })?;

    // The cursor advances over sessions, not hits: a session without an
    // indexed message holds its place on the page and still counts in `total`.
    let page_sessions = sessions.len() as u64;
    let mut hits = Vec::with_capacity(sessions.len());
    for session in sessions {
        let Some(message) = session.message else {
            continue;
        };
        let session_id = SessionId::parse(&session.id).map_err(internal)?;
        let shadow = classify::load(&search.store, session_id)?;
        let decoded = decode_message(message)?;
        let (surface, shadow_reason) = shadow.classify(decoded.seq);
        hits.push(hit(
            decoded,
            session_id,
            session.origin.unwrap_or_default(),
            0.0,
            surface,
            shadow_reason,
        ));
    }

    let next_offset = if u64::from(request.offset) + page_sessions < total {
        u32::try_from(u64::from(request.offset) + u64::from(request.limit)).ok()
    } else {
        None
    };
    Ok(SearchPage {
        hits,
        next_offset,
        indexed_through_seq: None,
        total,
    })
}

fn count(conn: &Connection, agent: &str, include_archived: i64) -> Result<u64, DomainError> {
    let total: i64 = conn
        .query_row(
            &format!("SELECT COUNT(*) FROM sessions {WHERE}"),
            params![agent, include_archived],
            |row| row.get(0),
        )
        .map_err(internal)?;
    u64::try_from(total).map_err(|_| internal("negative browse count"))
}

fn page(
    conn: &Connection,
    agent: &str,
    include_archived: i64,
    limit: i64,
    offset: i64,
) -> Result<Vec<SessionPage>, DomainError> {
    let sql = format!(
        "SELECT id, origin FROM sessions {WHERE} \
         ORDER BY last_active_at DESC, id ASC LIMIT ?3 OFFSET ?4"
    );
    let mut stmt = conn.prepare(&sql).map_err(internal)?;
    let rows = stmt
        .query_map(params![agent, include_archived, limit, offset], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })
        .map_err(internal)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(internal)?);
    }
    drop(stmt);

    let mut sessions = Vec::with_capacity(out.len());
    for (id, origin) in out {
        let message = latest_message(conn, &id)?;
        sessions.push(SessionPage {
            id,
            origin,
            message,
        });
    }
    Ok(sessions)
}

/// The newest indexed message under `session`, or `None` when the index holds
/// no message for it.
fn latest_message(conn: &Connection, session: &str) -> Result<Option<StoredMessage>, DomainError> {
    let mut rows = collect_messages(
        conn,
        "SELECT message_id, seq, role, content_json, created_at FROM session_messages \
         WHERE session_id = ?1 ORDER BY seq DESC LIMIT 1",
        params![session],
    )?;
    Ok(rows.pop())
}
