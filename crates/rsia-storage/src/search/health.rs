//! Index health: detect an index that is missing rows the log already holds,
//! start one background rebuild, and tell the caller to retry.
//!
//! A rebuild is only started when the index is actually incomplete. A lagging
//! index (a session's `last_seq` is ahead of the highest indexed `seq`) is not a
//! trigger; it only lowers `indexed_through_seq`.

use std::sync::Arc;

use rusqlite::{Connection, params};

use rsia_protocol::{DomainError, SearchMode, SearchRequest, SessionId};

use super::SqliteSessionSearch;
use super::query::{index_rebuilding, internal};

/// What the completeness probes saw.
struct Probe {
    any_event: bool,
    any_message: bool,
    any_indexed_message: bool,
    session_without_events: bool,
}

/// Fail with `IndexRebuilding` when the index is missing rows, starting one
/// background rebuild first.
pub(crate) fn ensure_indexed(
    search: &SqliteSessionSearch,
    request: &SearchRequest,
) -> Result<(), DomainError> {
    if search.index.is_rebuilding() {
        return Err(index_rebuilding());
    }
    let probe = search
        .index
        .with_connection(|conn| probe(conn, request))
        .map_err(internal)?;
    let missing_fts = probe.any_message && !probe.any_indexed_message;
    let empty_index_with_sessions = !missing_fts && !probe.any_event && log_has_sessions(search)?;
    let missing = missing_fts || empty_index_with_sessions || probe.session_without_events;
    if !missing {
        return Ok(());
    }
    // A rebuild already running makes this a no-op, and a spawn failure leaves
    // the flag clear so the next query retries, so both outcomes still report
    // `IndexRebuilding`.
    let _ = search
        .index
        .start_background_rebuild(Arc::clone(&search.store));
    Err(index_rebuilding())
}

fn probe(conn: &Connection, request: &SearchRequest) -> rusqlite::Result<Probe> {
    Ok(Probe {
        any_event: exists(conn, "events_index")?,
        any_message: exists(conn, "session_messages")?,
        any_indexed_message: exists(conn, "message_fts")?,
        session_without_events: session_without_events(conn, request)?,
    })
}

/// Whether `table` holds at least one row. The probe only needs emptiness, and
/// `COUNT(*)` over the FTS table would walk every row on each query.
fn exists(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    // `table` is one of the three literals above; no caller input reaches it.
    let exists: i64 = conn.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM {table})"),
        [],
        |row| row.get(0),
    )?;
    Ok(exists != 0)
}

/// Whether the log store has any session on disk.
fn log_has_sessions(search: &SqliteSessionSearch) -> Result<bool, DomainError> {
    Ok(!search
        .store
        .sessions_on_disk()
        .map_err(internal)?
        .is_empty())
}

/// Whether any session in the request's scope reports a durable tail
/// (`last_seq > 0`) the index never saw.
fn session_without_events(conn: &Connection, request: &SearchRequest) -> rusqlite::Result<bool> {
    let exists: i64 = match &request.mode {
        SearchMode::Read { session_id, .. } | SearchMode::Scroll { session_id, .. } => {
            let session_id: SessionId = *session_id;
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions s \
                 WHERE s.id = ?1 AND s.agent_id = ?2 AND COALESCE(s.last_seq, 0) > 0 \
                 AND NOT EXISTS (SELECT 1 FROM events_index e WHERE e.session_id = s.id))",
                params![session_id.to_string(), request.agent_id.as_str()],
                |row| row.get(0),
            )?
        }
        SearchMode::Discovery { .. } | SearchMode::Browse { .. } => conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions s \
             WHERE s.agent_id = ?1 AND COALESCE(s.last_seq, 0) > 0 \
             AND NOT EXISTS (SELECT 1 FROM events_index e WHERE e.session_id = s.id))",
            params![request.agent_id.as_str()],
            |row| row.get(0),
        )?,
    };
    Ok(exists != 0)
}
