//! Session row reads and the page query. The header event is authoritative;
//! these rows are the list projection.

use rusqlite::{Connection, OptionalExtension, Row, params};

use rsia_core::domain::{Session, SessionStatus};
use rsia_protocol::{AgentId, Cursor, SessionId, Timestamp, WorkspaceId};

use super::RegistryError;
use super::db;
use super::page::decode_cursor;

pub(crate) fn insert_session(
    conn: &Connection,
    session: &Session,
    sandbox_json: Option<&str>,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO sessions \
         (id, agent_id, workspace_id, workspace_generation, client_id, preset_id, \
          preset_generation, preset_prompt_hash, format_version, parent_session_id, status, \
          last_seq, created_at, last_active_at, origin, sandbox_json, security_profile) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            session.id.to_string(),
            session.agent_id.to_string(),
            session.workspace_id.to_string(),
            session.workspace_generation as i64,
            session.client_id.to_string(),
            session.preset_id.to_string(),
            session.preset_generation as i64,
            session.preset_prompt_hash,
            session.format_version as i64,
            session.parent_session_id.map(|id| id.to_string()),
            status_str(session.status),
            session.last_seq as i64,
            session.created_at.as_millis(),
            session.last_active_at.as_millis(),
            session.origin,
            sandbox_json,
            session.security_profile,
        ],
    )
}

/// The stored sandbox snapshot for `id`.
///
/// Returns `None` when no row exists, and `Some(None)` when the row predates
/// the `sandbox_json` column or the session wrote no snapshot.
pub(crate) fn select_session_sandbox(
    conn: &Connection,
    id: SessionId,
) -> rusqlite::Result<Option<Option<String>>> {
    conn.query_row(
        "SELECT sandbox_json FROM sessions WHERE id = ?1",
        params![id.to_string()],
        |row| row.get(0),
    )
    .optional()
}

pub(crate) fn select_sessions(
    conn: &Connection,
    agent: AgentId,
    include_archived: bool,
    after: Option<&(i64, String)>,
    limit: usize,
) -> Result<Vec<Session>, RegistryError> {
    const COLUMNS: &str = "id, agent_id, workspace_id, workspace_generation, client_id, preset_id, \
                           preset_generation, preset_prompt_hash, format_version, parent_session_id, \
                           status, last_seq, created_at, last_active_at, origin, security_profile";
    let mut sessions = Vec::new();
    match after {
        Some((active, id)) => {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT {COLUMNS} FROM sessions \
                     WHERE agent_id = ?1 AND (?2 OR status = 'active') \
                       AND (last_active_at < ?3 OR (last_active_at = ?3 AND id < ?4)) \
                     ORDER BY last_active_at DESC, id DESC LIMIT ?5"
                ))
                .map_err(db)?;
            let rows = stmt
                .query_map(
                    params![
                        agent.to_string(),
                        include_archived,
                        active,
                        id,
                        limit as i64
                    ],
                    session_from_row,
                )
                .map_err(db)?;
            for row in rows {
                match row {
                    Ok(session) => sessions.push(session),
                    Err(rusqlite::Error::InvalidQuery) => {
                        tracing::warn!("skipping session row with an unparseable id");
                    }
                    Err(error) => return Err(db(error)),
                }
            }
        }
        None => {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT {COLUMNS} FROM sessions \
                     WHERE agent_id = ?1 AND (?2 OR status = 'active') \
                     ORDER BY last_active_at DESC, id DESC LIMIT ?3"
                ))
                .map_err(db)?;
            let rows = stmt
                .query_map(
                    params![agent.to_string(), include_archived, limit as i64],
                    session_from_row,
                )
                .map_err(db)?;
            for row in rows {
                match row {
                    Ok(session) => sessions.push(session),
                    Err(rusqlite::Error::InvalidQuery) => {
                        tracing::warn!("skipping session row with an unparseable id");
                    }
                    Err(error) => return Err(db(error)),
                }
            }
        }
    }
    Ok(sessions)
}

pub(crate) fn session_from_row(row: &Row<'_>) -> rusqlite::Result<Session> {
    let parse_id = |index: usize| -> rusqlite::Result<SessionId> {
        SessionId::parse(&row.get::<_, String>(index)?).map_err(|_| rusqlite::Error::InvalidQuery)
    };
    let workspace_id: String = row.get(2)?;
    let preset_id: String = row.get(5)?;
    Ok(Session {
        id: parse_id(0)?,
        agent_id: AgentId::parse(&row.get::<_, String>(1)?)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        workspace_id: WorkspaceId::parse(&workspace_id)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        workspace_generation: row.get::<_, Option<i64>>(3)?.unwrap_or_default() as u64,
        client_id: rsia_protocol::ClientId::parse(&row.get::<_, String>(4)?)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        preset_id: rsia_protocol::PresetId::parse(&preset_id)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        preset_generation: row.get::<_, Option<i64>>(6)?.unwrap_or_default() as u64,
        preset_prompt_hash: row.get::<_, Option<String>>(7)?.unwrap_or_default(),
        format_version: row.get::<_, Option<i64>>(8)?.unwrap_or_default() as u16,
        parent_session_id: row
            .get::<_, Option<String>>(9)?
            .map(|text| SessionId::parse(&text).map_err(|_| rusqlite::Error::InvalidQuery))
            .transpose()?,
        status: match row.get::<_, Option<String>>(10)?.as_deref() {
            Some("archived") => SessionStatus::Archived,
            _ => SessionStatus::Active,
        },
        last_seq: row.get::<_, Option<i64>>(11)?.unwrap_or_default() as u64,
        created_at: Timestamp::from_millis(row.get::<_, Option<i64>>(12)?.unwrap_or_default()),
        last_active_at: Timestamp::from_millis(row.get::<_, Option<i64>>(13)?.unwrap_or_default()),
        origin: row.get::<_, Option<String>>(14)?,
        security_profile: row.get::<_, Option<String>>(15)?,
    })
}

pub(crate) fn parse_session_cursor(
    cursor: &Cursor,
    prefix: &str,
) -> Result<(i64, String), RegistryError> {
    let payload = decode_cursor(cursor, prefix)?;
    let (active, id) = payload
        .rsplit_once('|')
        .ok_or_else(|| RegistryError::CursorInvalid {
            detail: "malformed session cursor".into(),
        })?;
    let active = active
        .parse::<i64>()
        .map_err(|_| RegistryError::CursorInvalid {
            detail: "malformed session cursor".into(),
        })?;
    Ok((active, id.to_string()))
}

fn status_str(status: SessionStatus) -> &'static str {
    match status {
        SessionStatus::Active => "active",
        SessionStatus::Archived => "archived",
    }
}
