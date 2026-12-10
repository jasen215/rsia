//! Session list, archive, and restore (spec 26 §3.2 rules 12, 16; plan Task 9).
//!
//! The create path lives in `session_create.rs`; this module handles reads and
//! state transitions. Archived state lives only in `sessions.status` +
//! `archived_at`.

use rusqlite::params;

use rsia_core::domain::{Session, SessionStatus};
use rsia_protocol::{AgentId, Cursor, Page, SessionId, SessionSummary};

use super::db;
use super::keys::has_active_turn;
use super::page::{encode_cursor, page_bounds};
use super::session_store::{parse_session_cursor, select_sessions, session_from_row};
use super::{RegistryError, RegistryService};

impl RegistryService {
    /// The cwd a session header pinned, read from the log and never from the
    /// `sessions` row (workspace-list design §4.5).
    pub(crate) fn session_cwd(&self, id: SessionId) -> Result<Option<String>, RegistryError> {
        let header = crate::session_import::log::read_header(&self.store, id)
            .map_err(RegistryError::Storage)?;
        Ok(header.and_then(|header| header.cwd))
    }

    /// List one agent's sessions, newest activity first.
    pub(crate) fn session_list(
        &self,
        agent: AgentId,
        include_archived: bool,
        cursor: Option<Cursor>,
        limit: u16,
    ) -> Result<Page<SessionSummary>, RegistryError> {
        self.ensure_reconciled()?;
        let limit = page_bounds(limit)?;
        let prefix = format!("sessions:{agent}:{include_archived}");
        let after = match &cursor {
            Some(cursor) => Some(parse_session_cursor(cursor, &prefix)?),
            None => None,
        };
        let mut sessions = self.index.with_connection(|conn| {
            select_sessions(conn, agent, include_archived, after.as_ref(), limit + 1)
        })?;
        let has_more = sessions.len() > limit;
        sessions.truncate(limit);
        let next_cursor = has_more.then(|| sessions.last()).flatten().map(|last| {
            encode_cursor(
                &prefix,
                &format!("{}|{}", last.last_active_at.as_millis(), last.id),
            )
        });
        let counts = self.turn_counts(&sessions)?;
        let items: Vec<SessionSummary> = sessions
            .iter()
            .map(|session| {
                summary_with_count(session, counts.get(&session.id).copied().unwrap_or(0))
            })
            .collect();
        Ok(Page {
            items,
            next_cursor,
            has_more,
        })
    }

    /// Archive a session. Idempotent, and refused while a turn is active.
    pub(crate) fn session_archive(&self, id: SessionId) -> Result<SessionSummary, RegistryError> {
        self.ensure_reconciled()?;
        let _writer = self.lock_writer();
        let session = self
            .session_row(id)?
            .ok_or_else(|| RegistryError::NotFound {
                what: "session",
                id: id.to_string(),
            })?;
        if session.status == SessionStatus::Archived {
            return self.summary(&session);
        }
        if has_active_turn(&self.index, id)? {
            return Err(RegistryError::Conflict {
                reason: "active_turn",
                detail: id.to_string(),
            });
        }
        self.index
            .with_connection(|conn| {
                conn.execute(
                    "UPDATE sessions SET status = 'archived', archived_at = ?2 WHERE id = ?1",
                    params![id.to_string(), self.now().as_millis()],
                )
            })
            .map_err(db)?;
        let session = self.session_row(id)?.expect("the row was just updated");
        self.summary(&session)
    }

    /// Restore a session. Idempotent, and independent of list membership: a
    /// session keeps running after its workspace leaves the list.
    pub(crate) fn session_restore(&self, id: SessionId) -> Result<SessionSummary, RegistryError> {
        self.ensure_reconciled()?;
        let _writer = self.lock_writer();
        let session = self
            .session_row(id)?
            .ok_or_else(|| RegistryError::NotFound {
                what: "session",
                id: id.to_string(),
            })?;
        if session.status == SessionStatus::Active {
            return self.summary(&session);
        }
        self.index
            .with_connection(|conn| {
                conn.execute(
                    "UPDATE sessions SET status = 'active', archived_at = NULL WHERE id = ?1",
                    [id.to_string()],
                )
            })
            .map_err(db)?;
        let session = self.session_row(id)?.expect("the row was just updated");
        self.summary(&session)
    }

    pub(crate) fn session_row(&self, id: SessionId) -> Result<Option<Session>, RegistryError> {
        let found = self.index.with_connection(|conn| {
            conn.query_row(
                "SELECT id, agent_id, workspace_id, workspace_generation, client_id, preset_id, \
                 preset_generation, preset_prompt_hash, format_version, parent_session_id, status, \
                 last_seq, created_at, last_active_at, origin, security_profile FROM sessions WHERE id = ?1",
                [id.to_string()],
                session_from_row,
            )
        });
        match found {
            Ok(session) => Ok(Some(session)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(error) => Err(db(error)),
        }
    }

    /// Every active session with a parent, in creation order. Startup marks
    /// these `blocked` and archives them (spec 87.2 §3.7).
    pub fn active_child_sessions(&self) -> Result<Vec<SessionId>, RegistryError> {
        self.ensure_reconciled()?;
        let ids = self
            .index
            .with_connection(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT id FROM sessions WHERE parent_session_id IS NOT NULL \
                     AND status = 'active' ORDER BY created_at, id",
                )?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .map_err(db)?;
        ids.into_iter()
            .map(|id| {
                SessionId::parse(&id).map_err(|_| RegistryError::Conflict {
                    reason: "invalid_session_id",
                    detail: id,
                })
            })
            .collect()
    }

    /// Project a row into the wire summary.
    pub(crate) fn summary(&self, session: &Session) -> Result<SessionSummary, RegistryError> {
        Ok(summary_with_count(session, self.turn_count(session.id)?))
    }

    /// Count `turn.start` events for a page of sessions in one query.
    fn turn_counts(
        &self,
        sessions: &[Session],
    ) -> Result<std::collections::HashMap<SessionId, u32>, RegistryError> {
        if sessions.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let placeholders = sessions.iter().map(|_| "?").collect::<Vec<_>>().join(", ");
        let ids: Vec<String> = sessions
            .iter()
            .map(|session| session.id.to_string())
            .collect();
        let sql = format!(
            "SELECT session_id, count(*) FROM events_index \
             WHERE kind = 'turn.start' AND session_id IN ({placeholders}) GROUP BY session_id"
        );
        let rows = self
            .index
            .with_connection(|conn| {
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt.query_map(rusqlite::params_from_iter(ids.iter()), |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .map_err(db)?;
        let mut counts = std::collections::HashMap::with_capacity(rows.len());
        for (id, count) in rows {
            if let Ok(id) = SessionId::parse(&id) {
                counts.insert(id, count as u32);
            }
        }
        Ok(counts)
    }

    fn turn_count(&self, id: SessionId) -> Result<u32, RegistryError> {
        let count = self
            .index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT count(*) FROM events_index WHERE session_id = ?1 AND kind = 'turn.start'",
                    [id.to_string()],
                    |row| row.get::<_, i64>(0),
                )
            })
            .map_err(db)?;
        Ok(count as u32)
    }
}

fn summary_with_count(session: &Session, turn_count: u32) -> SessionSummary {
    SessionSummary {
        session_id: session.id,
        agent_id: session.agent_id.clone(),
        workspace_id: session.workspace_id.to_string(),
        created_at: session.created_at,
        last_seq: session.last_seq,
        turn_count,
        archived: session.status == SessionStatus::Archived,
        origin: session.origin.clone(),
        security_profile: session.security_profile.clone(),
    }
}
