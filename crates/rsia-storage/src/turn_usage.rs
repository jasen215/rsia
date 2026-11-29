//! The `turns.usage_json` projection (spec 59 §3.1, §5 rule 3).
//!
//! `turn.end` is the authority; this module writes the rebuildable row that
//! lets a restarted process answer "how much has this Session used" without
//! replaying the log. The row is upserted by turn id, so a replay replaces it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use rusqlite::{OptionalExtension, params};

use rsia_core::StorageError;
use rsia_core::turn::{SessionUsage, TURN_USAGE_SCHEMA, TURN_USAGE_SCHEMA_V1, TurnUsageEnvelope};
use rsia_protocol::{SessionEvent, SessionId, Timestamp, TurnId, TurnUsage};

use crate::index::db_error;
use crate::{JsonlEventStore, SqliteIndex};

/// The parameters of one `turns` row write.
#[derive(Debug)]
pub struct TurnUsageRecord<'a> {
    /// The turn the usage belongs to.
    pub turn_id: TurnId,
    /// The Session the turn belongs to.
    pub session_id: SessionId,
    /// The turn's ordinal within the Session.
    pub idx: u32,
    /// When the turn started.
    pub started_at: Timestamp,
    /// When the turn's `turn.end` was committed.
    pub finished_at: Timestamp,
    /// The authoritative usage.
    pub usage: &'a TurnUsage,
}

/// One Session's stored turn values, plus whether a row could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedTurns {
    /// Distinct turns keyed by turn id.
    pub turns: BTreeMap<TurnId, TurnUsage>,
    /// True when a `usage_json` value existed but could not be decoded.
    pub degraded: bool,
}

/// What one startup backfill wrote and which Sessions it could not repair.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackfillReport {
    /// Rows written from a `turn.end` that had none.
    pub written: u32,
    /// Sessions with a usage row that could not be written; their reads must
    /// report `degraded`.
    pub degraded: Vec<SessionId>,
}

const UPSERT: &str = "INSERT INTO turns \
     (id, session_id, idx, state, started_at, finished_at, usage_json) \
     VALUES (?1, ?2, ?3, 'finished', ?4, ?5, ?6) \
     ON CONFLICT(id) DO UPDATE SET \
         session_id = excluded.session_id, \
         idx = excluded.idx, \
         state = excluded.state, \
         started_at = excluded.started_at, \
         finished_at = excluded.finished_at, \
         usage_json = excluded.usage_json";

/// Insert or replace one turn's usage row.
///
/// Idempotent by `id`: a repeated `turn.end`, a client replay, or a startup
/// repair replaces the previous value instead of adding a second row.
///
/// # Errors
///
/// Returns [`StorageError::Database`] on a SQLite failure, or
/// [`StorageError::Serialization`] when the envelope cannot be encoded.
pub fn record_turn_usage(
    index: &SqliteIndex,
    record: TurnUsageRecord<'_>,
) -> Result<(), StorageError> {
    let envelope = TurnUsageEnvelope::new(record.usage);
    let json = serde_json::to_string(&envelope).map_err(|error| StorageError::Serialization {
        detail: error.to_string(),
    })?;
    let idx = i64::from(record.idx);
    index
        .lock()
        .execute(
            UPSERT,
            params![
                record.turn_id.to_string(),
                record.session_id.to_string(),
                idx,
                record.started_at.as_millis(),
                record.finished_at.as_millis(),
                json,
            ],
        )
        .map_err(db_error)?;
    Ok(())
}

/// The next `idx` for `session`, reusing `turn`'s existing row when present.
///
/// # Errors
///
/// Returns [`StorageError::Database`] when SQLite rejects the read.
pub fn next_turn_idx(
    index: &SqliteIndex,
    session: SessionId,
    turn: TurnId,
) -> Result<u32, StorageError> {
    let conn = index.lock();
    let existing = conn
        .query_row(
            "SELECT idx FROM turns WHERE id = ?1",
            params![turn.to_string()],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(db_error)?;
    let value = match existing {
        Some(idx) => idx,
        None => conn
            .query_row(
                "SELECT COALESCE(MAX(idx) + 1, 0) FROM turns WHERE session_id = ?1",
                params![session.to_string()],
                |row| row.get::<_, i64>(0),
            )
            .map_err(db_error)?,
    };
    Ok(u32::try_from(value).unwrap_or(u32::MAX))
}

/// Every finished turn of `session`, keyed by turn id.
///
/// A `NULL`/empty `usage_json` is a turn with no usage and is skipped without
/// degradation; a row that exists but cannot be decoded sets `degraded`.
///
/// # Errors
///
/// Returns [`StorageError::Database`] when SQLite rejects the read.
pub fn load_turn_usage(
    index: &SqliteIndex,
    session: SessionId,
) -> Result<LoadedTurns, StorageError> {
    let conn = index.lock();
    let mut statement = conn
        .prepare(
            "SELECT id, usage_json FROM turns \
             WHERE session_id = ?1 AND state = 'finished' ORDER BY idx, rowid",
        )
        .map_err(db_error)?;
    let rows = statement
        .query_map(params![session.to_string()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })
        .map_err(db_error)?;
    let mut turns = BTreeMap::new();
    let mut degraded = false;
    for row in rows {
        let (id, json) = row.map_err(db_error)?;
        let Ok(turn) = TurnId::parse(&id) else {
            degraded = true;
            continue;
        };
        let Some(json) = json.filter(|value| !value.is_empty()) else {
            continue;
        };
        match serde_json::from_str::<TurnUsageEnvelope>(&json) {
            Ok(envelope) if envelope.schema == TURN_USAGE_SCHEMA => {
                turns.insert(turn, envelope.usage);
            }
            Ok(mut envelope) if envelope.schema == TURN_USAGE_SCHEMA_V1 => {
                envelope.usage.cache_read_tokens = None;
                envelope.usage.cache_write_tokens = None;
                turns.insert(turn, envelope.usage);
            }
            Ok(_) | Err(_) => degraded = true,
        }
    }
    Ok(LoadedTurns { turns, degraded })
}

/// The fold of every stored turn of `session`.
///
/// # Errors
///
/// Propagates [`load_turn_usage`]'s storage failure.
pub fn load_session_usage(
    index: &SqliteIndex,
    session: SessionId,
) -> Result<SessionUsage, StorageError> {
    let loaded = load_turn_usage(index, session)?;
    Ok(SessionUsage::from_turn_values(
        loaded.turns.values(),
        loaded.degraded,
    ))
}

/// Write the missing `turns` rows for every `turn.end` that carries usage.
///
/// Called at startup. A row that already exists is never rewritten, so a second
/// run writes nothing. Turns whose `turn.end` has no usage are skipped.
///
/// # Errors
///
/// Returns a log-list or page-read failure. A single row write failure is not
/// fatal: it names the Session in [`BackfillReport::degraded`] so the meter can
/// surface a lowered total instead of silently reporting a smaller number.
pub fn backfill_turn_usage(
    store: &JsonlEventStore,
    index: &SqliteIndex,
) -> Result<BackfillReport, StorageError> {
    let mut sessions = store.sessions_on_disk()?;
    sessions.sort_unstable();
    let mut written: u32 = 0;
    let mut degraded = BTreeSet::new();
    for session in sessions {
        let existing = stored_turn_ids(index, session)?;
        let mut started: HashMap<TurnId, Timestamp> = HashMap::new();
        let mut seen_ends = 0u32;
        // One pass: `replay_each` parses each log once, while the paged
        // `read_from` re-parses the prefix on every page.
        store.replay_each(session, |event| {
            let created_at = event.created_at;
            match &event.event {
                SessionEvent::TurnStart { turn_id, .. } => {
                    started.insert(*turn_id, created_at);
                }
                SessionEvent::TurnEnd {
                    turn_id,
                    usage: Some(usage),
                    ..
                } => {
                    let idx = seen_ends;
                    seen_ends = seen_ends.saturating_add(1);
                    if existing.contains(turn_id) {
                        return;
                    }
                    if record_turn_usage(
                        index,
                        TurnUsageRecord {
                            turn_id: *turn_id,
                            session_id: session,
                            idx,
                            started_at: started.get(turn_id).copied().unwrap_or(created_at),
                            finished_at: created_at,
                            usage,
                        },
                    )
                    .is_ok()
                    {
                        written = written.saturating_add(1);
                    } else {
                        degraded.insert(session);
                    }
                }
                SessionEvent::TurnEnd { .. } => {
                    seen_ends = seen_ends.saturating_add(1);
                }
                _ => {}
            }
        })?;
    }
    Ok(BackfillReport {
        written,
        degraded: degraded.into_iter().collect(),
    })
}

/// The turn ids that already have a row for `session`.
fn stored_turn_ids(
    index: &SqliteIndex,
    session: SessionId,
) -> Result<HashSet<TurnId>, StorageError> {
    let conn = index.lock();
    let mut statement = conn
        .prepare("SELECT id FROM turns WHERE session_id = ?1")
        .map_err(db_error)?;
    let rows = statement
        .query_map(params![session.to_string()], |row| row.get::<_, String>(0))
        .map_err(db_error)?;
    let mut ids = HashSet::new();
    for row in rows {
        let id = row.map_err(db_error)?;
        if let Ok(turn) = TurnId::parse(&id) {
            ids.insert(turn);
        }
    }
    Ok(ids)
}
