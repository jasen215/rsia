//! The daemon's Session meter: an in-memory fold over the `turns` rows
//! (spec 59 §3.1, §4 rules 3-4).
//!
//! Storage is the authority. The cache only saves repeated reads; a process
//! that sits idle for a while or restarts rebuilds from `load_turn_usage`. A
//! failed row write leaves the value in memory and returns `false`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use rsia_core::turn::{Clock, SessionMeter, SessionUsage};
use rsia_protocol::{SessionId, Timestamp, TurnId, TurnUsage};
use rsia_storage::{
    SqliteIndex, TurnUsageRecord, load_turn_usage, next_turn_idx, record_turn_usage,
};

use crate::log::DaemonLog;
use crate::sync::lock;

/// One Session's cached turn values and their folded total.
struct CachedSession {
    turns: BTreeMap<TurnId, TurnUsage>,
    usage: SessionUsage,
    degraded: bool,
}

/// The production [`SessionMeter`].
pub struct SessionMeterService {
    index: Arc<SqliteIndex>,
    clock: Arc<dyn Clock>,
    log: Arc<DaemonLog>,
    sessions: Mutex<HashMap<SessionId, CachedSession>>,
    /// Sessions whose startup repair failed. Kept separate from `sessions` so
    /// marking one does not suppress its first real load.
    degraded_sessions: Mutex<HashSet<SessionId>>,
}

impl SessionMeterService {
    /// A meter over `index`, reading the wall clock from `clock`.
    #[must_use]
    pub fn new(index: Arc<SqliteIndex>, clock: Arc<dyn Clock>, log: Arc<DaemonLog>) -> Self {
        Self {
            index,
            clock,
            log,
            sessions: Mutex::new(HashMap::new()),
            degraded_sessions: Mutex::new(HashSet::new()),
        }
    }

    /// Load one Session's rows once, caching the result and its fold.
    fn ensure_loaded(&self, session: SessionId) {
        let mut sessions = lock(&self.sessions);
        if sessions.contains_key(&session) {
            return;
        }
        let cached = match load_turn_usage(&self.index, session) {
            Ok(loaded) => {
                let usage = SessionUsage::from_turn_values(loaded.turns.values(), loaded.degraded);
                CachedSession {
                    turns: loaded.turns,
                    usage,
                    degraded: loaded.degraded,
                }
            }
            Err(error) => {
                self.log.line(&format!(
                    "session_meter.load_failed session={session} error={error}"
                ));
                CachedSession {
                    turns: BTreeMap::new(),
                    usage: SessionUsage::default(),
                    degraded: true,
                }
            }
        };
        sessions.insert(session, cached);
    }

    /// Mark `session` degraded because a startup repair could not write a
    /// usage row it found in the event log.
    pub fn mark_degraded(&self, session: SessionId) {
        lock(&self.degraded_sessions).insert(session);
    }

    fn observe(&self, session: SessionId, turn: TurnId, usage: &TurnUsage) -> bool {
        let finished_at = self.clock.now();
        let wall = i64::try_from(usage.budget.wall_time_ms).unwrap_or(i64::MAX);
        let started_at = Timestamp::from_millis(finished_at.as_millis().saturating_sub(wall));
        let idx = match next_turn_idx(&self.index, session, turn) {
            Ok(idx) => idx,
            Err(error) => {
                self.log.line(&format!(
                    "session_meter.idx_failed session={session} turn={turn} error={error}"
                ));
                0
            }
        };
        let persisted = match record_turn_usage(
            &self.index,
            TurnUsageRecord {
                turn_id: turn,
                session_id: session,
                idx,
                started_at,
                finished_at,
                usage,
            },
        ) {
            Ok(()) => true,
            Err(error) => {
                self.log.line(&format!(
                    "session_meter.persist_failed session={session} turn={turn} error={error}"
                ));
                false
            }
        };
        // Even when the row write failed, keep the value so this process keeps
        // reporting it until restart. A loaded cache is created first so a
        // first observe after restart never drops the earlier turns.
        self.ensure_loaded(session);
        let mut sessions = lock(&self.sessions);
        let cached = sessions
            .get_mut(&session)
            .expect("ensure_loaded inserts the session");
        cached.turns.insert(turn, usage.clone());
        // A replay replaces the turn, so the total is rebuilt from the map.
        // This is the only O(turns) fold on the hot path.
        cached.usage = SessionUsage::from_turn_values(cached.turns.values(), cached.degraded);
        persisted
    }

    /// The session's own fold, with no child contribution.
    fn own_usage(&self, session: SessionId) -> SessionUsage {
        self.ensure_loaded(session);
        let mut usage = lock(&self.sessions)
            .get(&session)
            .expect("ensure_loaded inserts the session")
            .usage
            .clone();
        if lock(&self.degraded_sessions).contains(&session) {
            usage.degraded = true;
        }
        usage
    }

    /// The direct children of `session`, read from the `sessions` rows.
    ///
    /// Usage is advisory: a failed read logs and yields no children, so the
    /// daemon never fails a turn because of it.
    fn direct_children(&self, session: SessionId) -> Vec<SessionId> {
        let rows: Result<Vec<String>, String> = self.index.with_connection(|conn| {
            let mut stmt = conn
                .prepare("SELECT id FROM sessions WHERE parent_session_id = ?1")
                .map_err(|error| error.to_string())?;
            let mut rows = stmt
                .query_map([session.to_string()], |row| row.get::<_, String>(0))
                .map_err(|error| error.to_string())?;
            rows.by_ref()
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())
        });
        match rows {
            Ok(rows) => rows
                .into_iter()
                .filter_map(|id| match SessionId::parse(&id) {
                    Ok(id) => Some(id),
                    Err(error) => {
                        self.log.line(&format!(
                            "session_meter.child_parse_failed parent={session} id={id} error={error}"
                        ));
                        None
                    }
                })
                .collect(),
            Err(error) => {
                self.log.line(&format!(
                    "session_meter.children_failed session={session} error={error}"
                ));
                Vec::new()
            }
        }
    }

    /// The session's own fold plus each direct child's own fold.
    ///
    /// One level only: delegation depth is fixed at 1 in v0.1.4, so a child's
    /// usage never folds its own children and a corrupted parent link cannot
    /// recurse.
    fn usage_of(&self, session: SessionId) -> SessionUsage {
        let mut usage = self.own_usage(session);
        for child in self.direct_children(session) {
            usage = usage.plus_session(&self.own_usage(child));
        }
        usage
    }
}

impl SessionMeter for SessionMeterService {
    fn observe_turn_end(&self, session: SessionId, turn: TurnId, usage: &TurnUsage) -> bool {
        self.observe(session, turn, usage)
    }

    fn usage(&self, session: SessionId) -> SessionUsage {
        self.usage_of(session)
    }
}
