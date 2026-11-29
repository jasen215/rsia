//! The daemon's registry of in-flight turns (p39 turn cancel and budget abort).
//!
//! Each session has at most one live turn, so the registry maps a
//! [`SessionId`] to the [`AbortCell`] that turn's loop watches. The `turn.start`
//! handler registers a cell when it accepts a turn and drops the registration
//! guard when the turn ends; `turn.cancel` and `session.cancel` reach the cell
//! through [`ActiveTurnRegistry::cancel_turn`] and
//! [`ActiveTurnRegistry::cancel_session`].
//!
//! The registry is pure `std` and not tied to tokio: a single [`Mutex`] guards
//! a `HashMap`, and a poisoned lock is recovered rather than propagated,
//! because a cancelled turn is still a valid cancellation even if an earlier
//! panic left the mutex poisoned.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rsia_core::turn::{AbortCause, AbortCell};
use rsia_protocol::{AgentId, EstopScope, SessionId, TurnId};

use crate::sync::lock;

/// The live turn one session owns: its id and the cell the loop watches.
#[derive(Debug)]
pub struct ActiveTurn {
    /// The turn id the registration guards.
    pub turn_id: TurnId,
    /// The agent the turn runs as, so an agent-scoped stop can match it.
    pub agent_id: AgentId,
    /// The shared cancellation cell the turn loop reads.
    pub cell: Arc<AbortCell>,
}

/// The in-flight turns the daemon can cancel.
///
/// Cloning shares the same map, so the handler and any spawned turn task see
/// the same registrations.
#[derive(Debug, Default)]
pub struct ActiveTurnRegistry {
    turns: Mutex<HashMap<SessionId, ActiveTurn>>,
}

/// The guard a registration returns, removing the entry when dropped.
///
/// Dropping removes the entry only while it still names this turn id, so a
/// stale guard that outlives its turn never removes a newer turn for the same
/// session.
#[derive(Debug)]
pub struct TurnRegistration {
    registry: Arc<ActiveTurnRegistry>,
    session: SessionId,
    turn_id: TurnId,
}

impl ActiveTurnRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record `session` as running `turn_id`, watching `cell`, and hand back
    /// the guard that removes the entry when dropped.
    #[must_use]
    pub fn register(
        self: &Arc<Self>,
        session: SessionId,
        agent_id: AgentId,
        turn_id: TurnId,
        cell: Arc<AbortCell>,
    ) -> TurnRegistration {
        lock(&self.turns).insert(
            session,
            ActiveTurn {
                turn_id,
                agent_id,
                cell,
            },
        );
        TurnRegistration {
            registry: Arc::clone(self),
            session,
            turn_id,
        }
    }

    /// The id of the live turn for `session`, if any.
    #[must_use]
    pub fn active(&self, session: SessionId) -> Option<TurnId> {
        lock(&self.turns).get(&session).map(|turn| turn.turn_id)
    }

    /// How many turns are live in this process.
    #[must_use]
    pub fn active_count(&self) -> usize {
        lock(&self.turns).len()
    }

    /// Cancel the turn named `turn_id`, wherever it lives.
    ///
    /// At most one turn per session is live, so a scan over the values finds
    /// it in one pass. Returns whether a live turn matched.
    #[must_use]
    pub fn cancel_turn(&self, turn_id: TurnId) -> bool {
        // Clone the cell under the lock, then raise outside it: `raise` only
        // touches the cell's own atomics and must not hold the registry lock.
        let cell = {
            let turns = lock(&self.turns);
            turns
                .values()
                .find(|turn| turn.turn_id == turn_id)
                .map(|turn| Arc::clone(&turn.cell))
        };
        if let Some(cell) = cell {
            cell.raise(AbortCause::UserCancel);
            true
        } else {
            false
        }
    }

    /// Abort every live turn `scope` covers, returning the sessions it hit.
    ///
    /// A global stop reaches every turn; a session stop only its own session;
    /// an agent stop every turn running as that agent. The cells are cloned
    /// under the lock and raised outside it, like [`Self::cancel_turn`].
    #[must_use]
    pub fn raise_scope(&self, scope: &EstopScope) -> Vec<SessionId> {
        let hits: Vec<(SessionId, Arc<AbortCell>)> = {
            let turns = lock(&self.turns);
            // A session stop names one key, so it needs no scan; the other
            // scopes have to look at every live turn.
            match scope {
                EstopScope::Session(session) => turns
                    .get(session)
                    .map(|turn| vec![(*session, Arc::clone(&turn.cell))])
                    .unwrap_or_default(),
                EstopScope::Global => turns
                    .iter()
                    .map(|(session, turn)| (*session, Arc::clone(&turn.cell)))
                    .collect(),
                EstopScope::Agent(agent) => turns
                    .iter()
                    .filter(|(_, turn)| &turn.agent_id == agent)
                    .map(|(session, turn)| (*session, Arc::clone(&turn.cell)))
                    .collect(),
            }
        };
        hits.into_iter()
            .map(|(session, cell)| {
                cell.raise(AbortCause::Estop);
                session
            })
            .collect()
    }

    /// Cancel the live turn for `session`, if any.
    ///
    /// Returns whether a live turn matched.
    #[must_use]
    pub fn cancel_session(&self, session: SessionId) -> bool {
        let cell = {
            let turns = lock(&self.turns);
            turns.get(&session).map(|turn| Arc::clone(&turn.cell))
        };
        if let Some(cell) = cell {
            cell.raise(AbortCause::UserCancel);
            true
        } else {
            false
        }
    }
}

impl Drop for TurnRegistration {
    fn drop(&mut self) {
        let mut turns = lock(&self.registry.turns);
        // Only remove the entry while it still names this turn: a newer turn
        // for the same session must survive this stale guard's drop.
        let still_current = turns
            .get(&self.session)
            .is_some_and(|turn| turn.turn_id == self.turn_id);
        if still_current {
            turns.remove(&self.session);
        }
    }
}
