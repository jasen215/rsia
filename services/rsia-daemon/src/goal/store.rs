//! The session-scoped goal store (spec 144 §3.1-§3.4).
//!
//! The event log is the only source of truth: every mutation appends one
//! `goal.updated` event and the next read reprojects it. A per-session lock
//! serializes the read-decide-append sequence, and a pending ticket map
//! enforces one in-flight goal round per session.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rsia_core::config::GoalConfig;
use rsia_core::goal::{
    Admission, GOAL_UPDATED_KIND, GoalRoundTicket, commit_round, decide_admission,
    goal_cleared_payload, goal_updated_payload, next_round_ticket, project_goal, settle_round,
};
use rsia_core::tools::goal::{
    GoalCreateArgs, GoalCreateError, GoalRejected, GoalRejectedReason, GoalToolFacts,
    GoalUpdateArgs, validate_create, validate_update,
};
use rsia_core::turn::Clock;
use rsia_core::{EventStore, StorageError};
use rsia_protocol::{
    Event, Goal, GoalId, GoalStatus, SessionEvent, SessionId, TurnEndReason, TurnId,
};

use crate::keyed_lock::KeyedLock;
use crate::log::DaemonLog;
use crate::publication::ConfigService;
use crate::session_events::SessionEventWriter;
use crate::sync::lock;

/// The append-only goal projection shared by every turn of a process.
pub struct GoalStore {
    events: Arc<dyn EventStore>,
    writer: Arc<SessionEventWriter>,
    clock: Arc<dyn Clock>,
    config: Option<Arc<ConfigService>>,
    locks: KeyedLock<SessionId>,
    pending: Mutex<BTreeMap<SessionId, GoalRoundTicket>>,
    log: Option<Arc<DaemonLog>>,
}

impl GoalStore {
    /// A store over the authoritative log and its process-wide writer.
    ///
    /// `config` is the published deployment the production entry points read
    /// `[goal]` from; the `*_with_config` entry points take the table directly
    /// so a unit test never builds a publication snapshot.
    #[must_use]
    pub fn new(
        events: Arc<dyn EventStore>,
        writer: Arc<SessionEventWriter>,
        clock: Arc<dyn Clock>,
        config: Option<Arc<ConfigService>>,
    ) -> Self {
        Self {
            events,
            writer,
            clock,
            config,
            locks: KeyedLock::new(),
            pending: Mutex::new(BTreeMap::new()),
            log: None,
        }
    }

    /// Attach the process log stale-ticket notices are written to.
    #[must_use]
    pub fn with_log(mut self, log: Arc<DaemonLog>) -> Self {
        self.log = Some(log);
        self
    }

    /// The effective `[goal]` table from the published deployment.
    fn goal_config(&self) -> GoalConfig {
        self.config
            .as_ref()
            .map(|config| config.snapshot().0.deployment.goal_config())
            .unwrap_or_default()
    }

    /// The current goal projection for one session.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read.
    pub fn current(&self, session: SessionId) -> Result<Option<Goal>, StorageError> {
        Ok(project_goal(&self.read_session(session)?))
    }

    /// Create a goal under the published configuration.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read or appended.
    pub fn create(
        &self,
        session: SessionId,
        args: &GoalCreateArgs,
    ) -> Result<Result<Goal, GoalCreateError>, StorageError> {
        self.create_with_config(session, args, &self.goal_config())
    }

    /// Create a goal under an explicit configuration.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read or appended.
    #[doc(hidden)]
    pub fn create_with_config(
        &self,
        session: SessionId,
        args: &GoalCreateArgs,
        config: &GoalConfig,
    ) -> Result<Result<Goal, GoalCreateError>, StorageError> {
        let slot = self.locks.slot(session);
        let outcome = {
            let _guard = lock(&slot);
            (|| -> Result<Result<Goal, GoalCreateError>, StorageError> {
                let current = self.current(session)?;
                let objective = match validate_create(current.as_ref(), args) {
                    Ok(objective) => objective,
                    Err(error) => return Ok(Err(error)),
                };
                let now = self.clock.now().as_millis();
                let goal = Goal {
                    goal_id: GoalId::new(),
                    revision: 1,
                    objective,
                    status: GoalStatus::Active,
                    max_rounds: args.max_rounds.unwrap_or(config.max_rounds),
                    rounds_started: 0,
                    token_budget: args.token_budget.or(config.token_budget),
                    tokens_used: 0,
                    created_at: now,
                    updated_at: now,
                    blocked_reason: None,
                    completion_evidence: None,
                };
                self.append(session, &goal)?;
                Ok(Ok(goal))
            })()
        };
        drop(slot);
        self.locks.prune(session);
        outcome
    }

    /// Change the status of the current goal under the published configuration.
    ///
    /// A missing goal is a rejection, not a storage failure.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read or appended.
    pub fn update(
        &self,
        session: SessionId,
        args: &GoalUpdateArgs,
        facts: GoalToolFacts,
    ) -> Result<Result<Goal, GoalRejected>, StorageError> {
        let config = self.goal_config();
        self.update_with_config(session, args, facts, &config)
    }

    /// Change the status of the current goal under an explicit configuration.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read or appended.
    #[doc(hidden)]
    pub fn update_with_config(
        &self,
        session: SessionId,
        args: &GoalUpdateArgs,
        facts: GoalToolFacts,
        config: &GoalConfig,
    ) -> Result<Result<Goal, GoalRejected>, StorageError> {
        let slot = self.locks.slot(session);
        let outcome = {
            let _guard = lock(&slot);
            (|| -> Result<Result<Goal, GoalRejected>, StorageError> {
                let Some(goal) = self.current(session)? else {
                    return Ok(Err(GoalRejected::new(GoalRejectedReason::NoGoal, None)));
                };
                let updated =
                    match validate_update(&goal, args, facts, config, self.clock.now().as_millis())
                    {
                        Ok(updated) => updated,
                        Err(rejected) => return Ok(Err(rejected)),
                    };
                self.append(session, &updated)?;
                Ok(Ok(updated))
            })()
        };
        drop(slot);
        self.locks.prune(session);
        outcome
    }

    /// Clear the session's goal, returning whether one existed.
    ///
    /// A second clear is a no-op and writes no second event.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read or appended.
    pub fn clear(&self, session: SessionId) -> Result<bool, StorageError> {
        let slot = self.locks.slot(session);
        let outcome = {
            let _guard = lock(&slot);
            (|| -> Result<bool, StorageError> {
                if self.current(session)?.is_none() {
                    return Ok(false);
                }
                self.writer.append(
                    session,
                    None,
                    SessionEvent::Custom {
                        kind: GOAL_UPDATED_KIND.into(),
                        payload: goal_cleared_payload(),
                        display: false,
                    },
                )?;
                lock(&self.pending).remove(&session);
                Ok(true)
            })()
        };
        drop(slot);
        self.locks.prune(session);
        outcome
    }

    /// Reserve the next round when admission allows it.
    ///
    /// `busy` reports an open Turn or pending approval, and `queued` reports
    /// user input waiting ahead of the round.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read or appended.
    pub fn reserve(
        &self,
        session: SessionId,
        busy: bool,
        queued: bool,
    ) -> Result<Option<GoalRoundTicket>, StorageError> {
        let config = self.goal_config();
        if !config.enabled {
            return Ok(None);
        }
        self.reserve_with_config(session, &config, busy, queued)
    }

    /// Reserve the next round under an explicit configuration.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read or appended.
    #[doc(hidden)]
    pub fn reserve_with_config(
        &self,
        session: SessionId,
        config: &GoalConfig,
        busy: bool,
        queued: bool,
    ) -> Result<Option<GoalRoundTicket>, StorageError> {
        let slot = self.locks.slot(session);
        let outcome = {
            let _guard = lock(&slot);
            (|| -> Result<Option<GoalRoundTicket>, StorageError> {
                if lock(&self.pending).contains_key(&session) {
                    return Ok(None);
                }
                let current = self.current(session)?;
                match decide_admission(current.as_ref(), config.enabled, busy, queued) {
                    Admission::Start { .. } => {
                        let goal = current.expect("admission without a goal is Skip(NoGoal)");
                        let ticket = next_round_ticket(&goal, TurnId::new());
                        let Some(committed) =
                            commit_round(&goal, &ticket, self.clock.now().as_millis())
                        else {
                            return Ok(None);
                        };
                        // The settled snapshot carries the post-commit revision,
                        // so `settle` can reject a ticket a later mutation
                        // overtook.
                        let mut ticket = ticket;
                        ticket.revision = committed.revision;
                        self.append(session, &committed)?;
                        lock(&self.pending).insert(session, ticket.clone());
                        Ok(Some(ticket))
                    }
                    Admission::Skip(_) => Ok(None),
                }
            })()
        };
        drop(slot);
        self.locks.prune(session);
        outcome
    }

    /// Re-reads the live goal and reports whether `ticket` still names it.
    ///
    /// The driver runs this immediately before starting the synthetic round. A
    /// ticket the log has overtaken (or that no longer names the pending turn)
    /// is forgotten, so no round starts against a stale reservation.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read.
    #[doc(hidden)]
    pub fn round_is_current(
        &self,
        session: SessionId,
        ticket: &GoalRoundTicket,
    ) -> Result<bool, StorageError> {
        let slot = self.locks.slot(session);
        let outcome = {
            let _guard = lock(&slot);
            (|| -> Result<bool, StorageError> {
                let pending = lock(&self.pending)
                    .get(&session)
                    .is_some_and(|pending| pending.turn_id == ticket.turn_id);
                let current = self.current(session)?;
                let matches = pending
                    && current.as_ref().is_some_and(|goal| {
                        goal.goal_id == ticket.goal_id && goal.revision == ticket.revision
                    });
                if !matches {
                    lock(&self.pending).remove(&session);
                }
                Ok(matches)
            })()
        };
        drop(slot);
        self.locks.prune(session);
        outcome
    }

    /// Closes a reservation the log overtook, so the round does not count.
    ///
    /// The reservation already appended `rounds_started + 1` with a fresh
    /// revision, so a rejected ticket must write one compensating snapshot that
    /// restores the previous count and bumps the revision again. A ticket whose
    /// goal is gone belongs to a replaced goal and changes nothing.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read or appended.
    #[doc(hidden)]
    pub fn close_reservation(
        &self,
        session: SessionId,
        ticket: &GoalRoundTicket,
    ) -> Result<Option<Goal>, StorageError> {
        let slot = self.locks.slot(session);
        let outcome = {
            let _guard = lock(&slot);
            (|| -> Result<Option<Goal>, StorageError> {
                lock(&self.pending).remove(&session);
                let Some(current) = self.current(session)? else {
                    return Ok(None);
                };
                if current.goal_id != ticket.goal_id {
                    return Ok(None);
                }
                let mut rolled_back = current.clone();
                rolled_back.rounds_started = ticket.round.saturating_sub(1);
                rolled_back.revision = current.revision.saturating_add(1);
                rolled_back.updated_at = self.clock.now().as_millis();
                self.append(session, &rolled_back)?;
                Ok(Some(rolled_back))
            })()
        };
        drop(slot);
        self.locks.prune(session);
        outcome
    }

    /// Settle the reserved round with the turn's outcome and usage.
    ///
    /// A ticket whose `turn_id`, `goal_id`, or `revision` no longer matches is
    /// stale: the round is ignored and the goal is not rewritten.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read or appended.
    pub fn settle(
        &self,
        session: SessionId,
        turn_id: TurnId,
        outcome: TurnEndReason,
        usage_tokens: u64,
    ) -> Result<Option<Goal>, StorageError> {
        let slot = self.locks.slot(session);
        let settled = {
            let _guard = lock(&slot);
            (|| -> Result<Option<Goal>, StorageError> {
                // An unrelated Turn must not discard a live round's ticket, so
                // the identity checks run before the removal.
                let Some(ticket) = lock(&self.pending).get(&session).cloned() else {
                    return Ok(None);
                };
                if ticket.turn_id != turn_id {
                    return Ok(None);
                }
                lock(&self.pending).remove(&session);
                let Some(goal) = self.current(session)? else {
                    return Ok(None);
                };
                if goal.goal_id != ticket.goal_id || goal.revision != ticket.revision {
                    self.warn(&format!(
                        "goal.round_stale session={session} goal={} revision={} ticket_revision={}",
                        goal.goal_id, goal.revision, ticket.revision
                    ));
                    return Ok(None);
                }
                let Some(settled) =
                    settle_round(&goal, outcome, usage_tokens, self.clock.now().as_millis())
                else {
                    return Ok(None);
                };
                self.append(session, &settled)?;
                Ok(Some(settled))
            })()
        };
        drop(slot);
        self.locks.prune(session);
        settled
    }

    /// Forget one session's pending ticket without touching the log.
    pub fn forget(&self, session: SessionId) {
        lock(&self.pending).remove(&session);
    }

    /// Append one goal snapshot as a `goal.updated` event.
    fn append(&self, session: SessionId, goal: &Goal) -> Result<(), StorageError> {
        self.writer.append(
            session,
            None,
            SessionEvent::Custom {
                kind: GOAL_UPDATED_KIND.into(),
                payload: goal_updated_payload(goal),
                display: false,
            },
        )?;
        Ok(())
    }

    /// Report a stale-ticket notice to the process log or tracing.
    fn warn(&self, message: &str) {
        match &self.log {
            Some(log) => log.warn(message),
            None => tracing::warn!("{message}"),
        }
    }

    /// Reads every goal mutation event of one session in log order.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read.
    fn read_session(&self, session: SessionId) -> Result<Vec<Event>, StorageError> {
        let mut events = Vec::new();
        crate::turn::read_pages(self.events.as_ref(), session, |page| {
            events.extend(
                page.iter()
                    .filter(|event| {
                        matches!(
                            &event.event,
                            SessionEvent::Custom { kind, .. } if kind == GOAL_UPDATED_KIND
                        )
                    })
                    .cloned(),
            );
        })?;
        Ok(events)
    }
}
