//! The post-turn goal round driver (spec 144 §3.4).
//!
//! A turn that closes leaves one decision to make: settle the round it was
//! reserved for, then either start the next synthetic round or fall through to
//! the todo follow-up. Every mutation goes through [`GoalStore`], so the event
//! log stays the only source of truth.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use rsia_core::config::GoalConfig;
use rsia_core::goal::{GOAL_ROUND_MESSAGE, GOAL_ROUND_PRODUCER, GoalRoundTicket, decide_admission};
use rsia_core::turn::TurnOutcome;
use rsia_protocol::{
    ContentBlock, GoalStatus, MessageRole, MessageSource, SessionId, SessionMessage, TurnId,
};

use crate::turn::{TurnRuntime, TurnStartHandler};

/// Whether user input is waiting ahead of a goal-driven round.
///
/// p145 owns the real queue; until then the only implementation is
/// [`NoQueuedInput`], so a round never yields to input that cannot exist yet.
pub trait QueuedInput: Send + Sync {
    /// Whether `session` has queued user input.
    fn has_queued(&self, session: SessionId) -> bool;
}

/// The p144 implementation: no queue exists, so nothing is ever queued.
pub struct NoQueuedInput;

impl QueuedInput for NoQueuedInput {
    fn has_queued(&self, _session: SessionId) -> bool {
        false
    }
}

/// The p145 probe: the real session input queue answers the admission check.
#[derive(Debug)]
pub struct QueueProbe(pub Arc<crate::turn::SessionInputQueue>);

impl QueuedInput for QueueProbe {
    fn has_queued(&self, session: SessionId) -> bool {
        !self.0.is_empty(session)
    }
}

/// Reserves the next round and re-validates it before injection.
///
/// A reservation the log overtook is closed, so the round does not count, and
/// the caller starts no Turn.
pub(crate) fn reserve_and_recheck(
    runtime: &Arc<TurnRuntime>,
    session: SessionId,
    busy: bool,
    queued: bool,
) -> Option<GoalRoundTicket> {
    let ticket = match runtime.goal.reserve(session, busy, queued) {
        Ok(Some(ticket)) => ticket,
        Ok(None) => return None,
        Err(error) => {
            runtime.log.warn(&format!(
                "goal.reserve_failed session={session} error={error}"
            ));
            return None;
        }
    };
    recheck_reserved(runtime, session, ticket)
}

/// The pre-injection re-validation the driver runs after a reservation.
///
/// Public for the driver test: deleting the `round_is_current` call makes the
/// stale-reservation test fail.
#[doc(hidden)]
pub fn recheck_reserved(
    runtime: &Arc<TurnRuntime>,
    session: SessionId,
    ticket: GoalRoundTicket,
) -> Option<GoalRoundTicket> {
    match runtime.goal.round_is_current(session, &ticket) {
        Ok(true) => Some(ticket),
        Ok(false) => {
            // The count was already committed by `reserve`; close it so a
            // rejected reservation never counts toward `rounds_started`.
            if let Err(error) = runtime.goal.close_reservation(session, &ticket) {
                runtime.log.warn(&format!(
                    "goal.close_reservation_failed session={session} error={error}"
                ));
            }
            runtime
                .log
                .warn(&format!("goal.round_stale_before_start session={session}"));
            None
        }
        Err(error) => {
            runtime.goal.forget(session);
            runtime.log.warn(&format!(
                "goal.round_recheck_failed session={session} error={error}"
            ));
            None
        }
    }
}

/// Settle the closed turn's round, then start the next round or fall through
/// to the todo follow-up.
///
/// The future is type-erased because starting the round re-enters this helper
/// through the spawned turn task, the same reason the todo follow-up erases
/// its type.
pub(crate) fn maybe_drive<'a>(
    runtime: &'a Arc<TurnRuntime>,
    session: SessionId,
    turn_id: TurnId,
    outcome: &'a TurnOutcome,
    input_is_user: bool,
) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        let (snapshot, _) = runtime.config.snapshot();
        let config = snapshot.deployment.goal_config();
        drive_turn(runtime, session, turn_id, outcome, input_is_user, config).await;
    })
}

/// The driver body over an explicit `[goal]` table.
///
/// Public for the driver test: it drives one turn end with a table the live
/// publication no longer carries, which is how the test reaches the
/// settle-before-the-gate ordering without a mid-process republish.
#[doc(hidden)]
pub fn drive_turn<'a>(
    runtime: &'a Arc<TurnRuntime>,
    session: SessionId,
    turn_id: TurnId,
    outcome: &'a TurnOutcome,
    input_is_user: bool,
    config: GoalConfig,
) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        let usage = outcome
            .usage
            .budget
            .tokens_in
            .saturating_add(outcome.usage.budget.tokens_out);
        // Settlement runs even when the driver was disabled mid-round, so a
        // reservation made before that disable never stays open forever.
        let settled = match runtime.goal.settle(session, turn_id, outcome.reason, usage) {
            Ok(settled) => settled,
            Err(error) => {
                runtime.log.warn(&format!(
                    "goal.settle_failed session={session} turn={turn_id} error={error}"
                ));
                None
            }
        };
        if config.enabled {
            // Settlement already re-read the log and returned the snapshot it
            // wrote, so only an unsettled turn pays for another projection.
            let current = match settled {
                Some(goal) => Some(goal),
                None => match runtime.goal.current(session) {
                    Ok(current) => current,
                    Err(error) => {
                        runtime.log.warn(&format!(
                            "goal.current_failed session={session} error={error}"
                        ));
                        return;
                    }
                },
            };
            // An open turn or an in-flight goal round must not be joined by a
            // second round; `reserve` also refuses a session with a ticket.
            let busy = runtime.active.active(session).is_some();
            let queued = runtime
                .queued_input
                .get()
                .is_some_and(|probe| probe.has_queued(session));
            match decide_admission(current.as_ref(), config.enabled, busy, queued) {
                rsia_core::goal::Admission::Start { .. } => {
                    let Some(ticket) = reserve_and_recheck(runtime, session, busy, queued) else {
                        return;
                    };
                    let message = match SessionMessage::new(
                        runtime.ids.message_id(),
                        MessageRole::User,
                        vec![ContentBlock::Text {
                            text: GOAL_ROUND_MESSAGE.into(),
                        }],
                        MessageSource {
                            producer: GOAL_ROUND_PRODUCER.into(),
                            form: None,
                        },
                        None,
                        false,
                        runtime.clock.now(),
                    ) {
                        Ok(message) => message,
                        Err(error) => {
                            runtime.goal.forget(session);
                            runtime.log.warn(&format!(
                                "goal.round_message_invalid session={session} error={error}"
                            ));
                            return;
                        }
                    };
                    let handler = TurnStartHandler::new(Arc::clone(runtime));
                    if let Err(error) = handler
                        .start_goal_turn(session, ticket.turn_id, message)
                        .await
                    {
                        runtime.goal.forget(session);
                        runtime.log.warn(&format!(
                            "goal.round_start_failed session={session} error={error}"
                        ));
                    }
                    return;
                }
                // An active goal takes priority over todo continuation; a goal
                // that is paused, blocked, or complete does not suppress it.
                rsia_core::goal::Admission::Skip(_)
                    if current
                        .as_ref()
                        .is_some_and(|goal| goal.status == GoalStatus::Active) =>
                {
                    return;
                }
                rsia_core::goal::Admission::Skip(_) => {}
            }
        }
        crate::todo::maybe_follow_up(runtime, session, outcome.reason, input_is_user).await;
    })
}
