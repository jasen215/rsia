//! The goal projection, round admission, reservation ticket, and settlement
//! table (spec 144 §3.1-§3.4).
//!
//! A goal is session-scoped state, mutated only by `goal.updated` events, so
//! the projection is recomputed from the event log just like the todo
//! projection. The four pieces here are pure: [`project_goal`] reads the log,
//! [`decide_admission`] decides whether a synthetic round may start,
//! [`next_round_ticket`] and [`commit_round`] carry the optimistic reservation,
//! and [`settle_round`] maps one Turn outcome to the next goal state.

use rsia_protocol::{Event, Goal, GoalStatus, SessionEvent, TurnEndReason, TurnId};

pub use rsia_protocol::GOAL_UPDATED_KIND;

/// The producer of the synthetic round-continuation message.
pub const GOAL_ROUND_PRODUCER: &str = "kernel:goal";

/// The fixed body of the synthetic round-continuation message. The
/// authoritative continuation is the `GoalRound` context segment (spec 144
/// §3.5); this message only triggers the round.
pub const GOAL_ROUND_MESSAGE: &str = "[auto] Continue the active goal.";

/// What one `goal.updated` payload means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoalUpdate {
    /// A complete goal snapshot replaces the previous one.
    Snapshot(Goal),
    /// The goal is cleared; the projection becomes absent.
    Cleared,
}

/// Decodes one `goal.updated` payload.
///
/// A `{"status":"cleared"}` payload is recognized before `Goal` decoding, so a
/// clear can never be mistaken for an undecodable snapshot. Any other payload
/// must deserialize as a complete [`Goal`].
#[must_use]
pub fn decode_goal_update(payload: &serde_json::Value) -> Option<GoalUpdate> {
    if payload.get("status").and_then(serde_json::Value::as_str) == Some("cleared") {
        return Some(GoalUpdate::Cleared);
    }
    serde_json::from_value(payload.clone())
        .ok()
        .map(GoalUpdate::Snapshot)
}

/// Projects the goal from the event log.
///
/// The input must come from one session. Unlike [`project_todos`], which keeps
/// the earliest session and skips foreign events, a mixed stream here is
/// rejected with a warning and yields `None`: a goal is session state, not
/// branch content, so adopting any one side would be a guess (spec 144 §3.1).
///
/// Updates apply in `seq` order, the last snapshot wins, and a clear yields
/// `None`. An undecodable payload leaves the previous goal in place.
///
/// A `Rewind` does not participate: a goal lives for the whole session, it is
/// not branch content.
///
/// [`project_todos`]: crate::todo::project_todos
#[must_use]
pub fn project_goal(events: &[Event]) -> Option<Goal> {
    let mut session = None;
    let mut mixed = false;
    for event in events {
        match session {
            None => session = Some(event.session_id),
            Some(known) if known != event.session_id => mixed = true,
            Some(_) => {}
        }
    }
    if mixed {
        tracing::warn!("ignoring goal events from a mixed-session stream");
        return None;
    }
    let session = session?;
    let mut ordered: Vec<&Event> = events
        .iter()
        .filter(|event| event.session_id == session)
        .collect();
    ordered.sort_by_key(|event| event.seq);

    let mut projected = None;
    for event in ordered {
        let SessionEvent::Custom { kind, payload, .. } = &event.event else {
            continue;
        };
        if kind != GOAL_UPDATED_KIND {
            continue;
        }
        match decode_goal_update(payload) {
            Some(GoalUpdate::Snapshot(goal)) => projected = Some(goal),
            Some(GoalUpdate::Cleared) => projected = None,
            None => {
                tracing::warn!(seq = event.seq, "skipping undecodable goal.updated event");
            }
        }
    }
    projected
}

/// Encodes one goal snapshot as a `goal.updated` payload.
///
/// [`Goal`] is a plain struct of scalars and strings, so serialization is
/// infallible; the fallback exists only to keep this function panic-free.
#[must_use]
pub fn goal_updated_payload(goal: &Goal) -> serde_json::Value {
    serde_json::to_value(goal).unwrap_or(serde_json::Value::Null)
}

/// Encodes the `goal.updated` payload that clears the goal.
#[must_use]
pub fn goal_cleared_payload() -> serde_json::Value {
    serde_json::json!({"status": "cleared"})
}

/// The identity a round reserves before it starts (spec 144 §3.4).
///
/// A ticket is stale when the goal's `goal_id` or `revision` no longer match,
/// and then the round never counts toward `rounds_started`. `turn_id` is
/// carried for correlation only: [`commit_round`] does not validate it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalRoundTicket {
    pub goal_id: rsia_protocol::GoalId,
    pub revision: u64,
    pub round: u32,
    pub turn_id: TurnId,
}

/// Reserves the next round's identity against the current goal snapshot.
#[must_use]
pub fn next_round_ticket(goal: &Goal, turn_id: TurnId) -> GoalRoundTicket {
    GoalRoundTicket {
        goal_id: goal.goal_id,
        revision: goal.revision,
        round: goal.rounds_started.saturating_add(1),
        turn_id,
    }
}

/// Commits a reserved round, or returns `None` when the ticket is stale.
///
/// The ticket must name the same goal and revision, the goal must still be
/// `Active`, and the reserved round must be exactly `rounds_started + 1` and
/// no greater than `max_rounds`. A commit increments `rounds_started`, bumps
/// `revision`, and records `now`.
#[must_use]
pub fn commit_round(goal: &Goal, ticket: &GoalRoundTicket, now: i64) -> Option<Goal> {
    if goal.goal_id != ticket.goal_id
        || goal.revision != ticket.revision
        || goal.status != GoalStatus::Active
        || goal.rounds_started.checked_add(1) != Some(ticket.round)
        || ticket.round > goal.max_rounds
    {
        return None;
    }
    let mut committed = goal.clone();
    committed.rounds_started = ticket.round;
    committed.revision = goal.revision.saturating_add(1);
    committed.updated_at = now;
    Some(committed)
}

/// Settles one finished round (spec 144 §3.4, first match).
///
/// Only an `Active` goal settles; any other input returns `None` so a stale or
/// already-settled goal is never rewritten, and a goal that became terminal
/// mid-round records no `tokens_used` because the terminal snapshot wins.
/// `usage_tokens` is added first, then the table applies: `Completed`
/// continues while rounds and tokens remain and blocks with `round_limit` or
/// `budget` otherwise; `Cancelled` pauses; `BudgetExceeded`, `Failed`, and
/// `Forked` block with their reason. No abnormal outcome retries.
#[must_use]
pub fn settle_round(
    goal: &Goal,
    outcome: TurnEndReason,
    usage_tokens: u64,
    now: i64,
) -> Option<Goal> {
    if goal.status != GoalStatus::Active {
        return None;
    }
    let mut settled = goal.clone();
    settled.tokens_used = settled.tokens_used.saturating_add(usage_tokens);
    let budget_exhausted = settled
        .token_budget
        .is_some_and(|budget| settled.tokens_used >= budget);

    match outcome {
        TurnEndReason::Completed => {
            if budget_exhausted {
                block(&mut settled, "budget");
            } else if settled.rounds_started >= settled.max_rounds {
                block(&mut settled, "round_limit");
            } else {
                clear_block_details(&mut settled);
            }
        }
        TurnEndReason::Cancelled => {
            settled.status = GoalStatus::Paused;
            clear_block_details(&mut settled);
        }
        TurnEndReason::BudgetExceeded => block(&mut settled, "budget"),
        TurnEndReason::Failed => block(&mut settled, "failed"),
        TurnEndReason::Forked => block(&mut settled, "forked"),
    }

    settled.revision = goal.revision.saturating_add(1);
    settled.updated_at = now;
    Some(settled)
}

/// Marks the goal blocked with a fixed reason.
fn block(goal: &mut Goal, reason: &str) {
    goal.status = GoalStatus::Blocked;
    goal.blocked_reason = Some(reason.to_owned());
    goal.completion_evidence = None;
}

/// Clears the audit fields that only a `Blocked` or `Complete` goal carries.
fn clear_block_details(goal: &mut Goal) {
    goal.blocked_reason = None;
    goal.completion_evidence = None;
}

/// Why a goal round may not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionSkip {
    /// The round driver is disabled.
    Disabled,
    /// The session has no goal.
    NoGoal,
    /// The goal is not `Active`.
    NotActive,
    /// A Turn is already open or an approval is pending.
    Busy,
    /// Queued user input takes priority over goal-driven continuation.
    QueuedInput,
    /// `rounds_started` reached `max_rounds`.
    RoundsExhausted,
    /// `tokens_used` reached `token_budget`.
    TokenBudgetExhausted,
}

/// The admission decision for one goal round (spec 144 §3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Reserve and start this round.
    Start { round: u32 },
    /// Do not start; the caller records why.
    Skip(AdmissionSkip),
}

/// Decides whether a goal round may start.
///
/// Checks run in a fixed order: enabled, goal present, `Active`, not busy, no
/// queued input, rounds remaining, token budget remaining.
#[must_use]
pub fn decide_admission(goal: Option<&Goal>, enabled: bool, busy: bool, queued: bool) -> Admission {
    if !enabled {
        return Admission::Skip(AdmissionSkip::Disabled);
    }
    let Some(goal) = goal else {
        return Admission::Skip(AdmissionSkip::NoGoal);
    };
    if goal.status != GoalStatus::Active {
        return Admission::Skip(AdmissionSkip::NotActive);
    }
    if busy {
        return Admission::Skip(AdmissionSkip::Busy);
    }
    if queued {
        return Admission::Skip(AdmissionSkip::QueuedInput);
    }
    if goal.rounds_started >= goal.max_rounds {
        return Admission::Skip(AdmissionSkip::RoundsExhausted);
    }
    if goal
        .token_budget
        .is_some_and(|budget| goal.tokens_used >= budget)
    {
        return Admission::Skip(AdmissionSkip::TokenBudgetExhausted);
    }
    Admission::Start {
        round: goal.rounds_started.saturating_add(1),
    }
}
