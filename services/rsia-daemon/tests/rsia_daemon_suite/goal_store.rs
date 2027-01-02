#![allow(dead_code, unused_imports)]
//! The daemon goal store's pure IO and boundaries (spec 144 §3.1-§3.4).
//!
//! The store is an append-only projection over `goal.updated` events, so these
//! tests drive it over an in-memory log and never build a full publication.

use std::sync::{Arc, Mutex};

use rsia_core::config::GoalConfig;
use rsia_core::goal::GOAL_ROUND_PRODUCER;
use rsia_core::tools::goal::{GoalCreateArgs, GoalCreateError, GoalToolFacts, GoalUpdateArgs};
use rsia_core::turn::SystemClock;
use rsia_core::{EventStore, StorageError};
use rsia_daemon::goal::{GoalStore, GoalTool};
use rsia_daemon::{DaemonLog, SessionEventWriter};
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolId};
use rsia_protocol::{
    AgentId, Event, SessionEvent, SessionId, ToolCallId, TurnContextId, TurnEndReason, TurnId,
};

/// The append-only log with contiguous-`seq` validation.
#[derive(Default)]
struct MemoryStore {
    events: Mutex<Vec<Event>>,
}

impl EventStore for MemoryStore {
    fn append(&self, event: Event) -> Result<u64, StorageError> {
        let mut events = self.events.lock().expect("memory store lock");
        let last = events
            .iter()
            .filter(|stored| stored.session_id == event.session_id)
            .map(|stored| stored.seq)
            .max()
            .unwrap_or(0);
        let next = last.saturating_add(1);
        if event.seq != next {
            return Err(StorageError::EventLogGap {
                last_seq: last,
                seq: event.seq,
            });
        }
        let seq = event.seq;
        events.push(event);
        Ok(seq)
    }

    fn read_from(
        &self,
        session: SessionId,
        seq: u64,
        limit: usize,
    ) -> Result<Vec<Event>, StorageError> {
        Ok(self
            .events
            .lock()
            .expect("memory store lock")
            .iter()
            .filter(|event| event.session_id == session && event.seq >= seq)
            .take(limit)
            .cloned()
            .collect())
    }
}

fn store() -> (Arc<GoalStore>, Arc<MemoryStore>, Arc<SessionEventWriter>) {
    let events = Arc::new(MemoryStore::default());
    let writer = Arc::new(SessionEventWriter::new(
        Arc::clone(&events) as Arc<dyn EventStore>,
        Arc::new(SystemClock),
    ));
    let goal = Arc::new(GoalStore::new(
        Arc::clone(&events) as Arc<dyn EventStore>,
        Arc::clone(&writer),
        Arc::new(SystemClock),
        None,
    ));
    (goal, events, writer)
}

fn read_call() -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new("goal.read").expect("a static tool id"),
        serde_json::json!({}),
    )
}

fn create_args(objective: &str) -> GoalCreateArgs {
    GoalCreateArgs {
        objective: objective.into(),
        max_rounds: None,
        token_budget: None,
    }
}

#[test]
fn create_then_conflict_then_replace_after_complete() {
    let (goal, _, _) = store();
    let session = SessionId::new();
    let config = GoalConfig::default();
    let created = goal
        .create_with_config(session, &create_args("ship"), &config)
        .unwrap()
        .unwrap();
    assert_eq!(created.revision, 1);
    assert_eq!(created.rounds_started, 0);
    assert!(matches!(
        goal.create_with_config(session, &create_args("again"), &config)
            .unwrap(),
        Err(GoalCreateError::Conflict(_))
    ));
    let update = GoalUpdateArgs {
        status: rsia_protocol::GoalStatus::Complete,
        evidence: Some("done".into()),
        blocked_reason: None,
    };
    goal.update_with_config(
        session,
        &update,
        GoalToolFacts {
            input_is_user: true,
            goal_round: false,
        },
        &config,
    )
    .unwrap()
    .unwrap();
    assert!(
        goal.create_with_config(session, &create_args("next"), &config)
            .unwrap()
            .is_ok()
    );
}

#[test]
fn clear_is_idempotent_and_writes_one_cleared_event() {
    let (goal, events, _) = store();
    let session = SessionId::new();
    assert!(!goal.clear(session).unwrap());
    let config = GoalConfig::default();
    goal.create_with_config(session, &create_args("ship"), &config)
        .unwrap()
        .unwrap();
    assert!(goal.clear(session).unwrap());
    assert_eq!(goal.current(session).unwrap(), None);
    let cleared = events
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| {
            matches!(
                &event.event,
                SessionEvent::Custom { kind, payload, .. }
                    if kind == "goal.updated" && payload == &serde_json::json!({"status":"cleared"})
            )
        })
        .count();
    assert_eq!(cleared, 1);
    assert!(!goal.clear(session).unwrap(), "a second clear is a no-op");
}

#[test]
fn reserve_counts_once_and_settle_cancelled_pauses() {
    let (goal, _, _) = store();
    let session = SessionId::new();
    let config = GoalConfig {
        enabled: true,
        ..GoalConfig::default()
    };
    goal.create_with_config(session, &create_args("ship"), &config)
        .unwrap()
        .unwrap();
    let ticket = goal
        .reserve_with_config(session, &config, false, false)
        .unwrap()
        .expect("admitted");
    assert_eq!(ticket.round, 1);
    let after = goal.current(session).unwrap().unwrap();
    assert_eq!(after.rounds_started, 1);
    assert_eq!(after.revision, 2);
    assert!(
        goal.reserve_with_config(session, &config, false, false)
            .unwrap()
            .is_none(),
        "one in-flight round"
    );
    let settled = goal
        .settle(session, ticket.turn_id, TurnEndReason::Cancelled, 0)
        .unwrap()
        .unwrap();
    assert_eq!(settled.status, rsia_protocol::GoalStatus::Paused);
}

#[test]
fn settle_ignores_a_round_an_update_overtook() {
    let (goal, _, _) = store();
    let session = SessionId::new();
    let config = GoalConfig {
        enabled: true,
        ..GoalConfig::default()
    };
    goal.create_with_config(session, &create_args("ship"), &config)
        .unwrap()
        .unwrap();
    let ticket = goal
        .reserve_with_config(session, &config, false, false)
        .unwrap()
        .expect("admitted");

    // The realistic mutation path: the model completes the goal inside the
    // round, bumping the revision past the reservation.
    let update = GoalUpdateArgs {
        status: rsia_protocol::GoalStatus::Complete,
        evidence: Some("done".into()),
        blocked_reason: None,
    };
    goal.update_with_config(
        session,
        &update,
        GoalToolFacts {
            input_is_user: true,
            goal_round: false,
        },
        &config,
    )
    .unwrap()
    .unwrap();

    assert!(
        goal.settle(session, ticket.turn_id, TurnEndReason::Completed, 0)
            .unwrap()
            .is_none(),
        "a ticket an update overtook settles nothing"
    );
    let after = goal.current(session).unwrap().unwrap();
    assert_eq!(after.status, rsia_protocol::GoalStatus::Complete);
    assert_eq!(after.rounds_started, 1, "the round still counts once");
}

#[test]
fn a_disabled_table_refuses_to_reserve() {
    let (goal, _, _) = store();
    let session = SessionId::new();
    let enabled = GoalConfig {
        enabled: true,
        ..GoalConfig::default()
    };
    goal.create_with_config(session, &create_args("ship"), &enabled)
        .unwrap()
        .unwrap();
    let disabled = GoalConfig {
        enabled: false,
        ..GoalConfig::default()
    };
    assert!(
        goal.reserve_with_config(session, &disabled, false, false)
            .unwrap()
            .is_none(),
        "a disabled table admits no round"
    );
    assert_eq!(
        goal.current(session).unwrap().unwrap().rounds_started,
        0,
        "no round was committed"
    );
}

#[test]
fn settle_keeps_the_ticket_for_an_unrelated_turn() {
    let (goal, _, _) = store();
    let session = SessionId::new();
    let config = GoalConfig {
        enabled: true,
        ..GoalConfig::default()
    };
    goal.create_with_config(session, &create_args("ship"), &config)
        .unwrap()
        .unwrap();
    let ticket = goal
        .reserve_with_config(session, &config, false, false)
        .unwrap()
        .expect("admitted");

    assert!(
        goal.settle(session, TurnId::new(), TurnEndReason::Cancelled, 0)
            .unwrap()
            .is_none(),
        "an unrelated Turn settles nothing"
    );
    let settled = goal
        .settle(session, ticket.turn_id, TurnEndReason::Cancelled, 0)
        .unwrap()
        .expect("the live ticket survived the unrelated settle");
    assert_eq!(settled.status, rsia_protocol::GoalStatus::Paused);
}

#[test]
fn goal_round_messages_use_the_kernel_producer() {
    assert_eq!(GOAL_ROUND_PRODUCER, "kernel:goal");
}

#[test]
fn update_without_a_goal_is_a_tool_level_rejection() {
    let (goal, _, _) = store();
    let session = SessionId::new();
    let config = GoalConfig::default();
    let update = GoalUpdateArgs {
        status: rsia_protocol::GoalStatus::Active,
        evidence: None,
        blocked_reason: None,
    };
    let rejected = goal
        .update_with_config(
            session,
            &update,
            GoalToolFacts {
                input_is_user: true,
                goal_round: false,
            },
            &config,
        )
        .expect("an empty log is not a storage error")
        .expect_err("there is no goal to update");
    assert_eq!(
        rejected.reason,
        rsia_core::tools::goal::GoalRejectedReason::NoGoal
    );
    assert_eq!(rejected.error, "goal_rejected");
}

#[test]
fn goal_read_is_null_then_the_full_goal_without_writing() {
    let (goal, events, _) = store();
    let session = SessionId::new();
    let config = GoalConfig::default();
    let log_dir = tempfile::tempdir().expect("a temporary log directory");
    let log = Arc::new(DaemonLog::open(log_dir.path()).expect("daemon log"));
    let tool = GoalTool::new(
        Arc::clone(&goal),
        session,
        AgentId::parse("agent-a").expect("a valid agent id"),
        TurnContextId::new(),
        GoalToolFacts::default(),
        log,
    );
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);

    let empty = tool
        .execute(read_call(), &ctx)
        .expect("a read cannot fail on an empty log");
    assert_eq!(empty.output, "null", "no goal reads as JSON null");
    assert!(!empty.is_error);

    let created = goal
        .create_with_config(session, &create_args("ship"), &config)
        .unwrap()
        .unwrap();
    let before = events.events.lock().expect("memory store lock").len();

    let read = tool
        .execute(read_call(), &ctx)
        .expect("a read cannot fail on a created goal");
    let projected: rsia_protocol::Goal =
        serde_json::from_str(&read.output).expect("the read returns the full goal");
    assert_eq!(projected, created);
    assert!(!read.is_error);

    let after = events.events.lock().expect("memory store lock").len();
    assert_eq!(before, after, "goal_read writes no event");
    assert_eq!(
        goal.current(session)
            .unwrap()
            .expect("the goal still projects"),
        created,
        "goal_read leaves the revision untouched"
    );
}
