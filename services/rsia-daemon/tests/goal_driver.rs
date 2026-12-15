#![allow(dead_code, unused_imports)]
//! The goal round driver end to end (spec 144 §3.4).
//!
//! These tests drive the real method layer, the real turn loop, and the real
//! goal store: a completed Turn settles its reserved round, and the driver
//! either starts the next synthetic round or falls through to the todo poke.

#![cfg(unix)]

pub mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rsia_core::goal::{GOAL_ROUND_PRODUCER, goal_updated_payload};
use rsia_extension::{ProviderError, ToolCall, ToolId, Usage};
use rsia_protocol::{
    Budget, GoalStatus, SessionEvent, ToolCallId, TurnEndReason, TurnId, TurnUsage,
};
use rsia_testkit::ScriptedTurn;
use serde_json::json;
use support::method_fixture::Fixture;
use tokio::time::{Instant, timeout};

use rsia_daemon::{Handler, QueuedInput, RequestMeta};
use rsia_protocol::SessionId;

/// A probe whose queued-input answer a test can flip.
#[derive(Default)]
struct Probe {
    queued: AtomicBool,
}

impl Probe {
    fn set(&self, value: bool) {
        self.queued.store(value, Ordering::SeqCst);
    }
}

impl QueuedInput for Probe {
    fn has_queued(&self, _session: SessionId) -> bool {
        self.queued.load(Ordering::SeqCst)
    }
}

/// The arguments of one `goal_create` call.
fn create_args(
    objective: &str,
    max_rounds: Option<u32>,
    token_budget: Option<u64>,
) -> serde_json::Value {
    let mut args = json!({ "objective": objective });
    if let Some(max_rounds) = max_rounds {
        args["max_rounds"] = json!(max_rounds);
    }
    if let Some(token_budget) = token_budget {
        args["token_budget"] = json!(token_budget);
    }
    args
}

fn tool_call(name: &str, args: serde_json::Value) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new(name).expect("a non-empty tool name"),
        args,
    )
}

fn create_turn(
    objective: &str,
    max_rounds: Option<u32>,
    token_budget: Option<u64>,
) -> ScriptedTurn {
    ScriptedTurn::ToolCalls(vec![tool_call(
        "goal_create",
        create_args(objective, max_rounds, token_budget),
    )])
}

fn text(chunk: &str) -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec![chunk.into()],
        delay: None,
    }
}

/// A user message shaped by the cron producer.
fn cron_message(text: &str) -> rsia_protocol::SessionMessage {
    rsia_protocol::SessionMessage::new(
        rsia_protocol::MessageId::new(),
        rsia_protocol::MessageRole::User,
        vec![rsia_protocol::ContentBlock::Text {
            text: text.to_string(),
        }],
        rsia_protocol::MessageSource {
            producer: "cron".to_string(),
            form: None,
        },
        None,
        false,
        rsia_protocol::Timestamp::from_millis(1_793_232_000_000),
    )
    .expect("a cron user message is valid")
}

/// A provider usage with the given token counts.
fn usage(input_tokens: u64, output_tokens: u64) -> Usage {
    let mut usage = Usage::default();
    usage.input_tokens = input_tokens;
    usage.output_tokens = output_tokens;
    usage
}

/// Wait for the next synthetic round to start and finish, returning its id.
async fn await_round(fixture: &mut Fixture) -> TurnId {
    let start = fixture.notification("turn.started").await;
    let turn_id = serde_json::from_value(start.params["payload"]["turn_id"].clone())
        .expect("the turn.started payload names the turn");
    fixture.notification("turn.finished").await;
    turn_id
}

/// The goal-round messages in log order.
fn goal_messages(fixture: &Fixture) -> Vec<rsia_protocol::SessionMessage> {
    fixture
        .turn_events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message) if message.source.producer == GOAL_ROUND_PRODUCER => {
                Some(message)
            }
            _ => None,
        })
        .collect()
}

/// The kernel todo messages in log order.
fn todo_messages(fixture: &Fixture) -> usize {
    fixture
        .turn_events()
        .into_iter()
        .filter(|event| {
            matches!(
                &event.event,
                SessionEvent::Message(message)
                    if message.source.producer == rsia_core::todo::TODO_FOLLOW_UP_PRODUCER
            )
        })
        .count()
}

fn current(fixture: &Fixture) -> Option<rsia_protocol::Goal> {
    fixture
        .runtime
        .goal
        .current(fixture.session)
        .expect("the goal projection reads")
}

/// Assert that no further Turn starts within a short grace window.
async fn assert_no_further_turn(fixture: &mut Fixture) {
    let deadline = Instant::now() + Duration::from_millis(400);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        match timeout(remaining, fixture.inbound.recv()).await {
            Ok(Some(notice)) => assert_ne!(notice.method, "turn.started", "no further Turn starts"),
            _ => return,
        }
    }
}

#[tokio::test]
async fn a_created_goal_drives_one_round_and_completes_on_the_next() {
    let mut fixture = Fixture::new_with_goal(vec![
        create_turn("ship the release", None, None),
        text("working"),
        ScriptedTurn::ToolCalls(vec![tool_call(
            "goal_update",
            json!({"status":"complete","evidence":"all checks passed"}),
        )]),
        text("complete"),
        text("unrelated"),
    ]);
    fixture.run_turn("ship it").await;
    assert!(
        current(&fixture).is_some(),
        "the create tool attached a goal"
    );
    await_round(&mut fixture).await;
    assert_eq!(goal_messages(&fixture).len(), 1, "one kernel:goal message");
    let goal = current(&fixture).expect("a goal exists");
    assert_eq!(goal.status, GoalStatus::Complete);
    assert_eq!(goal.rounds_started, 1);

    // A later user Turn on a complete goal starts no new round.
    fixture.run_turn("anything else").await;
    let after = current(&fixture).expect("the goal remains");
    assert_eq!(after.rounds_started, 1, "a user Turn adds no round");
    assert_eq!(fixture.turn_starts(), 3);
}

#[tokio::test]
async fn a_round_limit_blocks_the_goal_without_another_turn() {
    let mut fixture = Fixture::new_with_goal(vec![
        create_turn("ship the release", Some(1), None),
        text("working"),
        text("round one done"),
    ]);
    fixture.run_turn("ship it").await;
    await_round(&mut fixture).await;

    let goal = current(&fixture).expect("a goal exists");
    assert_eq!(goal.status, GoalStatus::Blocked);
    assert_eq!(goal.blocked_reason.as_deref(), Some("round_limit"));
    assert_eq!(fixture.turn_starts(), 2, "the limit starts no third Turn");
    assert_no_further_turn(&mut fixture).await;
}

#[tokio::test]
async fn an_exhausted_token_budget_blocks_the_goal() {
    let mut fixture = Fixture::new_with_goal(vec![
        create_turn("ship the release", None, Some(1)),
        text("working"),
        ScriptedTurn::TextWithUsage {
            chunks: vec!["round one done".into()],
            usage: usage(1, 1),
        },
    ]);
    fixture.run_turn("ship it").await;
    await_round(&mut fixture).await;

    let goal = current(&fixture).expect("a goal exists");
    assert_eq!(goal.status, GoalStatus::Blocked);
    assert_eq!(goal.blocked_reason.as_deref(), Some("budget"));
    assert!(goal.tokens_used >= 2, "the round usage was accounted");
    assert_eq!(fixture.turn_starts(), 2);
}

/// A goal round keeps the cron origin its session froze.
///
/// The round is kernel-authored, so before the fix it fabricated
/// `local_operator = true` and entered the workspace write gate even though the
/// session is not a local-operator session.
#[tokio::test]
async fn a_cron_origin_goal_round_keeps_the_non_local_origin() {
    let mut fixture = Fixture::new_with_goal(vec![
        create_turn("ship the release", Some(1), None),
        text("working"),
        text("round one done"),
    ]);
    // A subscribed connection receives the kernel round's notices; it does not
    // start the turn.
    let _conn = fixture.conn();
    fixture
        .handler()
        .start_cron_turn(
            fixture.session,
            TurnId::new(),
            cron_message("cron trigger"),
            &[],
            &[],
        )
        .await
        .expect("the cron turn starts");
    fixture.notification("turn.finished").await;
    await_round(&mut fixture).await;

    assert_eq!(fixture.turn_starts(), 2, "the cron trigger plus one round");
    assert_eq!(current(&fixture).expect("a goal exists").rounds_started, 1);
    assert!(
        !fixture.latest_turn_context().local_operator(),
        "a cron session's autonomous round must not become a local-operator turn"
    );
}

/// A goal round started from a local-operator turn stays local.
#[tokio::test]
async fn a_local_origin_goal_round_keeps_the_local_origin() {
    let mut fixture = Fixture::new_with_goal(vec![
        create_turn("ship the release", Some(1), None),
        text("working"),
        text("round one done"),
    ]);
    let handler = fixture.handler();
    let (params, _) = support::method_fixture::user_message("ship it");
    let meta = RequestMeta {
        local_operator: true,
        ..RequestMeta::default()
    };
    handler
        .handle(params, &meta, &fixture.conn())
        .await
        .expect("turn.start is served");
    fixture.notification("turn.finished").await;
    await_round(&mut fixture).await;

    assert_eq!(fixture.turn_starts(), 2, "the local turn plus one round");
    assert!(
        fixture.latest_turn_context().local_operator(),
        "a local session's autonomous round keeps the local-operator fact"
    );
}

#[tokio::test]
async fn a_failed_round_blocks_and_a_cancelled_round_pauses() {
    let mut fixture = Fixture::new_with_goal(vec![
        create_turn("ship the release", None, None),
        text("working"),
        ScriptedTurn::Error(ProviderError::ProviderUnavailable),
    ]);
    fixture.run_turn("ship it").await;
    await_round(&mut fixture).await;

    let goal = current(&fixture).expect("a goal exists");
    assert_eq!(goal.status, GoalStatus::Blocked);
    assert_eq!(goal.blocked_reason.as_deref(), Some("failed"));
    assert_eq!(fixture.turn_starts(), 2);

    let mut cancelled = Fixture::new_with_goal(vec![
        create_turn("ship the release", None, None),
        text("working"),
        ScriptedTurn::Hang,
    ]);
    cancelled.run_turn("ship it").await;
    let start = cancelled.notification("turn.started").await;
    let turn_id: TurnId = serde_json::from_value(start.params["payload"]["turn_id"].clone())
        .expect("the round turn id");
    assert!(cancelled.runtime.active.cancel_turn(turn_id));
    cancelled.notification("turn.finished").await;

    let goal = current(&cancelled).expect("a goal exists");
    assert_eq!(goal.status, GoalStatus::Paused);
    assert_eq!(cancelled.turn_starts(), 2);
}

#[tokio::test]
async fn a_stale_ticket_is_ignored() {
    let fixture = Fixture::new_with_goal(Vec::new());
    let config = rsia_core::config::GoalConfig {
        enabled: true,
        max_rounds: 4,
        blocked_after_rounds: 2,
        token_budget: None,
    };
    let goal = fixture
        .runtime
        .goal
        .create_with_config(
            fixture.session,
            &rsia_core::tools::goal::GoalCreateArgs {
                objective: "ship".into(),
                max_rounds: None,
                token_budget: None,
            },
            &config,
        )
        .expect("the create reads and appends")
        .expect("the create is accepted");
    let ticket = fixture
        .runtime
        .goal
        .reserve(fixture.session, false, false)
        .expect("the reserve reads and appends")
        .expect("the round is admitted");
    assert_eq!(ticket.revision, goal.revision + 1);

    // A concurrent mutation bumps the revision past the ticket.
    let mut moved = current(&fixture).expect("the committed round is projected");
    moved.revision += 1;
    moved.status = GoalStatus::Active;
    fixture
        .writer
        .append(
            fixture.session,
            None,
            SessionEvent::Custom {
                kind: "goal.updated".into(),
                payload: goal_updated_payload(&moved),
                display: false,
            },
        )
        .expect("the manual revision bump is appended");

    let settled = fixture
        .runtime
        .goal
        .settle(fixture.session, ticket.turn_id, TurnEndReason::Completed, 0)
        .expect("the settle reads the log");
    assert!(settled.is_none(), "a stale ticket settles nothing");
    let after = current(&fixture).expect("the goal remains");
    assert_eq!(after.rounds_started, 1, "the round still counts once");
    assert_eq!(after.status, GoalStatus::Active);
}

#[tokio::test]
async fn a_round_overtaken_before_injection_is_not_started() {
    let fixture = Fixture::new_with_goal(Vec::new());
    let config = rsia_core::config::GoalConfig {
        enabled: true,
        max_rounds: 4,
        blocked_after_rounds: 2,
        token_budget: None,
    };
    fixture
        .runtime
        .goal
        .create_with_config(
            fixture.session,
            &rsia_core::tools::goal::GoalCreateArgs {
                objective: "ship".into(),
                max_rounds: None,
                token_budget: None,
            },
            &config,
        )
        .expect("the create reads and appends")
        .expect("the create is accepted");
    let ticket = fixture
        .runtime
        .goal
        .reserve(fixture.session, false, false)
        .expect("the reserve reads and appends")
        .expect("the round is admitted");

    // A `goal.updated` lands between the reservation and the injection.
    let mut moved = current(&fixture).expect("the committed round is projected");
    moved.revision += 1;
    fixture
        .writer
        .append(
            fixture.session,
            None,
            SessionEvent::Custom {
                kind: "goal.updated".into(),
                payload: goal_updated_payload(&moved),
                display: false,
            },
        )
        .expect("the concurrent update is appended");

    // The pre-injection step in isolation: reject the ticket and close the
    // reservation, so the abandoned round does not count. The wiring that calls
    // this from the driver is exercised by the round tests above.
    assert!(
        rsia_daemon::goal::recheck_reserved(&fixture.runtime, fixture.session, ticket).is_none(),
        "the pre-injection check rejects the overtaken ticket"
    );
    let after = current(&fixture).expect("the goal remains");
    assert_eq!(
        after.rounds_started, 0,
        "a closed reservation does not count a round"
    );
    assert_eq!(fixture.turn_starts(), 0, "no synthetic Turn starts");
}

#[tokio::test]
async fn settlement_runs_when_the_driver_is_disabled_mid_round() {
    let mut fixture = Fixture::new_with_goal(vec![
        create_turn("ship the release", Some(2), None),
        text("working"),
        ScriptedTurn::Hang,
    ]);
    fixture.run_turn("ship it").await;

    // The goal round is in flight with a live reservation.
    let start = fixture.notification("turn.started").await;
    let round_turn_id: TurnId = serde_json::from_value(start.params["payload"]["turn_id"].clone())
        .expect("the round turn id");

    let outcome = rsia_core::turn::TurnOutcome {
        turn_id: round_turn_id,
        reason: TurnEndReason::Completed,
        output_message_id: None,
        finish_reason: None,
        usage: TurnUsage {
            budget: Budget {
                tokens_in: 3,
                tokens_out: 2,
                ..Budget::default()
            },
            ..TurnUsage::default()
        },
        error_code: None,
    };
    let disabled = rsia_core::config::GoalConfig {
        enabled: false,
        ..rsia_core::config::GoalConfig::default()
    };

    // The live publication still says enabled; drive the turn end with the
    // disabled table a mid-run republish would expose.
    rsia_daemon::goal::drive_turn(
        &fixture.runtime,
        fixture.session,
        round_turn_id,
        &outcome,
        false,
        disabled.clone(),
    )
    .await;

    let goal = current(&fixture).expect("the goal exists");
    assert_eq!(goal.status, GoalStatus::Active);
    assert_eq!(goal.tokens_used, 5, "settlement recorded the round usage");
    assert_eq!(goal.rounds_started, 1);
    assert_eq!(
        fixture.turn_starts(),
        2,
        "a disabled driver starts no further round"
    );

    // The ticket is consumed, so a second drive with the same turn settles
    // nothing and adds no usage.
    rsia_daemon::goal::drive_turn(
        &fixture.runtime,
        fixture.session,
        round_turn_id,
        &outcome,
        false,
        disabled.clone(),
    )
    .await;
    let after = current(&fixture).expect("the goal remains");
    assert_eq!(after.tokens_used, 5, "the pending ticket was consumed");

    // The round stays parked in the scripted provider; the test runtime aborts
    // it at teardown, and every assertion above already ran.
}

#[tokio::test]
async fn a_blocked_goal_returns_to_the_todo_follow_up() {
    let mut fixture = Fixture::new_with_goal(vec![
        create_turn("ship the release", Some(1), None),
        text("working"),
        text("round one done"),
        text("poke"),
    ]);
    fixture
        .writer
        .append(
            fixture.session,
            None,
            SessionEvent::Custom {
                kind: "todo.updated".into(),
                payload: json!({"version":1,"todos":[{"content":"one","status":"pending"}]}),
                display: false,
            },
        )
        .expect("the todo event is appended");

    fixture.run_turn("ship it").await;
    await_round(&mut fixture).await;
    let goal = current(&fixture).expect("a goal exists");
    assert_eq!(goal.status, GoalStatus::Blocked);
    assert_eq!(goal.blocked_reason.as_deref(), Some("round_limit"));

    // A goal that is no longer active must not suppress the todo follow-up.
    await_round(&mut fixture).await;
    assert_eq!(
        todo_messages(&fixture),
        1,
        "the blocked goal returns to the todo poke"
    );
    assert_eq!(goal_messages(&fixture).len(), 1);
    assert_eq!(fixture.turn_starts(), 3);
}

#[tokio::test]
async fn an_active_goal_suppresses_the_todo_poke_while_input_is_queued() {
    let mut fixture = Fixture::new_with_goal(vec![
        create_turn("ship the release", None, None),
        text("working"),
    ]);
    fixture
        .writer
        .append(
            fixture.session,
            None,
            SessionEvent::Custom {
                kind: "todo.updated".into(),
                payload: json!({"version":1,"todos":[{"content":"one","status":"pending"}]}),
                display: false,
            },
        )
        .expect("the todo event is appended");
    let probe = Arc::new(Probe::default());
    probe.set(true);
    assert!(
        fixture
            .runtime
            .queued_input
            .set(Arc::clone(&probe) as Arc<dyn QueuedInput>)
            .is_ok()
    );

    fixture.run_turn("ship it").await;
    assert_eq!(fixture.turn_starts(), 1, "no round while input is queued");
    assert_eq!(goal_messages(&fixture).len(), 0);
    assert_eq!(
        todo_messages(&fixture),
        0,
        "the active goal suppresses the todo poke"
    );
}

#[tokio::test]
async fn queued_input_defers_the_round_until_it_clears() {
    let mut fixture = Fixture::new_with_goal(vec![
        create_turn("ship the release", Some(1), None),
        text("working"),
        text("continue"),
        text("round one"),
    ]);
    let probe = Arc::new(Probe::default());
    probe.set(true);
    assert!(
        fixture
            .runtime
            .queued_input
            .set(Arc::clone(&probe) as Arc<dyn QueuedInput>)
            .is_ok(),
        "the probe is installed once"
    );

    fixture.run_turn("ship it").await;
    assert_eq!(fixture.turn_starts(), 1, "queued input defers the round");
    assert_eq!(goal_messages(&fixture).len(), 0);
    assert!(current(&fixture).is_some(), "the goal stays active");

    probe.set(false);
    fixture.run_turn("continue").await;
    await_round(&mut fixture).await;
    assert_eq!(fixture.turn_starts(), 3, "the round runs once input clears");
    assert_eq!(goal_messages(&fixture).len(), 1);
}
