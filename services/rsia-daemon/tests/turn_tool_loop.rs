#![allow(dead_code, unused_imports)]
//! Tool rounds inside one turn (spec 44.1 §4.2-4.4).
//!
//! These tests drive the real method layer: `turn.start` spawns `run_turn`
//! with a built `TurnTooling`, the scripted provider asks for a tool, and the
//! loop executes the batch and calls the model again. They assert the durable
//! pairing in the log, the rebuild of the second request, and the two new
//! notices.

#![cfg(unix)]

pub mod support;

use std::time::{Duration, Instant};

use rsia_core::EventStore as _;
use rsia_core::surface::project;
use rsia_core::turn::Meter as _;
use rsia_daemon::{ConnectionContext, Handler, RequestMeta};
use rsia_extension::{FinishReason, ToolCall, ToolId, Usage};
use rsia_protocol::{
    ApprovalId, ContentBlock, ErrorCode, Event, EventKind, MessageId, MessageRole, Notification,
    SessionEvent, SessionMessage, ToolCallId, TurnEndReason, TurnId,
};
use rsia_storage::registry::Registry;
use rsia_testkit::ScriptedTurn;
use serde_json::json;
use support::method_fixture::{Fixture, receipt_turn_id, user_message};
use support::turn_fixture::FailOn;
use tokio::time::timeout;

const READ_CALL_ARGS: &str = "hello.txt";

/// Creates the fixture's workspace root and writes `hello.txt` inside it.
fn write_hello(fixture: &Fixture) {
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace resolves");
    let root = &workspace.roots[0].path;
    std::fs::create_dir_all(root).expect("the workspace root is creatable");
    std::fs::write(root.join(READ_CALL_ARGS), "hello from the workspace\n")
        .expect("the read fixture file is writable");
}

/// Starts one turn and waits for `turn.finished`, returning the post-`turn.start`
/// events and every notification the connection received, in order.
async fn run_to_end(fixture: &mut Fixture) -> (Vec<Event>, Vec<Notification>) {
    let handler = fixture.handler();
    let (params, _) = user_message("read hello.txt");
    handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start is served");

    let mut notices = vec![fixture.notification("turn.started").await];
    timeout(Duration::from_secs(30), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open until turn.finished");
            let finished = notice.method == "turn.finished";
            notices.push(notice);
            if finished {
                break;
            }
        }
    })
    .await
    .expect("the turn finishes within 10s");

    let events = fixture.turn_events();
    let start = events
        .iter()
        .position(|event| matches!(event.event, SessionEvent::TurnStart { .. }))
        .expect("the log carries turn.start");
    (events[start..].to_vec(), notices)
}

#[tokio::test]
async fn a_read_then_stop_turn_pairs_call_and_result_and_rebuilds_the_request() {
    let call_id = ToolCallId::new();
    let call = ToolCall::new(
        call_id,
        ToolId::new("fs_read").expect("a non-empty tool id"),
        json!({ "path": READ_CALL_ARGS }),
    );
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![call.clone()]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]);
    write_hello(&fixture);

    let (events, notices) = run_to_end(&mut fixture).await;

    // The user message precedes `turn.start` and the helper sliced it away.
    // Kernel snapshot messages are orthogonal to the round's message order, so
    // they are filtered out of the ordering assertion.
    let kinds: Vec<&str> = events
        .iter()
        .filter(|event| {
            !matches!(
                &event.event,
                SessionEvent::Message(message)
                    if message.source.producer == "kernel:snapshot"
            )
        })
        .map(|event| event.event.kind().as_str())
        .collect();
    assert_eq!(
        kinds,
        [
            "turn.start",
            "context.built",
            "message",
            "message",
            "context.built",
            "message",
            "turn.end"
        ]
    );

    let tool = events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::Message(message) if message.role == MessageRole::Tool => {
                Some(message.clone())
            }
            _ => None,
        })
        .expect("the tool result is persisted");
    assert_eq!(tool.source.producer, "kernel:tool");
    assert_eq!(tool.tool_call_id, Some(call_id));
    assert_eq!(
        tool.content,
        vec![ContentBlock::Text {
            text: "hello from the workspace\n".into()
        }]
    );
    assert!(!tool.is_error);

    let builds: Vec<u32> = events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::ContextBuilt {
                model_call_index, ..
            } => Some(*model_call_index),
            _ => None,
        })
        .collect();
    assert_eq!(builds, [0, 1]);

    let assistants: Vec<MessageId> = events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::Message(message) if message.role == MessageRole::Assistant => {
                Some(message.id)
            }
            _ => None,
        })
        .collect();
    assert_eq!(assistants.len(), 2, "one assistant message per round");
    assert_ne!(
        assistants[0], assistants[1],
        "each round mints its own assistant id"
    );

    let tool_calls: Vec<&Notification> = notices
        .iter()
        .filter(|notice| notice.method == "tool.call")
        .collect();
    assert_eq!(tool_calls.len(), 1, "one tool.call per dispatched call");
    let payload = &tool_calls[0].params["payload"];
    assert_eq!(payload["tool_call_id"], json!(call_id));
    assert_eq!(payload["tool_id"], json!("fs.read"));
    assert!(
        payload["args_preview"]
            .as_str()
            .is_some_and(|preview| preview.contains(READ_CALL_ARGS)),
        "the preview carries the canonical arguments: {payload:?}"
    );

    let tool_results: Vec<&Notification> = notices
        .iter()
        .filter(|notice| notice.method == "tool.result")
        .collect();
    assert_eq!(tool_results.len(), 1);
    assert_eq!(
        tool_results[0].params["payload"]["tool_call_id"],
        json!(call_id)
    );
    assert_eq!(tool_results[0].params["payload"]["status"], json!("ok"));

    let calls = fixture
        .scripted
        .as_ref()
        .expect("the fixture serves a scripted provider")
        .calls();
    assert_eq!(calls.len(), 2, "one call per model round");
    let second = &calls[1].messages;
    assert!(
        second.iter().any(|message| {
            message.role == MessageRole::Assistant
                && message.content.iter().any(
                    |block| matches!(block, ContentBlock::ToolCall { id, .. } if *id == call_id),
                )
        }),
        "the second request carries the assistant tool call: {second:?}"
    );
    assert!(
        second.iter().any(|message| {
            message.role == MessageRole::Tool && message.tool_call_id == Some(call_id)
        }),
        "the second request carries the tool result: {second:?}"
    );

    let end = events.last().expect("turn.end closes the log");
    match &end.event {
        SessionEvent::TurnEnd {
            reason,
            output_message_id,
            ..
        } => {
            assert_eq!(*reason, rsia_protocol::TurnEndReason::Completed);
            assert_eq!(*output_message_id, Some(assistants[1]));
        }
        other => panic!("the last event is turn.end, got {other:?}"),
    }
}

#[tokio::test]
async fn a_rejected_todo_write_reaches_the_model_and_the_turn_continues() {
    let call_id = ToolCallId::new();
    let call = ToolCall::new(
        call_id,
        ToolId::new("todo_write").expect("a non-empty tool id"),
        json!({ "todos": [
            {"content": "one", "status": "in_progress"},
            {"content": "two", "status": "in_progress"}
        ]}),
    );
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![call]),
        ScriptedTurn::Text {
            chunks: vec!["fixed".into()],
            delay: None,
        },
    ]);

    let (events, notices) = run_to_end(&mut fixture).await;

    let tool = events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::Message(message)
                if message.role == MessageRole::Tool && message.tool_call_id == Some(call_id) =>
            {
                Some(message.clone())
            }
            _ => None,
        })
        .expect("the rejection is persisted as a tool result");
    assert!(tool.is_error, "the rejection is a tool-level error");
    let text = tool
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<String>();
    assert!(text.contains("multiple_in_progress"), "{text}");

    let end = events.last().expect("turn.end closes the log");
    match &end.event {
        SessionEvent::TurnEnd { reason, .. } => {
            assert_eq!(*reason, TurnEndReason::Completed, "the turn continued");
        }
        other => panic!("the last event is turn.end, got {other:?}"),
    }
    let results: Vec<&Notification> = notices
        .iter()
        .filter(|notice| notice.method == "tool.result")
        .collect();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].params["payload"]["status"], json!("error"));
}

#[tokio::test]
async fn an_accepted_todo_update_reaches_the_next_snapshot() {
    let call_id = ToolCallId::new();
    let call = ToolCall::new(
        call_id,
        ToolId::new("todo_write").expect("a non-empty tool id"),
        json!({ "todos": [{"content": "ship the fix", "status": "in_progress"}] }),
    );
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![call]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]);

    let (_events, _notices) = run_to_end(&mut fixture).await;
    let calls = fixture
        .scripted
        .as_ref()
        .expect("the fixture serves a scripted provider")
        .calls();
    assert!(calls.len() >= 2, "the tool round has a follow-up call");
    let second = &calls[1].messages;
    assert!(
        second.iter().any(|message| {
            message.content.iter().any(|block| {
                matches!(
                    block,
                    ContentBlock::Text { text }
                        if text.contains("# Active todos") && text.contains("ship the fix")
                )
            })
        }),
        "the second request carries the active todo snapshot: {second:?}"
    );
}

#[tokio::test]
async fn a_replayed_log_has_no_hanging_tool_call() {
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("fs_read").expect("a non-empty tool id"),
        json!({ "path": READ_CALL_ARGS }),
    );
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![call]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]);
    write_hello(&fixture);

    let (events, _) = run_to_end(&mut fixture).await;
    let surface = project(&events).expect("the log projects after the tool round");

    let calls: Vec<ToolCallId> = surface
        .messages
        .iter()
        .flat_map(|message| {
            message.content.iter().filter_map(|block| match block {
                ContentBlock::ToolCall { id, .. } => Some(*id),
                _ => None,
            })
        })
        .collect();
    let results: Vec<ToolCallId> = surface
        .messages
        .iter()
        .filter(|message| message.role == MessageRole::Tool)
        .filter_map(|message| message.tool_call_id)
        .collect();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls, results,
        "every projected ToolCall has a Tool message answering it"
    );
    assert!(
        events
            .iter()
            .any(|event| event.event.kind() == EventKind::TurnEnd),
        "the replay ends with a durable turn.end"
    );
}

// ---------------------------------------------------------------------------
// Task 10: skip placeholders and every terminal path.
// ---------------------------------------------------------------------------

/// Starts one turn for `fixture`'s session and returns its id.
async fn start_turn(fixture: &Fixture, text: &str) -> TurnId {
    start_turn_on(fixture, &fixture.conn(), text).await
}

/// Starts one turn on `conn` and returns its id.
async fn start_turn_on(fixture: &Fixture, conn: &ConnectionContext, text: &str) -> TurnId {
    let handler = fixture.handler();
    let (params, _) = user_message(text);
    let receipt = handler
        .handle(params, &RequestMeta::default(), conn)
        .await
        .expect("turn.start is served");
    receipt_turn_id(&receipt)
}

/// Reads notifications until one with `method` arrives, returning everything
/// read so far.
async fn read_until(fixture: &mut Fixture, method: &str) -> Vec<Notification> {
    let mut seen = Vec::new();
    timeout(Duration::from_secs(30), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            let matched = notice.method == method;
            seen.push(notice);
            if matched {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        let last = seen.last().map(|notice| notice.method.as_str());
        panic!(
            "no {method} notification; {} notifications seen, last {last:?}",
            seen.len()
        )
    });
    seen
}

/// Reads notifications until `turn.finished`, returning everything read.
async fn read_to_finish(fixture: &mut Fixture) -> Vec<Notification> {
    read_until(fixture, "turn.finished").await
}

/// The events of the turn that `turn.start` opened last.
fn last_turn_events(fixture: &Fixture) -> Vec<Event> {
    last_turn_events_for(fixture, fixture.session)
}

/// The events of the last turn in `session`'s log.
fn last_turn_events_for(fixture: &Fixture, session: rsia_protocol::SessionId) -> Vec<Event> {
    let events = all_events_for(fixture, session);
    let start = events
        .iter()
        .rposition(|event| matches!(event.event, SessionEvent::TurnStart { .. }))
        .expect("the log carries turn.start");
    events[start..].to_vec()
}

/// Every event in `session`'s log.
fn all_events_for(fixture: &Fixture, session: rsia_protocol::SessionId) -> Vec<Event> {
    let mut events = Vec::new();
    let mut from = 0;
    loop {
        let page = fixture
            .store
            .read_from(session, from, 4096)
            .expect("read the session log");
        if page.is_empty() {
            break;
        }
        from = page
            .last()
            .map_or(from, |event| event.seq.saturating_add(1));
        events.extend(page);
    }
    events
}

/// Waits until `session`'s log carries a `turn.end`, polling the log rather
/// than the notification queue so a long turn cannot overflow the fixture's
/// 64-notification buffer.
async fn wait_for_turn_end(fixture: &Fixture, session: rsia_protocol::SessionId) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if all_events_for(fixture, session)
            .iter()
            .any(|event| matches!(event.event, SessionEvent::TurnEnd { .. }))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "no turn.end within 30s of log polling"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Every `role=Tool` message in `events`.
fn tool_messages(events: &[Event]) -> Vec<SessionMessage> {
    events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::Message(message) if message.role == MessageRole::Tool => {
                Some(message.clone())
            }
            _ => None,
        })
        .collect()
}

/// Counts assistant messages that requested at least one tool call.
fn tool_batch_count(events: &[Event]) -> usize {
    events
        .iter()
        .filter(|event| {
            matches!(&event.event, SessionEvent::Message(message)
                if message.role == MessageRole::Assistant
                    && message.content.iter().any(|block| matches!(block, ContentBlock::ToolCall { .. })))
        })
        .count()
}

/// The parsed JSON body of a tool message.
fn tool_body(message: &SessionMessage) -> serde_json::Value {
    let text = message
        .content
        .iter()
        .find_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .expect("a tool message carries text");
    serde_json::from_str(text).expect("a tool error is JSON")
}

/// The `turn.end` reason of `events`.
fn end_reason(events: &[Event]) -> (TurnEndReason, Option<ErrorCode>) {
    match &events.last().expect("turn.end closes the log").event {
        SessionEvent::TurnEnd {
            reason, error_code, ..
        } => (*reason, *error_code),
        other => panic!("the last event is turn.end, got {other:?}"),
    }
}

fn tool_call(name: &str, args: serde_json::Value) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new(name).expect("a non-empty tool id"),
        args,
    )
}

fn write_target(fixture: &Fixture, name: &str) -> std::path::PathBuf {
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace resolves");
    let root = &workspace.roots[0].path;
    std::fs::create_dir_all(root).expect("the workspace root is creatable");
    root.join(name)
}

#[tokio::test]
async fn a_length_response_with_tool_calls_executes_nothing() {
    let call = tool_call("fs_read", json!({ "path": READ_CALL_ARGS }));
    let call_id = call.id;
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCallsWithFinish {
            calls: vec![call],
            finish_reason: FinishReason::Length,
            usage: Usage::default(),
        },
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]);
    write_hello(&fixture);

    start_turn(&fixture, "read hello.txt").await;
    read_to_finish(&mut fixture).await;

    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 1, "one placeholder answers the call");
    assert!(tools[0].is_error);
    assert_eq!(tools[0].tool_call_id, Some(call_id));
    let body = tool_body(&tools[0]);
    assert_eq!(body["error"]["code"], json!("tool_failed"));
    assert_eq!(
        body["error"]["details"]["reason"],
        json!("truncated_tool_call")
    );
    assert!(
        body.get("content").is_none()
            && !tools[0].content.iter().any(|block| matches!(
                block,
                ContentBlock::Text { text } if text.contains("hello from the workspace")
            )),
        "no call ran: {tools:?}"
    );

    let builds: Vec<u32> = events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::ContextBuilt {
                model_call_index, ..
            } => Some(*model_call_index),
            _ => None,
        })
        .collect();
    assert_eq!(
        builds,
        [0, 1],
        "the turn continues with a second model call"
    );
    assert_eq!(end_reason(&events).0, TurnEndReason::Completed);
    assert_eq!(
        fixture
            .scripted
            .as_ref()
            .expect("the fixture serves a scripted provider")
            .calls()
            .len(),
        2,
        "a length response with tool calls continues through the tool round"
    );
    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("log readable");
    assert!(!log.contains("provider_output_incomplete"), "{log}");
}

#[tokio::test]
async fn a_continuation_charges_the_tool_round_cap() {
    let mut turns: Vec<ScriptedTurn> = (0..31)
        .map(|_| {
            ScriptedTurn::ToolCalls(vec![tool_call(
                "fs_read",
                json!({ "path": READ_CALL_ARGS }),
            )])
        })
        .collect();
    turns.push(ScriptedTurn::TextWithFinish {
        chunks: vec!["partial".into()],
        finish_reason: FinishReason::Length,
        usage: Usage::default(),
    });
    let fixture = Fixture::new(turns);
    fixture.set_agent_max_tool_rounds(32);
    write_hello(&fixture);

    start_turn(&fixture, "loop").await;
    wait_for_turn_end(&fixture, fixture.session).await;

    let events = last_turn_events(&fixture);
    assert_eq!(end_reason(&events).0, TurnEndReason::BudgetExceeded);
    assert_eq!(end_reason(&events).1, Some(ErrorCode::BudgetExceeded));
    assert_eq!(
        fixture
            .scripted
            .as_ref()
            .expect("the fixture serves a scripted provider")
            .calls()
            .len(),
        32
    );
    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("log readable");
    assert!(
        log.contains("turn.budget_exceeded dimension=tool_rounds"),
        "{log}"
    );
    assert!(!log.contains("provider_output_incomplete"), "{log}");
}

#[tokio::test]
async fn cancelling_during_a_batch_pairs_every_call() {
    let target = "cancel.txt";
    let first = tool_call(
        "fs_write",
        json!({ "path": target, "content": "cancelled\n", "force_write": true }),
    );
    let second = tool_call("fs_read", json!({ "path": READ_CALL_ARGS }));
    let ids = [first.id, second.id];
    let mut fixture = Fixture::new(vec![ScriptedTurn::ToolCalls(vec![first, second])]);
    std::fs::write(write_target(&fixture, target), "before\n").expect("force_write target");
    write_hello(&fixture);

    // Registering the approver before `turn.start` is what makes the write
    // wait instead of being denied immediately.
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect("the connection accepts approvals");

    let turn_id = start_turn(&fixture, "write then read").await;
    read_until(&mut fixture, "approval.requested").await;
    fixture
        .cancel_handler()
        .handle(
            json!({ "turn_id": turn_id }),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect("turn.cancel is served");
    read_to_finish(&mut fixture).await;

    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 2, "every call is paired");
    for (message, id) in tools.iter().zip(ids) {
        assert_eq!(message.tool_call_id, Some(id));
        assert!(message.is_error);
        let body = tool_body(message);
        assert_eq!(body["error"]["code"], json!("cancelled"));
        assert_eq!(body["error"]["details"]["reason"], json!("cancelled"));
    }
    assert_eq!(end_reason(&events).0, TurnEndReason::Cancelled);
    assert_eq!(
        std::fs::read_to_string(write_target(&fixture, target)).expect("target stays"),
        "before\n",
        "the cancelled write changed nothing"
    );
}

#[tokio::test]
async fn a_tool_calls_budget_stops_after_the_allowed_dispatch() {
    assert_tool_calls_budget_stops_after_one(false).await;
}

#[tokio::test]
async fn a_session_tool_budget_stops_a_parallel_batch_after_one_dispatch() {
    assert_tool_calls_budget_stops_after_one(true).await;
}

async fn assert_tool_calls_budget_stops_after_one(session_limit: bool) {
    let first = tool_call("fs_read", json!({ "path": READ_CALL_ARGS }));
    let second = tool_call("fs_read", json!({ "path": READ_CALL_ARGS }));
    let ids = [first.id, second.id];
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![first, second]),
        ScriptedTurn::Text {
            chunks: vec!["never served".into()],
            delay: None,
        },
    ]);
    write_hello(&fixture);
    if session_limit {
        fixture.set_agent_session_tool_calls(1);
    } else {
        fixture.set_agent_budget("tool_calls: 1");
    }

    let turn_id = start_turn(&fixture, "two reads").await;
    read_to_finish(&mut fixture).await;

    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 2, "both calls are paired");
    assert_eq!(tools[0].tool_call_id, Some(ids[0]));
    assert!(!tools[0].is_error, "the first dispatch is allowed");
    assert_eq!(tools[1].tool_call_id, Some(ids[1]));
    assert!(tools[1].is_error);
    let body = tool_body(&tools[1]);
    assert_eq!(body["error"]["code"], json!("budget_exceeded"));
    assert_eq!(body["error"]["details"]["reason"], json!("tool_calls"));

    assert_eq!(end_reason(&events).0, TurnEndReason::BudgetExceeded);
    assert_eq!(
        end_reason(&events).1,
        Some(ErrorCode::BudgetExceeded),
        "the budget close carries its code"
    );
    let builds = events
        .iter()
        .filter(|event| matches!(event.event, SessionEvent::ContextBuilt { .. }))
        .count();
    assert_eq!(builds, 1, "no second round is built after the refusal");
    let calls = fixture
        .scripted
        .as_ref()
        .expect("the fixture serves a scripted provider")
        .calls();
    assert_eq!(calls.len(), 1, "no second model call");
    assert_eq!(
        fixture.runtime.meter.usage(turn_id).budget.tool_calls,
        1,
        "the refused call is never charged"
    );
}

#[tokio::test]
async fn no_approver_denies_without_waiting() {
    let target = "no-approver.txt";
    let call = tool_call(
        "fs_write",
        json!({ "path": target, "content": "denied\n", "force_write": true }),
    );
    let call_id = call.id;
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![call]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]);
    std::fs::write(write_target(&fixture, target), "before\n").expect("force_write target");

    let started = Instant::now();
    start_turn(&fixture, "force write").await;
    read_to_finish(&mut fixture).await;
    let elapsed = started.elapsed();

    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].tool_call_id, Some(call_id));
    assert!(tools[0].is_error);
    let body = tool_body(&tools[0]);
    assert_eq!(body["error"]["code"], json!("approval_denied"));
    assert_eq!(body["error"]["details"]["reason"], json!("no_approver"));
    assert!(
        elapsed < Duration::from_secs(1),
        "the denial is synchronous, took {elapsed:?}"
    );
    assert_eq!(end_reason(&events).0, TurnEndReason::Completed);
}

#[tokio::test]
async fn force_write_waits_for_approval_and_changes_nothing_on_deny() {
    let target = "approval.txt";
    let create = tool_call(
        "fs_write",
        json!({ "path": target, "content": "created\n" }),
    );
    let forced = tool_call(
        "fs_write",
        json!({ "path": target, "content": "forced\n", "force_write": true }),
    );
    let forced_id = forced.id;
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![create]),
        ScriptedTurn::Text {
            chunks: vec!["created".into()],
            delay: None,
        },
        ScriptedTurn::ToolCalls(vec![forced]),
        ScriptedTurn::Text {
            chunks: vec!["denied".into()],
            delay: None,
        },
    ]);
    let conn = fixture.conn();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the connection accepts approvals");
    // The frozen root must exist before the turn resolves a write target.
    write_target(&fixture, target);

    // Without `force_write`, a new file is written without asking.
    start_turn_on(&fixture, &conn, "create").await;
    let plain_notices = read_to_finish(&mut fixture).await;
    assert!(
        !plain_notices
            .iter()
            .any(|notice| notice.method == "approval.requested"),
        "a non-forced create never asks"
    );
    let plain_tools = tool_messages(&last_turn_events(&fixture));
    assert!(
        write_target(&fixture, target).exists(),
        "create body: {:?}",
        plain_tools.iter().map(tool_body).collect::<Vec<_>>()
    );
    assert_eq!(
        std::fs::read_to_string(write_target(&fixture, target)).expect("the create landed"),
        "created\n"
    );

    // The forced overwrite asks, and a denial leaves the bytes unchanged.
    start_turn_on(&fixture, &conn, "force write").await;
    let requested = read_until(&mut fixture, "approval.requested").await;
    let payload = requested
        .last()
        .map(|notice| &notice.params["payload"])
        .expect("approval.requested carries a payload");
    let approval_id: ApprovalId =
        serde_json::from_value(payload["approval_id"].clone()).expect("an approval id");

    // AC-21: the request is anchored at the journal seq of the assistant
    // message that carries the forced call, and that seq is positive.
    let anchor = requested
        .last()
        .and_then(|notice| notice.params["seq"].as_u64())
        .expect("approval.requested carries the journal seq");
    assert!(anchor > 0, "the journal anchor is positive");
    let assistant_seq = last_turn_events(&fixture)
        .into_iter()
        .rev()
        .find_map(|event| match event.event {
            SessionEvent::Message(message)
                if message.role == MessageRole::Assistant
                    && message
                        .content
                        .iter()
                        .any(|block| matches!(block, ContentBlock::ToolCall { .. })) =>
            {
                Some(event.seq)
            }
            _ => None,
        })
        .expect("the forced call was journaled on an assistant message");
    assert_eq!(
        anchor, assistant_seq,
        "approval.requested is anchored at the assistant message"
    );

    fixture
        .approval_respond_handler()
        .handle(
            json!({ "approval_id": approval_id, "decision": "deny" }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the denial is accepted");
    read_to_finish(&mut fixture).await;

    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].tool_call_id, Some(forced_id));
    assert!(tools[0].is_error);
    let body = tool_body(&tools[0]);
    assert_eq!(body["error"]["code"], json!("approval_denied"));
    assert_eq!(body["error"]["details"]["reason"], json!("denied"));
    assert_eq!(
        std::fs::read_to_string(write_target(&fixture, target)).expect("the file stays"),
        "created\n",
        "a denied force write changes nothing"
    );

    // The model sees the denial text as the tool result it replays.
    let calls = fixture
        .scripted
        .as_ref()
        .expect("the fixture serves a scripted provider")
        .calls();
    let last_request = calls
        .last()
        .expect("the denied round asked the model again");
    let denial = last_request
        .messages
        .iter()
        .find(|message| {
            message.role == MessageRole::Tool && message.tool_call_id == Some(forced_id)
        })
        .expect("the request carries the denial");
    let text = denial.content.iter().find_map(|block| match block {
        ContentBlock::Text { text } => Some(text.as_str()),
        _ => None,
    });
    assert!(
        text.is_some_and(|text| text.contains("denied")),
        "the model sees the denial text: {denial:?}"
    );
}

#[tokio::test]
async fn a_second_call_in_one_batch_keeps_the_assistant_anchor() {
    // The first call writes a tool result before the second asks for approval.
    // The approval must still anchor at the batch's assistant message, not at
    // that earlier result (AC-21).
    let target = "anchored.txt";
    let read = tool_call("fs_read", json!({"path": "hello.txt"}));
    let forced = tool_call(
        "fs_write",
        json!({ "path": target, "content": "anchored\n", "force_write": true }),
    );
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![read, forced]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]);
    let conn = fixture.conn();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the connection accepts approvals");
    write_hello(&fixture);
    std::fs::write(write_target(&fixture, target), "old\n").expect("the target exists");

    start_turn_on(&fixture, &conn, "two calls").await;
    let requested = read_until(&mut fixture, "approval.requested").await;
    let request = requested.last().expect("the forced call asks");
    let anchor = request.params["seq"]
        .as_u64()
        .expect("the request has a seq");
    let assistant_seq = last_turn_events(&fixture)
        .into_iter()
        .rev()
        .find_map(|event| match event.event {
            SessionEvent::Message(message)
                if message.role == MessageRole::Assistant
                    && message
                        .content
                        .iter()
                        .any(|block| matches!(block, ContentBlock::ToolCall { .. })) =>
            {
                Some(event.seq)
            }
            _ => None,
        })
        .expect("the batch has an assistant message");
    assert_eq!(
        anchor, assistant_seq,
        "the second call in a batch keeps the assistant anchor"
    );

    let approval_id: ApprovalId =
        serde_json::from_value(request.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    fixture
        .approval_respond_handler()
        .handle(
            json!({ "approval_id": approval_id, "decision": "allow" }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the allowance is accepted");
    read_to_finish(&mut fixture).await;
}

#[tokio::test]
async fn a_second_session_gets_workspace_busy_until_release() {
    let target = "busy.txt";
    let write = || tool_call("fs_write", json!({ "path": target, "content": "second\n" }));
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![write()]),
        ScriptedTurn::Text {
            chunks: vec!["busy".into()],
            delay: None,
        },
        ScriptedTurn::ToolCalls(vec![write()]),
        ScriptedTurn::Text {
            chunks: vec!["written".into()],
            delay: None,
        },
    ]);
    // The frozen root must exist before the write is resolved.
    write_target(&fixture, target);

    // The first session holds the workspace lease; the second session's write
    // must see it.
    let second = fixture.add_session();
    fixture
        .leases
        .acquire_at(
            fixture.workspace.clone(),
            None,
            fixture.session,
            fixture.runtime.clock.now(),
        )
        .expect("the first session takes the lease");

    let handler = fixture.handler();
    let (params, _) = user_message("write");
    handler
        .handle(params, &RequestMeta::default(), &fixture.conn_for(second))
        .await
        .expect("the second session starts a turn");
    read_to_finish(&mut fixture).await;

    let events = last_turn_events_for(&fixture, second);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 1);
    let body = tool_body(&tools[0]);
    assert_eq!(
        body["error"]["code"],
        json!("workspace_busy"),
        "body: {body}"
    );
    assert!(
        !write_target(&fixture, target).exists(),
        "the busy write created nothing"
    );

    // Once the first session releases, the same session may write.
    fixture
        .leases
        .release_session(fixture.session)
        .expect("the first session releases");
    let (params, _) = user_message("write again");
    handler
        .handle(params, &RequestMeta::default(), &fixture.conn_for(second))
        .await
        .expect("the second turn starts");
    read_to_finish(&mut fixture).await;

    let events = last_turn_events_for(&fixture, second);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 1);
    assert!(!tools[0].is_error, "the released lease allows the write");
    assert_eq!(
        std::fs::read_to_string(write_target(&fixture, target)).expect("the write landed"),
        "second\n"
    );
}

#[tokio::test]
async fn thirty_two_tool_rounds_close_without_a_thirty_third_call() {
    let rounds = 40;
    let turns: Vec<ScriptedTurn> = (0..rounds)
        .map(|_| {
            ScriptedTurn::ToolCalls(vec![tool_call(
                "fs_read",
                json!({ "path": READ_CALL_ARGS }),
            )])
        })
        .collect();
    let fixture = Fixture::new(turns);
    fixture.set_agent_max_tool_rounds(32);
    write_hello(&fixture);

    start_turn(&fixture, "loop").await;
    wait_for_turn_end(&fixture, fixture.session).await;

    let events = last_turn_events(&fixture);
    let batches = tool_batch_count(&events);
    assert_eq!(batches, 32, "exactly 32 batches ran");
    assert_eq!(tool_messages(&events).len(), 32, "every call is paired");
    let calls = fixture
        .scripted
        .as_ref()
        .expect("the fixture serves a scripted provider")
        .calls();
    assert_eq!(calls.len(), 32, "no 33rd provider call");
    assert_eq!(end_reason(&events).0, TurnEndReason::BudgetExceeded);
}

#[tokio::test]
async fn default_unlimited_rounds_run_every_scripted_batch() {
    let rounds = 40;
    let mut turns: Vec<ScriptedTurn> = (0..rounds)
        .map(|_| {
            ScriptedTurn::ToolCalls(vec![tool_call(
                "fs_read",
                json!({ "path": READ_CALL_ARGS }),
            )])
        })
        .collect();
    turns.push(ScriptedTurn::Text {
        chunks: vec!["done".into()],
        delay: None,
    });
    let fixture = Fixture::new(turns);
    write_hello(&fixture);

    start_turn(&fixture, "loop").await;
    wait_for_turn_end(&fixture, fixture.session).await;

    let events = last_turn_events(&fixture);
    let batches = tool_batch_count(&events);
    assert_eq!(batches, rounds as usize, "every batch ran");
    assert_eq!(tool_messages(&events).len(), rounds as usize);
    assert_eq!(end_reason(&events).0, TurnEndReason::Completed);
}

#[tokio::test]
async fn a_configured_round_limit_stops_before_the_next_provider_call() {
    let rounds = 5;
    let mut turns: Vec<ScriptedTurn> = (0..rounds)
        .map(|_| {
            ScriptedTurn::ToolCalls(vec![tool_call(
                "fs_read",
                json!({ "path": READ_CALL_ARGS }),
            )])
        })
        .collect();
    turns.push(ScriptedTurn::Text {
        chunks: vec!["done".into()],
        delay: None,
    });
    let fixture = Fixture::new(turns);
    fixture.set_agent_max_tool_rounds(3);
    write_hello(&fixture);

    start_turn(&fixture, "loop").await;
    wait_for_turn_end(&fixture, fixture.session).await;

    let events = last_turn_events(&fixture);
    assert_eq!(tool_messages(&events).len(), 3, "exactly 3 batches ran");
    let calls = fixture
        .scripted
        .as_ref()
        .expect("the fixture serves a scripted provider")
        .calls();
    assert_eq!(calls.len(), 3, "no fourth provider call");
    assert_eq!(end_reason(&events).0, TurnEndReason::BudgetExceeded);
}

#[tokio::test]
async fn a_tool_result_append_failure_closes_failed_without_a_placeholder_tail() {
    let call = tool_call("fs_read", json!({ "path": READ_CALL_ARGS }));
    let mut fixture = Fixture::new_with_failing_store(
        vec![ScriptedTurn::ToolCalls(vec![call])],
        FailOn::ToolMessage,
    );
    write_hello(&fixture);

    start_turn(&fixture, "read").await;
    read_to_finish(&mut fixture).await;

    let events = last_turn_events(&fixture);
    let (reason, code) = end_reason(&events);
    assert_eq!(reason, TurnEndReason::Failed);
    assert_eq!(code, Some(ErrorCode::StorageFull));
    assert!(
        tool_messages(&events).is_empty(),
        "the failed append writes no result and no placeholder tail"
    );
}

#[tokio::test]
async fn a_small_tokens_out_budget_refreshes_the_next_round_cap() {
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCallsWithFinish {
            calls: vec![tool_call("fs_read", json!({ "path": READ_CALL_ARGS }))],
            finish_reason: FinishReason::ToolCalls,
            usage: {
                let mut usage = Usage::default();
                usage.output_tokens = 30;
                usage
            },
        },
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]);
    write_hello(&fixture);
    fixture.set_agent_budget("tokens_out: 120");

    start_turn(&fixture, "read").await;
    read_to_finish(&mut fixture).await;

    let calls = fixture
        .scripted
        .as_ref()
        .expect("the fixture serves a scripted provider")
        .calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].max_output_tokens, 120);
    assert!(
        calls[1].max_output_tokens < calls[0].max_output_tokens,
        "the second round uses the refreshed cap: {:?}",
        calls
            .iter()
            .map(|call| call.max_output_tokens)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn unknown_and_invalid_calls_each_pair_and_the_next_round_runs() {
    let unknown = tool_call("no_such_tool", json!({}));
    let invalid = tool_call("fs_read", json!({ "path": 7 }));
    let ids = [unknown.id, invalid.id];
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![unknown, invalid]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]);
    write_hello(&fixture);

    start_turn(&fixture, "bad calls").await;
    read_to_finish(&mut fixture).await;

    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 2, "each call gets one placeholder");
    assert_eq!(tools[0].tool_call_id, Some(ids[0]));
    assert_eq!(
        tool_body(&tools[0])["error"]["code"],
        json!("tool_not_found")
    );
    assert_eq!(tools[1].tool_call_id, Some(ids[1]));
    assert_eq!(
        tool_body(&tools[1])["error"]["code"],
        json!("invalid_params")
    );

    let builds: Vec<u32> = events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::ContextBuilt {
                model_call_index, ..
            } => Some(*model_call_index),
            _ => None,
        })
        .collect();
    assert_eq!(builds, [0, 1], "the turn continues");
    assert_eq!(end_reason(&events).0, TurnEndReason::Completed);
}

#[tokio::test]
async fn an_oversized_output_carries_the_truncation_marker() {
    let call = tool_call("fs_read", json!({ "path": "large.txt" }));
    let call_id = call.id;
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![call]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]);
    let large: String = (0..2_000)
        .map(|line| format!("line {line} of a file that does not fit in the capture\n"))
        .collect();
    std::fs::write(write_target(&fixture, "large.txt"), large).expect("the large file");

    start_turn(&fixture, "read large").await;
    read_to_finish(&mut fixture).await;

    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].tool_call_id, Some(call_id));
    let text = tools[0]
        .content
        .iter()
        .find_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .expect("the result carries text");
    assert!(
        text.contains("[truncated"),
        "the p46 marker is present: {text:?}"
    );
    assert!(
        text.contains("next start_line="),
        "the marker states the recovery: {text:?}"
    );
    // The tool message carries exactly the processed text. Strip an optional
    // selection header, then split the body from the omission marker, so the
    // measured span is `bytes_kept` and the bound is not padded by a guess.
    let body = match text.strip_prefix("[lines ") {
        Some(rest) => rest.split_once('\n').map_or(text, |(_, body)| body),
        None => text,
    };
    let body_at = body
        .find("\n... [truncated ")
        .expect("the truncation marker separates body from markers");
    assert!(
        body_at <= rsia_core::tools::fs::FS_READ_MAX_OUTPUT_BYTES,
        "the 64 KiB body budget holds: {body_at} body bytes"
    );
}

#[tokio::test]
async fn a_dot_env_tool_result_is_persisted_without_the_value() {
    // Deliberately prefix-free: a value such as `sk-...` would be masked by
    // `prefix.openai` on a plain `FileRead`, and the test would then pass for
    // the wrong reason.
    const SECRET_VALUE: &str = "hunter2-value-99";

    let call_id = ToolCallId::new();
    let call = ToolCall::new(
        call_id,
        ToolId::new("fs_read").expect("a non-empty tool id"),
        json!({ "path": ".env" }),
    );
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![call]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]);
    std::fs::write(
        write_target(&fixture, ".env"),
        format!("OPENAI_API_KEY={SECRET_VALUE}\nPORT=8080\n"),
    )
    .expect("the fixture .env is writable");

    let (events, _) = run_to_end(&mut fixture).await;

    let tool = events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::Message(message)
                if message.role == MessageRole::Tool && message.tool_call_id == Some(call_id) =>
            {
                Some(message.clone())
            }
            _ => None,
        })
        .expect("the tool result is persisted");
    let text = serde_json::to_string(&tool.content).expect("the content serializes");
    assert!(!text.contains(SECRET_VALUE), "{text}");
    assert!(text.contains("[[redacted:assign.credential]]"), "{text}");
    assert!(
        text.contains("OPENAI_API_KEY"),
        "the key name survives: {text}"
    );
}
