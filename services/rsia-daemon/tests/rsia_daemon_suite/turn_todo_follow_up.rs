#![allow(dead_code, unused_imports)]
//! Follow-up pokes delivered as synthetic Turns (spec 57 rules 9-13).
//!
//! These tests drive the real method layer and the real turn loop: a
//! completed Turn with an active todo list appends one `kernel:todo` message
//! and starts its Turn through the same acceptance path as `turn.start`.

#![cfg(unix)]

use crate::support;

use std::time::Duration;

use rsia_core::todo::TODO_FOLLOW_UP_PRODUCER;
use rsia_daemon::{Handler, RequestMeta};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{
    ContentBlock, MessageRole, Notification, SessionEvent, SessionMessage, ToolCallId,
};
use rsia_testkit::ScriptedTurn;
use serde_json::json;
use support::method_fixture::{Fixture, user_message};
use tokio::time::{Instant, timeout};

/// Wait for one Turn to start and finish.
async fn await_turn(fixture: &mut Fixture) {
    fixture.notification("turn.started").await;
    fixture.notification("turn.finished").await;
}

/// Append one `todo.updated` v1 event with a single pending item.
fn append_one_pending(fixture: &Fixture) {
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
}

/// The kernel-authored messages in log order.
fn kernel_messages(fixture: &Fixture) -> Vec<SessionMessage> {
    fixture
        .turn_events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message)
                if message.source.producer == TODO_FOLLOW_UP_PRODUCER =>
            {
                Some(message)
            }
            _ => None,
        })
        .collect()
}

/// The text of a user message, which these tests always encode as one block.
fn text_of(message: &SessionMessage) -> &str {
    assert_eq!(message.role, MessageRole::User);
    match message.content.as_slice() {
        [ContentBlock::Text { text }] => text.as_str(),
        other => panic!("expected one text block, got {other:?}"),
    }
}

#[tokio::test]
async fn a_completed_turn_with_active_todos_starts_one_poke_turn() {
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::Text {
            chunks: vec!["first".into()],
            delay: None,
        },
        ScriptedTurn::Text {
            chunks: vec!["second".into()],
            delay: None,
        },
    ]);
    append_one_pending(&fixture);

    let handler = fixture.handler();
    let (params, _) = user_message("start");
    handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start is served");
    await_turn(&mut fixture).await;
    await_turn(&mut fixture).await;

    let events = fixture.turn_events();
    let starts: Vec<usize> = events
        .iter()
        .enumerate()
        .filter_map(|(index, event)| {
            matches!(event.event, SessionEvent::TurnStart { .. }).then_some(index)
        })
        .collect();
    assert_eq!(starts.len(), 2, "exactly two Turns started");

    let kernel = kernel_messages(&fixture);
    assert_eq!(kernel.len(), 1, "exactly one kernel:todo message");
    assert_eq!(
        text_of(&kernel[0]),
        "[auto] You have 1 incomplete todos. Continue working, or update the todo tool."
    );

    let kernel_position = events
        .iter()
        .position(|event| {
            matches!(
                &event.event,
                SessionEvent::Message(message)
                    if message.source.producer == TODO_FOLLOW_UP_PRODUCER
            )
        })
        .expect("the kernel message is in the log");
    assert!(
        kernel_position < starts[1],
        "the poke precedes the second TurnStart"
    );
}

#[tokio::test]
async fn a_fourth_distinct_list_stops_without_a_turn() {
    let mut turns = Vec::new();
    for number in 1..=4 {
        turns.push(ScriptedTurn::ToolCalls(vec![ToolCall::new(
            ToolCallId::new(),
            ToolId::new("todo_write").expect("a non-empty tool name"),
            json!({"todos":[{"content":format!("item {number}"),"status":"pending"}]}),
        )]));
        turns.push(ScriptedTurn::Text {
            chunks: vec![format!("done {number}")],
            delay: None,
        });
    }
    let mut fixture = Fixture::new(turns);

    let handler = fixture.handler();
    let (params, _) = user_message("work the list");
    handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start is served");
    for _ in 0..4 {
        await_turn(&mut fixture).await;
    }

    // Give a would-be fifth Turn time to start. Any notice other than
    // `turn.started` is a leftover from the fourth Turn and is ignored.
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match timeout(remaining, fixture.inbound.recv()).await {
            Ok(Some(Notification { method, .. })) => {
                assert_ne!(method, "turn.started", "no fifth Turn starts");
            }
            _ => break,
        }
    }

    assert_eq!(fixture.turn_starts(), 4, "no fifth Turn started");
    assert_eq!(
        kernel_messages(&fixture).len(),
        3,
        "the fourth distinct list stops instead of poking"
    );

    fixture.runtime.log.flush();
    let errors = std::fs::read_to_string(fixture.runtime.log.errors_path())
        .expect("the errors log is readable");
    assert!(
        errors.contains("todo.follow_up_limit"),
        "the stop is logged: {errors}"
    );
}
