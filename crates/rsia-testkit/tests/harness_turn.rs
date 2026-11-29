//! AC-1: a Turn runs in process with no daemon, SQLite, or socket.

#![cfg(feature = "harness")]

use rsia_protocol::{
    ContentBlock, MessageId, MessageRole, MessageSource, SessionEvent, SessionMessage, Timestamp,
    ToolCallId, TurnEndReason,
};
use rsia_testkit::harness::HarnessTurn;
use rsia_testkit::scripted::ScriptedTurn;

#[tokio::test]
async fn harness_runs_a_text_turn() {
    let (events, outcome) = HarnessTurn::text(&["hello"]).run().await;
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert!(
        events
            .iter()
            .any(|event| matches!(event.event, SessionEvent::Message(_)))
    );
}

#[tokio::test]
async fn harness_runs_a_tool_round() {
    let (events, outcome) = HarnessTurn::tool_round(serde_json::json!({"text": "hi"}), false)
        .run()
        .await;
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert!(
        events
            .iter()
            .filter(|event| matches!(event.event, SessionEvent::Message(_)))
            .count()
            >= 2,
        "the turn persists an assistant message and a tool result"
    );
}

#[tokio::test]
async fn harness_denies_a_tool_call_without_failing_the_turn() {
    let (events, outcome) = HarnessTurn::tool_round(serde_json::json!({}), true)
        .run()
        .await;
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert!(
        events
            .iter()
            .any(|event| matches!(event.event, SessionEvent::Message(_)))
    );
}

#[tokio::test]
async fn harness_runs_a_cancelled_turn() {
    let (_events, outcome) = HarnessTurn::cancelled().run().await;
    assert_eq!(outcome.reason, TurnEndReason::Cancelled);
}

/// One accepted steer message, as the client would submit it.
fn steer(text: &str) -> SessionMessage {
    SessionMessage::new(
        MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        MessageSource {
            producer: "client".to_owned(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(0),
    )
    .expect("the steer message is valid")
}

/// The first text block of a message, or the empty string.
fn text_of(message: &SessionMessage) -> &str {
    message
        .content
        .iter()
        .find_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .unwrap_or("")
}

#[tokio::test]
async fn boundary_a_injects_after_the_tool_batch_in_submission_order() {
    let (events, outcome) = HarnessTurn::tool_round(serde_json::json!({"text": "hi"}), false)
        .with_steered(vec![steer("one"), steer("two")])
        .run()
        .await;
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    let order: Vec<&str> = events
        .iter()
        .map(|event| match &event.event {
            SessionEvent::Message(message) => text_of(message),
            SessionEvent::ContextBuilt { .. } => "<built>",
            _ => "",
        })
        .filter(|item| !item.is_empty())
        .collect();
    let first_built = order.iter().position(|item| *item == "<built>").unwrap();
    let second_built = order
        .iter()
        .skip(first_built + 1)
        .position(|item| *item == "<built>")
        .unwrap()
        + first_built
        + 1;
    let one = order.iter().position(|item| *item == "one").unwrap();
    let two = order.iter().position(|item| *item == "two").unwrap();
    assert!(
        one > first_built && one < second_built,
        "steer one is in the second request"
    );
    assert!(
        two > one && two < second_built,
        "submission order is preserved"
    );
}

#[tokio::test]
async fn boundary_b_runs_one_more_round_without_a_second_turn_end() {
    let (events, outcome) = HarnessTurn::from_script(vec![
        ScriptedTurn::Text {
            chunks: vec!["first".into()],
            delay: None,
        },
        ScriptedTurn::Text {
            chunks: vec!["second".into()],
            delay: None,
        },
    ])
    .with_steered(vec![steer("more")])
    .run()
    .await;
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e.event, SessionEvent::TurnEnd { .. }))
            .count(),
        1
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(&e.event, SessionEvent::Message(m) if text_of(m) == "first"))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(&e.event, SessionEvent::Message(m) if text_of(m) == "second"))
    );
}

#[tokio::test]
async fn injection_does_not_count_as_a_tool_round() {
    // Two tool batches with eight injected messages. `max_tool_rounds` closes a
    // turn once `tool_rounds >= limit`, so the limit is three: without the two
    // batches the run needs exactly two rounds and must complete. If the eight
    // injected messages counted as tool rounds the first batch would already
    // close `budget_exceeded`; the turn must complete instead.
    let call = || {
        ScriptedTurn::ToolCalls(vec![rsia_extension::ToolCall::new(
            ToolCallId::new(),
            rsia_extension::ToolId::new("echo").expect("the echo id is valid"),
            serde_json::json!({"text": "hi"}),
        )])
    };
    let (_events, outcome) = HarnessTurn::from_script(vec![
        call(),
        call(),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ])
    .with_steered((0..8).map(|i| steer(&format!("s{i}"))).collect())
    .with_max_tool_rounds(3)
    .run()
    .await;
    assert_eq!(outcome.reason, TurnEndReason::Completed);
}

#[tokio::test]
async fn the_injection_cap_keeps_the_ninth_message_out() {
    let (events, _outcome) = HarnessTurn::from_script(vec![
        ScriptedTurn::Text {
            chunks: vec!["first".into()],
            delay: None,
        },
        ScriptedTurn::Text {
            chunks: vec!["second".into()],
            delay: None,
        },
    ])
    .with_steered((0..9).map(|i| steer(&format!("s{i}"))).collect())
    .run()
    .await;
    let injected = events
        .iter()
        .filter(|e| {
            matches!(
                &e.event,
                SessionEvent::Message(m)
                    if m.role == MessageRole::User && text_of(m).starts_with('s')
            )
        })
        .count();
    assert_eq!(injected, 8, "the ninth message stays in the queue");
}
