//! Reading one served turn: its notices, its log, and its paired results.
//!
//! A fixture serves requests through the real method layer, so a turn's
//! progress is spread over the connection's notification queue and the session
//! log. Every turn-level integration test reads both the same way through
//! here, so two binaries cannot drift on what "the turn finished" means.

use std::time::Duration;

use rsia_core::EventStore as _;
use rsia_daemon::{Handler as _, RequestMeta};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{
    ContentBlock, ErrorCode, Event, MessageRole, Notification, SessionEvent, SessionMessage,
    ToolCallId, TurnEndReason, TurnId,
};
use tokio::time::timeout;

use super::method_fixture::{Fixture, receipt_turn_id, user_message};

/// One frozen tool call with a fresh id.
pub fn tool_call(name: &str, args: serde_json::Value) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new(name).expect("a non-empty tool id"),
        args,
    )
}

/// Starts one turn for `fixture`'s session and returns its id.
pub async fn start_turn(fixture: &Fixture, text: &str) -> TurnId {
    let handler = fixture.handler();
    let (params, _) = user_message(text);
    let receipt = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start is served");
    receipt_turn_id(&receipt)
}

/// Reads notifications until one with `method` arrives, returning everything
/// read so far.
pub async fn read_until(fixture: &mut Fixture, method: &str) -> Vec<Notification> {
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
pub async fn read_to_finish(fixture: &mut Fixture) -> Vec<Notification> {
    read_until(fixture, "turn.finished").await
}

/// Every event of the last turn in `fixture`'s session log.
pub fn last_turn_events(fixture: &Fixture) -> Vec<Event> {
    let events = fixture.events();
    let start = events
        .iter()
        .rposition(|event| matches!(event.event, SessionEvent::TurnStart { .. }))
        .expect("the log carries turn.start");
    events[start..].to_vec()
}

/// Every `role=Tool` message in `events`.
pub fn tool_messages(events: &[Event]) -> Vec<SessionMessage> {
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

/// The parsed JSON body of a tool message.
pub fn tool_body(message: &SessionMessage) -> serde_json::Value {
    let text = message
        .content
        .iter()
        .find_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .expect("a tool message carries text");
    serde_json::from_str(text).expect("a tool result is JSON")
}

/// The `turn.end` reason of `events`.
pub fn end_reason(events: &[Event]) -> (TurnEndReason, Option<ErrorCode>) {
    match &events.last().expect("turn.end closes the log").event {
        SessionEvent::TurnEnd {
            reason, error_code, ..
        } => (*reason, *error_code),
        other => panic!("the last event is turn.end, got {other:?}"),
    }
}
