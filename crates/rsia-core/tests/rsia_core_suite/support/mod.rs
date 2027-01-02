//! Builders shared by the surface projection tests.
#![allow(dead_code, unused_imports)]

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use rsia_protocol::{
    ContentBlock, Event, EventId, MessageId, MessageRole, MessageSource, SessionEvent,
    SessionHeader, SessionId, SessionMessage, Timestamp, ToolCallId,
};

/// Polls `future` once with a no-op waker, returning the resulting poll.
pub fn poll_once<F: Future + ?Sized>(future: &mut Pin<Box<F>>) -> Poll<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    future.as_mut().poll(&mut cx)
}

/// Polls a ready-on-first-poll future once and returns its output.
pub fn block_on_poll_once<F: Future>(future: F) -> F::Output {
    let mut boxed = Box::pin(future);
    match poll_once(&mut boxed) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("future was not ready after a single poll"),
    }
}

pub const BASE_MILLIS: i64 = 1_793_232_000_000;

pub fn event(seq: u64, event: SessionEvent) -> Event {
    Event::new(
        EventId::new(),
        SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
        seq,
        event,
        None,
        None,
        Timestamp::from_millis(BASE_MILLIS + seq as i64),
    )
    .unwrap()
}

pub fn header(seq: u64, format_version: u16) -> Event {
    event(
        seq,
        SessionEvent::Header(SessionHeader {
            id: SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
            format_version,
            created_at: Timestamp::from_millis(BASE_MILLIS),
            cwd: None,
            parent_session_id: None,
            delegation_depth: 0,
            origin: "cli".into(),
            agent_id: None,
            workspace_id: None,
            workspace_generation: None,
            preset_id: None,
            preset_generation: None,
            security_profile: None,
        }),
    )
}

pub fn text(text: &str) -> ContentBlock {
    ContentBlock::Text { text: text.into() }
}

pub fn message(
    seq: u64,
    role: MessageRole,
    content: Vec<ContentBlock>,
    tool_call_id: Option<ToolCallId>,
) -> Event {
    message_with_source(
        seq,
        role,
        content,
        MessageSource {
            producer: "agent".into(),
            form: None,
        },
        tool_call_id,
    )
}

pub fn message_with_source(
    seq: u64,
    role: MessageRole,
    content: Vec<ContentBlock>,
    source: MessageSource,
    tool_call_id: Option<ToolCallId>,
) -> Event {
    event(
        seq,
        SessionEvent::Message(
            SessionMessage::new(
                MessageId::new(),
                role,
                content,
                source,
                tool_call_id,
                false,
                Timestamp::from_millis(BASE_MILLIS + seq as i64),
            )
            .unwrap(),
        ),
    )
}

pub fn user(seq: u64, text_value: &str) -> Event {
    message(seq, MessageRole::User, vec![text(text_value)], None)
}

pub fn assistant(seq: u64, content: Vec<ContentBlock>) -> Event {
    message(seq, MessageRole::Assistant, content, None)
}

pub fn system(seq: u64, text_value: &str) -> Event {
    message(seq, MessageRole::System, vec![text(text_value)], None)
}

pub fn custom(seq: u64, display: bool) -> Event {
    event(
        seq,
        SessionEvent::Custom {
            kind: "todo.updated".into(),
            payload: serde_json::json!({ "n": seq }),
            display,
        },
    )
}

pub fn permission(seq: u64) -> Event {
    event(
        seq,
        SessionEvent::Permission {
            preset: "default".into(),
        },
    )
}

pub fn approval(seq: u64) -> Event {
    event(
        seq,
        SessionEvent::approval(
            rsia_protocol::ApprovalId::new(),
            rsia_protocol::ApprovalStatus::Pending,
        ),
    )
}

pub fn plan(seq: u64) -> Event {
    event(
        seq,
        SessionEvent::Plan {
            plan_id: rsia_protocol::PlanId::new(),
            status: rsia_protocol::PlanStatus::Draft,
        },
    )
}

pub fn memory(seq: u64) -> Event {
    event(
        seq,
        SessionEvent::Memory {
            entry_id: rsia_protocol::MemoryId::new(),
            action: "add".into(),
        },
    )
}

pub fn tool_call(seq: u64, id: ToolCallId, name: &str) -> Event {
    message(
        seq,
        MessageRole::Assistant,
        vec![ContentBlock::ToolCall {
            id,
            name: name.into(),
            args: serde_json::json!({}),
        }],
        None,
    )
}

pub fn tool_result(seq: u64, id: ToolCallId) -> Event {
    message(seq, MessageRole::Tool, vec![text("ok")], Some(id))
}

pub fn reset(seq: u64) -> Event {
    event(
        seq,
        SessionEvent::Reset {
            reason: "user".into(),
        },
    )
}

pub fn branch(seq: u64, inherited_cut: Option<EventId>) -> Event {
    event(
        seq,
        SessionEvent::Branch {
            parent_session_id: SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
            fork_event_id: None,
            inherited_cut,
        },
    )
}

pub fn compaction(seq: u64, shadowed: Vec<EventId>, first_kept: Option<EventId>) -> Event {
    event(
        seq,
        SessionEvent::Compaction {
            summary: "summary".into(),
            shadowed_event_ids: shadowed,
            first_kept_event_id: first_kept,
            tokens_before: 10,
            tokens_after: 5,
        },
    )
}

pub fn call_id() -> ToolCallId {
    ToolCallId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1E").unwrap()
}

pub mod fs;
pub mod gate_fixtures;
pub mod policy;
pub mod policy_clock;
pub mod proxy;
pub mod sandbox;
pub mod session;
pub mod shell;
pub mod ssh;
pub mod tools;
