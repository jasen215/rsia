//! Shared fixtures for the `rsia-ui-model` integration tests.

#![allow(dead_code, unused_imports)]

use rsia_protocol::{
    AgentId, EventId, MessageId, NotificationEnvelope, SessionId, Timestamp, TurnId, WorkspaceId,
};
use rsia_ui_model::{
    NoticeLevel, TodoItemView, TodoStatus, TodoView, UiBlock, UiNode, UiNodeId, UiNodeKind, UiPage,
};
use serde_json::Value;

/// The fixture turn id used by notification tests.
pub const TURN: &str = "01JCE7Y8Z6QK4M2N8V3T5B9Y1A";
/// A second turn id for the step-cursor tests.
pub const TURN2: &str = "01JCE7Y8Z6QK4M2N8V3T5B9Y1B";
/// The fixture message id used by notification tests.
pub const MSG: &str = "01JCE7Y8Z6QK4M2N8V3T5B9Z1A";
/// The fixture tool-call id used by notification tests.
pub const CALL: &str = "01JCE7Y8Z6QK4M2N8V3T5B9C1A";

/// A fixed session id for notification fixtures.
pub fn session_id() -> SessionId {
    SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").expect("fixture session id")
}

/// A session-scoped notification with a deterministic event id.
pub fn session_envelope(
    method: &str,
    event_seed: u64,
    seq: u64,
    payload: Value,
) -> NotificationEnvelope {
    NotificationEnvelope::session(
        method,
        "2026-11-05",
        EventId::parse(&format!("01JCE7Y8Z6QK4M2N8V3T5B9X{event_seed:02}"))
            .expect("fixture event id"),
        session_id(),
        seq,
        Timestamp::from_millis(0),
        payload,
    )
}

/// A stream-scoped assistant delta; production deltas carry no `seq`.
pub fn stream_envelope(method: &str, event_seed: u64, payload: Value) -> NotificationEnvelope {
    NotificationEnvelope::stream(
        method,
        "2026-11-05",
        EventId::parse(&format!("01JCE7Y8Z6QK4M2N8V3T5B9X{event_seed:02}"))
            .expect("fixture event id"),
        session_id(),
        TurnId::parse(TURN).expect("fixture turn id"),
        MessageId::parse(MSG).expect("fixture message id"),
        1,
        Timestamp::from_millis(0),
        payload,
    )
}

/// Concatenates the text carried by an assistant node's blocks.
pub fn node_text(node: &UiNode) -> String {
    match &node.kind {
        UiNodeKind::AssistantMessage { blocks, .. } => blocks
            .iter()
            .map(|block| match block {
                UiBlock::Text(text) | UiBlock::Reasoning(text) => text.as_str(),
            })
            .collect(),
        other => panic!("expected an assistant message node, got {other:?}"),
    }
}

/// A page with no nodes and no facts.
pub fn empty_page() -> UiPage {
    UiPage {
        session_id: SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").expect("fixture session id"),
        agent_id: AgentId::parse("agent-a").expect("fixture agent id"),
        workspace_id: WorkspaceId::parse("workspace-a").expect("fixture workspace id"),
        title: "fixture".into(),
        security_profile: None,
        last_seq: 0,
        nodes: Vec::new(),
        facts: Default::default(),
        has_more: false,
        next_before_seq: None,
    }
}

/// A page with an empty todo list at `version`.
pub fn empty_page_with_todo(version: u64) -> UiPage {
    let mut page = empty_page();
    page.facts.todo = Some(TodoView {
        version,
        items: Vec::new(),
        fingerprint: format!("todo-{version}"),
    });
    page
}

/// A page carrying one `Unsupported` node per `(seq, id, revision)` tuple,
/// sorted by `(seq, id)` with `last_seq` at the highest seq.
pub fn page_with(nodes: &[(u64, &str, u32)]) -> UiPage {
    let mut page = empty_page();
    let mut nodes: Vec<UiNode> = nodes
        .iter()
        .map(|&(seq, id, revision)| UiNode {
            id: UiNodeId(id.into()),
            seq,
            turn_id: None,
            created_at: Timestamp::from_millis(0),
            revision,
            kind: UiNodeKind::Unsupported {
                kind: "test".into(),
            },
        })
        .collect();
    nodes.sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.id.0.cmp(&b.id.0)));
    page.last_seq = nodes.iter().map(|node| node.seq).max().unwrap_or(0);
    page.nodes = nodes;
    page
}

/// One todo item.
pub fn item(content: &str, status: TodoStatus) -> TodoItemView {
    TodoItemView {
        content: content.into(),
        status,
    }
}

/// A page carrying one user message, one notice, and one unknown node, in
/// ascending seq order. Every surface maps this same page.
pub fn fixture_page() -> UiPage {
    let mut page = empty_page();
    page.nodes = vec![
        node(
            "m-1",
            1,
            UiNodeKind::UserMessage {
                text: "hello".into(),
                producer: "user".into(),
                attachments: Vec::new(),
            },
        ),
        node(
            "n-1",
            2,
            UiNodeKind::Notice {
                level: NoticeLevel::Info,
                text: "note".into(),
            },
        ),
        node(
            "x-1",
            3,
            UiNodeKind::Unsupported {
                kind: "future".into(),
            },
        ),
    ];
    page.last_seq = 3;
    page
}

fn node(id: &str, seq: u64, kind: UiNodeKind) -> UiNode {
    UiNode {
        id: UiNodeId(id.into()),
        seq,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind,
    }
}
