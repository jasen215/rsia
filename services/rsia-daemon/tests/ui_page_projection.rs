#![allow(dead_code, unused_imports)]
//! The pure `session.ui_page` projection and paging contract (spec 60.0 §5).

use std::collections::BTreeSet;

use rsia_core::domain::{Session, SessionStatus};
use rsia_daemon::ui_page::{UiPageRequest, build_ui_page};
use rsia_protocol::ui_page::{
    NoticeLevelWire, ToolStatusWire, UiFactsWire, UiNodeKindWire, UiPageWire,
};
use rsia_protocol::{
    AgentId, ClientId, ContentBlock, ErrorCode, Event, EventId, MessageId, MessageRole,
    MessageSource, PROVIDER_RETRY_KIND, PresetId, SessionEvent, SessionId, SessionMessage,
    Timestamp, ToolCallId, TurnEndReason, TurnId, WorkspaceId,
};

const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";

fn session_id() -> SessionId {
    SessionId::parse(SESSION).expect("valid test session id")
}

fn event(seq: u64, event: SessionEvent) -> Event {
    Event::new(
        EventId::new(),
        session_id(),
        seq,
        event,
        None,
        None,
        Timestamp::from_millis(10 + i64::try_from(seq).expect("small seq")),
    )
    .expect("valid test event")
}

fn user_message(seq: u64) -> Event {
    user_message_with_producer(seq, "client", &format!("message {seq}"))
}

fn user_message_with_producer(seq: u64, producer: &str, text: &str) -> Event {
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text {
            text: text.to_string(),
        }],
        MessageSource {
            producer: producer.into(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(10 + i64::try_from(seq).expect("small seq")),
    )
    .expect("valid user message");
    event(seq, SessionEvent::Message(message))
}

fn conversation_events(range: std::ops::RangeInclusive<u64>) -> Vec<Event> {
    range.map(user_message).collect()
}

fn tool_call(name: &str, id: ToolCallId) -> ContentBlock {
    ContentBlock::ToolCall {
        id,
        name: name.into(),
        args: serde_json::json!({ "path": "README.md" }),
    }
}

fn assistant_message(seq: u64, content: Vec<ContentBlock>) -> Event {
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::Assistant,
        content,
        MessageSource {
            producer: "model".into(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(10 + i64::try_from(seq).expect("small seq")),
    )
    .expect("valid assistant message");
    event(seq, SessionEvent::Message(message))
}

fn tool_message(
    seq: u64,
    call_id: ToolCallId,
    text: &str,
    is_error: bool,
    producer: &str,
) -> Event {
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::Tool,
        vec![ContentBlock::Text { text: text.into() }],
        MessageSource {
            producer: producer.into(),
            form: None,
        },
        Some(call_id),
        is_error,
        Timestamp::from_millis(10 + i64::try_from(seq).expect("small seq")),
    )
    .expect("valid tool message");
    event(seq, SessionEvent::Message(message))
}

fn assistant_error_message(seq: u64, text: Option<&str>) -> Event {
    let content = text.map_or_else(Vec::new, |text| {
        vec![ContentBlock::Text { text: text.into() }]
    });
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::Assistant,
        content,
        MessageSource {
            producer: "model".into(),
            form: None,
        },
        None,
        true,
        Timestamp::from_millis(10 + i64::try_from(seq).expect("small seq")),
    )
    .expect("valid failed assistant message");
    event(seq, SessionEvent::Message(message))
}

fn session_row(last_seq: u64) -> Session {
    Session {
        id: session_id(),
        agent_id: AgentId::parse("agent-a").unwrap(),
        workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
        workspace_generation: 1,
        client_id: ClientId::new(),
        preset_id: PresetId::new(),
        preset_generation: 1,
        preset_prompt_hash: "0".repeat(64),
        format_version: 1,
        parent_session_id: None,
        origin: None,
        status: SessionStatus::Active,
        last_seq,
        created_at: Timestamp::from_millis(1),
        last_active_at: Timestamp::from_millis(1),
        security_profile: None,
    }
}

fn page_for(
    events: &[Event],
    session: &Session,
    before_seq: Option<u64>,
    limit: usize,
) -> UiPageWire {
    build_ui_page(UiPageRequest {
        session,
        events,
        active_turn: None,
        title: "demo".into(),
        facts: UiFactsWire::default(),
        before_seq,
        limit,
    })
}

#[test]
fn the_page_is_a_consistent_prefix_and_pages_backwards_without_gaps() {
    let events = conversation_events(1..=120); // 120 user messages, one per seq
    let session = session_row(120);
    let first = page_for(&events, &session, None, 50);
    assert_eq!(first.last_seq, 120);
    assert_eq!(first.nodes.len(), 50);
    assert!(first.nodes.windows(2).all(|w| w[0].seq <= w[1].seq));
    assert!(first.has_more);
    let older = page_for(&events, &session, first.next_before_seq, 50);
    let ids: BTreeSet<_> = first
        .nodes
        .iter()
        .chain(older.nodes.iter())
        .map(|n| n.id.clone())
        .collect();
    assert_eq!(ids.len(), first.nodes.len() + older.nodes.len());
}

#[test]
fn nodes_above_last_seq_are_never_returned() {
    let events = conversation_events(1..=10);
    let session = session_row(6);
    let page = page_for(&events, &session, None, 50);
    assert!(page.nodes.iter().all(|node| node.seq <= 6));
    assert_eq!(page.last_seq, 6);
}

#[test]
fn a_tool_call_without_a_result_is_unknown_after_its_turn_ends() {
    // assistant message with a ToolCall block at seq 2, turn.end at seq 3, no tool message.
    let call_id = ToolCallId::new();
    let events = vec![
        assistant_message(2, vec![tool_call("read", call_id)]),
        event(
            3,
            SessionEvent::TurnEnd {
                turn_id: TurnId::new(),
                reason: TurnEndReason::Completed,
                output_message_id: None,
                finish_reason: None,
                usage: None,
                error_code: None,
                abort_cause: None,
            },
        ),
    ];
    let page = page_for(&events, &session_row(3), None, 50);
    assert!(matches!(
        page.nodes.last().unwrap().kind,
        UiNodeKindWire::ToolCall {
            status: ToolStatusWire::Unknown,
            ..
        }
    ));
}

#[test]
fn nodes_sharing_the_page_boundary_seq_are_not_split() {
    // two tool-call nodes at seq 5, limit 1.
    let events = vec![assistant_message(
        5,
        vec![
            tool_call("read", ToolCallId::new()),
            tool_call("grep", ToolCallId::new()),
        ],
    )];
    let page = page_for(&events, &session_row(5), None, 1);
    assert_eq!(page.nodes.len(), 2);
    assert_eq!(page.next_before_seq, Some(5));
}

#[test]
fn the_title_is_the_first_user_line_or_the_short_session_id() {
    let events = conversation_events(1..=2);
    let session = session_row(2);
    let title = rsia_daemon::ui_page::derive_title(&session, &events);
    assert_eq!(title, "message 1");

    let title = rsia_daemon::ui_page::derive_title(&session, &[]);
    assert_eq!(title, "01JCE7Y8");
}

#[test]
fn a_kernel_todo_follow_up_never_becomes_the_title() {
    let events = vec![
        user_message_with_producer(
            1,
            rsia_core::todo::TODO_FOLLOW_UP_PRODUCER,
            "auto: keep going",
        ),
        user_message_with_producer(2, "client", "real first line"),
    ];
    let session = session_row(2);
    let title = rsia_daemon::ui_page::derive_title(&session, &events);
    assert_eq!(title, "real first line");
}

#[test]
fn a_tool_result_updates_the_same_call_node() {
    let call_id = ToolCallId::new();
    let events = vec![
        assistant_message(1, vec![tool_call("read", call_id)]),
        tool_message(2, call_id, "the file", false, "tool"),
    ];
    let page = page_for(&events, &session_row(2), None, 50);
    let node = page
        .nodes
        .iter()
        .find(|node| node.id == format!("call:{call_id}"))
        .expect("the call node exists");
    assert!(matches!(
        &node.kind,
        UiNodeKindWire::ToolCall {
            status: ToolStatusWire::Ok,
            result_summary,
            ..
        } if result_summary == "the file"
    ));
    assert_eq!(node.revision, 2);
}

#[test]
fn an_active_turn_leaves_its_pending_call_running() {
    let turn_id = TurnId::new();
    let events = vec![
        event(
            1,
            SessionEvent::TurnStart {
                turn_id,
                input_message_id: MessageId::new(),
            },
        ),
        assistant_message(2, vec![tool_call("read", ToolCallId::new())]),
    ];
    let page = build_ui_page(UiPageRequest {
        session: &session_row(2),
        events: &events,
        active_turn: Some(turn_id),
        title: "demo".into(),
        facts: UiFactsWire::default(),
        before_seq: None,
        limit: 50,
    });
    assert!(matches!(
        page.nodes.last().unwrap().kind,
        UiNodeKindWire::ToolCall {
            status: ToolStatusWire::Running,
            ..
        }
    ));
}

#[test]
fn compaction_and_displayed_custom_events_become_nodes() {
    let events = vec![
        event(
            1,
            SessionEvent::Compaction {
                summary: "short".into(),
                shadowed_event_ids: Vec::new(),
                first_kept_event_id: None,
                tokens_before: 900,
                tokens_after: 100,
            },
        ),
        event(
            2,
            SessionEvent::Custom {
                kind: "todo.updated".into(),
                payload: serde_json::json!({ "message": "careful" }),
                display: true,
            },
        ),
        event(
            3,
            SessionEvent::Custom {
                kind: "audit".into(),
                payload: serde_json::json!({}),
                display: false,
            },
        ),
    ];
    let page = page_for(&events, &session_row(3), None, 50);
    assert_eq!(page.nodes.len(), 2);
    assert!(matches!(
        &page.nodes[0].kind,
        UiNodeKindWire::Compaction {
            summary,
            tokens_before: 900,
            ..
        } if summary == "short"
    ));
    assert!(matches!(
        &page.nodes[1].kind,
        UiNodeKindWire::Notice { text, .. } if text == "careful"
    ));
}

#[test]
fn a_failed_assistant_message_projects_no_error_field() {
    let page = page_for(
        &[assistant_error_message(1, Some("provider overloaded"))],
        &session_row(1),
        None,
        50,
    );
    assert_eq!(page.nodes.len(), 1);
    let UiNodeKindWire::AssistantMessage { blocks, error, .. } = &page.nodes[0].kind else {
        panic!("expected an assistant message");
    };
    assert_eq!(blocks.len(), 1);
    assert!(error.is_none(), "the body is not an error message");

    let page = page_for(
        &[assistant_error_message(1, None)],
        &session_row(1),
        None,
        50,
    );
    assert!(
        page.nodes.is_empty(),
        "an empty failed message has no bubble; the turn.end notice carries the failure"
    );
}

#[test]
fn a_failed_turn_end_projects_an_error_notice() {
    let turn = TurnId::new();
    let events = vec![
        event(
            1,
            SessionEvent::TurnStart {
                turn_id: turn,
                input_message_id: MessageId::new(),
            },
        ),
        event(
            2,
            SessionEvent::TurnEnd {
                turn_id: turn,
                reason: TurnEndReason::Failed,
                output_message_id: None,
                finish_reason: None,
                usage: None,
                error_code: Some(ErrorCode::InternalError),
                abort_cause: None,
            },
        ),
    ];
    let page = page_for(&events, &session_row(2), None, 50);

    assert_eq!(page.nodes.len(), 1);
    let node = &page.nodes[0];
    assert_eq!(node.id, format!("event:{}", events[1].id));
    assert_eq!(node.seq, 2);
    assert_eq!(node.turn_id, Some(turn));
    assert!(matches!(
        &node.kind,
        UiNodeKindWire::Notice {
            level: NoticeLevelWire::Error,
            text,
        } if text == "turn failed: internal_error"
    ));
}

#[test]
fn bash_cancellation_is_not_guessed_from_the_producer() {
    let call_id = ToolCallId::new();
    let events = vec![
        assistant_message(1, vec![tool_call("bash", call_id)]),
        tool_message(
            2,
            call_id,
            &serde_json::json!({
                "exit_code": 0,
                "output": "done",
            })
            .to_string(),
            false,
            "cancelled:kernel:tool",
        ),
    ];
    let page = page_for(&events, &session_row(2), None, 50);
    let node = page
        .nodes
        .iter()
        .find(|node| node.id == format!("call:{call_id}"))
        .expect("the bash node exists");
    let UiNodeKindWire::BashExecution {
        command,
        output_tail,
        exit_code,
        cancelled,
        ..
    } = &node.kind
    else {
        panic!("expected a bash execution, got {:?}", node.kind);
    };
    assert!(command.is_empty(), "the args carry no command");
    assert_eq!(output_tail, "done");
    assert_eq!(*exit_code, Some(0));
    assert!(!cancelled, "a tool message carries no cancellation signal");
}

fn snapshot_message(seq: u64, text: &str) -> Event {
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text {
            text: text.to_string(),
        }],
        MessageSource {
            producer: "kernel:snapshot".into(),
            form: Some(rsia_protocol::ContextForm::Snapshot),
        },
        None,
        false,
        Timestamp::from_millis(10 + i64::try_from(seq).expect("small seq")),
    )
    .expect("valid snapshot message");
    event(seq, SessionEvent::Message(message))
}

#[test]
fn runtime_context_snapshots_stay_out_of_the_transcript() {
    let events = vec![
        user_message(1),
        snapshot_message(2, "Current runtime context. This snapshot replaces ..."),
        user_message(3),
    ];
    let page = page_for(&events, &session_row(3), None, 50);
    assert_eq!(page.nodes.len(), 2, "the snapshot must not become a node");
    let texts: Vec<_> = page
        .nodes
        .iter()
        .filter_map(|node| match &node.kind {
            UiNodeKindWire::UserMessage { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(texts, vec!["message 1", "message 3"]);
}

#[test]
fn a_provider_retry_event_projects_a_warning_notice() {
    let events = vec![event(
        1,
        SessionEvent::Custom {
            kind: PROVIDER_RETRY_KIND.into(),
            payload: serde_json::json!({
                "attempts": 1,
                "message": "provider scheduled 1 retry; last failure: provider_unavailable (HTTP 429) from p/m"
            }),
            display: true,
        },
    )];
    let session = session_row(1);
    let page = page_for(&events, &session, None, 50);
    assert!(page.nodes.iter().any(|node| matches!(
        &node.kind,
        UiNodeKindWire::Notice {
            level: NoticeLevelWire::Warning,
            text,
        } if text.starts_with("provider scheduled 1 retry")
    )));
}
