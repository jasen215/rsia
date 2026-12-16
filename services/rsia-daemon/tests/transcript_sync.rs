#![allow(dead_code, unused_imports)]
//! AC-1 and AC-8: the live stream is contiguous and replay rebuilds the page.

use std::sync::Arc;

use rsia_core::EventStore;
use rsia_core::domain::{Session, SessionStatus};
use rsia_core::turn::SystemClock;
use rsia_daemon::ui_page::{UiPageRequest, build_ui_page};
use rsia_daemon::{
    AttachmentHub, ConnectionAnnouncer, DaemonLog, NotificationQueue, SessionEventWriter,
    replay_notification,
};
use rsia_protocol::ui_page::UiFactsWire;
use rsia_protocol::{
    AgentId, ClientId, ContentBlock, ErrorCode, Event, EventId, MessageId, MessageRole,
    MessageSource, PresetId, ProtocolVersion, SessionEvent, SessionId, SessionMessage, Timestamp,
    ToolCallId, TurnEndReason, TurnId, WorkspaceId,
};
use rsia_storage::JsonlEventStore;
use rsia_testkit::TempDataDir;
use rsia_ui_model::{Mapper, NoticeLevel, UiFacts, UiNodeKind, UiPage};
use serde_json::json;

const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";

fn session_id() -> SessionId {
    SessionId::parse(SESSION).expect("valid session id")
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
    .expect("valid event")
}

fn message(
    role: MessageRole,
    content: Vec<ContentBlock>,
    call: Option<ToolCallId>,
) -> SessionMessage {
    SessionMessage::new(
        MessageId::new(),
        role,
        content,
        MessageSource {
            producer: "test".into(),
            form: None,
        },
        call,
        false,
        Timestamp::from_millis(1),
    )
    .expect("valid message")
}

#[test]
fn replay_rebuilds_the_same_nodes_as_the_page() {
    let turn = TurnId::new();
    let call = ToolCallId::new();
    let mut log = Vec::new();
    log.push(event(
        1,
        SessionEvent::Message(message(
            MessageRole::User,
            vec![ContentBlock::Text {
                text: "hello".into(),
            }],
            None,
        )),
    ));
    log.push(event(
        2,
        SessionEvent::TurnStart {
            turn_id: turn,
            input_message_id: MessageId::new(),
        },
    ));
    log.push(event(
        3,
        SessionEvent::Message(message(
            MessageRole::Assistant,
            vec![
                ContentBlock::Text {
                    text: "working".into(),
                },
                ContentBlock::ToolCall {
                    id: call,
                    name: "bash".into(),
                    args: json!({"command": "ls"}),
                },
            ],
            None,
        )),
    ));
    log.push(event(
        4,
        SessionEvent::Message(message(
            MessageRole::Tool,
            vec![ContentBlock::Text {
                text: "output".into(),
            }],
            Some(call),
        )),
    ));
    log.push(event(
        5,
        SessionEvent::Compaction {
            summary: "compacted".into(),
            shadowed_event_ids: Vec::new(),
            first_kept_event_id: None,
            tokens_before: 10,
            tokens_after: 2,
        },
    ));
    log.push(event(
        6,
        SessionEvent::Custom {
            kind: "session.archived".into(),
            payload: json!({"message": "archived"}),
            display: true,
        },
    ));
    log.push(event(
        7,
        SessionEvent::Message(message(
            MessageRole::System,
            vec![ContentBlock::Text {
                text: "system".into(),
            }],
            None,
        )),
    ));
    log.push(event(
        8,
        SessionEvent::TurnEnd {
            turn_id: turn,
            reason: TurnEndReason::Completed,
            output_message_id: None,
            finish_reason: None,
            usage: None,
            error_code: None,
            abort_cause: None,
        },
    ));

    let session = session_row(8);
    let page = build_ui_page(UiPageRequest {
        session: &session,
        events: &log,
        active_turn: None,
        title: "test".into(),
        facts: UiFactsWire::default(),
        before_seq: None,
        limit: 50,
    });
    let page = rsia_ui_model::wire::from_wire(page).expect("page decodes");

    let mut client = UiPage {
        session_id: session_id(),
        agent_id: session.agent_id,
        workspace_id: session.workspace_id,
        title: String::new(),
        security_profile: None,
        last_seq: 0,
        nodes: Vec::new(),
        facts: UiFacts::default(),
        has_more: false,
        next_before_seq: None,
    };
    let mut mapper = Mapper::new();
    let version = ProtocolVersion { major: 1, minor: 0 };
    for event in &log {
        if let Some(envelope) = replay_notification(event, version) {
            mapper.apply(&mut client, &envelope);
        }
    }

    assert_eq!(
        client.nodes.len(),
        page.nodes.len(),
        "replay and page produce the same number of nodes"
    );
    for expected in &page.nodes {
        let actual = client
            .nodes
            .iter()
            .find(|node| node.id == expected.id)
            .unwrap_or_else(|| panic!("missing replayed node {}", expected.id));
        assert_eq!(actual.seq, expected.seq, "{}", expected.id);
        assert_eq!(actual.kind, expected.kind, "{}", expected.id);
    }
}

#[tokio::test]
async fn two_hundred_events_keep_the_live_seq_contiguous() {
    let temp = TempDataDir::new("rsia-live-");
    let store: Arc<dyn EventStore> = Arc::new(JsonlEventStore::open(temp.root().join("sessions")));
    let (outbound, mut inbound) = NotificationQueue::channel();
    let session = session_id();
    let log = Arc::new(DaemonLog::open(&temp.root().join("logs")).expect("the test log opens"));
    let hub = Arc::new(AttachmentHub::new(
        ProtocolVersion { major: 1, minor: 0 },
        Arc::new(SystemClock),
        log,
    ));
    let attachment = hub.attach(session, 1, ClientId::new(), 1, outbound, None);
    hub.finish_replay(attachment.id, 0);
    let writer = SessionEventWriter::with_announcer(
        store,
        Arc::new(SystemClock),
        Some(Arc::new(ConnectionAnnouncer::new(Arc::clone(&hub)))),
    );

    for index in 0..200_u64 {
        let event = match index % 3 {
            0 => SessionEvent::Custom {
                kind: "session.archived".into(),
                payload: json!({"message": format!("n{index}")}),
                display: index % 2 == 0,
            },
            1 => SessionEvent::Message(message(
                MessageRole::User,
                vec![ContentBlock::Text {
                    text: format!("m{index}"),
                }],
                None,
            )),
            _ => SessionEvent::ContextBuilt {
                turn_id: TurnId::new(),
                model_call_index: 0,
                context_hash: "c".into(),
                system_prompt_hash: "s".into(),
                snapshot_hash: None,
                tokens_estimated: 0,
                segments: Vec::new(),
                truncated: Vec::new(),
                tool_table_tokens: None,
                truncated_total: None,
                deduped: Vec::new(),
                skill_skipped: Vec::new(),
                model_context_window: None,
                model_input_limit: None,
                model_output_reservation: None,
                model_window_source: None,
                model_input_source: None,
                model_limit_source: None,
                estimate_ratio: None,
                estimate_factor: None,
                fallback: None,
                observed_above_window: None,
                catalog_status: None,
                model_capability_vision_source: None,
                history_first_seq: None,
                history_last_seq: None,
                history_entry_count: None,
                history_wire_message_count: None,
                history_prefix_hash: None,
                prefix_state: None,
            },
        };
        writer.append(session, None, event).expect("append");
    }

    let mut seqs = Vec::new();
    while let Ok(frame) = inbound.try_recv() {
        seqs.push(frame.params["seq"].as_u64().expect("session seq"));
    }
    assert_eq!(seqs, (1..=200).collect::<Vec<_>>());
}

#[test]
fn a_failed_turn_end_replays_the_same_notice_as_the_page() {
    let turn = TurnId::new();
    let log = vec![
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
    let session = session_row(2);
    let page = build_ui_page(UiPageRequest {
        session: &session,
        events: &log,
        active_turn: None,
        title: "test".into(),
        facts: UiFactsWire::default(),
        before_seq: None,
        limit: 50,
    });
    let page = rsia_ui_model::wire::from_wire(page).expect("page decodes");

    let mut client = UiPage {
        session_id: session_id(),
        agent_id: session.agent_id,
        workspace_id: session.workspace_id,
        title: String::new(),
        security_profile: None,
        last_seq: 0,
        nodes: Vec::new(),
        facts: UiFacts::default(),
        has_more: false,
        next_before_seq: None,
    };
    let mut mapper = Mapper::new();
    let version = ProtocolVersion { major: 1, minor: 0 };
    for event in &log {
        if let Some(envelope) = replay_notification(event, version) {
            mapper.apply(&mut client, &envelope);
        }
    }

    assert_eq!(client.nodes.len(), 1);
    let notice = &client.nodes[0];
    assert_eq!(notice.id.0, format!("event:{}", log[1].id));
    assert_eq!(notice.seq, 2);
    assert_eq!(notice.turn_id, Some(turn));
    assert!(matches!(
        &notice.kind,
        UiNodeKind::Notice {
            level: NoticeLevel::Error,
            text,
        } if text == "turn failed: internal_error"
    ));
    assert_eq!(client.nodes, page.nodes, "live replay and the page agree");
}
