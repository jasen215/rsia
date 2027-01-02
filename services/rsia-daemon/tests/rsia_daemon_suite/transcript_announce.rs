#![allow(dead_code, unused_imports)]
//! Live stream continuity and replay completeness (spec 60.8 AC-1, §3.1-§3.6).

use std::sync::Arc;

use rsia_core::EventStore;
use rsia_core::turn::SystemClock;
use rsia_daemon::{
    AttachmentHub, ConnectionAnnouncer, DaemonLog, NotificationQueue, SessionEventWriter,
    live_notifications, message_created_payload, replay_notification,
};
use rsia_protocol::{
    AgentMessageId, AgentMessageKind, ApprovalId, ApprovalStatus, ContentBlock, Event, EventId,
    EventKind, FileChangeId, HookEvent, HookId, MemoryId, MessageId, MessageRole, MessageSource,
    PROVIDER_RETRY_KIND, PlanId, PlanStatus, ProtocolVersion, SessionEvent, SessionHeader,
    SessionId, SessionMessage, Timestamp, ToolCallId, TurnEndReason, TurnId,
};
use rsia_storage::JsonlEventStore;
use rsia_testkit::TempDataDir;
use serde_json::json;

fn session() -> SessionId {
    SessionId::new()
}

fn message(
    role: MessageRole,
    content: Vec<ContentBlock>,
    call: Option<ToolCallId>,
    error: bool,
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
        error,
        Timestamp::from_millis(1),
    )
    .unwrap()
}

fn header() -> SessionHeader {
    SessionHeader {
        id: session(),
        format_version: 1,
        created_at: Timestamp::from_millis(1),
        cwd: None,
        parent_session_id: None,
        delegation_depth: 0,
        origin: "test".into(),
        agent_id: None,
        workspace_id: None,
        workspace_generation: None,
        preset_id: None,
        preset_generation: None,
        security_profile: None,
    }
}

/// One representative event per kind.
fn sample(kind: EventKind) -> SessionEvent {
    match kind {
        EventKind::Header => SessionEvent::Header(header()),
        EventKind::Message => SessionEvent::Message(message(
            MessageRole::User,
            vec![ContentBlock::Text {
                text: "hello".into(),
            }],
            None,
            false,
        )),
        EventKind::TurnStart => SessionEvent::TurnStart {
            turn_id: TurnId::new(),
            input_message_id: MessageId::new(),
        },
        EventKind::ContextBuilt => SessionEvent::ContextBuilt {
            turn_id: TurnId::new(),
            model_call_index: 0,
            context_hash: "context".into(),
            system_prompt_hash: "system".into(),
            snapshot_hash: None,
            tokens_estimated: 1,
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
        EventKind::TurnEnd => SessionEvent::TurnEnd {
            turn_id: TurnId::new(),
            reason: TurnEndReason::Completed,
            output_message_id: None,
            finish_reason: None,
            usage: None,
            error_code: None,
            abort_cause: None,
        },
        EventKind::Compaction => SessionEvent::Compaction {
            summary: "compacted".into(),
            shadowed_event_ids: Vec::new(),
            first_kept_event_id: None,
            tokens_before: 10,
            tokens_after: 2,
        },
        EventKind::Branch => SessionEvent::Branch {
            parent_session_id: session(),
            fork_event_id: None,
            inherited_cut: None,
        },
        EventKind::Reset => SessionEvent::Reset {
            reason: "reset".into(),
        },
        EventKind::Permission => SessionEvent::Permission {
            preset: "default".into(),
        },
        EventKind::Memory => SessionEvent::Memory {
            entry_id: MemoryId::new(),
            action: "add".into(),
        },
        EventKind::Approval => SessionEvent::approval(ApprovalId::new(), ApprovalStatus::Pending),
        EventKind::Rewind => SessionEvent::Rewind {
            to_event_id: EventId::new(),
        },
        EventKind::Plan => SessionEvent::Plan {
            plan_id: PlanId::new(),
            status: PlanStatus::Draft,
        },
        EventKind::Hook => SessionEvent::Hook {
            hook_id: HookId::new(),
            event: HookEvent::PostToolUse,
            decision: "allow".into(),
        },
        EventKind::FileChanged => SessionEvent::FileChanged {
            event_id: FileChangeId::new(),
            path: "src/lib.rs".into(),
        },
        EventKind::AgentMessage => SessionEvent::AgentMessage {
            message_id: AgentMessageId::new(),
            kind: AgentMessageKind::Notice,
        },
        EventKind::Custom => SessionEvent::Custom {
            kind: "session.archived".into(),
            payload: json!({"message": "archived"}),
            display: true,
        },
    }
}

fn event(seq: u64, event: SessionEvent) -> Event {
    Event {
        id: EventId::new(),
        session_id: session(),
        seq,
        event,
        causation_id: None,
        correlation_id: None,
        turn_context_id: None,
        created_at: Timestamp::from_millis(1),
    }
}

fn version() -> ProtocolVersion {
    ProtocolVersion { major: 1, minor: 0 }
}

#[tokio::test]
async fn live_notifications_are_contiguous_from_the_first_append() {
    let temp = TempDataDir::new("rsia-announce-");
    let store: Arc<dyn EventStore> = Arc::new(JsonlEventStore::open(temp.root().join("sessions")));
    let (outbound, mut inbound) = NotificationQueue::channel();
    let session = session();
    let log = Arc::new(DaemonLog::open(&temp.root().join("logs")).expect("the test log opens"));
    let hub = Arc::new(AttachmentHub::new(version(), Arc::new(SystemClock), log));
    let attachment = hub.attach(
        session,
        1,
        rsia_protocol::ClientId::new(),
        1,
        outbound,
        None,
    );
    hub.finish_replay(attachment.id, 0);
    let writer = SessionEventWriter::with_announcer(
        store,
        Arc::new(SystemClock),
        Some(Arc::new(ConnectionAnnouncer::new(Arc::clone(&hub)))),
    );

    let turn = TurnId::new();
    let call = ToolCallId::new();
    let events = vec![
        SessionEvent::TurnStart {
            turn_id: turn,
            input_message_id: MessageId::new(),
        },
        SessionEvent::Message(message(
            MessageRole::User,
            vec![ContentBlock::Text {
                text: "hello".into(),
            }],
            None,
            false,
        )),
        SessionEvent::Message(message(
            MessageRole::Assistant,
            vec![ContentBlock::ToolCall {
                id: call,
                name: "bash".into(),
                args: json!({"command": "ls"}),
            }],
            None,
            false,
        )),
        SessionEvent::Compaction {
            summary: "compacted".into(),
            shadowed_event_ids: Vec::new(),
            first_kept_event_id: None,
            tokens_before: 10,
            tokens_after: 2,
        },
        SessionEvent::Custom {
            kind: "session.archived".into(),
            payload: json!({"message": "archived"}),
            display: true,
        },
        SessionEvent::ContextBuilt {
            turn_id: turn,
            model_call_index: 0,
            context_hash: "context".into(),
            system_prompt_hash: "system".into(),
            snapshot_hash: None,
            tokens_estimated: 1,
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
    ];
    for event in events {
        writer.append(session, None, event).unwrap();
    }

    let mut frames = Vec::new();
    while let Ok(frame) = inbound.try_recv() {
        frames.push(frame);
    }
    let seqs: Vec<u64> = frames
        .iter()
        .map(|frame| frame.params["seq"].as_u64().unwrap())
        .collect();
    assert_eq!(seqs, vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(
        frames
            .iter()
            .map(|frame| frame.method.as_str())
            .collect::<Vec<_>>(),
        [
            "turn.started",
            "message.created",
            "message.created",
            "compaction.created",
            "notice.appended",
            "event.appended",
        ]
    );
}

#[test]
fn replay_maps_every_event_kind_to_a_notification_or_an_explicit_hole() {
    for kind in EventKind::ALL {
        let envelope = replay_notification(&event(1, sample(*kind)), version());
        let expected = matches!(
            kind,
            EventKind::Message
                | EventKind::TurnStart
                | EventKind::TurnEnd
                | EventKind::Compaction
                | EventKind::Custom
        );
        assert_eq!(envelope.is_some(), expected, "{kind:?}");
        if let Some(envelope) = envelope {
            assert_eq!(envelope.seq, Some(1));
        }
    }
}

#[test]
fn live_notifications_cover_every_kind() {
    for kind in EventKind::ALL {
        let envelopes = live_notifications(&event(9, sample(*kind)), version());
        assert!(!envelopes.is_empty(), "{kind:?}");
        assert_eq!(envelopes[0].seq, Some(9), "{kind:?}");
    }
}

#[test]
fn message_created_grades_by_role() {
    let system = message(
        MessageRole::System,
        vec![ContentBlock::Text {
            text: "system".into(),
        }],
        None,
        false,
    );
    let system_event = event(1, SessionEvent::Message(system));
    let envelopes = live_notifications(&system_event, version());
    assert_eq!(envelopes[0].method, "event.appended");
    assert_eq!(envelopes[0].payload["kind"], "message");

    let tool_call = ToolCallId::new();
    let tool = message(
        MessageRole::Tool,
        vec![ContentBlock::Text {
            text: "output".into(),
        }],
        Some(tool_call),
        true,
    );
    let payload = message_created_payload(&tool);
    assert_eq!(payload["role"], "tool");
    assert!(payload.get("content").is_none());
    assert_eq!(payload["tool_call_id"], json!(tool_call));
    assert_eq!(payload["is_error"], true);
    assert_eq!(payload["result"]["summary"], "output");
    assert_eq!(payload["result"]["bash"]["output_tail"], "output");
    assert_eq!(
        payload["result"]["bash"]["exit_code"],
        serde_json::Value::Null
    );
    assert_eq!(payload["result"]["bash"]["cancelled"], false);
}

#[test]
fn a_failed_assistant_message_carries_is_error() {
    let failed = message(
        MessageRole::Assistant,
        vec![ContentBlock::ToolCall {
            id: ToolCallId::new(),
            name: "fs.read".into(),
            args: json!({}),
        }],
        None,
        true,
    );
    let payload = message_created_payload(&failed);
    assert_eq!(payload["role"], "assistant");
    assert_eq!(payload["is_error"], true);
}

#[test]
fn a_one_megabyte_tool_output_stays_bounded() {
    let tool = message(
        MessageRole::Tool,
        vec![ContentBlock::Text {
            text: "x".repeat(1024 * 1024),
        }],
        Some(ToolCallId::new()),
        false,
    );
    let payload = message_created_payload(&tool);
    assert!(payload.get("content").is_none());
    let summary = payload["result"]["summary"].as_str().unwrap();
    assert!(summary.len() <= 4096);
    assert_eq!(payload["result"]["truncated"], true);
}

#[test]
fn compaction_and_notice_texts_are_capped() {
    let compressor = event(
        3,
        SessionEvent::Compaction {
            summary: "s".repeat(20_000),
            shadowed_event_ids: Vec::new(),
            first_kept_event_id: None,
            tokens_before: 1,
            tokens_after: 1,
        },
    );
    let envelope = replay_notification(&compressor, version()).unwrap();
    assert_eq!(
        envelope.payload["summary"].as_str().unwrap().len(),
        rsia_ui_model::project::COMPACTION_SUMMARY_MAX_BYTES
    );

    let notice = event(
        4,
        SessionEvent::Custom {
            kind: "session.archived".into(),
            payload: json!({"message": "n".repeat(20_000)}),
            display: true,
        },
    );
    let envelope = replay_notification(&notice, version()).unwrap();
    assert_eq!(
        envelope.payload["text"].as_str().unwrap().len(),
        rsia_ui_model::project::NOTICE_TEXT_MAX_BYTES
    );
}

#[test]
fn a_provider_retry_event_becomes_a_rebuildable_notice() {
    let event = event(
        7,
        SessionEvent::Custom {
            kind: PROVIDER_RETRY_KIND.into(),
            payload: json!({
                "attempts": 1,
                "message": "provider scheduled 1 retry; last failure: provider_unavailable (HTTP 429) from p/m"
            }),
            display: true,
        },
    );
    let live = live_notifications(&event, version());
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].method, "notice.appended");
    assert_eq!(live[0].payload["kind"], PROVIDER_RETRY_KIND);
    assert_eq!(
        live[0].payload["text"],
        "provider scheduled 1 retry; last failure: provider_unavailable (HTTP 429) from p/m"
    );
    assert_eq!(replay_notification(&event, version()).unwrap(), live[0]);
}
