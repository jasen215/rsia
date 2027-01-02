#![allow(dead_code, unused_imports)]
//! `session.attach` replay at the method layer (spec p27.3 AC-3, AC-4, AC-14).

#![cfg(unix)]

use crate::support;

use std::sync::Arc;
use std::time::Duration;

use rsia_daemon::session::{SessionAttachHandler, SessionDetachHandler, SessionListHandler};
use rsia_daemon::{
    ATTACHMENT_QUEUE_CAPACITY, ConnectionContext, Handler, NotificationQueue, RequestMeta,
};
use rsia_protocol::{
    MessageId, MessageRole, MessageSource, Notification, SessionEvent, SessionMessage, Timestamp,
    TurnEndReason, TurnId,
};
use rsia_storage::registry::Registry;
use serde_json::json;
use support::method_fixture::Fixture;
use tokio::time::timeout;

fn turn_start(turn_id: TurnId) -> SessionEvent {
    SessionEvent::TurnStart {
        turn_id,
        input_message_id: MessageId::new(),
    }
}

fn turn_end(turn_id: TurnId) -> SessionEvent {
    SessionEvent::TurnEnd {
        turn_id,
        reason: TurnEndReason::Completed,
        output_message_id: None,
        finish_reason: None,
        usage: None,
        error_code: None,
        abort_cause: None,
    }
}

fn message() -> SessionEvent {
    SessionEvent::Message(
        SessionMessage::new(
            MessageId::new(),
            MessageRole::User,
            Vec::new(),
            MessageSource {
                producer: "client".into(),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(1),
        )
        .unwrap(),
    )
}

fn context_built(turn_id: TurnId) -> SessionEvent {
    SessionEvent::ContextBuilt {
        turn_id,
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
    }
}

async fn drain(fixture: &mut Fixture) -> Vec<Notification> {
    let mut frames = Vec::new();
    while let Ok(Some(frame)) = timeout(Duration::from_millis(50), fixture.inbound.recv()).await {
        frames.push(frame);
    }
    frames
}

#[tokio::test]
async fn attach_emits_opened_and_appends_the_event() {
    let mut fixture = Fixture::new(Vec::new());
    let turn = TurnId::new();
    fixture.append_event(fixture.session, 2, turn_start(turn));
    fixture.append_event(fixture.session, 3, turn_end(turn));
    let conn = fixture.bare_conn();

    let handle = fixture.attach_session(&conn, 2).await.expect("attach");
    let frames = drain(&mut fixture).await;

    let methods: Vec<&str> = frames.iter().map(|frame| frame.method.as_str()).collect();
    assert_eq!(
        methods,
        ["turn.started", "turn.finished", "attachment.opened"]
    );
    let opened = &frames[2].params;
    assert_eq!(opened["seq"], json!(4));
    assert_eq!(opened["payload"]["last_seq"], json!(3));
    assert_eq!(opened["payload"]["replayed_through"], json!(3));
    assert_eq!(handle.last_seq, 3);
    assert_eq!(
        fixture.events().len(),
        4,
        "attach appends exactly the opened event"
    );
}

#[tokio::test]
async fn replay_projects_every_rebuildable_event() {
    let mut fixture = Fixture::new(Vec::new());
    let turn = TurnId::new();
    fixture.append_event(fixture.session, 2, context_built(turn));
    fixture.append_event(fixture.session, 3, message());
    fixture.append_event(fixture.session, 4, turn_start(turn));
    fixture.append_event(fixture.session, 5, turn_end(turn));
    let conn = fixture.bare_conn();

    fixture.attach_session(&conn, 1).await.expect("attach");
    let frames = drain(&mut fixture).await;

    let methods: Vec<&str> = frames.iter().map(|frame| frame.method.as_str()).collect();
    assert_eq!(
        methods,
        [
            "message.created",
            "turn.started",
            "turn.finished",
            "attachment.opened"
        ]
    );
    let seqs: Vec<&serde_json::Value> = frames.iter().map(|frame| &frame.params["seq"]).collect();
    assert_eq!(seqs, [&json!(3), &json!(4), &json!(5), &json!(6)]);
}

#[tokio::test]
async fn replay_has_no_delta_frames() {
    let mut fixture = Fixture::new(Vec::new());
    let turn = TurnId::new();
    fixture.append_event(fixture.session, 2, turn_start(turn));
    fixture.append_event(fixture.session, 3, turn_end(turn));
    let conn = fixture.bare_conn();

    fixture.attach_session(&conn, 1).await.expect("attach");
    let frames = drain(&mut fixture).await;
    assert!(
        frames.iter().all(|frame| frame.method != "message.delta"),
        "replay never emits stream frames"
    );
}

#[tokio::test]
async fn attach_appends_only_the_opened_event() {
    let mut fixture = Fixture::new(Vec::new());
    let turn = TurnId::new();
    fixture.append_event(fixture.session, 2, turn_start(turn));
    let before = fixture.events();
    let before_last_seq = fixture
        .registry
        .get_session(fixture.session)
        .expect("row")
        .last_seq;
    let conn = fixture.bare_conn();

    let handle = fixture.attach_session(&conn, 1).await.expect("attach");
    SessionDetachHandler::new()
        .handle(
            json!({"attachment_id": handle.attachment_id}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("detach");
    SessionListHandler::new(Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>))
        .handle(
            json!({"agent_id": fixture.agent}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("list");
    let _ = drain(&mut fixture).await;

    let after = fixture.events();
    assert_eq!(after.len(), before.len() + 1, "attach writes one event");
    let SessionEvent::Custom {
        kind,
        payload,
        display,
    } = &after.last().expect("the opened event").event
    else {
        panic!("attachment.opened must be a custom event");
    };
    assert_eq!(kind, "attachment.opened");
    assert!(!display);
    assert_eq!(payload["attachment_id"], json!(handle.attachment_id));
    assert!(payload.get("client_id").is_some());
    assert_eq!(payload["from_seq"], json!(1));
    assert_eq!(
        fixture
            .registry
            .get_session(fixture.session)
            .expect("row")
            .last_seq,
        before_last_seq,
        "the row cache is not advanced by attachment events"
    );
}

#[tokio::test]
async fn attach_allows_an_archived_session() {
    let mut fixture = Fixture::new(Vec::new());
    let before = fixture.events().len();
    fixture
        .registry
        .archive_session(fixture.session)
        .expect("archive");
    let conn = fixture.bare_conn();

    fixture
        .attach_session(&conn, 1)
        .await
        .expect("archived attach succeeds");
    let frames = drain(&mut fixture).await;
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].method, "attachment.opened");
    assert_eq!(fixture.events().len(), before + 1);
}

#[tokio::test]
async fn attach_with_a_closed_queue_releases_the_slot() {
    let fixture = Fixture::new(Vec::new());
    let turn = TurnId::new();
    fixture.append_event(fixture.session, 2, turn_start(turn));

    let (outbound, inbound) = NotificationQueue::channel();
    drop(inbound);
    let conn = ConnectionContext::new(1, outbound);
    // A closed queue is `Detached`, not an internal error: attach still
    // returns a handle and releases its slot.
    let handle = fixture
        .attach_session(&conn, 2)
        .await
        .expect("detach during replay is not an error");
    assert_eq!(handle.last_seq, 0);
    assert!(
        !fixture
            .runtime
            .attachment_hub
            .contains(handle.attachment_id)
    );
    conn.reserve_attachment(rsia_protocol::AttachmentId::new())
        .expect("the failed attach released its slot");
}

#[tokio::test]
async fn replay_queues_every_frame_without_dropping() {
    let fixture = Fixture::new(Vec::new());
    let turn = TurnId::new();
    fixture.append_event(fixture.session, 2, turn_start(turn));
    fixture.append_event(fixture.session, 3, turn_end(turn));

    let (outbound, mut inbound) = NotificationQueue::channel();
    let conn = ConnectionContext::new(1, outbound);
    let handler = SessionAttachHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        Some(Arc::clone(&fixture.runtime)),
    );
    let session = fixture.session;
    let attach = tokio::spawn(async move {
        handler
            .handle(
                json!({"session_id": session, "from_seq": 2}),
                &RequestMeta::default(),
                &conn,
            )
            .await
    });

    // The queue has no droppable backlog, so every projected frame is queued
    // even though the client has not read anything yet.
    let first = inbound.recv().await.expect("first replay frame");
    assert_eq!(first.method, "turn.started");
    let second = inbound.recv().await.expect("second replay frame");
    assert_eq!(second.method, "turn.finished");

    attach.await.expect("attach task").expect("attach succeeds");
    let opened = inbound.recv().await.expect("attachment.opened");
    assert_eq!(opened.method, "attachment.opened");
}

#[tokio::test]
async fn attach_past_the_tail_uses_from_seq_minus_one() {
    let mut fixture = Fixture::new(Vec::new());
    let conn = fixture.bare_conn();

    // The header is the only event. The empty-log-at-`from_seq = 1` case uses
    // the same formula with `T = 0`, which session-scope validation rejects;
    // feature 69 owns that fix.
    let handle = fixture.attach_session(&conn, 99).await.expect("attach");
    let frames = drain(&mut fixture).await;
    let opened = &frames[0].params;
    assert_eq!(opened["seq"], json!(2));
    assert_eq!(opened["payload"]["last_seq"], json!(98));
    assert_eq!(opened["payload"]["replayed_through"], json!(0));
    assert_eq!(handle.last_seq, 98);
}

#[tokio::test]
async fn attach_with_a_full_queue_closes_slow_without_an_internal_error() {
    let fixture = Fixture::new(Vec::new());
    let turn = TurnId::new();
    fixture.append_event(fixture.session, 2, turn_start(turn));

    let (outbound, _inbound) = NotificationQueue::channel();
    for _ in 0..ATTACHMENT_QUEUE_CAPACITY {
        assert!(
            outbound.try_send(rsia_protocol::Notification::new("filler", json!({})))
                == rsia_daemon::connection::SendOutcome::Sent
        );
    }
    let conn = ConnectionContext::new(1, outbound);

    let handle = fixture
        .attach_session(&conn, 2)
        .await
        .expect("a slow client is not an internal error");
    assert_eq!(handle.last_seq, 0);
    assert!(
        !fixture
            .runtime
            .attachment_hub
            .contains(handle.attachment_id)
    );

    let closed = fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == "attachment.closed" => {
                Some(payload["reason"].clone())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(closed, vec![json!("slow")]);
}

#[tokio::test]
async fn a_partial_replay_reports_the_last_delivered_seq() {
    let fixture = Fixture::new(Vec::new());
    let turn = TurnId::new();
    fixture.append_event(fixture.session, 2, turn_start(turn));
    fixture.append_event(fixture.session, 3, turn_end(turn));

    let conn = fixture.bare_conn();
    let sender = conn.outbound_sender();
    for _ in 0..ATTACHMENT_QUEUE_CAPACITY - 1 {
        assert_eq!(
            sender.try_send(rsia_protocol::Notification::new("filler", json!({}))),
            rsia_daemon::connection::SendOutcome::Sent
        );
    }

    let handle = fixture
        .attach_session(&conn, 2)
        .await
        .expect("a slow client is not an internal error");
    assert_eq!(
        handle.last_seq, 2,
        "the last delivered seq, not the read snapshot tail"
    );
    assert!(
        !fixture
            .runtime
            .attachment_hub
            .contains(handle.attachment_id)
    );
}

#[tokio::test]
async fn detach_with_the_handle_id_releases_the_reserved_slot() {
    let fixture = Fixture::new(Vec::new());
    let conn = fixture.bare_conn();

    let handle = fixture.attach_session(&conn, 1).await.expect("attach");
    let removed = fixture
        .runtime
        .attachment_hub
        .detach(handle.attachment_id, conn.id)
        .expect("the hub knows the handle id");
    assert_eq!(removed.id, handle.attachment_id);
    assert!(
        conn.release_attachment(handle.attachment_id),
        "the handle id is the reserved slot"
    );
    assert!(
        !fixture
            .runtime
            .attachment_hub
            .contains(handle.attachment_id)
    );
    fixture.runtime.attachment_hub.discard(handle.attachment_id);
}

#[tokio::test]
async fn a_detach_during_replay_stops_the_stream() {
    let mut fixture = Fixture::new(Vec::new());
    let turn = TurnId::new();
    for seq in 2..=601 {
        fixture.append_event(fixture.session, seq, turn_start(turn));
    }
    let conn = Arc::new(fixture.bare_conn());
    let handler = SessionAttachHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        Some(Arc::clone(&fixture.runtime)),
    );
    let params = json!({"session_id": fixture.session, "from_seq": 1});
    let task_conn = Arc::clone(&conn);
    let attach = tokio::spawn(async move {
        handler
            .handle(params, &RequestMeta::default(), &task_conn)
            .await
    });

    // The client cannot learn the attachment id until `session.attach`
    // answers, which is after replay. To detach an in-flight replay the test
    // recovers the registered id without yielding between removing and
    // re-inserting the same slot, so the replay loop keeps running.
    let id = timeout(Duration::from_secs(2), async {
        loop {
            if fixture.attachment_hub.len(fixture.session) > 0 {
                let mut removed = fixture.attachment_hub.detach_session(fixture.session);
                let attachment = removed.pop().expect("one in-flight attachment");
                fixture.attachment_hub.attach_with_id(
                    attachment.id,
                    attachment.session_id,
                    attachment.connection_id,
                    attachment.client_id,
                    attachment.from_seq,
                    fixture.outbound.clone(),
                    None,
                );
                return attachment.id;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the replay registers its attachment within two seconds");

    // Consume the first ten replayed frames while the handler is suspended
    // between pages.
    for _ in 0..10 {
        let frame = timeout(Duration::from_secs(2), fixture.inbound.recv())
            .await
            .expect("the first page arrives within two seconds")
            .expect("the queue stays open");
        assert_eq!(frame.method, "turn.started");
    }

    let detach = SessionDetachHandler::new().with_attachments(Arc::clone(&fixture.attachment_hub));
    let ack = detach
        .handle(json!({"attachment_id": id}), &RequestMeta::default(), &conn)
        .await
        .expect("detach is served");
    assert_eq!(ack, json!({"accepted": true, "idempotent_replay": false}));
    assert!(!fixture.attachment_hub.contains(id));

    let mut close_frames = 0usize;
    while let Ok(frame) = fixture.inbound.try_recv() {
        match frame.method.as_str() {
            "turn.started" => {
                let seq = frame.params["seq"].as_u64().expect("a seq");
                assert!(seq <= 256, "no second replay page after detach: {seq}");
            }
            "attachment.closed" => {
                close_frames += 1;
                assert_eq!(frame.params["payload"]["reason"], json!("detached"));
            }
            other => panic!("unexpected frame after detach: {other}"),
        }
    }
    assert_eq!(close_frames, 1, "exactly one close frame");

    let attached = timeout(Duration::from_secs(2), attach)
        .await
        .expect("attach returns within two seconds")
        .expect("the attach task joins");
    let handle: rsia_protocol::AttachmentHandle =
        serde_json::from_value(attached.expect("a detached replay still returns a handle"))
            .expect("an attachment handle");
    assert!(handle.last_seq <= 256, "last_seq stays on the sent page");

    let events = fixture.events();
    let opened = events
        .iter()
        .filter(|event| {
            matches!(&event.event, SessionEvent::Custom { kind, .. } if kind == "attachment.opened")
        })
        .count();
    assert_eq!(opened, 0, "detach during replay writes no opened event");
    let closed: Vec<serde_json::Value> = events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == "attachment.closed" => {
                Some(payload["reason"].clone())
            }
            _ => None,
        })
        .collect();
    assert_eq!(closed, vec![json!("detached")]);
}
