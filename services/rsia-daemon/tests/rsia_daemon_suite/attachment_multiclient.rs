#![allow(dead_code, unused_imports)]
//! Multi-client attachment acceptance (feature 69, spec §7).
//!
//! These tests drive the real `session.attach` handler and commit events
//! through the fixture writer, so the announcer and hub see exactly what a
//! turn would commit.

#![cfg(unix)]

use crate::support;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use rsia_daemon::session::{SessionAttachHandler, SessionDetachHandler};
use rsia_daemon::{
    ATTACHMENT_QUEUE_CAPACITY, CloseReason, ConnectionContext, Handler, RequestMeta, Router,
    serve_connection,
};
use rsia_protocol::{
    AttachmentHandle, ContentBlock, ErrorCode, ErrorObject, Event, MessageId, MessageRole,
    MessageSource, Notification, Outgoing, Request, RequestId, Response, SessionEvent,
    SessionMessage, Timestamp, TurnEndReason, TurnId, encode_frame,
};
use rsia_storage::registry::Registry;
use serde_json::json;
use support::method_fixture::Fixture;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, ReadHalf};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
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

fn user_message() -> SessionEvent {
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
        .expect("a valid fixture message"),
    )
}

fn seq_of(notification: &Notification) -> u64 {
    notification.params["seq"]
        .as_u64()
        .expect("a session notification carries seq")
}

async fn recv(inbound: &mut mpsc::Receiver<Notification>) -> Notification {
    timeout(Duration::from_secs(2), inbound.recv())
        .await
        .expect("a frame arrives within two seconds")
        .expect("the attachment queue stays open")
}

async fn recv_within(inbound: &mut mpsc::Receiver<Notification>, limit: Duration) -> Notification {
    timeout(limit, inbound.recv())
        .await
        .expect("a frame arrives within the limit")
        .expect("the attachment queue stays open")
}

async fn assert_no_more_frames(inbound: &mut mpsc::Receiver<Notification>, label: &str) {
    let read = timeout(Duration::from_millis(100), inbound.recv()).await;
    assert!(
        read.is_err(),
        "{label} received an unexpected frame after the expected sequence"
    );
}

fn close_reasons(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == "attachment.closed" => Some(
                payload["reason"]
                    .as_str()
                    .expect("a close reason")
                    .to_owned(),
            ),
            _ => None,
        })
        .collect()
}

fn lifecycle_rows(fixture: &Fixture, kind: &str) -> Vec<(bool, serde_json::Value)> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Custom {
                kind: row_kind,
                payload,
                display,
            } if row_kind == kind => Some((display, payload)),
            _ => None,
        })
        .collect()
}

async fn wait_for_close(fixture: &Fixture, reason: &str) -> Vec<Event> {
    timeout(Duration::from_secs(2), async {
        loop {
            let events = fixture.events();
            if close_reasons(&events).iter().any(|row| row == reason) {
                return events;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the close row is appended within two seconds")
}

/// Run the real `session.attach` handler on an owned connection.
fn spawn_attach(
    fixture: &Fixture,
    conn: ConnectionContext,
    from_seq: u64,
) -> JoinHandle<Result<AttachmentHandle, ErrorObject>> {
    let handler = SessionAttachHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        Some(Arc::clone(&fixture.runtime)),
    );
    let session = fixture.session;
    tokio::spawn(async move {
        let value = handler
            .handle(
                json!({"session_id": session, "from_seq": from_seq}),
                &RequestMeta::default(),
                &conn,
            )
            .await?;
        serde_json::from_value(value).map_err(|_| {
            ErrorObject::from_code(ErrorCode::InternalError, "decode attachment handle")
        })
    })
}

fn detach_handler(fixture: &Fixture) -> SessionDetachHandler {
    SessionDetachHandler::new().with_attachments(fixture.attachment_hub())
}

#[tokio::test]
async fn two_clients_receive_the_same_seq_sequence() {
    let fixture = Fixture::new(Vec::new());
    let (conn_a, mut inbound_a) = fixture.attach_client(1);
    let (conn_b, mut inbound_b) = fixture.attach_client(2);
    let handle_a = fixture
        .attach_session(&conn_a, 1)
        .await
        .expect("client A attaches");
    let handle_b = fixture
        .attach_session(&conn_b, 1)
        .await
        .expect("client B attaches");
    assert_eq!(recv(&mut inbound_a).await.method, "attachment.opened");
    assert_eq!(recv(&mut inbound_b).await.method, "attachment.opened");

    let turn = TurnId::new();
    let started = fixture.emit(turn_start(turn)).seq;
    let messaged = fixture.emit(user_message()).seq;
    let finished = fixture.emit(turn_end(turn)).seq;

    let mut frames_a = Vec::new();
    let mut frames_b = Vec::new();
    for _ in 0..3 {
        frames_a.push(recv(&mut inbound_a).await);
        frames_b.push(recv(&mut inbound_b).await);
    }
    let methods_a: Vec<&str> = frames_a.iter().map(|frame| frame.method.as_str()).collect();
    let methods_b: Vec<&str> = frames_b.iter().map(|frame| frame.method.as_str()).collect();
    assert_eq!(
        methods_a,
        ["turn.started", "message.created", "turn.finished"]
    );
    assert_eq!(methods_b, methods_a);
    let seqs_a: Vec<u64> = frames_a.iter().map(seq_of).collect();
    let seqs_b: Vec<u64> = frames_b.iter().map(seq_of).collect();
    assert_eq!(seqs_a, vec![started, messaged, finished]);
    assert_eq!(seqs_b, seqs_a);
    assert_ne!(handle_a.attachment_id, handle_b.attachment_id);
    assert_no_more_frames(&mut inbound_a, "client A").await;
    assert_no_more_frames(&mut inbound_b, "client B").await;
}

#[tokio::test]
async fn a_slow_client_is_closed_and_the_other_keeps_receiving() {
    let fixture = Fixture::new(Vec::new());
    let (slow, mut slow_inbound) = fixture.attach_client(1);
    let (fast, mut fast_inbound) = fixture.attach_client(2);
    fixture
        .attach_session(&slow, 1)
        .await
        .expect("the slow client attaches");
    fixture
        .attach_session(&fast, 1)
        .await
        .expect("the fast client attaches");
    assert_eq!(recv(&mut slow_inbound).await.method, "attachment.opened");
    assert_eq!(recv(&mut fast_inbound).await.method, "attachment.opened");

    let count = ATTACHMENT_QUEUE_CAPACITY + 64;
    let reader = tokio::spawn(async move {
        let mut frames = Vec::new();
        for _ in 0..count {
            frames.push(recv(&mut fast_inbound).await);
        }
        frames
    });

    let mut emitted = Vec::new();
    for _ in 0..count {
        emitted.push(fixture.emit(turn_start(TurnId::new())).seq);
        tokio::task::yield_now().await;
    }

    let fast_frames = timeout(Duration::from_secs(10), reader)
        .await
        .expect("the fast reader finishes")
        .expect("the fast reader task joins");
    let fast_seqs: Vec<u64> = fast_frames.iter().map(seq_of).collect();
    assert_eq!(fast_seqs, emitted, "the reading client keeps every event");

    let events = wait_for_close(&fixture, "slow").await;
    assert_eq!(close_reasons(&events), vec!["slow".to_owned()]);
    assert!(
        !fixture.attachment_hub().is_empty(fixture.session),
        "the fast attachment stays live"
    );
}

#[tokio::test]
async fn a_closed_client_resumes_from_its_last_seq() {
    let fixture = Fixture::new(Vec::new());
    let (conn_a, mut inbound_a) = fixture.attach_client(1);
    let handle_a = fixture
        .attach_session(&conn_a, 1)
        .await
        .expect("client A attaches");
    assert_eq!(recv(&mut inbound_a).await.method, "attachment.opened");
    let turn = TurnId::new();
    fixture.emit(turn_start(turn));
    fixture.emit(user_message());
    let last_seen = fixture.emit(turn_end(turn)).seq;
    for _ in 0..3 {
        recv(&mut inbound_a).await;
    }
    detach_handler(&fixture)
        .handle(
            json!({"attachment_id": handle_a.attachment_id}),
            &RequestMeta::default(),
            &conn_a,
        )
        .await
        .expect("client A detaches");
    assert_eq!(recv(&mut inbound_a).await.method, "attachment.closed");

    let turn = TurnId::new();
    let missed = [
        fixture.emit(turn_start(turn)).seq,
        fixture.emit(user_message()).seq,
        fixture.emit(turn_end(turn)).seq,
    ];
    let (conn_b, mut inbound_b) = fixture.attach_client(2);
    fixture
        .attach_session(&conn_b, last_seen + 1)
        .await
        .expect("client B resumes");

    let mut resumed = Vec::new();
    for _ in 0..missed.len() {
        resumed.push(recv(&mut inbound_b).await);
    }
    let methods: Vec<&str> = resumed.iter().map(|frame| frame.method.as_str()).collect();
    assert_eq!(
        methods,
        ["turn.started", "message.created", "turn.finished"],
        "the resumed client receives only the events it missed"
    );
    assert_eq!(resumed.iter().map(seq_of).collect::<Vec<_>>(), missed);
}

#[tokio::test]
async fn the_ninth_attachment_is_refused_and_the_first_eight_keep_receiving() {
    let fixture = Fixture::new(Vec::new());
    let (conn, mut inbound) = fixture.attach_client(1);
    for _ in 0..8 {
        fixture
            .attach_session(&conn, 1)
            .await
            .expect("one of the first eight attaches");
    }
    for _ in 0..8 {
        assert_eq!(recv(&mut inbound).await.method, "attachment.opened");
    }
    assert_eq!(fixture.attachment_hub().len(fixture.session), 8);

    let error = fixture
        .attach_session(&conn, 1)
        .await
        .expect_err("the ninth attachment is refused");
    assert_eq!(error.code, ErrorCode::Conflict_.number());
    assert_eq!(fixture.attachment_hub().len(fixture.session), 8);

    let started = fixture.emit(turn_start(TurnId::new())).seq;
    for _ in 0..8 {
        let frame = recv(&mut inbound).await;
        assert_eq!(frame.method, "turn.started");
        assert_eq!(seq_of(&frame), started);
    }
    assert_eq!(
        fixture.attachment_hub().len(fixture.session),
        8,
        "the refused attachment leaves the first eight live"
    );
    assert_no_more_frames(&mut inbound, "the eight live attachments").await;
}

#[tokio::test]
async fn hub_closed_attachments_release_the_connection_slots() {
    let fixture = Fixture::new(Vec::new());
    let (conn, mut inbound) = fixture.attach_client(1);
    for _ in 0..8 {
        fixture
            .attach_session(&conn, 1)
            .await
            .expect("one of the first eight attaches");
    }
    for _ in 0..8 {
        assert_eq!(recv(&mut inbound).await.method, "attachment.opened");
    }

    let hub = fixture.attachment_hub();
    assert_eq!(hub.close_connection(conn.id, CloseReason::Closed), 8);
    for _ in 0..8 {
        fixture
            .attach_session(&conn, 1)
            .await
            .expect("a hub-closed attachment releases its connection slot");
    }
    assert_eq!(hub.len(fixture.session), 8);
}

#[tokio::test]
async fn two_attachments_on_one_connection_are_independent() {
    let fixture = Fixture::new(Vec::new());
    let (conn, mut inbound) = fixture.attach_client(1);
    let first = fixture
        .attach_session(&conn, 1)
        .await
        .expect("the first attachment opens");
    let second = fixture
        .attach_session(&conn, 1)
        .await
        .expect("the second attachment opens");
    assert_ne!(first.attachment_id, second.attachment_id);
    assert_eq!(recv(&mut inbound).await.method, "attachment.opened");
    assert_eq!(recv(&mut inbound).await.method, "attachment.opened");

    detach_handler(&fixture)
        .handle(
            json!({"attachment_id": first.attachment_id}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the first attachment detaches");
    assert_eq!(recv(&mut inbound).await.method, "attachment.closed");
    let hub = fixture.attachment_hub();
    assert!(!hub.contains(first.attachment_id));
    assert!(hub.contains(second.attachment_id));
    assert_eq!(hub.len(fixture.session), 1);

    let started = fixture.emit(turn_start(TurnId::new())).seq;
    let frame = recv(&mut inbound).await;
    assert_eq!(frame.method, "turn.started");
    assert_eq!(seq_of(&frame), started);
    assert!(
        inbound.try_recv().is_err(),
        "the detached attachment delivers no second copy"
    );
}

#[tokio::test]
async fn replaying_a_large_backlog_does_not_starve_another_attachment() {
    let fixture = Fixture::new(Vec::new());
    let tail = {
        let mut last = 0;
        for _ in 0..600 {
            last = fixture.emit(turn_start(TurnId::new())).seq;
        }
        last
    };
    let (live, mut live_inbound) = fixture.attach_client(2);
    fixture
        .attach_session(&live, tail + 1)
        .await
        .expect("the live client attaches");
    assert_eq!(recv(&mut live_inbound).await.method, "attachment.opened");

    let (replaying, _replay_inbound) = fixture.attach_client(1);
    let attach = spawn_attach(&fixture, replaying, 1);
    timeout(Duration::from_secs(2), async {
        while fixture.attachment_hub().len(fixture.session) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the replaying attachment registers");

    let live_seq = fixture.emit(turn_end(TurnId::new())).seq;
    let frame = recv_within(&mut live_inbound, Duration::from_secs(1)).await;
    assert_eq!(frame.method, "turn.finished");
    assert_eq!(seq_of(&frame), live_seq);
    timeout(Duration::from_secs(5), attach)
        .await
        .expect("the backlog replay finishes")
        .expect("the attach task joins")
        .expect("the replaying attach succeeds");
}

#[tokio::test]
async fn a_replay_interrupted_by_disconnect_resumes_without_gaps_or_duplicates() {
    let fixture = Fixture::new(Vec::new());
    let tail = {
        let mut last = 0;
        for _ in 0..600 {
            last = fixture.emit(turn_start(TurnId::new())).seq;
        }
        last
    };
    let (replaying, mut replay_inbound) = fixture.attach_client(1);
    let attach = spawn_attach(&fixture, replaying, 1);
    timeout(Duration::from_secs(2), async {
        while fixture.attachment_hub().len(fixture.session) < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the replaying attachment registers");

    let mut received = Vec::new();
    for _ in 0..5 {
        received.push(seq_of(&recv(&mut replay_inbound).await));
    }
    let last_received = *received.last().expect("five frames");
    drop(replay_inbound);
    let handle = timeout(Duration::from_secs(2), attach)
        .await
        .expect("the interrupted attach returns")
        .expect("the attach task joins")
        .expect("a disconnect during replay is not an error");
    assert!(handle.last_seq < tail, "the replay stopped before the tail");
    assert!(
        close_reasons(&fixture.events()).is_empty(),
        "an interrupted replay writes no close row"
    );

    let (resumed, mut resumed_inbound) = fixture.attach_client(2);
    fixture
        .attach_session(&resumed, last_received + 1)
        .await
        .expect("the resumed client attaches");
    let expected: Vec<u64> = (last_received + 1..=tail).collect();
    let mut seqs = Vec::new();
    for _ in 0..expected.len() {
        seqs.push(seq_of(&recv(&mut resumed_inbound).await));
    }
    assert_eq!(seqs, expected, "the resumed replay has no gap");
    assert_eq!(
        seqs.iter().copied().collect::<HashSet<_>>().len(),
        seqs.len(),
        "the resumed replay has no duplicate"
    );
}

/// The replay path, not the hub's session-wide live oversize path: only the
/// attachment whose replay reaches the event closes.
#[tokio::test]
async fn an_oversize_event_during_replay_closes_only_the_replaying_attachment() {
    let fixture = Fixture::new(Vec::new());
    let oversize = fixture
        .emit(SessionEvent::Message(
            SessionMessage::new(
                MessageId::new(),
                MessageRole::User,
                vec![ContentBlock::Text {
                    text: "x".repeat(1_100_000),
                }],
                MessageSource {
                    producer: "client".into(),
                    form: None,
                },
                None,
                false,
                Timestamp::from_millis(1),
            )
            .expect("a large valid message"),
        ))
        .seq;

    let (conn_a, mut inbound_a) = fixture.attach_client(1);
    let handle_a = fixture
        .attach_session(&conn_a, 1)
        .await
        .expect("an oversize replay is a close, not an error");
    assert_eq!(
        recv(&mut inbound_a).await.method,
        "attachment.closed",
        "the replaying client is told why it closed"
    );
    let events = wait_for_close(&fixture, "oversize").await;
    assert_eq!(close_reasons(&events), vec!["oversize".to_owned()]);
    assert!(!fixture.attachment_hub().contains(handle_a.attachment_id));

    let (conn_b, mut inbound_b) = fixture.attach_client(2);
    fixture
        .attach_session(&conn_b, oversize + 1)
        .await
        .expect("a client after the oversize event attaches");
    assert_eq!(recv(&mut inbound_b).await.method, "attachment.opened");
    let started = fixture.emit(turn_start(TurnId::new())).seq;
    let frame = recv(&mut inbound_b).await;
    assert_eq!(frame.method, "turn.started");
    assert_eq!(seq_of(&frame), started);
    assert_eq!(
        close_reasons(&fixture.events()),
        vec!["oversize".to_owned()],
        "the later attachment never reaches the oversize event"
    );
}

#[tokio::test]
async fn open_and_close_each_append_a_display_false_custom_event() {
    let fixture = Fixture::new(Vec::new());
    let (conn, mut inbound) = fixture.attach_client(1);
    let handle = fixture
        .attach_session(&conn, 1)
        .await
        .expect("the client attaches");
    assert_eq!(recv(&mut inbound).await.method, "attachment.opened");

    let opened = lifecycle_rows(&fixture, "attachment.opened");
    assert_eq!(opened.len(), 1);
    let (display, payload) = &opened[0];
    assert!(!display, "attachment.opened is not display");
    assert_eq!(payload["attachment_id"], json!(handle.attachment_id));

    detach_handler(&fixture)
        .handle(
            json!({"attachment_id": handle.attachment_id}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the client detaches");
    assert_eq!(recv(&mut inbound).await.method, "attachment.closed");

    let closed = lifecycle_rows(&fixture, "attachment.closed");
    assert_eq!(closed.len(), 1);
    let (display, payload) = &closed[0];
    assert!(!display, "attachment.closed is not display");
    assert_eq!(payload["attachment_id"], json!(handle.attachment_id));
    assert_eq!(payload["reason"], json!("detached"));
}

async fn read_socket_line(reader: &mut BufReader<ReadHalf<UnixStream>>) -> String {
    let mut line = Vec::new();
    timeout(Duration::from_secs(2), reader.read_until(b'\n', &mut line))
        .await
        .expect("a frame arrives within two seconds")
        .expect("the socket stays readable");
    String::from_utf8(line).expect("a UTF-8 frame")
}

#[tokio::test]
async fn a_socket_attachment_receives_committed_events_through_the_hub() {
    let fixture = Fixture::new(Vec::new());
    let session = fixture.session;
    let router = Router::from_catalog(fixture.shared(true));
    let log = Arc::clone(&fixture.runtime.log);
    let (server, client) = UnixStream::pair().expect("a Unix socket pair");
    let (shutdown, shutdown_rx) = watch::channel(false);
    let serve = tokio::spawn(serve_connection(
        server,
        42,
        Arc::new(router),
        Duration::from_secs(30),
        shutdown_rx,
        log,
    ));

    let (client_read, mut client_write) = tokio::io::split(client);
    let mut reader = BufReader::new(client_read);
    let request = Outgoing::Request(Request::new(
        RequestId::String("attach-1".into()),
        "session.attach",
        json!({"protocol_version": "1.0", "session_id": session, "from_seq": 1}),
    ));
    client_write
        .write_all(&encode_frame(&request).expect("the request encodes"))
        .await
        .expect("the request is written");

    // The opened notification and the response travel on different writer
    // paths, so read until both have arrived instead of assuming an order.
    let mut response: Option<Response> = None;
    let mut opened: Option<Notification> = None;
    while response.is_none() || opened.is_none() {
        let text = read_socket_line(&mut reader).await;
        if let Ok(parsed) = Response::parse(&text) {
            assert!(response.is_none(), "the attach is answered once");
            response = Some(parsed);
            continue;
        }
        let notification = Notification::parse(&text).expect("a valid notification");
        assert_eq!(
            notification.method, "attachment.opened",
            "the empty log has no replay frames before the opened marker"
        );
        assert!(opened.is_none(), "attach opens once");
        opened = Some(notification);
    }
    let response = response.expect("the attach response");
    assert!(response.error.is_none(), "{:?}", response.error);
    let handle: AttachmentHandle =
        serde_json::from_value(response.result.expect("the attach result"))
            .expect("an attachment handle");
    let opened = opened.expect("the opened notification");
    assert_eq!(
        opened.params["payload"]["attachment_id"],
        json!(handle.attachment_id),
        "the opened marker names the handle the response returned"
    );

    let turn = TurnId::new();
    let started = fixture.emit(turn_start(turn)).seq;
    let messaged = fixture.emit(user_message()).seq;
    let finished = fixture.emit(turn_end(turn)).seq;
    let mut methods = vec![opened.method];
    let mut seqs = Vec::new();
    for _ in 0..3 {
        let notification = Notification::parse(&read_socket_line(&mut reader).await)
            .expect("a valid notification");
        seqs.push(seq_of(&notification));
        methods.push(notification.method);
    }
    assert_eq!(
        methods,
        [
            "attachment.opened",
            "turn.started",
            "message.created",
            "turn.finished"
        ],
        "the real session.attach opened the slot before the committed events"
    );
    assert_eq!(seqs, vec![started, messaged, finished]);

    drop(reader);
    drop(client_write);
    drop(shutdown);
    timeout(Duration::from_secs(2), serve)
        .await
        .expect("the served connection ends after the client closes")
        .expect("the serve task joins");
}
