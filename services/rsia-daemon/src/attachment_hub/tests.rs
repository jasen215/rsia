//! Tests for the attachment hub.

use std::sync::Arc;
use std::time::Duration;

use rsia_core::EventStore;
use rsia_core::turn::SystemClock;
use rsia_protocol::{
    AttachmentId, ClientId, Event, EventId, MAX_FRAME_BYTES, MessageId, Notification,
    NotificationEnvelope, Outgoing, ProtocolVersion, SessionEvent, SessionId, Timestamp, TurnId,
    encode_frame,
};
use rsia_storage::JsonlEventStore;
use serde_json::json;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TryRecvError;

use super::{ATTACHMENT_QUEUE_CAPACITY, Attachment, AttachmentHub, CloseReason};
use crate::connection::NotificationQueue;
use crate::log::DaemonLog;
use crate::session_events::SessionEventWriter;

const VERSION: ProtocolVersion = ProtocolVersion { major: 1, minor: 0 };

struct Fixture {
    _sessions: tempfile::TempDir,
    _logs: tempfile::TempDir,
    store: Arc<JsonlEventStore>,
    writer: Arc<SessionEventWriter>,
    hub: Arc<AttachmentHub>,
    log: Arc<DaemonLog>,
}

impl Fixture {
    fn new() -> Self {
        let sessions = tempfile::tempdir().unwrap();
        let logs = tempfile::tempdir().unwrap();
        let store = Arc::new(JsonlEventStore::open(sessions.path()));
        let clock = Arc::new(SystemClock);
        let log = Arc::new(DaemonLog::open(logs.path()).unwrap());
        let hub = Arc::new(AttachmentHub::new(VERSION, clock.clone(), Arc::clone(&log)));
        let writer = Arc::new(SessionEventWriter::with_announcer(
            Arc::clone(&store) as Arc<dyn EventStore>,
            clock,
            None,
        ));
        hub.install_writer(Arc::clone(&writer));
        Self {
            _sessions: sessions,
            _logs: logs,
            store,
            writer,
            hub,
            log,
        }
    }

    fn attach(&self, session: SessionId) -> (Attachment, mpsc::Receiver<Notification>) {
        self.attach_on(session, 7)
    }

    fn attach_on(
        &self,
        session: SessionId,
        connection: u64,
    ) -> (Attachment, mpsc::Receiver<Notification>) {
        let (outbound, inbound) = NotificationQueue::channel();
        let attachment = self
            .hub
            .attach(session, connection, ClientId::new(), 1, outbound, None);
        (attachment, inbound)
    }

    fn attach_with_frame(
        &self,
        session: SessionId,
    ) -> (
        Attachment,
        mpsc::Receiver<Notification>,
        mpsc::Receiver<Outgoing>,
    ) {
        let (outbound, inbound) = NotificationQueue::channel();
        let (frame, frame_rx) = mpsc::channel(16);
        let attachment = self
            .hub
            .attach(session, 7, ClientId::new(), 1, outbound, Some(frame));
        (attachment, inbound, frame_rx)
    }

    fn append_turn_start(&self, session: SessionId) -> Event {
        self.writer
            .append(
                session,
                None,
                SessionEvent::TurnStart {
                    turn_id: TurnId::new(),
                    input_message_id: MessageId::new(),
                },
            )
            .unwrap();
        let events = self.events(session);
        events.last().unwrap().clone()
    }

    fn events(&self, session: SessionId) -> Vec<Event> {
        self.store.read_from(session, 1, 100).unwrap()
    }
}

fn turn_started(session: SessionId, seq: u64) -> Event {
    Event {
        id: EventId::new(),
        session_id: session,
        seq,
        event: SessionEvent::TurnStart {
            turn_id: TurnId::new(),
            input_message_id: MessageId::new(),
        },
        causation_id: None,
        correlation_id: None,
        turn_context_id: None,
        created_at: Timestamp::from_millis(0),
    }
}

async fn next(inbound: &mut mpsc::Receiver<Notification>) -> Notification {
    tokio::time::timeout(Duration::from_secs(2), inbound.recv())
        .await
        .expect("timed out waiting for a notification")
        .expect("notification queue closed")
}

fn seq_of(notification: &Notification) -> u64 {
    notification.params["seq"]
        .as_u64()
        .expect("session notification carries seq")
}

async fn wait_for_events(store: &JsonlEventStore, session: SessionId, want: usize) -> Vec<Event> {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let events = store.read_from(session, 1, 100).unwrap();
            if events.len() >= want {
                return events;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("timed out waiting for close events")
}

fn closed_reasons(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == "attachment.closed" => Some(
                payload["reason"]
                    .as_str()
                    .expect("closed payload carries a reason")
                    .to_owned(),
            ),
            _ => None,
        })
        .collect()
}

fn sized_envelope(session: SessionId, filler: usize) -> NotificationEnvelope {
    NotificationEnvelope::session(
        "turn.started",
        VERSION.to_string(),
        EventId::new(),
        session,
        1,
        Timestamp::from_millis(0),
        json!({ "blob": "x".repeat(filler) }),
    )
}

fn content_len(envelope: &NotificationEnvelope) -> usize {
    encode_frame(&Outgoing::Notification(envelope.to_notification()))
        .unwrap()
        .len()
        - 1
}

#[tokio::test]
async fn attach_buffers_live_events_until_replay_finishes() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    let (attachment, mut inbound) = fixture.attach(session);

    fixture.hub.publish(&turn_started(session, 1));
    assert!(
        inbound.try_recv().is_err(),
        "replay must buffer live events"
    );

    fixture.hub.finish_replay(attachment.id, 0);
    let frame = next(&mut inbound).await;
    assert_eq!(frame.method, "turn.started");
    assert_eq!(seq_of(&frame), 1);
}

#[tokio::test]
async fn finish_replay_flushes_only_events_after_the_snapshot_tail() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    let (attachment, mut inbound) = fixture.attach(session);

    fixture.hub.publish(&turn_started(session, 1));
    fixture.hub.publish(&turn_started(session, 2));
    fixture.hub.finish_replay(attachment.id, 1);

    let frame = next(&mut inbound).await;
    assert_eq!(seq_of(&frame), 2);
    assert!(
        inbound.try_recv().is_err(),
        "events at or below the snapshot tail were already replayed"
    );
}

#[tokio::test]
async fn publish_delivers_the_same_sequence_to_every_attachment() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    let (first, mut first_inbound) = fixture.attach(session);
    let (second, mut second_inbound) = fixture.attach(session);
    fixture.hub.finish_replay(first.id, 0);
    fixture.hub.finish_replay(second.id, 0);

    fixture.hub.publish(&turn_started(session, 1));

    for inbound in [&mut first_inbound, &mut second_inbound] {
        let frame = next(inbound).await;
        assert_eq!(frame.method, "turn.started");
        assert_eq!(seq_of(&frame), 1);
    }
}

#[tokio::test]
async fn a_full_attachment_queue_closes_the_slow_attachment() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    let (attachment, _inbound) = fixture.attach(session);
    fixture.hub.finish_replay(attachment.id, 0);

    for seq in 1..=ATTACHMENT_QUEUE_CAPACITY {
        fixture.hub.publish(&turn_started(session, seq as u64));
    }
    assert_eq!(fixture.hub.len(session), 1, "the queue holds exactly 1024");

    fixture
        .hub
        .publish(&turn_started(session, ATTACHMENT_QUEUE_CAPACITY as u64 + 1));

    assert_eq!(fixture.hub.len(session), 0);
    let events = wait_for_events(&fixture.store, session, 1).await;
    assert_eq!(closed_reasons(&events), vec!["slow".to_owned()]);
}

#[tokio::test]
async fn an_oversize_live_frame_closes_every_attachment_of_the_session() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    let (first, _first_inbound) = fixture.attach(session);
    let (second, _second_inbound) = fixture.attach(session);
    fixture.hub.finish_replay(first.id, 0);
    fixture.hub.finish_replay(second.id, 0);

    let oversize = NotificationEnvelope::session(
        "turn.started",
        VERSION.to_string(),
        EventId::new(),
        session,
        1,
        Timestamp::from_millis(0),
        json!({ "blob": "x".repeat(1_100_000) }),
    );
    fixture.hub.broadcast(session, oversize);

    assert!(fixture.hub.is_empty(session));
    let events = wait_for_events(&fixture.store, session, 2).await;
    assert_eq!(
        closed_reasons(&events),
        vec!["oversize".to_owned(), "oversize".to_owned()]
    );
}

#[tokio::test]
async fn detach_is_idempotent_and_returns_the_attachment_once() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    let (attachment, _inbound) = fixture.attach(session);

    assert!(fixture.hub.detach(attachment.id, 8).is_none());
    assert!(fixture.hub.contains(attachment.id));

    assert_eq!(
        fixture.hub.detach(attachment.id, 7),
        Some(attachment.clone())
    );
    assert!(fixture.hub.detach(attachment.id, 7).is_none());
    assert!(!fixture.hub.contains(attachment.id));
}

#[tokio::test]
async fn discard_drops_the_retired_channels_without_a_close_event() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    let (attachment, mut inbound) = fixture.attach(session);
    fixture.hub.finish_replay(attachment.id, 0);

    assert!(fixture.hub.detach(attachment.id, 7).is_some());
    assert!(
        crate::sync::lock(&fixture.hub.state)
            .retired
            .contains_key(&attachment.id)
    );
    assert!(fixture.events(session).is_empty());

    fixture.hub.discard(attachment.id);

    assert!(
        !crate::sync::lock(&fixture.hub.state)
            .retired
            .contains_key(&attachment.id)
    );
    assert!(!fixture.hub.contains(attachment.id));
    assert!(
        fixture.events(session).is_empty(),
        "discard writes no event"
    );
    assert!(matches!(
        inbound.try_recv(),
        Err(TryRecvError::Disconnected)
    ));
}

#[tokio::test]
async fn open_and_close_append_display_false_custom_events_and_log_lines() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    let (attachment, mut inbound) = fixture.attach(session);
    fixture.hub.finish_replay(attachment.id, 0);

    let opened = fixture.hub.open(&attachment, 1, 0).unwrap().unwrap();
    assert_eq!(opened.seq, 1);
    fixture
        .hub
        .close_sync(attachment.clone(), CloseReason::Detached);

    let opened_frame = next(&mut inbound).await;
    assert_eq!(opened_frame.method, "attachment.opened");
    let closed_frame = next(&mut inbound).await;
    assert_eq!(closed_frame.method, "attachment.closed");
    assert_eq!(closed_frame.params["payload"]["reason"], json!("detached"));

    let events = fixture.events(session);
    assert_eq!(events.len(), 2);

    let SessionEvent::Custom {
        kind,
        payload,
        display,
    } = &events[0].event
    else {
        panic!("attachment.opened must be a custom event");
    };
    assert_eq!(kind, "attachment.opened");
    assert!(!display);
    assert_eq!(payload["attachment_id"], json!(attachment.id));
    assert_eq!(payload["client_id"], json!(attachment.client_id));
    assert_eq!(payload["from_seq"], json!(1));

    let SessionEvent::Custom {
        kind,
        payload,
        display,
    } = &events[1].event
    else {
        panic!("attachment.closed must be a custom event");
    };
    assert_eq!(kind, "attachment.closed");
    assert!(!display);
    assert_eq!(payload["attachment_id"], json!(attachment.id));
    assert_eq!(payload["reason"], json!("detached"));

    fixture.log.shutdown();
    let log = std::fs::read_to_string(fixture.log.path()).unwrap();
    assert!(log.contains("attachment opened"), "{log}");
    assert!(log.contains("attachment closed"), "{log}");
}

#[tokio::test]
async fn open_flushes_buffered_live_events_before_the_opened_frame() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    fixture.append_turn_start(session);
    let second = fixture.append_turn_start(session);
    let third = fixture.append_turn_start(session);
    assert_eq!(second.seq, 2);
    assert_eq!(third.seq, 3);

    let (attachment, mut inbound) = fixture.attach(session);
    fixture.hub.publish(&second);
    fixture.hub.publish(&third);

    let opened = fixture.hub.open(&attachment, 1, 1).unwrap().unwrap();
    assert_eq!(opened.seq, 4);

    assert_eq!(seq_of(&next(&mut inbound).await), 2);
    assert_eq!(seq_of(&next(&mut inbound).await), 3);
    let frame = next(&mut inbound).await;
    assert_eq!(frame.method, "attachment.opened");
    assert_eq!(seq_of(&frame), 4);
}

#[tokio::test]
async fn detach_then_close_writes_one_event_and_delivers_the_frame() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    let (attachment, mut inbound) = fixture.attach(session);
    fixture.hub.finish_replay(attachment.id, 0);

    let detached = fixture.hub.detach(attachment.id, 7).unwrap();
    fixture
        .hub
        .close_sync(detached.clone(), CloseReason::Detached);

    let frame = next(&mut inbound).await;
    assert_eq!(frame.method, "attachment.closed");
    assert_eq!(frame.params["payload"]["reason"], json!("detached"));

    fixture.hub.close_sync(detached, CloseReason::Detached);

    let events = fixture.events(session);
    assert_eq!(closed_reasons(&events), vec!["detached".to_owned()]);
}

#[tokio::test]
async fn a_dropped_receiver_closes_with_closed_not_slow() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    let (attachment, inbound) = fixture.attach(session);

    fixture.hub.publish(&turn_started(session, 1));
    drop(inbound);
    fixture.hub.finish_replay(attachment.id, 0);

    assert!(fixture.hub.is_empty(session));
    let events = fixture.events(session);
    assert_eq!(closed_reasons(&events), vec!["closed".to_owned()]);
}

#[tokio::test]
async fn attach_with_id_stores_the_callers_id() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    let id = AttachmentId::new();
    let (outbound, _inbound) = NotificationQueue::channel();

    let attachment = fixture
        .hub
        .attach_with_id(id, session, 7, ClientId::new(), 1, outbound, None);

    assert_eq!(attachment.id, id);
    assert!(fixture.hub.contains(id));
    assert_eq!(fixture.hub.detach(id, 7), Some(attachment));
}

#[tokio::test]
async fn a_dropped_receiver_is_closed_off_the_publishing_thread() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    let (attachment, inbound) = fixture.attach(session);
    fixture.hub.finish_replay(attachment.id, 0);
    drop(inbound);

    let started = std::time::Instant::now();
    fixture.hub.publish(&turn_started(session, 1));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "publish must not wait for the close"
    );
    assert!(fixture.hub.is_empty(session));

    let events = wait_for_events(&fixture.store, session, 1).await;
    assert_eq!(closed_reasons(&events), vec!["closed".to_owned()]);
}

#[tokio::test]
async fn detach_session_and_detach_connection_clear_their_scope() {
    let fixture = Fixture::new();
    let first_session = SessionId::new();
    let second_session = SessionId::new();
    let (a, _a_inbound) = fixture.attach_on(first_session, 7);
    let (b, _b_inbound) = fixture.attach_on(first_session, 7);
    let (c, _c_inbound) = fixture.attach_on(second_session, 7);
    let (d, _d_inbound) = fixture.attach_on(second_session, 8);

    let removed = fixture.hub.detach_session(first_session);
    assert_eq!(removed.len(), 2);
    assert!(removed.contains(&a) && removed.contains(&b));
    assert_eq!(fixture.hub.len(first_session), 0);
    assert!(!fixture.hub.contains(a.id));
    assert!(!fixture.hub.contains(b.id));

    let removed = fixture.hub.detach_connection(7);
    assert_eq!(removed.len(), 1);
    assert!(removed.contains(&c));
    assert_eq!(fixture.hub.len(second_session), 1);
    assert!(!fixture.hub.contains(c.id));
    assert!(fixture.hub.contains(d.id));

    let removed = fixture.hub.detach_connection(8);
    assert_eq!(removed.len(), 1);
    assert!(removed.contains(&d));
    assert!(fixture.hub.is_empty(second_session));
    assert!(!fixture.hub.contains(d.id));
}

#[tokio::test]
async fn a_frame_writer_never_overtakes_the_outbound_queue() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    fixture.append_turn_start(session);
    let second = fixture.append_turn_start(session);
    let third = fixture.append_turn_start(session);

    let (attachment, mut inbound, mut frame_rx) = fixture.attach_with_frame(session);
    fixture.hub.publish(&second);
    fixture.hub.publish(&third);

    fixture.hub.open(&attachment, 1, 1).unwrap().unwrap();

    assert_eq!(seq_of(&next(&mut inbound).await), 2);
    assert_eq!(seq_of(&next(&mut inbound).await), 3);
    let opened = next(&mut inbound).await;
    assert_eq!(opened.method, "attachment.opened");
    assert_eq!(seq_of(&opened), 4);
    assert!(
        frame_rx.try_recv().is_err(),
        "the marker must not jump the outbound queue"
    );
}

#[tokio::test]
async fn a_frame_at_the_size_limit_is_delivered_and_one_byte_over_closes() {
    let fixture = Fixture::new();
    let session = SessionId::new();
    let base_len = content_len(&sized_envelope(session, 0));
    let exact = sized_envelope(session, MAX_FRAME_BYTES - base_len);
    assert_eq!(content_len(&exact), MAX_FRAME_BYTES);

    let (attachment, mut inbound) = fixture.attach(session);
    fixture.hub.finish_replay(attachment.id, 0);
    fixture.hub.broadcast(session, exact);
    assert_eq!(next(&mut inbound).await.method, "turn.started");

    let over = sized_envelope(session, MAX_FRAME_BYTES - base_len + 1);
    assert_eq!(content_len(&over), MAX_FRAME_BYTES + 1);
    fixture.hub.broadcast(session, over);

    assert!(fixture.hub.is_empty(session));
    let events = wait_for_events(&fixture.store, session, 1).await;
    assert_eq!(closed_reasons(&events), vec!["oversize".to_owned()]);
}
