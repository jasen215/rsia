use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rsia_core::EventStore;
use rsia_core::turn::SystemClock;
use rsia_protocol::{
    AttachmentId, ClientId, ErrorObject, Event, MAX_FRAME_BYTES, Notification, Outgoing, Request,
    RequestId, Response, SessionEvent, SessionId, encode_frame,
};
use rsia_storage::{JsonlEventStore, Overrides, PlatformEnv, SqliteIndex, resolve_with};
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf,
};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

use super::*;
use crate::attachment_hub::AttachmentHub;
use crate::router::{DaemonShared, Handler, HandlerFuture};
use crate::session_events::SessionEventWriter;

/// A request frame with a string id.
fn request(id: &str, method: &str, params: Value) -> Outgoing {
    Outgoing::Request(Request::new(
        RequestId::String(id.to_string()),
        method,
        params,
    ))
}

/// The process state a test router reads, with an optional hub.
fn shared_with_hub(
    log: Arc<DaemonLog>,
    attachment_hub: Option<Arc<AttachmentHub>>,
) -> Arc<DaemonShared> {
    let overrides = Overrides {
        root: Some(PathBuf::from("/tmp/rsia-daemon-connection-unit")),
        socket: None,
    };
    let paths = resolve_with(&overrides, &PlatformEnv::default()).unwrap();
    let (shutdown, _receiver) = watch::channel(false);
    let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
    Arc::new(match attachment_hub {
        Some(hub) => crate::router::test_shared_with_hub(paths, index, shutdown, log, None, hub),
        None => crate::router::test_shared(paths, index, shutdown, log),
    })
}

/// The client end of a duplex connection.
struct Client {
    reader: BufReader<ReadHalf<DuplexStream>>,
    writer: WriteHalf<DuplexStream>,
}

impl Client {
    /// Write one encoded frame.
    async fn send_frame(&mut self, frame: &Outgoing) {
        let bytes = encode_frame(frame).unwrap();
        self.writer.write_all(&bytes).await.unwrap();
    }

    /// Write raw bytes, for frames the encoder cannot produce.
    async fn send_raw(&mut self, bytes: &[u8]) {
        self.writer.write_all(bytes).await.unwrap();
    }

    /// Read one response frame within two seconds.
    async fn read_response(&mut self) -> Response {
        let mut line = Vec::new();
        let read = timeout(
            Duration::from_secs(2),
            self.reader.read_until(b'\n', &mut line),
        )
        .await
        .expect("the daemon answers within two seconds")
        .unwrap();
        assert_ne!(read, 0, "the daemon closed before answering");
        Response::parse(std::str::from_utf8(&line).unwrap()).unwrap()
    }

    /// Wait for the daemon to close its side within two seconds.
    async fn read_eof(&mut self) -> bool {
        let mut byte = [0u8; 1];
        match timeout(Duration::from_secs(2), self.reader.read(&mut byte)).await {
            Ok(Ok(read)) => read == 0,
            Ok(Err(_)) => true,
            Err(_) => false,
        }
    }

    /// Whether no further frame arrives within the short probe window.
    async fn has_no_more_frames(&mut self) -> bool {
        let mut line = Vec::new();
        !matches!(
            timeout(
                Duration::from_millis(100),
                self.reader.read_until(b'\n', &mut line),
            )
            .await,
            Ok(Ok(read)) if read > 0
        )
    }
}

/// A running connection and the client talking to it.
struct Harness {
    client: Client,
    idle: Duration,
    _log_dir: tempfile::TempDir,
    _shutdown: watch::Sender<bool>,
}

/// Start a served connection with an optional router adjustment.
fn harness(idle: Duration, configure: impl FnOnce(&mut Router)) -> Harness {
    harness_with_hub(idle, None, configure)
}

/// Start a served connection over process state with an optional hub.
fn harness_with_hub(
    idle: Duration,
    attachment_hub: Option<Arc<AttachmentHub>>,
    configure: impl FnOnce(&mut Router),
) -> Harness {
    let (server, client) = tokio::io::duplex(4096);
    let (read_half, write_half) = tokio::io::split(client);
    let log_dir = tempfile::tempdir().unwrap();
    let log = Arc::new(DaemonLog::open(&log_dir.path().join("logs")).unwrap());
    let mut router = Router::from_catalog(shared_with_hub(Arc::clone(&log), attachment_hub));
    configure(&mut router);
    let (shutdown, receiver) = watch::channel(false);
    tokio::spawn(serve_connection(
        server,
        1,
        Arc::new(router),
        idle,
        receiver,
        log,
    ));
    Harness {
        client: Client {
            reader: BufReader::new(read_half),
            writer: write_half,
        },
        idle,
        _log_dir: log_dir,
        _shutdown: shutdown,
    }
}

/// A handler that opens one attachment, as `session.attach` will.
struct AttachHandler;

impl Handler for AttachHandler {
    fn handle<'a>(
        &'a self,
        _params: Value,
        _meta: &'a crate::router::RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            conn.open_attachment().map_err(ErrorObject::from)?;
            Ok(Value::Null)
        })
    }
}

/// A `session.attach` stand-in that registers a real hub attachment.
///
/// `test_shared` has no turn runtime, so the production handler cannot run
/// here; this handler exercises the same connection seam with a writable hub.
struct HubAttachHandler {
    hub: Arc<AttachmentHub>,
    session: SessionId,
}

impl Handler for HubAttachHandler {
    fn handle<'a>(
        &'a self,
        _params: Value,
        _meta: &'a crate::router::RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let id = AttachmentId::new();
            conn.reserve_attachment(id).map_err(ErrorObject::from)?;
            self.hub.attach_with_id(
                id,
                self.session,
                conn.id,
                ClientId::new(),
                1,
                conn.outbound_sender(),
                conn.frame_writer(),
            );
            self.hub.finish_replay(id, 0);
            Ok(json!({"attachment_id": id, "last_seq": 0}))
        })
    }
}

/// A handler whose request outlives the idle timeout.
struct SlowHandler;

impl Handler for SlowHandler {
    fn handle<'a>(
        &'a self,
        _params: Value,
        _meta: &'a crate::router::RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            Ok(Value::Null)
        })
    }
}

#[tokio::test]
async fn a_health_request_round_trips_with_its_id() {
    let mut harness = harness(Duration::from_secs(30), |_| {});
    harness
        .client
        .send_frame(&request(
            "r1",
            "daemon.health",
            json!({"protocol_version": "1.0"}),
        ))
        .await;
    let response = harness.client.read_response().await;
    assert_eq!(response.id, Some(RequestId::String("r1".into())));
    assert!(response.error.is_none());
    assert_eq!(response.result.unwrap()["protocol_version"], "1.0");
}

#[tokio::test]
async fn a_missing_protocol_version_is_32002_without_dispatch() {
    let mut harness = harness(Duration::from_secs(30), |_| {});
    harness
        .client
        .send_frame(&request("r1", "daemon.health", json!({})))
        .await;
    let response = harness.client.read_response().await;
    assert_eq!(response.id, Some(RequestId::String("r1".into())));
    assert_eq!(response.error.unwrap().code, -32002);
}

#[tokio::test]
async fn a_major_mismatch_is_32001_with_the_supported_range() {
    let mut harness = harness(Duration::from_secs(30), |_| {});
    harness
        .client
        .send_frame(&request(
            "r1",
            "daemon.health",
            json!({"protocol_version": "2.0"}),
        ))
        .await;
    let response = harness.client.read_response().await;
    assert_eq!(response.id, Some(RequestId::String("r1".into())));
    let error = response.error.unwrap();
    assert_eq!(error.code, -32001);
    assert_eq!(
        error.data.unwrap()["details"]["supported"]["major"],
        json!(1)
    );
}

#[tokio::test]
async fn malformed_json_is_a_parse_error_with_a_null_id() {
    let mut harness = harness(Duration::from_secs(30), |_| {});
    harness.client.send_raw(b"{\n").await;
    let response = harness.client.read_response().await;
    assert_eq!(response.error.unwrap().code, -32700);
    assert!(response.id.is_none());
}

#[tokio::test]
async fn an_unknown_method_is_minus_32601() {
    let mut harness = harness(Duration::from_secs(30), |_| {});
    harness
        .client
        .send_frame(&request(
            "r1",
            "workspace.rename",
            json!({"protocol_version": "1.0"}),
        ))
        .await;
    let response = harness.client.read_response().await;
    assert_eq!(response.id, Some(RequestId::String("r1".into())));
    assert_eq!(response.error.unwrap().code, -32601);
}

#[tokio::test]
async fn a_catalog_method_without_a_handler_is_1035() {
    let mut harness = harness(Duration::from_secs(30), |_| {});
    harness
        .client
        .send_frame(&request(
            "r1",
            "agent.list",
            json!({"protocol_version": "1.0"}),
        ))
        .await;
    let response = harness.client.read_response().await;
    assert_eq!(response.error.unwrap().code, 1035);
}

#[tokio::test]
async fn a_notification_gets_no_response_and_does_not_stop_later_requests() {
    let mut harness = harness(Duration::from_secs(30), |_| {});
    harness
        .client
        .send_frame(&Outgoing::Notification(Notification::new(
            "session.warning",
            json!({"protocol_version": "1.0"}),
        )))
        .await;
    harness
        .client
        .send_frame(&request(
            "r2",
            "daemon.health",
            json!({"protocol_version": "1.0"}),
        ))
        .await;
    let response = harness.client.read_response().await;
    assert_eq!(response.id, Some(RequestId::String("r2".into())));
    assert!(response.error.is_none());
    assert!(harness.client.has_no_more_frames().await);
}

#[tokio::test]
async fn an_oversized_frame_is_invalid_request_then_eof() {
    let mut harness = harness(Duration::from_secs(30), |_| {});
    let mut oversized = vec![b'x'; MAX_FRAME_BYTES + 1];
    oversized.push(b'\n');
    harness.client.send_raw(&oversized).await;
    let response = harness.client.read_response().await;
    assert_eq!(response.error.unwrap().code, -32600);
    assert!(response.id.is_none());
    assert!(harness.client.read_eof().await);
}

#[tokio::test]
async fn an_idle_connection_is_closed_after_the_timeout() {
    let mut harness = harness(Duration::from_millis(50), |_| {});
    assert!(
        timeout(Duration::from_secs(1), harness.client.read_eof())
            .await
            .expect("the idle connection closes within one second")
    );
}

#[tokio::test]
async fn an_attachment_keeps_the_connection_alive() {
    let mut harness = harness(Duration::from_millis(50), |router| {
        router.register("session.attach", Arc::new(AttachHandler));
    });
    harness
        .client
        .send_frame(&request(
            "a1",
            "session.attach",
            json!({
                "protocol_version": "1.0",
                "session_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
                "from_seq": 0
            }),
        ))
        .await;
    let response = harness.client.read_response().await;
    assert!(response.error.is_none());
    tokio::time::sleep(harness.idle * 3).await;
    harness
        .client
        .send_frame(&request(
            "a2",
            "daemon.health",
            json!({"protocol_version": "1.0"}),
        ))
        .await;
    let response = harness.client.read_response().await;
    assert_eq!(response.id, Some(RequestId::String("a2".into())));
    assert!(response.error.is_none());
}

#[tokio::test]
async fn invalid_utf8_is_a_parse_error_then_eof() {
    let mut harness = harness(Duration::from_secs(30), |_| {});
    harness.client.send_raw(b"\xff\xfe\n").await;
    let response = harness.client.read_response().await;
    assert_eq!(response.error.unwrap().code, -32700);
    assert!(response.id.is_none());
    assert!(harness.client.read_eof().await);
}

#[tokio::test]
async fn a_request_started_near_the_idle_deadline_keeps_the_connection_open() {
    let idle = Duration::from_millis(200);
    let mut harness = harness(idle, |router| {
        router.register("daemon.health", Arc::new(SlowHandler));
    });
    // Start the request just before the idle timer armed at accept would fire.
    tokio::time::sleep(idle - Duration::from_millis(50)).await;
    harness
        .client
        .send_frame(&request(
            "s1",
            "daemon.health",
            json!({"protocol_version": "1.0"}),
        ))
        .await;
    // The handler outlives the idle timeout; the connection must stay open.
    let response = harness.client.read_response().await;
    assert_eq!(response.id, Some(RequestId::String("s1".into())));
    assert!(response.error.is_none());
}

/// One notification with no payload the forwarder reads.
fn notice(method: &str) -> Notification {
    Notification::new(method, json!({"protocol_version": "1.0"}))
}

#[test]
fn the_notification_queue_holds_exactly_1024_frames() {
    let (queue, mut inbound) = NotificationQueue::channel();
    for _ in 0..ATTACHMENT_QUEUE_CAPACITY {
        assert_eq!(queue.try_send(notice("turn.started")), SendOutcome::Sent);
    }
    assert_eq!(queue.try_send(notice("turn.started")), SendOutcome::Full);
    assert!(inbound.try_recv().is_ok());
    assert_eq!(queue.try_send(notice("turn.started")), SendOutcome::Sent);
}

#[test]
fn a_closed_receiver_reports_closed_not_full() {
    let (queue, inbound) = NotificationQueue::channel();
    drop(inbound);
    assert_eq!(queue.try_send(notice("turn.started")), SendOutcome::Closed);
}

#[tokio::test]
async fn forwarding_preserves_order_and_delivers_every_queued_frame() {
    let (queue, inbound) = NotificationQueue::channel();
    let (write_tx, mut write_rx) = mpsc::channel(16);
    let forwarder = tokio::spawn(forward_notifications(inbound, write_tx));
    for index in 0..8 {
        queue.try_send(Notification::new("turn.started", json!({ "index": index })));
    }
    drop(queue);
    for index in 0..8 {
        let frame = write_rx.recv().await.expect("a frame");
        let Outgoing::Notification(notification) = frame else {
            panic!("the forwarder only writes notifications");
        };
        assert_eq!(notification.params["index"], json!(index));
    }
    forwarder.await.unwrap();
}

/// A hub whose close path can append `attachment.closed`.
fn writable_hub(
    sessions: &tempfile::TempDir,
    logs: &tempfile::TempDir,
) -> (Arc<AttachmentHub>, Arc<JsonlEventStore>) {
    let store = Arc::new(JsonlEventStore::open(sessions.path()));
    let log = Arc::new(DaemonLog::open(logs.path()).unwrap());
    let clock = Arc::new(SystemClock);
    let hub = Arc::new(AttachmentHub::new(
        crate::config::DAEMON_PROTOCOL_VERSION,
        clock.clone(),
        log,
    ));
    let writer = Arc::new(SessionEventWriter::with_announcer(
        Arc::clone(&store) as Arc<dyn EventStore>,
        clock,
        None,
    ));
    hub.install_writer(writer);
    (hub, store)
}

/// Wait for the first appended event, without sleeping.
async fn wait_for_event(store: &JsonlEventStore, session: SessionId) -> Vec<Event> {
    timeout(Duration::from_secs(2), async {
        loop {
            let events = store.read_from(session, 1, 10).expect("the log reads");
            if !events.is_empty() {
                return events;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the close event is appended within two seconds")
}

/// The `attachment.closed` reasons in `events`.
fn close_reasons(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == "attachment.closed" => {
                Some(payload["reason"].as_str().expect("a reason").to_owned())
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_disconnect_through_serve_connection_appends_closed() {
    let sessions = tempfile::tempdir().unwrap();
    let logs = tempfile::tempdir().unwrap();
    let (hub, store) = writable_hub(&sessions, &logs);
    let session = SessionId::new();
    let handler = HubAttachHandler {
        hub: Arc::clone(&hub),
        session,
    };
    let mut harness = harness_with_hub(Duration::from_secs(30), Some(hub), move |router| {
        router.register("session.attach", Arc::new(handler));
    });
    harness
        .client
        .send_frame(&request(
            "a1",
            "session.attach",
            json!({
                "protocol_version": "1.0",
                "session_id": session,
                "from_seq": 1
            }),
        ))
        .await;
    let response = harness.client.read_response().await;
    assert!(
        response.error.is_none(),
        "the attach stand-in answers: {:?}",
        response.error
    );

    let Harness {
        client,
        _log_dir,
        _shutdown,
        ..
    } = harness;
    drop(client);
    let events = wait_for_event(&store, session).await;
    assert_eq!(close_reasons(&events), vec!["closed".to_owned()]);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        close_reasons(&store.read_from(session, 1, 10).unwrap()),
        vec!["closed".to_owned()],
        "the served disconnect closes exactly once"
    );
}

#[tokio::test]
async fn send_on_a_full_queue_detaches_and_closes_the_attachment_slow() {
    let sessions = tempfile::tempdir().unwrap();
    let logs = tempfile::tempdir().unwrap();
    let (hub, store) = writable_hub(&sessions, &logs);
    let session = SessionId::new();
    let (outbound, _inbound) = NotificationQueue::channel();
    let queue = outbound.clone();
    let attachment = hub.attach(session, 7, ClientId::new(), 1, outbound.clone(), None);
    hub.finish_replay(attachment.id, 0);
    for _ in 0..ATTACHMENT_QUEUE_CAPACITY {
        assert_eq!(queue.try_send(notice("filler")), SendOutcome::Sent);
    }

    let connections = ConnectionSenders::new();
    connections.register(7, outbound);
    connections.install_attachments(Arc::clone(&hub));

    assert!(!connections.send(7, notice("approval.requested")));
    assert_eq!(hub.len(session), 0, "the slow attachment is detached");
    let events = wait_for_event(&store, session).await;
    assert_eq!(close_reasons(&events), vec!["slow".to_owned()]);
}

#[tokio::test]
async fn send_on_a_closed_queue_detaches_and_closes_the_attachment_closed() {
    let sessions = tempfile::tempdir().unwrap();
    let logs = tempfile::tempdir().unwrap();
    let (hub, store) = writable_hub(&sessions, &logs);
    let session = SessionId::new();
    let (outbound, inbound) = NotificationQueue::channel();
    drop(inbound);
    let attachment = hub.attach(session, 9, ClientId::new(), 1, outbound.clone(), None);
    hub.finish_replay(attachment.id, 0);

    let connections = ConnectionSenders::new();
    connections.register(9, outbound);
    connections.install_attachments(Arc::clone(&hub));

    assert!(!connections.send(9, notice("approval.requested")));
    assert_eq!(hub.len(session), 0, "the closed attachment is detached");
    let events = wait_for_event(&store, session).await;
    assert_eq!(close_reasons(&events), vec!["closed".to_owned()]);
}

#[tokio::test]
async fn send_on_a_full_queue_closes_every_attachment_of_the_connection_once() {
    let sessions = tempfile::tempdir().unwrap();
    let logs = tempfile::tempdir().unwrap();
    let (hub, store) = writable_hub(&sessions, &logs);
    let session_a = SessionId::new();
    let session_b = SessionId::new();
    let (outbound, _inbound) = NotificationQueue::channel();
    let queue = outbound.clone();
    let first = hub.attach(session_a, 7, ClientId::new(), 1, outbound.clone(), None);
    let second = hub.attach(session_b, 7, ClientId::new(), 1, outbound.clone(), None);
    hub.finish_replay(first.id, 0);
    hub.finish_replay(second.id, 0);
    for _ in 0..ATTACHMENT_QUEUE_CAPACITY {
        assert_eq!(queue.try_send(notice("filler")), SendOutcome::Sent);
    }

    let connections = ConnectionSenders::new();
    connections.register(7, outbound);
    connections.install_attachments(Arc::clone(&hub));

    assert!(!connections.send(7, notice("approval.requested")));
    assert_eq!(hub.len(session_a), 0, "the first session is detached");
    assert_eq!(hub.len(session_b), 0, "the second session is detached");
    let events_a = wait_for_event(&store, session_a).await;
    let events_b = wait_for_event(&store, session_b).await;
    assert_eq!(close_reasons(&events_a), vec!["slow".to_owned()]);
    assert_eq!(close_reasons(&events_b), vec!["slow".to_owned()]);

    // A second failed send finds no slots and appends nothing.
    assert!(!connections.send(7, notice("approval.requested")));
    tokio::task::yield_now().await;
    assert_eq!(
        store.read_from(session_a, 1, 10).unwrap().len(),
        events_a.len(),
        "the first session gained no second close"
    );
    assert_eq!(
        store.read_from(session_b, 1, 10).unwrap().len(),
        events_b.len(),
        "the second session gained no second close"
    );
}

#[test]
fn send_without_an_installed_hub_returns_false() {
    let connections = ConnectionSenders::new();
    assert!(
        !connections.send(99, notice("approval.requested")),
        "an unknown id has nowhere to go"
    );

    // A known id whose queue is already closed must fail through the `Closed`
    // branch, which has no hub to close attachments through.
    let (outbound, inbound) = NotificationQueue::channel();
    drop(inbound);
    connections.register(7, outbound);
    assert!(
        !connections.send(7, notice("approval.requested")),
        "a rejected send fails even when no hub is installed"
    );
}
