use std::collections::VecDeque;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use rsia_client::{
    ClientError, ConnectOptions, ReconnectPlan, ResumeClient, ResumeEvents, ResumeOptions,
    ResumeState, Transport,
};
use rsia_protocol::{AttachmentId, EventId, NotificationEnvelope, SessionId, Timestamp};
use serde_json::json;
use tokio::sync::Notify;

use super::{
    Handshake, Reader, ServerIo, Writer, read_request, send, send_notification, serve_handshake,
};

pub fn session_id() -> SessionId {
    SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap()
}

/// A default resume state for this session at `last_seq`.
pub fn model_state(last_seq: u64) -> ResumeState {
    ResumeState {
        session_id: session_id(),
        last_seq,
        pending: Vec::new(),
    }
}

/// Build a resume client whose every attempt dials `harness`.
pub fn client(
    harness: &Harness,
    state: ResumeState,
    options: ResumeOptions,
) -> (ResumeClient, ResumeEvents) {
    ResumeClient::new(
        ReconnectPlan {
            make_transport: harness.factory(),
            connect: ConnectOptions::default(),
        },
        state,
        options,
    )
}

pub fn attachment_id() -> AttachmentId {
    AttachmentId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C").unwrap()
}

pub fn event() -> EventId {
    EventId::new()
}

pub struct Harness {
    inner: Arc<Inner>,
}

struct Inner {
    waiting: Mutex<VecDeque<ServerIo>>,
    ready: Notify,
    attempts: AtomicUsize,
    fail_next: AtomicUsize,
}

impl Clone for Harness {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Harness {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                waiting: Mutex::new(VecDeque::new()),
                ready: Notify::new(),
                attempts: AtomicUsize::new(0),
                fail_next: AtomicUsize::new(0),
            }),
        }
    }

    pub fn factory(&self) -> Box<dyn FnMut() -> Result<Transport, ClientError> + Send> {
        let inner = Arc::clone(&self.inner);
        Box::new(move || {
            inner.attempts.fetch_add(1, Ordering::SeqCst);
            if inner.fail_next.load(Ordering::SeqCst) > 0 {
                inner.fail_next.fetch_sub(1, Ordering::SeqCst);
                return Err(ClientError::DaemonUnavailable {
                    path: PathBuf::from("/nonexistent/rsia.sock"),
                    source: io::Error::new(io::ErrorKind::NotFound, "no daemon"),
                });
            }
            let (client, server) = tokio::io::duplex(64 * 1024);
            let io: ServerIo = Box::new(server);
            inner.waiting.lock().unwrap().push_back(io);
            inner.ready.notify_one();
            Ok(Transport::Memory(client))
        })
    }

    pub fn attempts(&self) -> usize {
        self.inner.attempts.load(Ordering::SeqCst)
    }

    pub fn fail_next(&self, count: usize) {
        self.inner.fail_next.store(count, Ordering::SeqCst);
    }

    pub async fn accept(&self) -> (Reader, Writer) {
        loop {
            if let Some(io) = self.inner.waiting.lock().unwrap().pop_front() {
                let (read, write) = tokio::io::split(io);
                return (tokio::io::BufReader::new(read), write);
            }
            self.inner.ready.notified().await;
        }
    }
}

pub fn opened_envelope(
    session: SessionId,
    attachment: AttachmentId,
    replayed_through: u64,
    last_seq: u64,
    event: EventId,
) -> NotificationEnvelope {
    // The daemon sends `attachment.opened` at the snapshot tail `T`, which is
    // the same seq as the last log event, not `T + 1`.
    let seq = replayed_through.max(last_seq).max(1);
    NotificationEnvelope::session(
        "attachment.opened",
        "1.0",
        event,
        session,
        seq,
        Timestamp::from_millis(1_793_232_000_000),
        json!({
            "attachment_id": attachment,
            "replayed_through": replayed_through,
            "last_seq": last_seq,
        }),
    )
}

/// Answers `daemon.capabilities`, `client.capabilities`, then `session.attach`.
pub async fn serve_attach(
    reader: &mut Reader,
    writer: &mut Writer,
    session: SessionId,
    attachment: AttachmentId,
    last_seq: u64,
    replayed_through: u64,
) -> rsia_protocol::Request {
    serve_handshake(reader, writer, Handshake::default()).await;
    attach_only(
        reader,
        writer,
        session,
        attachment,
        last_seq,
        replayed_through,
    )
    .await
}

/// Answers a `session.attach` on an already-handshaken connection and sends the
/// matching `attachment.opened`. Used for gap repair and `ResyncRequired` retry.
pub async fn attach_only(
    reader: &mut Reader,
    writer: &mut Writer,
    session: SessionId,
    attachment: AttachmentId,
    last_seq: u64,
    replayed_through: u64,
) -> rsia_protocol::Request {
    let request = read_request(reader).await.expect("session.attach");
    assert_eq!(request.method, "session.attach");
    respond_attach(
        writer,
        request.id.clone(),
        session,
        attachment,
        last_seq,
        replayed_through,
    )
    .await;
    request
}

/// Replies success to a `session.attach` and sends the matching
/// `attachment.opened`. Split from [`attach_only`] so a caller can assert on the
/// request (for example its `from_seq`) before responding.
pub async fn respond_attach(
    writer: &mut Writer,
    request_id: rsia_protocol::RequestId,
    session: SessionId,
    attachment: AttachmentId,
    last_seq: u64,
    replayed_through: u64,
) {
    send(
        writer,
        rsia_protocol::Response::success(
            request_id,
            json!({"attachment_id": attachment, "last_seq": last_seq}),
        ),
    )
    .await;
    send_notification(
        writer,
        opened_envelope(
            session,
            attachment,
            replayed_through,
            last_seq,
            EventId::new(),
        ),
    )
    .await;
}
