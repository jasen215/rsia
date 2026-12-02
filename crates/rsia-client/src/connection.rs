//! Connection plumbing: state, pending requests, and the background tasks.
//!
//! A connection has three moving parts: the read task that owns the read half,
//! the writer task that serializes every outgoing frame, and the shared
//! [`Inner`] they both update. The read task resolves pending requests by id
//! and publishes notifications; nothing else touches the socket.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use rsia_protocol::{
    Capability, ErrorObject, FrameError, NotificationEnvelope, RequestId, Response,
};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Semaphore, broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::frame::{self, PeerFrame, clone_frame_error};
use crate::{ClientError, ConnectOptions, ConnectionState, Transport};

/// Frames buffered towards the writer before `request` has to wait.
const WRITE_QUEUE_DEPTH: usize = 64;

/// `openat`-style errors that mean "no daemon is listening there".
#[cfg(target_os = "macos")]
const ENOTSOCK: i32 = 38;
#[cfg(not(target_os = "macos"))]
const ENOTSOCK: i32 = 88;

/// Anything the client can carry a connection over.
pub(crate) trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// The erased transport, split by `start`.
pub(crate) type BoxedIo = Box<dyn Io>;

/// Where one outgoing frame is in the writer's lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SendState {
    /// Accepted into the write queue; the writer has not started it.
    Queued,
    /// The writer has claimed it and is inside `write_all`.
    Writing,
    /// `write_all` returned success.
    Written,
    /// `write_all` returned an error.
    Failed,
    /// The request gave up before the writer claimed it; it will be skipped.
    Cancelled,
}

impl SendState {
    fn from_raw(raw: u8) -> Self {
        match raw {
            0 => SendState::Queued,
            1 => SendState::Writing,
            2 => SendState::Written,
            3 => SendState::Failed,
            _ => SendState::Cancelled,
        }
    }

    const fn raw(self) -> u8 {
        match self {
            SendState::Queued => 0,
            SendState::Writing => 1,
            SendState::Written => 2,
            SendState::Failed => 3,
            SendState::Cancelled => 4,
        }
    }

    /// Whether the frame may have left the process. Used for conservative
    /// `sent` reporting when the timeout races an in-progress write.
    pub(crate) const fn may_be_written(self) -> bool {
        matches!(self, SendState::Writing | SendState::Written)
    }
}

/// The shared `sent` marker between a pending request and its writer job.
#[derive(Clone)]
pub(crate) struct SendFlag(Arc<AtomicU8>);

impl SendFlag {
    pub(crate) fn new() -> Self {
        Self(Arc::new(AtomicU8::new(SendState::Queued.raw())))
    }

    pub(crate) fn state(&self) -> SendState {
        SendState::from_raw(self.0.load(Ordering::SeqCst))
    }

    pub(crate) fn may_be_written(&self) -> bool {
        self.state().may_be_written()
    }

    /// The writer takes ownership of the job. Fails when the request already
    /// cancelled it.
    pub(crate) fn claim(&self) -> bool {
        self.0
            .compare_exchange(
                SendState::Queued.raw(),
                SendState::Writing.raw(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    }

    /// Cancel a frame that has not been claimed. Returns whether the cancel
    /// won, which is the guarantee behind `Timeout { sent: false }`.
    pub(crate) fn cancel_queued(&self) -> bool {
        self.0
            .compare_exchange(
                SendState::Queued.raw(),
                SendState::Cancelled.raw(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    }

    pub(crate) fn mark_written(&self) {
        self.0.store(SendState::Written.raw(), Ordering::SeqCst);
    }

    pub(crate) fn mark_failed(&self) {
        self.0.store(SendState::Failed.raw(), Ordering::SeqCst);
    }
}

/// A request waiting for its response.
pub(crate) struct PendingEntry {
    /// The frame's writer lifecycle, shared with its `WriteJob`.
    pub(crate) state: SendFlag,
    /// The method, so a failed send can name it.
    pub(crate) method: String,
    /// The waiter the read loop resolves.
    pub(crate) tx: oneshot::Sender<Result<serde_json::Value, ClientError>>,
}

/// One encoded frame handed to the writer.
pub(crate) struct WriteJob {
    pub(crate) bytes: Vec<u8>,
    pub(crate) state: SendFlag,
}

/// Shared state behind every `Client` clone.
pub(crate) struct Inner {
    pub(crate) options: ConnectOptions,
    pub(crate) capabilities: OnceLock<Vec<Capability>>,
    pub(crate) methods: OnceLock<Vec<String>>,
    pub(crate) state: watch::Sender<ConnectionState>,
    pub(crate) pending: Mutex<HashMap<RequestId, PendingEntry>>,
    pub(crate) in_flight: Arc<Semaphore>,
    pub(crate) next_id: AtomicI64,
    pub(crate) write_tx: Mutex<Option<mpsc::Sender<WriteJob>>>,
    pub(crate) notifications: Mutex<Option<broadcast::Sender<NotificationEnvelope>>>,
    pub(crate) closed: AtomicBool,
    pub(crate) clients: AtomicUsize,
    pub(crate) read_task: Mutex<Option<JoinHandle<()>>>,
    pub(crate) writer_task: Mutex<Option<JoinHandle<()>>>,
    pub(crate) dropped_notifications: AtomicU64,
}

impl Inner {
    /// Fail every outstanding request with a fresh error from `make`.
    pub(crate) fn fail_pending(&self, make: impl Fn(SendState, &str) -> ClientError) {
        let entries: Vec<PendingEntry> = {
            let mut pending = lock(&self.pending);
            pending.drain().map(|(_, entry)| entry).collect()
        };
        for entry in entries {
            let error = make(entry.state.state(), &entry.method);
            let _ = entry.tx.send(Err(error));
        }
    }

    /// Mark the transport dead, close notifications, and fail pending requests.
    ///
    /// `Closed` is terminal: a disconnect that arrives after `close` changes
    /// nothing.
    pub(crate) fn mark_disconnected(&self) {
        self.state.send_if_modified(|state| match state {
            ConnectionState::Connecting | ConnectionState::Connected => {
                *state = ConnectionState::Disconnected;
                true
            }
            _ => false,
        });
        if let Some(sender) = lock(&self.notifications).take() {
            drop(sender);
        }
        if let Some(sender) = lock(&self.write_tx).take() {
            drop(sender);
        }
        self.fail_pending(|state, method| {
            if state.may_be_written() {
                ClientError::Disconnected { sent: true }
            } else {
                ClientError::NotSent {
                    method: method.to_string(),
                    reason: "connection lost before the frame was written".to_string(),
                }
            }
        });
    }

    /// Best-effort teardown when the last `Client` is dropped without `close`.
    ///
    /// Synchronous: abort both tasks and drop their channels, which is all the
    /// cleanup that can happen in `Drop`.
    pub(crate) fn teardown_sync(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.state.send_replace(ConnectionState::Closed);
        if let Some(sender) = lock(&self.notifications).take() {
            drop(sender);
        }
        if let Some(sender) = lock(&self.write_tx).take() {
            drop(sender);
        }
        if let Some(handle) = lock(&self.read_task).take() {
            handle.abort();
        }
        if let Some(handle) = lock(&self.writer_task).take() {
            handle.abort();
        }
        self.fail_pending(|_, _| ClientError::Closed);
    }

    /// Abort both tasks without waiting for the peer. Used when `connect` fails.
    pub(crate) async fn shutdown_immediately(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.state.send_replace(ConnectionState::Closed);
        if let Some(sender) = lock(&self.notifications).take() {
            drop(sender);
        }
        if let Some(sender) = lock(&self.write_tx).take() {
            drop(sender);
        }
        let read = lock(&self.read_task).take();
        if let Some(handle) = read {
            handle.abort();
            let _ = handle.await;
        }
        let writer = lock(&self.writer_task).take();
        if let Some(handle) = writer {
            handle.abort();
            let _ = handle.await;
        }
        self.fail_pending(|_, _| ClientError::Closed);
    }

    /// How many background tasks this connection still owns.
    #[cfg(test)]
    pub(crate) fn live_task_count(&self) -> usize {
        usize::from(lock(&self.read_task).is_some())
            + usize::from(lock(&self.writer_task).is_some())
    }
}

/// Lock without panicking on poisoning; a poisoned map is still consistent
/// because every critical section is a single insert, remove, or drain.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Open the transport half of `connect`.
pub(crate) async fn open_transport(transport: Transport) -> Result<BoxedIo, ClientError> {
    match transport {
        Transport::Unix(path) => {
            #[cfg(unix)]
            {
                match tokio::net::UnixStream::connect(&path).await {
                    Ok(stream) => Ok(Box::new(stream)),
                    Err(error) => Err(classify_connect_error(path, error)),
                }
            }
            #[cfg(not(unix))]
            {
                Err(ClientError::DaemonUnavailable {
                    path,
                    source: std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "unix sockets are not available on this platform",
                    ),
                })
            }
        }
        Transport::Memory(stream) => Ok(Box::new(stream)),
    }
}

/// Map a connect failure onto the spec's exit-code-shaped variants.
pub(crate) fn classify_connect_error(path: PathBuf, error: std::io::Error) -> ClientError {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => ClientError::PermissionDenied { path },
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
            ClientError::DaemonUnavailable {
                path,
                source: error,
            }
        }
        _ if error.raw_os_error() == Some(ENOTSOCK) => ClientError::DaemonUnavailable {
            path,
            source: error,
        },
        _ => ClientError::Transport { source: error },
    }
}

/// Build the client-facing error from a wire error object.
pub(crate) fn server_error(error: &ErrorObject) -> ClientError {
    ClientError::Server {
        code: error.code_enum(),
        class: error.class(),
        retryable: error.retryable(),
        message: error.message.clone(),
        data: error.data.clone(),
    }
}

/// Split the transport, spawn both tasks, and return the shared state.
pub(crate) fn start(io: BoxedIo, options: ConnectOptions) -> Arc<Inner> {
    let (state, _state_rx) = watch::channel(ConnectionState::Connecting);
    let (notifications, _notification_rx) =
        broadcast::channel(options.notification_capacity.max(1));
    let (write_tx, write_rx) = mpsc::channel(WRITE_QUEUE_DEPTH);
    let in_flight = Arc::new(Semaphore::new(options.max_in_flight));

    let inner = Arc::new(Inner {
        options,
        capabilities: OnceLock::new(),
        methods: OnceLock::new(),
        state,
        pending: Mutex::new(HashMap::new()),
        in_flight,
        next_id: AtomicI64::new(1),
        write_tx: Mutex::new(Some(write_tx)),
        notifications: Mutex::new(Some(notifications)),
        closed: AtomicBool::new(false),
        clients: AtomicUsize::new(0),
        read_task: Mutex::new(None),
        writer_task: Mutex::new(None),
        dropped_notifications: AtomicU64::new(0),
    });

    let (read_half, write_half) = tokio::io::split(io);
    let (failed_tx, failed_rx) = watch::channel(false);
    let writer = tokio::spawn(write_loop(
        write_half,
        write_rx,
        Arc::clone(&inner),
        failed_tx,
    ));
    let reader = tokio::spawn(read_loop(
        BufReader::new(read_half),
        Arc::clone(&inner),
        failed_rx,
    ));
    *lock(&inner.writer_task) = Some(writer);
    *lock(&inner.read_task) = Some(reader);
    inner
}

/// Serialize every outgoing frame until the queue closes or a write fails.
pub(crate) async fn write_loop<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut jobs: mpsc::Receiver<WriteJob>,
    inner: Arc<Inner>,
    failed: watch::Sender<bool>,
) {
    while let Some(job) = jobs.recv().await {
        if !job.state.claim() {
            continue;
        }
        match writer.write_all(&job.bytes).await {
            Ok(()) => job.state.mark_written(),
            Err(_) => {
                job.state.mark_failed();
                break;
            }
        }
    }
    let _ = writer.shutdown().await;
    failed.send_replace(true);
    inner.mark_disconnected();
}

/// Read frames until EOF, a writer failure, or an undecodable frame.
pub(crate) async fn read_loop<R: AsyncBufRead + Unpin>(
    mut reader: R,
    inner: Arc<Inner>,
    mut writer_failed: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = writer_failed.changed() => {
                if changed.is_err() || *writer_failed.borrow() {
                    break;
                }
            }
            line = frame::read_line(&mut reader) => {
                match line {
                    Ok(Some(bytes)) => match frame::decode_peer_frame(&bytes) {
                        Ok(PeerFrame::Response(response)) => {
                            if dispatch_response(&inner, response) {
                                break;
                            }
                        }
                        Ok(PeerFrame::Notification(notification)) => {
                            dispatch_notification(&inner, notification);
                        }
                        Err(fault) => {
                            inner.fail_pending(|_, _| ClientError::Protocol {
                                source: clone_frame_error(&fault),
                            });
                            break;
                        }
                    },
                    Ok(None) | Err(FrameError::Io(_)) => break,
                    Err(fault) => {
                        inner.fail_pending(|_, _| ClientError::Protocol {
                            source: clone_frame_error(&fault),
                        });
                        break;
                    }
                }
            }
        }
    }
    inner.mark_disconnected();
}

fn dispatch_notification(inner: &Arc<Inner>, notification: rsia_protocol::Notification) {
    match NotificationEnvelope::from_notification(&notification) {
        Ok(envelope) => {
            if let Some(sender) = lock(&inner.notifications).as_ref() {
                let _ = sender.send(envelope);
            }
        }
        Err(_) => {
            let _count = inner.dropped_notifications.fetch_add(1, Ordering::Relaxed) + 1;
        }
    }
}

/// Resolve one response. Returns `true` when the connection must end.
fn dispatch_response(inner: &Arc<Inner>, response: Response) -> bool {
    let Response {
        id, result, error, ..
    } = response;
    match id {
        None => match error {
            // The daemon could not recover the id: a connection-level refusal
            // such as the per-connection limit. It is never "unknown id".
            Some(error) => {
                inner.fail_pending(|_, _| server_error(&error));
                true
            }
            None => false,
        },
        Some(id) => {
            let entry = lock(&inner.pending).remove(&id);
            let Some(entry) = entry else {
                return false;
            };
            let outcome = match error {
                Some(error) => Err(server_error(&error)),
                None => Ok(result.unwrap_or(serde_json::Value::Null)),
            };
            let _ = entry.tx.send(outcome);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SendFlag, SendState};

    #[test]
    fn a_queued_frame_can_be_cancelled_before_the_writer_claims_it() {
        let flag = SendFlag::new();
        assert_eq!(flag.state(), SendState::Queued);
        assert!(flag.cancel_queued());
        assert_eq!(flag.state(), SendState::Cancelled);
        assert!(!flag.claim());
    }

    #[test]
    fn a_claimed_frame_cannot_be_cancelled_and_becomes_written() {
        let flag = SendFlag::new();
        assert!(flag.claim());
        assert!(!flag.cancel_queued());
        flag.mark_written();
        assert_eq!(flag.state(), SendState::Written);
        assert!(flag.may_be_written());
    }

    #[test]
    fn a_failed_write_is_not_reported_as_written() {
        let flag = SendFlag::new();
        assert!(flag.claim());
        flag.mark_failed();
        assert_eq!(flag.state(), SendState::Failed);
        assert!(!flag.may_be_written());
    }
}
