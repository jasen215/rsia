//! Serving one accepted connection until it goes away.
//!
//! One connection has three moving parts: the read loop that owns the socket's
//! read half, a writer task that serializes every outgoing frame, and a
//! forwarder that turns handler notifications into frames. Requests run
//! concurrently in a local `JoinSet`, but every response leaves through the one
//! writer, so frames never interleave.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rsia_protocol::{
    ErrorCode, ErrorObject, FrameError, Incoming, MAX_FRAME_BYTES, Notification, Outgoing, Request,
    Response, V1, decode_frame, encode_frame,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use crate::activity::InFlight;
use crate::attachment_hub::{AttachmentHub, CloseReason};
use crate::frames::{FrameReadError, read_into};
use crate::log::{DaemonLog, LogScope};
use crate::router::{ConnectionContext, Router};
use crate::sync::lock;

/// Frames buffered towards the writer.
const CHANNEL_DEPTH: usize = 16;

/// The most notification frames one connection may buffer.
///
/// One queue serves every notice a connection receives, so a slow client builds
/// at most this much backlog. Frames offered beyond it are rejected rather than
/// waiting: a blocked producer would stall the whole turn.
pub const ATTACHMENT_QUEUE_CAPACITY: usize = 1024;

/// What happened to a frame offered to a [`NotificationQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    /// The frame was queued for the forwarder.
    Sent,
    /// The queue is full; the frame was dropped.
    Full,
    /// The forwarder is gone, so nothing will drain the queue again.
    Closed,
}

/// One connection's outbound notification queue.
///
/// The queue is bounded at [`ATTACHMENT_QUEUE_CAPACITY`]. Every notice shares
/// the one bound, so a burst of any kind can only fill it, never grow it.
#[derive(Debug, Clone)]
pub struct NotificationQueue {
    tx: mpsc::Sender<Notification>,
}

impl NotificationQueue {
    /// Create one connection's queue and the receiver its forwarder drains.
    #[must_use]
    pub fn channel() -> (Self, mpsc::Receiver<Notification>) {
        let (tx, rx) = mpsc::channel(ATTACHMENT_QUEUE_CAPACITY);
        (Self { tx }, rx)
    }

    /// Offer one notification without waiting.
    ///
    /// Returns whether the frame was queued, so the caller decides how to treat
    /// a rejected notice.
    pub fn try_send(&self, notification: Notification) -> SendOutcome {
        match self.tx.try_send(notification) {
            Ok(()) => SendOutcome::Sent,
            Err(mpsc::error::TrySendError::Full(_)) => SendOutcome::Full,
            Err(mpsc::error::TrySendError::Closed(_)) => SendOutcome::Closed,
        }
    }

    /// Queue one notification, reporting only whether it was accepted.
    pub fn send(&self, notification: Notification) -> bool {
        matches!(self.try_send(notification), SendOutcome::Sent)
    }
}

/// The outbound queues of the connections this process is serving.
///
/// A connection registers when its context exists and unregisters when it
/// closes, so the map never names a queue whose writer has stopped. Approval
/// routing is the first reader: it needs a way from a connection id to the
/// queue that connection's forwarder drains.
#[derive(Default)]
pub struct ConnectionSenders {
    senders: Mutex<BTreeMap<u64, NotificationQueue>>,
    /// The hub that owns every live attachment.
    ///
    /// A control-path send failure closes that connection's attachments, so the
    /// registry needs the hub. It is installed once the process (or a test)
    /// has built both.
    attachments: OnceLock<Arc<AttachmentHub>>,
}

impl ConnectionSenders {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record `sender` as the outbound queue for `id`, replacing an older one.
    pub fn register(&self, id: u64, sender: NotificationQueue) {
        lock(&self.senders).insert(id, sender);
    }

    /// Install the hub a failed control-path send closes through.
    ///
    /// Idempotent: the first hub wins, and a later call is ignored.
    pub fn install_attachments(&self, hub: Arc<AttachmentHub>) {
        let _ = self.attachments.set(hub);
    }

    /// Forget `id`'s queue.
    ///
    /// Attachment closing on disconnect belongs to the connection-close path,
    /// not here.
    pub fn unregister(&self, id: u64) {
        lock(&self.senders).remove(&id);
    }

    /// Queue one control notification for `id` without waiting.
    ///
    /// Returns `false` when the connection is unknown, closed, or its queue is
    /// full, so the caller decides whether the loss is a failure or a log line.
    /// A full or closed queue also closes that connection's live attachments:
    /// the control path cannot deliver to a client whose queue will not take a
    /// frame.
    pub fn send(&self, id: u64, notification: Notification) -> bool {
        let sender = lock(&self.senders).get(&id).cloned();
        let Some(sender) = sender else {
            return false;
        };
        match sender.try_send(notification) {
            SendOutcome::Sent => true,
            SendOutcome::Full => {
                self.close_attachments(id, CloseReason::Slow);
                false
            }
            SendOutcome::Closed => {
                self.close_attachments(id, CloseReason::Closed);
                false
            }
        }
    }

    /// Queue one daemon-scoped notification for every live connection,
    /// returning whether at least one accepted it.
    pub fn broadcast(&self, notification: Notification) -> bool {
        let queues: Vec<NotificationQueue> = lock(&self.senders).values().cloned().collect();
        let mut delivered = false;
        for queue in queues {
            delivered |= queue.send(notification.clone());
        }
        delivered
    }

    /// Detach and close every attachment of `id` for `reason`.
    ///
    /// The sender lock is released before the hub is touched, so a close never
    /// runs under it.
    fn close_attachments(&self, id: u64, reason: CloseReason) {
        let Some(hub) = self.attachments.get().cloned() else {
            return;
        };
        for attachment in hub.detach_connection(id) {
            hub.close_async(attachment, reason);
        }
    }
}

/// Serve one connection: read frames, dispatch requests, forward notifications,
/// and close on idle, EOF, shutdown, or an oversized frame.
///
/// The read loop stops first, then the local request tasks finish, then the
/// writer is shut down so the client observes end of stream instead of a reset.
pub async fn serve_connection<S>(
    stream: S,
    id: u64,
    router: Arc<Router>,
    idle: Duration,
    mut shutdown: watch::Receiver<bool>,
    log: Arc<DaemonLog>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader_half, writer_half) = tokio::io::split(stream);
    let (write_tx, write_rx) = mpsc::channel::<Outgoing>(CHANNEL_DEPTH);
    let writer = tokio::spawn(write_loop(writer_half, write_rx));
    let (outbound_tx, outbound_rx) = NotificationQueue::channel();
    let forwarder = tokio::spawn(forward_notifications(outbound_rx, write_tx.clone()));
    let context = Arc::new(
        ConnectionContext::new(id, outbound_tx.clone())
            .with_local_operator()
            .with_frame_writer(write_tx.clone()),
    );
    let connections = router.connections();
    connections.register(id, outbound_tx);
    let scope = LogScope {
        conn: Some(id),
        ..LogScope::default()
    };
    log.scoped(scope).debug("connection opened");
    let activity = Arc::clone(context.activity());
    let mut reader = BufReader::new(reader_half);
    let mut line = Vec::new();
    let mut requests: JoinSet<()> = JoinSet::new();

    loop {
        // Check the current flag first: `changed` only reports later changes.
        if *shutdown.borrow_and_update() {
            break;
        }
        // The notified future is created before `is_idle` is consulted, so a
        // change that lands between the check and the wait still wakes us.
        let notify = activity.notify();
        let notified = notify.notified();
        tokio::pin!(notified);
        let stopping = shutdown.changed();
        tokio::pin!(stopping);
        let deadline = activity.idle_deadline(idle);

        tokio::select! {
            _ = &mut stopping => break,
            _ = &mut notified => continue,
            frame = read_into(&mut reader, &mut line, MAX_FRAME_BYTES) => {
                let frame = match frame {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => break,
                    Err(FrameReadError::TooLarge) => {
                        send(&write_tx, oversized_frame()).await;
                        break;
                    }
                    Err(FrameReadError::Io(error)) => {
                        log.warn(&format!("connection {id} read failed: {error}"));
                        break;
                    }
                    Err(FrameReadError::Truncated) => break,
                };
                activity.touch_frame();
                match decode_frame(&frame) {
                    Ok(Incoming::Notification(notification)) => {
                        log.line(&format!(
                            "connection {id} notification {} accepted without a response",
                            notification.method
                        ));
                    }
                    Ok(Incoming::Request(request)) => match request.negotiate(V1) {
                        Ok(_version) => {
                            let guard = context.begin_request();
                            requests.spawn(run_request(
                                Arc::clone(&router),
                                Arc::clone(&context),
                                write_tx.clone(),
                                request,
                                guard,
                                Arc::clone(&log),
                                scope,
                            ));
                        }
                        Err(rejection) => send(&write_tx, rejection.into_response()).await,
                    },
                    Err(FrameError::TooLarge { .. }) => {
                        send(&write_tx, oversized_frame()).await;
                        break;
                    }
                    Err(FrameError::Rejection(rejection)) => {
                        send(&write_tx, rejection.into_response()).await;
                    }
                    Err(FrameError::Io(error)) => {
                        log.warn(&format!("connection {id} decode failed: {error}"));
                        break;
                    }
                    // Malformed input is a parse error the client can act on;
                    // a truncated or unreadable frame stays a silent close.
                    Err(FrameError::NotUtf8) => {
                        send(&write_tx, parse_error()).await;
                        break;
                    }
                    Err(FrameError::Truncated) => break,
                }
            }
            // The guard only decides whether the timer is armed. Activity that
            // lands while it is armed must be re-checked before closing, or a
            // request starting just before expiry would be cut off.
            _ = tokio::time::sleep_until(deadline.into()), if activity.is_idle() => {
                if activity.is_idle() {
                    break;
                }
            }
            // Reap finished request tasks so the set does not grow with the
            // request count.
            _ = requests.join_next(), if !requests.is_empty() => {}
        }
    }

    while requests.join_next().await.is_some() {}
    // Cancel and join a user shell run before the context drops, so the
    // process group ends with the connection that started it.
    context.shutdown_user_shell().await;
    // Unregister the connection as an approver before its context drops, so a
    // session's last approver leaving cancels its pending approvals.
    router.connection_closed(id, context.active_session());
    // Close this connection's attachments before their channels keep the
    // forwarder and writer tasks alive, and record why they ended.
    router
        .attachment_hub()
        .close_connection(id, CloseReason::Closed);
    connections.unregister(id);
    // Dropping the context releases the last outbound sender, which ends the
    // forwarder; dropping our writer handle then ends the writer after it has
    // flushed every queued frame.
    drop(context);
    drop(write_tx);
    let _ = forwarder.await;
    let _ = writer.await;
    log.scoped(scope).debug("connection closed");
}

/// The response for a frame that is not valid UTF-8 (spec §4.10/§5).
fn parse_error() -> Response {
    Response::error(
        None,
        ErrorObject::from_code(
            ErrorCode::ParseError,
            ErrorCode::ParseError.default_message(),
        ),
    )
}

/// The response for a frame that exceeded [`MAX_FRAME_BYTES`].
fn oversized_frame() -> Response {
    Response::error(
        None,
        ErrorObject::from_code(ErrorCode::InvalidRequest, "frame exceeds the maximum size"),
    )
}

/// Queue one response for the writer, ignoring a closed channel.
async fn send(write: &mpsc::Sender<Outgoing>, response: Response) {
    let _ = write.send(Outgoing::Response(response)).await;
}

/// Dispatch one negotiated request and answer it.
///
/// The `InFlight` guard is moved in so the connection stays busy until the
/// response has been queued, not just until the handler returned.
async fn run_request(
    router: Arc<Router>,
    context: Arc<ConnectionContext>,
    write: mpsc::Sender<Outgoing>,
    request: Request,
    _guard: InFlight,
    log: Arc<DaemonLog>,
    scope: LogScope,
) {
    let id = request.id.clone();
    // Name the method only: `credential.put` carries the credential value in
    // its params, so params must never be formatted into a log line
    // (spec 33.6 §3.1 rule 3).
    if log.debug_enabled() {
        log.scoped(scope)
            .debug(&format!("request method={}", request.method));
    }
    let response = match rsia_runtime::log_scope::scoped(
        rsia_runtime::log_scope::LogScope {
            conn: scope.conn,
            ..rsia_runtime::log_scope::LogScope::default()
        },
        router.dispatch(&request.method, request.params, &context),
    )
    .await
    {
        Ok(result) => Response::success(id, result),
        Err(error) => Response::error(Some(id), error),
    };
    send(&write, response).await;
}

/// Serialize every outgoing frame onto one stream.
async fn write_loop<W: AsyncWrite + Unpin>(mut writer: W, mut frames: mpsc::Receiver<Outgoing>) {
    while let Some(frame) = frames.recv().await {
        let Ok(bytes) = encode_frame(&frame) else {
            continue;
        };
        if writer.write_all(&bytes).await.is_err() {
            break;
        }
        if writer.flush().await.is_err() {
            break;
        }
    }
    let _ = writer.shutdown().await;
}

/// Move handler notifications onto the writer channel in order.
///
/// The writer channel stays bounded, so a slow socket still backpressures the
/// forwarder. The queue ahead of it is bounded too, so a producer that outruns
/// the socket is rejected by [`NotificationQueue::try_send`] instead of waiting.
async fn forward_notifications(
    mut inbound: mpsc::Receiver<Notification>,
    outbound: mpsc::Sender<Outgoing>,
) {
    while let Some(notification) = inbound.recv().await {
        if outbound
            .send(Outgoing::Notification(notification))
            .await
            .is_err()
        {
            break;
        }
    }
}

#[cfg(test)]
mod tests;
