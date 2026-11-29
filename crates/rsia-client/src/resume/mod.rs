//! Resume after disconnects with `last_seq` and idempotent resend.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use base64::Engine as _;
use rsia_protocol::{
    BlobPutParams, BlobPutView, BlobRef, ErrorCode, ErrorObject, IdempotencyKey,
    NotificationEnvelope,
};
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot, watch};

use crate::ClientError;
use crate::attachment::{BASE64, PreparedAttachment};

mod backoff;
mod core;
mod driver;
mod pending;
mod seen;
mod types;

pub use types::{
    PendingRequest, ReconnectPlan, ReplayWindow, ResumeOptions, ResumeOutcome, ResumeState,
    ResumeStatus,
};

const COMMAND_DEPTH: usize = 64;

/// One merged notification stream. It must exist before `connect`.
pub struct ResumeEvents {
    rx: mpsc::Receiver<NotificationEnvelope>,
}

/// Why `ResumeEvents::recv` stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ResumeEventError {
    /// `close`, after queued events drain. Reconnect budget exhaustion does not
    /// close the stream: the driver stays alive to serve a later manual
    /// reconnect, so its events must remain deliverable.
    #[error("resume events closed")]
    Closed,
}

impl ResumeEvents {
    pub async fn recv(&mut self) -> Result<NotificationEnvelope, ResumeEventError> {
        self.rx.recv().await.ok_or(ResumeEventError::Closed)
    }
}

/// A client that keeps one session's event stream alive across disconnects.
pub struct ResumeClient {
    core: Arc<core::Core>,
    commands: mpsc::Sender<driver::Command>,
    driver: Option<tokio::task::JoinHandle<()>>,
}

impl ResumeClient {
    /// Must be called inside a Tokio runtime: it spawns the driver.
    pub fn new(
        plan: ReconnectPlan,
        state: ResumeState,
        options: ResumeOptions,
    ) -> (Self, ResumeEvents) {
        let options = options.sanitized();
        let backoff_seed = backoff::seed_for_session(&state.session_id);
        let (events_tx, rx) = mpsc::channel(options.event_capacity);
        let (status_tx, _) = watch::channel(ResumeStatus::Connecting);
        let (closed_tx, closed_rx) = watch::channel(false);
        let (replay_tx, _) = watch::channel(None);
        let core = Arc::new(core::Core {
            session_id: state.session_id,
            options: options.clone(),
            close_timeout: plan.connect.close_timeout,
            request_timeout: plan.connect.request_timeout,
            status: std::sync::Mutex::new(core::StatusCell::new(ResumeStatus::Connecting)),
            status_tx,
            closed_tx,
            replay_tx,
            events_tx: std::sync::Mutex::new(Some(events_tx)),
            pending: std::sync::Mutex::new(pending::PendingSet::from_state(state.pending)),
            last_seq: std::sync::atomic::AtomicU64::new(state.last_seq),
            epoch: std::sync::atomic::AtomicU64::new(0),
            active: std::sync::atomic::AtomicUsize::new(0),
            backoff_seed,
        });
        let (commands, command_rx) = mpsc::channel(COMMAND_DEPTH);
        let guard = core.active_guard();
        let driver = tokio::spawn(driver::run(
            Arc::clone(&core),
            plan,
            command_rx,
            closed_rx,
            guard,
        ));
        (
            Self {
                core,
                commands,
                driver: Some(driver),
            },
            ResumeEvents { rx },
        )
    }

    pub async fn connect(&mut self) -> Result<ResumeOutcome, ClientError> {
        driver::connect_command(&self.commands).await
    }

    /// Ask the driver to (re)connect now. While attached this is a no-op that
    /// reports the last outcome; while `Failed` it starts a fresh reconnect
    /// episode with a fresh window and attempt counter.
    pub async fn reconnect(&mut self) -> Result<ResumeOutcome, ClientError> {
        driver::reconnect_command(&self.commands).await
    }

    /// A snapshot of the resume position and every live pending request.
    ///
    /// Deep-copies each pending payload, so treat it as an infrequent
    /// persistence/diagnostic call, not a per-frame poll.
    pub fn state(&self) -> ResumeState {
        ResumeState {
            session_id: self.core.session_id,
            last_seq: self.core.last_seq.load(Ordering::SeqCst),
            pending: self.core.pending.lock().unwrap().snapshot(),
        }
    }

    /// A watch receiver for status transitions, starting at the current status.
    pub fn watch_status(&self) -> watch::Receiver<ResumeStatus> {
        self.core.status_tx.subscribe()
    }

    /// A watch receiver for the latest attachment's replay window.
    ///
    /// `Some` is published when the client parses `attachment.opened`; it is
    /// cleared at the start of every connection attempt and on close.
    pub fn watch_replay(&self) -> watch::Receiver<Option<ReplayWindow>> {
        self.core.replay_tx.subscribe()
    }

    /// The number of active driver tasks (diagnostic only; zero after `close`).
    pub fn active_task_count(&self) -> usize {
        self.core.active.load(Ordering::SeqCst)
    }

    /// Stop the driver and close the connection.
    ///
    /// In-flight requests resolve with [`ClientError::Closed`] (their reply
    /// senders are dropped), status becomes [`ResumeStatus::Closed`], and no
    /// reconnect is attempted afterwards. Calling this twice is a no-op.
    pub async fn close(&mut self) -> Result<(), ClientError> {
        if self.driver.is_none() && *self.core.closed_tx.borrow() {
            return Ok(());
        }
        self.core.mark_closed();

        let (reply, rx) = oneshot::channel();
        if self
            .commands
            .send(driver::Command::Close { reply })
            .await
            .is_ok()
        {
            // The driver replies once it has shut down; a dropped sender means
            // it already exited, which is equally final.
            let _ = rx.await;
        }

        if let Some(mut handle) = self.driver.take() {
            let budget = self.core.close_timeout.saturating_mul(2);
            if tokio::time::timeout(budget, &mut handle).await.is_err() {
                handle.abort();
                let _ = handle.await;
            }
        }
        // The driver normally closes the stream from `shutdown`; do it here too
        // so an aborted driver cannot leave `ResumeEvents::recv` waiting.
        let _ = self.core.events_tx.lock().unwrap().take();
        Ok(())
    }

    /// Send one request and wait for its response.
    ///
    /// Commands require an idempotency key so a resend after a disconnect can
    /// be answered idempotently; queries may omit it.
    pub async fn request(
        &mut self,
        method: &str,
        params: Value,
        idempotency_key: Option<IdempotencyKey>,
    ) -> Result<Value, ClientError> {
        self.request_inner(method, params, idempotency_key, true)
            .await
    }

    /// Sends one non-idempotent command exactly once: no key, and never resent.
    ///
    /// The pending slot keeps `key = None`, so `decide` returns `ReturnOriginal`
    /// after a drop instead of replaying a command whose first attempt may have
    /// run. The caller must surface the failure rather than retry.
    pub async fn request_once(
        &mut self,
        method: &str,
        params: Value,
    ) -> Result<Value, ClientError> {
        self.request_inner(method, params, None, false).await
    }

    async fn request_inner(
        &mut self,
        method: &str,
        params: Value,
        idempotency_key: Option<IdempotencyKey>,
        require_key_for_commands: bool,
    ) -> Result<Value, ClientError> {
        if *self.core.closed_tx.borrow() {
            return Err(ClientError::Closed);
        }
        // Rule 15 wins over caller validation: a request issued while the driver
        // is not attached is refused as not-sent, regardless of its arguments.
        if self.core.status_now() != ResumeStatus::Attached {
            return Err(ClientError::Disconnected { sent: false });
        }
        let is_command = matches!(
            rsia_protocol::Method::find(method).map(|method| method.kind),
            Some(rsia_protocol::MethodKind::Command)
        );
        if require_key_for_commands && is_command && idempotency_key.is_none() {
            let error = ErrorObject::from_code(
                ErrorCode::Validation_,
                "idempotency_key is required for commands",
            )
            .with_details(json!({ "field": "idempotency_key" }));
            return Err(crate::connection::server_error(&error));
        }
        if idempotency_key.is_some() && !params.is_object() {
            return Err(ClientError::NotSent {
                method: method.to_string(),
                reason: "params must be a JSON object".to_string(),
            });
        }

        let mut params = params;
        if let Some(key) = idempotency_key.as_ref()
            && let Value::Object(map) = &mut params
        {
            map.insert("idempotency_key".to_string(), json!(key.as_str()));
        }
        let slot =
            self.core
                .pending
                .lock()
                .unwrap()
                .insert(method.to_string(), params, idempotency_key);
        let token = slot.token;
        let (reply_tx, reply_rx) = oneshot::channel();
        *slot.reply.lock().unwrap() = Some(reply_tx);
        if self
            .commands
            .send(driver::Command::Request { slot })
            .await
            .is_err()
        {
            self.core.pending.lock().unwrap().remove(token);
            return Err(ClientError::Disconnected { sent: false });
        }

        let _guard = RequestGuard {
            core: Arc::clone(&self.core),
            token,
        };
        reply_rx.await.map_err(|_| ClientError::Closed)?
    }

    /// Upload one prepared attachment through `blob.put`.
    ///
    /// The chunks are fixed at 512 KiB raw bytes. Every chunk
    /// carries a deterministic idempotency key derived from the blob hash and
    /// offset, so a resend after a disconnect is safe.
    ///
    /// # Errors
    ///
    /// Returns the daemon's coded error, or [`ClientError::HandshakeFailed`]
    /// when a reply does not match the bytes this call sent.
    pub async fn upload_blob(
        &mut self,
        prepared: &PreparedAttachment,
    ) -> Result<BlobRef, ClientError> {
        let total = prepared.bytes.len() as u64;
        let mut offset = 0u64;
        let chunks: Vec<&[u8]> = if prepared.bytes.is_empty() {
            vec![&[]]
        } else {
            prepared
                .bytes
                .chunks(rsia_protocol::attachment::BLOB_CHUNK_BYTES)
                .collect()
        };
        for chunk in chunks {
            let key = IdempotencyKey::parse(format!("blob-{}-{offset}", prepared.blob.as_str()))
                .map_err(|error| ClientError::HandshakeFailed {
                    reason: error.to_string(),
                })?;
            let params = BlobPutParams {
                hash: prepared.blob.clone(),
                total,
                mime: prepared.mime.clone(),
                offset,
                chunk_b64: BASE64.encode(chunk),
            };
            let value = self
                .request(
                    "blob.put",
                    serde_json::to_value(params).expect("BlobPutParams always serializes"),
                    Some(key),
                )
                .await?;
            let view: BlobPutView =
                serde_json::from_value(value).map_err(|error| ClientError::HandshakeFailed {
                    reason: format!("blob.put result: {error}"),
                })?;
            if view.hash != prepared.blob {
                return Err(ClientError::HandshakeFailed {
                    reason: "blob.put returned another hash".into(),
                });
            }
            offset += chunk.len() as u64;
            if view.bytes_received != offset {
                return Err(ClientError::HandshakeFailed {
                    reason: "blob.put advanced to an unexpected offset".into(),
                });
            }
        }
        Ok(prepared.blob.clone())
    }
}

/// Remove the pending slot when a `request` future is dropped, which also marks
/// it abandoned so the driver never resends it.
struct RequestGuard {
    core: Arc<core::Core>,
    token: u64,
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        self.core.pending.lock().unwrap().remove(self.token);
    }
}

impl Drop for ResumeClient {
    fn drop(&mut self) {
        let _ = self.core.closed_tx.send(true);
        if let Some(handle) = self.driver.take() {
            handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::pending::PendingSet;

    #[test]
    fn removing_a_slot_marks_it_abandoned() {
        let mut set = PendingSet::default();
        let slot = set.insert("turn.start".into(), serde_json::json!({}), None);
        assert!(!slot.abandoned.load(Ordering::SeqCst));
        drop(set.remove(slot.token));
        assert!(slot.abandoned.load(Ordering::SeqCst));
    }
}
