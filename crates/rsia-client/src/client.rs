//! The public `Client`: connect, handshake, and the request path.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rsia_protocol::{
    Capability, DaemonCapabilitiesView, ErrorCode, Outgoing, ProtocolVersion, Request, RequestId,
    VersionRange, encode_frame,
};
use serde_json::{Value, json};
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use crate::connection::{self, Inner, PendingEntry, SendFlag, WriteJob, lock, open_transport};
use crate::frame::check_frame_size;
use crate::notify::NotificationStream;
use crate::{ClientError, ConnectOptions, ConnectionState, Transport};

/// A connected daemon client. Cloning shares one connection.
pub struct Client {
    inner: Arc<Inner>,
}

impl Clone for Client {
    fn clone(&self) -> Self {
        self.inner.clients.fetch_add(1, Ordering::SeqCst);
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if self.inner.clients.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.inner.teardown_sync();
        }
    }
}

impl Client {
    /// Open the transport and complete the capability handshake.
    ///
    /// The handshake is the first `daemon.capabilities` request, followed by
    /// `client.capabilities`; no business request may precede it.
    pub async fn connect(
        transport: Transport,
        options: ConnectOptions,
    ) -> Result<Client, ClientError> {
        let deadline = Instant::now() + options.connect_timeout;
        let io = match tokio::time::timeout_at(deadline, open_transport(transport)).await {
            Err(_) => {
                return Err(ClientError::ConnectTimeout {
                    after: options.connect_timeout,
                });
            }
            Ok(Err(error)) => return Err(error),
            Ok(Ok(io)) => io,
        };
        let inner = connection::start(io, options.clone());
        inner.clients.fetch_add(1, Ordering::SeqCst);
        let client = Client { inner };
        if let Err(error) = client.handshake(&options, deadline).await {
            client.inner.shutdown_immediately().await;
            return Err(error);
        }
        client.inner.state.send_replace(ConnectionState::Connected);
        Ok(client)
    }

    /// The capabilities the daemon advertised, or an empty slice before a
    /// successful connect.
    pub fn capabilities(&self) -> &[Capability] {
        self.inner.capabilities.get().map_or(&[], Vec::as_slice)
    }

    /// The method names the daemon advertised in the handshake, or an empty
    /// slice before a successful connect.
    pub fn methods(&self) -> &[String] {
        self.inner.methods.get().map_or(&[], Vec::as_slice)
    }

    /// The current connection state.
    pub fn connection_state(&self) -> ConnectionState {
        *self.inner.state.borrow()
    }

    /// Observe future connection state transitions.
    pub fn watch_state(&self) -> watch::Receiver<ConnectionState> {
        self.inner.state.subscribe()
    }

    /// Subscribe to every notification on this connection.
    pub fn subscribe(&self) -> NotificationStream {
        self.subscription(None)
    }

    /// Subscribe to one session's notifications plus every daemon and agent
    /// notification.
    pub fn subscribe_session(&self, session_id: rsia_protocol::SessionId) -> NotificationStream {
        self.subscription(Some(session_id))
    }

    /// Close the connection. Any clone may close; the rest observe `Closed`.
    pub async fn close(&self) -> Result<(), ClientError> {
        if self.inner.closed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        self.inner.state.send_replace(ConnectionState::Closed);
        if let Some(sender) = lock(&self.inner.notifications).take() {
            drop(sender);
        }
        // Fail waiters before the read loop can report a disconnect, so the
        // outcome is `Closed` and not `Disconnected`.
        self.inner.fail_pending(|_, _| ClientError::Closed);
        if let Some(sender) = lock(&self.inner.write_tx).take() {
            drop(sender);
        }

        let close_timeout = self.inner.options.close_timeout;
        let deadline = Instant::now() + close_timeout;
        let read = lock(&self.inner.read_task).take();
        if let Some(mut handle) = read
            && tokio::time::timeout_at(deadline, &mut handle)
                .await
                .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
        let writer = lock(&self.inner.writer_task).take();
        if let Some(mut handle) = writer
            && tokio::time::timeout_at(deadline, &mut handle)
                .await
                .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
        Ok(())
    }

    /// The default socket path, resolved exactly like p19's layout.
    pub fn default_socket_path() -> Result<PathBuf, ClientError> {
        crate::path::default_socket_path()
    }

    fn subscription(&self, filter: Option<rsia_protocol::SessionId>) -> NotificationStream {
        let rx = match lock(&self.inner.notifications).as_ref() {
            Some(sender) => sender.subscribe(),
            None => {
                let (sender, receiver) = tokio::sync::broadcast::channel(
                    self.inner.options.notification_capacity.max(1),
                );
                drop(sender);
                receiver
            }
        };
        NotificationStream::new(rx, filter)
    }

    async fn handshake(
        &self,
        options: &ConnectOptions,
        deadline: Instant,
    ) -> Result<(), ClientError> {
        let client_version = options.protocol_version;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ClientError::ConnectTimeout {
                after: options.connect_timeout,
            });
        }

        let params = json!({
            "protocol_version": client_version.to_string(),
            "client_name": options.client_name.clone(),
        });
        let value = self
            .call("daemon.capabilities", params, remaining)
            .await
            .map_err(|error| map_handshake_error(error, client_version, options.connect_timeout))?;

        let view: DaemonCapabilitiesView =
            serde_json::from_value(value).map_err(|error| ClientError::HandshakeFailed {
                reason: error.to_string(),
            })?;
        let server = view
            .protocol_version
            .parse::<ProtocolVersion>()
            .map_err(|error| ClientError::HandshakeFailed {
                reason: format!("invalid protocol_version: {error}"),
            })?;
        if server.major != client_version.major {
            return Err(ClientError::VersionMismatch {
                client: client_version,
                server: Some(server),
                supported: VersionRange {
                    major: server.major,
                    min_minor: 0,
                    max_minor: None,
                },
            });
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ClientError::ConnectTimeout {
                after: options.connect_timeout,
            });
        }
        let params = json!({ "accepts": options.accepts.clone() });
        match self.call("client.capabilities", params, remaining).await {
            Ok(_) => {}
            Err(ClientError::Server { code, .. })
                if code == ErrorCode::NotImplemented || code == ErrorCode::MethodNotFound => {}
            Err(error) => {
                return Err(map_handshake_error(
                    error,
                    client_version,
                    options.connect_timeout,
                ));
            }
        }

        let _ = self.inner.methods.set(view.methods);
        let _ = self.inner.capabilities.set(view.capabilities);
        Ok(())
    }

    /// Send one request and wait for its response.
    pub async fn request(&self, method: &str, params: Value) -> Result<Value, ClientError> {
        self.request_with_timeout(method, params, self.inner.options.request_timeout)
            .await
    }

    /// Send one request with a per-call budget.
    pub async fn request_with_timeout(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ClientError> {
        match self.connection_state() {
            ConnectionState::Closed => return Err(ClientError::Closed),
            ConnectionState::Disconnected => {
                return Err(ClientError::Disconnected { sent: false });
            }
            ConnectionState::Connecting | ConnectionState::Connected => {}
        }
        self.call(method, params, timeout).await
    }

    /// The shared request path, also used by the handshake before the client
    /// is published as `Connected`.
    async fn call(
        &self,
        method: &str,
        params: Value,
        budget: Duration,
    ) -> Result<Value, ClientError> {
        let _permit = match Arc::clone(&self.inner.in_flight).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                return Err(ClientError::TooManyInFlight {
                    limit: self.inner.options.max_in_flight,
                });
            }
        };

        let params = match params {
            Value::Object(mut map) => {
                map.insert(
                    "protocol_version".to_string(),
                    Value::String(self.inner.options.protocol_version.to_string()),
                );
                Value::Object(map)
            }
            _ => {
                return Err(ClientError::NotSent {
                    method: method.to_string(),
                    reason: "params must be a JSON object".to_string(),
                });
            }
        };

        let id = RequestId::Number(self.inner.next_id.fetch_add(1, Ordering::SeqCst));
        let request = Request::new(id.clone(), method, params);
        let bytes =
            encode_frame(&Outgoing::Request(request)).map_err(|error| ClientError::NotSent {
                method: method.to_string(),
                reason: error.to_string(),
            })?;
        check_frame_size(&bytes)?;

        let state = SendFlag::new();
        let (response_tx, response_rx) = oneshot::channel();
        lock(&self.inner.pending).insert(
            id.clone(),
            PendingEntry {
                state: state.clone(),
                method: method.to_string(),
                tx: response_tx,
            },
        );
        let _guard = PendingGuard {
            inner: Arc::clone(&self.inner),
            id,
            state: state.clone(),
        };

        let write = lock(&self.inner.write_tx).clone();
        let Some(write) = write else {
            return Err(ClientError::NotSent {
                method: method.to_string(),
                reason: "connection closed before the frame was queued".to_string(),
            });
        };
        let job_state = state.clone();
        let wait_state = state.clone();
        let outcome = tokio::time::timeout(budget, async move {
            write
                .send(WriteJob {
                    bytes,
                    state: job_state,
                })
                .await
                .map_err(|_| ClientError::NotSent {
                    method: method.to_string(),
                    reason: "connection closed before the frame was queued".to_string(),
                })?;
            match response_rx.await {
                Ok(result) => result,
                Err(_) => Err(ClientError::Disconnected {
                    sent: wait_state.may_be_written(),
                }),
            }
        })
        .await;

        match outcome {
            Err(_) => {
                let sent = if state.cancel_queued() {
                    false
                } else {
                    state.may_be_written()
                };
                Err(ClientError::Timeout {
                    method: method.to_string(),
                    after: budget,
                    sent,
                })
            }
            Ok(result) => result,
        }
    }
}

/// Remove a pending entry when its waiting future is dropped.
struct PendingGuard {
    inner: Arc<Inner>,
    id: RequestId,
    state: SendFlag,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.state.cancel_queued();
        lock(&self.inner.pending).remove(&self.id);
    }
}

fn map_handshake_error(
    error: ClientError,
    client: ProtocolVersion,
    connect_timeout: Duration,
) -> ClientError {
    match error {
        ClientError::Timeout { .. } => ClientError::ConnectTimeout {
            after: connect_timeout,
        },
        ClientError::Server {
            code: ErrorCode::VersionMismatch,
            data,
            ..
        } => {
            let supported = data
                .as_ref()
                .and_then(|data| data.get("details"))
                .and_then(|details| details.get("supported"))
                .and_then(parse_version_range);
            match supported {
                Some(supported) => ClientError::VersionMismatch {
                    client,
                    server: None,
                    supported,
                },
                None => ClientError::HandshakeFailed {
                    reason: "version mismatch without a supported range".to_string(),
                },
            }
        }
        ClientError::Disconnected { .. } | ClientError::Closed => ClientError::HandshakeFailed {
            reason: "connection closed during handshake".to_string(),
        },
        other => other,
    }
}

/// Read the `supported` object out of a version-mismatch error payload.
///
/// `VersionRange` only implements `Serialize`, so the client reads the three
/// fields directly.
fn parse_version_range(value: &Value) -> Option<VersionRange> {
    let major = u16::try_from(value.get("major")?.as_u64()?).ok()?;
    let min_minor = u16::try_from(value.get("min_minor")?.as_u64()?).ok()?;
    let max_minor = match value.get("max_minor")? {
        Value::Null => None,
        other => Some(u16::try_from(other.as_u64()?).ok()?),
    };
    Some(VersionRange {
        major,
        min_minor,
        max_minor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_protocol::{DaemonCapabilitiesView, Request, Response};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn close_with_a_silent_peer_leaves_no_tasks() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server_io);
            let mut reader = BufReader::new(read);
            for method in ["daemon.capabilities", "client.capabilities"] {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let request = Request::parse(&line).unwrap();
                assert_eq!(request.method, method);
                let result = if method == "daemon.capabilities" {
                    serde_json::to_value(DaemonCapabilitiesView {
                        protocol_version: "1.0".to_string(),
                        methods: Vec::new(),
                        notifications: Vec::new(),
                        capabilities: Vec::new(),
                    })
                    .unwrap()
                } else {
                    json!({"accepted": true, "idempotent_replay": false})
                };
                let bytes = rsia_protocol::encode_frame(&rsia_protocol::Outgoing::Response(
                    Response::success(request.id, result),
                ))
                .unwrap();
                write.write_all(&bytes).await.unwrap();
                write.flush().await.unwrap();
            }
            // Stay silent, like a peer that never closes.
            let mut sink = [0u8; 1];
            let _ = reader.read(&mut sink).await;
        });
        let options = ConnectOptions {
            close_timeout: Duration::from_millis(50),
            ..ConnectOptions::default()
        };
        let client = Client::connect(Transport::Memory(client_io), options)
            .await
            .unwrap();
        client.close().await.unwrap();
        assert_eq!(client.inner.live_task_count(), 0);
        server.abort();
    }

    #[tokio::test]
    async fn the_handshake_exposes_the_advertised_methods() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server_io);
            let mut reader = BufReader::new(read);
            for method in ["daemon.capabilities", "client.capabilities"] {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let request = Request::parse(&line).unwrap();
                assert_eq!(request.method, method);
                let result = if method == "daemon.capabilities" {
                    serde_json::to_value(DaemonCapabilitiesView {
                        protocol_version: "1.0".to_string(),
                        methods: vec!["session.ui_page".to_string()],
                        notifications: Vec::new(),
                        capabilities: Vec::new(),
                    })
                    .unwrap()
                } else {
                    json!({"accepted": true, "idempotent_replay": false})
                };
                let bytes = rsia_protocol::encode_frame(&rsia_protocol::Outgoing::Response(
                    Response::success(request.id, result),
                ))
                .unwrap();
                write.write_all(&bytes).await.unwrap();
                write.flush().await.unwrap();
            }
            let mut sink = [0u8; 1];
            let _ = reader.read(&mut sink).await;
        });
        let client = Client::connect(Transport::Memory(client_io), ConnectOptions::default())
            .await
            .unwrap();
        assert_eq!(client.methods(), ["session.ui_page"]);
        client.close().await.unwrap();
        server.abort();
    }
}
