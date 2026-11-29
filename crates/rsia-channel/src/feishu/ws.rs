//! Feishu long-connection WebSocket seam (spec 110 §3.3).
//!
//! The adapter reads and writes whole `pbbp2` frames; this module is the only
//! place that knows the transport is a WebSocket. [`FeishuSocket`] is the seam:
//! tests script it, and [`TungsteniteSocket`] is the production implementation.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rsia_extension::SeamFuture;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

use crate::types::ChannelError;

/// The longest a handshake may take before it counts as a transport failure.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The handshake statuses that mean another process owns the application's
/// long connection.
const CONFLICT_STATUSES: [u16; 2] = [401, 403];

/// Opens connections to a Feishu long-connection endpoint.
pub trait FeishuSocket: Send + Sync {
    /// Attach to `url`. A [`ChannelError::Conflict`] means another process took
    /// over the same application's connection.
    fn connect<'a>(
        &'a self,
        url: &'a str,
    ) -> SeamFuture<'a, Result<Box<dyn WsConnection>, ChannelError>>;
}

/// One established long connection, carrying whole frame bytes.
pub trait WsConnection: Send {
    /// Read the next frame's wire bytes. `Ok(None)` means the platform closed
    /// the connection.
    fn next(&mut self) -> SeamFuture<'_, Result<Option<Vec<u8>>, ChannelError>>;

    /// Write one frame.
    fn send(&mut self, bytes: Vec<u8>) -> SeamFuture<'_, Result<(), ChannelError>>;

    /// Close the connection. Closing an already closed connection is not an
    /// error.
    fn close(&mut self) -> SeamFuture<'_, ()>;
}

/// The production socket, backed by `tokio-tungstenite`.
#[derive(Debug, Default, Clone, Copy)]
pub struct TungsteniteSocket;

impl TungsteniteSocket {
    /// Create the production socket.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FeishuSocket for TungsteniteSocket {
    fn connect<'a>(
        &'a self,
        url: &'a str,
    ) -> SeamFuture<'a, Result<Box<dyn WsConnection>, ChannelError>> {
        Box::pin(async move {
            let handshake = tokio::time::timeout(CONNECT_TIMEOUT, connect_async(url))
                .await
                .map_err(|_| ChannelError::Transport("connect timed out".to_string()))?;
            let (stream, _response) = handshake.map_err(classify_connect_error)?;
            Ok(Box::new(TungsteniteConnection { stream }) as Box<dyn WsConnection>)
        })
    }
}

/// Map one failed handshake to a channel error.
///
/// A rejected token means the same application is live elsewhere, so the
/// adapter must take the conflict path and retry slowly. DNS, timeout, TLS,
/// and protocol failures stay transport errors.
fn classify_connect_error(error: WsError) -> ChannelError {
    if let WsError::Http(response) = &error
        && CONFLICT_STATUSES.contains(&response.status().as_u16())
    {
        return ChannelError::Conflict;
    }
    ChannelError::Transport(format!("connect failed: {error}"))
}

/// One open `tokio-tungstenite` socket.
struct TungsteniteConnection {
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl WsConnection for TungsteniteConnection {
    fn next(&mut self) -> SeamFuture<'_, Result<Option<Vec<u8>>, ChannelError>> {
        Box::pin(async move {
            loop {
                let Some(message) = self.stream.next().await else {
                    return Ok(None);
                };
                let message = message
                    .map_err(|error| ChannelError::Transport(format!("read failed: {error}")))?;
                match message {
                    Message::Binary(bytes) => return Ok(Some(bytes.into())),
                    Message::Text(text) => return Ok(Some(text.as_bytes().to_vec())),
                    Message::Ping(payload) => self
                        .stream
                        .send(Message::Pong(payload))
                        .await
                        .map_err(|error| {
                            ChannelError::Transport(format!("pong failed: {error}"))
                        })?,
                    // A pong answers our own ping and carries no frame bytes.
                    Message::Pong(_) => {}
                    Message::Close(_) => return Ok(None),
                    // Raw frames are never yielded by a reading stream.
                    Message::Frame(_) => {}
                }
            }
        })
    }

    fn send(&mut self, bytes: Vec<u8>) -> SeamFuture<'_, Result<(), ChannelError>> {
        Box::pin(async move {
            self.stream
                .send(Message::Binary(bytes.into()))
                .await
                .map_err(|error| ChannelError::Transport(format!("write failed: {error}")))
        })
    }

    fn close(&mut self) -> SeamFuture<'_, ()> {
        Box::pin(async move {
            // The peer may already be gone; there is nothing useful to do
            // with a close failure.
            let _ = self.stream.close(None).await;
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio_tungstenite::tungstenite::{Error as WsError, http};

    use super::classify_connect_error;
    use crate::types::ChannelError;

    fn handshake_rejection(status: u16) -> WsError {
        let response = http::Response::builder()
            .status(status)
            .body(None)
            .expect("a status-only response always builds");
        WsError::Http(Box::new(response))
    }

    #[test]
    fn unauthorized_handshake_is_a_conflict() {
        assert_eq!(
            classify_connect_error(handshake_rejection(401)),
            ChannelError::Conflict
        );
        assert_eq!(
            classify_connect_error(handshake_rejection(403)),
            ChannelError::Conflict
        );
    }

    #[test]
    fn other_handshake_failures_stay_transport() {
        assert!(matches!(
            classify_connect_error(handshake_rejection(500)),
            ChannelError::Transport(_)
        ));
        assert!(matches!(
            classify_connect_error(WsError::Io(std::io::Error::other("dns"))),
            ChannelError::Transport(_)
        ));
    }
}
