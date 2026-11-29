//! The client's complete error surface.

use std::path::PathBuf;
use std::time::Duration;

use rsia_protocol::{ErrorClass, ErrorCode, FrameError, ProtocolVersion, VersionRange};

/// Every way a client call can fail.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The socket is missing, refused the connection, or is not a socket.
    #[error("daemon unavailable at {path}: {source}")]
    DaemonUnavailable {
        /// The path that was dialled.
        path: PathBuf,
        /// The underlying connect failure.
        #[source]
        source: std::io::Error,
    },
    /// The process may not open the socket.
    #[error("permission denied for {path}")]
    PermissionDenied {
        /// The path that was dialled.
        path: PathBuf,
    },
    /// No data root could be resolved.
    #[error("path unavailable: {reason}")]
    PathUnavailable {
        /// Which environment value was missing.
        reason: String,
    },
    /// The transport or handshake exceeded `connect_timeout`.
    #[error("connect timed out after {after:?}")]
    ConnectTimeout {
        /// The configured budget.
        after: Duration,
    },
    /// The handshake response could not be understood.
    #[error("handshake failed: {reason}")]
    HandshakeFailed {
        /// What was wrong with the response.
        reason: String,
    },
    /// The server's major version differs from the client's.
    #[error(
        "protocol version mismatch: client {client}, server {server:?}, supported {supported:?}"
    )]
    VersionMismatch {
        /// The client's version.
        client: ProtocolVersion,
        /// The server's version, when the server answered successfully.
        server: Option<ProtocolVersion>,
        /// The range the server accepts.
        supported: VersionRange,
    },
    /// A request exceeded its budget.
    #[error("{method} timed out after {after:?} (sent: {sent})")]
    Timeout {
        /// The method that timed out.
        method: String,
        /// The budget that expired.
        after: Duration,
        /// Whether the writer had already written the whole frame.
        sent: bool,
    },
    /// The frame was never written.
    #[error("{method} was not sent: {reason}")]
    NotSent {
        /// The method that was not sent.
        method: String,
        /// Why the frame did not reach the writer.
        reason: String,
    },
    /// The connection failed.
    #[error("disconnected (sent: {sent})")]
    Disconnected {
        /// Whether the frame had been written before the failure.
        sent: bool,
    },
    /// The client was closed.
    #[error("client is closed")]
    Closed,
    /// `max_in_flight` requests are already outstanding.
    #[error("too many requests in flight (limit {limit})")]
    TooManyInFlight {
        /// The configured limit.
        limit: usize,
    },
    /// The encoded frame exceeded the wire limit.
    #[error("frame exceeds {limit} bytes")]
    FrameTooLarge {
        /// The wire limit.
        limit: usize,
    },
    /// The peer sent a frame that could not be decoded, or the connection
    /// ended mid-frame.
    #[error("protocol error: {source}")]
    Protocol {
        /// The framing failure.
        #[source]
        source: FrameError,
    },
    /// The transport failed outside connect.
    #[error("transport error: {source}")]
    Transport {
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// The daemon answered with a coded error.
    #[error("server error {code:?} ({class:?}): {message}")]
    Server {
        /// The frozen catalog code.
        code: ErrorCode,
        /// The coarse class.
        class: ErrorClass,
        /// Whether the daemon says it may be retried.
        retryable: bool,
        /// The daemon's summary.
        message: String,
        /// The structured `data` envelope.
        data: Option<serde_json::Value>,
    },
}
