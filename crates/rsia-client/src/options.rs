//! Transport selection and connection options.

use std::path::PathBuf;
use std::time::Duration;

use rsia_protocol::{Capability, ProtocolVersion};

/// Where a client connects.
#[non_exhaustive]
pub enum Transport {
    /// A Unix domain socket at this path.
    Unix(PathBuf),
    /// An in-process byte stream; the peer holds the other half.
    Memory(tokio::io::DuplexStream),
}

/// Everything `Client::connect` needs beyond the transport.
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    /// The client's protocol version. Any server minor is accepted within the
    /// same major.
    pub protocol_version: ProtocolVersion,
    /// Client identity, written into the handshake diagnostics. It grants
    /// nothing.
    pub client_name: String,
    /// Capabilities declared in `client.capabilities` (feature 24 rule 9).
    pub accepts: Vec<Capability>,
    /// Total budget for opening the transport and completing the handshake.
    pub connect_timeout: Duration,
    /// Default budget for one request.
    pub request_timeout: Duration,
    /// Capacity of the notification broadcast channel, per subscriber.
    pub notification_capacity: usize,
    /// Maximum requests in flight on one connection.
    pub max_in_flight: usize,
    /// Budget `close` spends waiting for the read loop to reach EOF.
    pub close_timeout: Duration,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            protocol_version: ProtocolVersion { major: 1, minor: 0 },
            client_name: "rsia-client".to_string(),
            accepts: Vec::new(),
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(30),
            notification_capacity: 1024,
            max_in_flight: 64,
            close_timeout: Duration::from_secs(2),
        }
    }
}

/// The connection lifecycle as observed by callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// The transport or handshake is still in progress.
    Connecting,
    /// The handshake completed; requests are accepted.
    Connected,
    /// The transport failed; the client does not reconnect.
    Disconnected,
    /// `close` ran; no request is accepted.
    Closed,
}
