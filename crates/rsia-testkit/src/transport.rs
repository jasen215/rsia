//! Memory transport pairs over the shared protocol frame codec.

use tokio::io::DuplexStream;

/// Constructors for in-process transport pairs.
pub struct MemoryTransport;

impl MemoryTransport {
    /// Returns two connected byte streams.
    ///
    /// The pair allocates no serialization and no buffering. Callers frame
    /// lines with `rsia_protocol::frame` on both ends.
    #[must_use]
    pub fn pair() -> (DuplexStream, DuplexStream) {
        tokio::io::duplex(64 * 1024)
    }
}
