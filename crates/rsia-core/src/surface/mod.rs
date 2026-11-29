//! Surface projection: the model-visible view of a session log (spec 18).

mod hash;
mod project;

pub(crate) use hash::{hex_lower, sha256_hex_parts};
pub use project::{MAX_FORMAT_VERSION, project};

use rsia_protocol::{EventId, SessionMessage, ToolCallId};

/// The model-visible view of a session log.
///
/// `projected_from_seq` is the first `seq` still eligible for projection
/// (`0` when the log carries no cut). `shadowed` lists the shadowed event ids
/// of every applied compaction, in application order.
#[derive(Debug, Clone, PartialEq)]
pub struct Surface {
    pub messages: Vec<SessionMessage>,
    pub projected_from_seq: u64,
    pub shadowed: Vec<EventId>,
    pub projection_hash: String,
}

/// Why a log cannot be projected.
///
/// This is a projection-local error: it does not widen the frozen protocol
/// error catalog (spec 18 §5).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProjectionError {
    /// A `Tool` message has no pending `ToolCall`.
    #[error("tool message {tool_call_id} has no pending tool call")]
    OrphanToolMessage { tool_call_id: ToolCallId },
    /// A cut boundary is missing, contradictory, or splits a tool pair.
    #[error("invalid cut boundary at seq {seq}: {reason}")]
    BadCompactionBoundary { seq: u64, reason: &'static str },
    /// Event `seq` values must be strictly increasing.
    #[error("event seq {seq} does not follow {previous}")]
    NonMonotonicSeq { previous: u64, seq: u64 },
    /// The log's format version is newer than this build understands.
    #[error("unsupported format version {found} (max {max})")]
    UnsupportedFormat { found: u16, max: u16 },
}
