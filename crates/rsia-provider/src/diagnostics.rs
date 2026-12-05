//! Provider diagnostics. Details go here, never into `ProviderError`.

use rsia_protocol::{ErrorCode, TurnId};

use crate::request::RequestShape;

/// How one provider call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticOutcome {
    /// The call returned a completion.
    Ok,
    /// The call failed; `code` is the catalog code from `error_code()`.
    Failed { code: ErrorCode },
    /// Expected cancellation (`Aborted`), not a fault.
    Cancelled,
}

/// One diagnostic record. It never carries a credential or a request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticEvent {
    /// The configured provider id.
    pub provider_id: String,
    /// The requested model.
    pub model: String,
    /// The HTTP status, when a response was received.
    pub status: Option<u16>,
    /// Zero-based attempt number.
    pub attempt: u32,
    /// Time spent in the attempt, in milliseconds.
    pub elapsed_ms: u64,
    /// A redacted, truncated response-body excerpt.
    pub body_excerpt: Option<String>,
    /// Consecutive parse failures observed at the end of the call.
    pub parse_failures: u32,
    /// Tool calls dropped during assembly because they were malformed.
    pub dropped_tool_calls: u32,
    /// The raw finish reason, when one was seen.
    pub finish_reason: Option<String>,
    /// The turn this call serves, when it is inside one.
    pub turn_id: Option<TurnId>,
    /// How the call ended.
    pub outcome: DiagnosticOutcome,
    /// Whether a `[DONE]` frame was seen.
    pub saw_done: bool,
    /// The shape of the request body, once one was built and serialized.
    pub request_shape: Option<RequestShape>,
}

/// Where the adapter reports diagnostics.
pub trait ProviderDiagnostics: Send + Sync {
    /// Record one event.
    fn record(&self, event: DiagnosticEvent);
}

/// A no-op sink for tests and tools that do not need logs.
pub struct NoDiagnostics;

impl ProviderDiagnostics for NoDiagnostics {
    fn record(&self, _event: DiagnosticEvent) {}
}
