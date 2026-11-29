//! The seam error types and their classifications.
//!
//! Each trait in the seam returns a dedicated error type: `ToolError` for
//! `ToolProvider::invoke`, `ProviderError` for `Provider::complete`,
//! `SandboxError` for `Sandbox::execute`, `ContextError` for
//! `ContextContributor::contribute`, and `RegistrationError` for the registry.
//! `SinkClosed` is not a failure of the implementation but a normal terminal
//! signal a stream sink raises when its consumer goes away, so it is `Copy` and
//! `#[non_exhaustive]` to let the kernel add terminal states later.
//!
//! Messages carry no credentials, URLs, or request bodies: they are logged and,
//! for some variants, shown to clients.

use crate::enums::RegistrationKind;
use crate::ids::ContributorId;
use rsia_protocol::ErrorCode;

/// A failure while invoking a tool through the seam.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ToolError {
    /// The tool name is not present in the registry.
    #[error("tool not found")]
    ToolNotFound,
    /// Another registration already owns the tool name.
    #[error("tool conflict")]
    Conflict,
    /// The implementation panicked repeatedly and was taken out of service.
    #[error("tool degraded")]
    Degraded,
    /// The caller supplied arguments the tool rejects.
    #[error("invalid params: `{field}`: {message}")]
    InvalidParams {
        /// The offending parameter path.
        field: String,
        /// Why the value was rejected.
        message: String,
    },
    /// The tool failed for a reason it does not classify further.
    #[error("tool internal error")]
    InternalError,
    /// The call exceeded its deadline.
    #[error("tool timeout")]
    ToolTimeout,
    /// The caller's `CancelToken` was triggered.
    #[error("tool cancelled")]
    Cancelled,
    /// A tool that needs a sandbox was invoked without one available.
    #[error("tool sandbox unavailable")]
    SandboxUnavailable,
}

/// The terminal class of a provider failure the routing layer may act on.
///
/// A `Classified` error is the one shape the turn loop can switch candidates
/// on (p124 §3 rule 10): the category says whether another endpoint could
/// succeed, and `retry_after_ms` carries the server's cooldown hint without
/// exposing the response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProviderFailure {
    /// The endpoint could not be reached or the connection dropped before a
    /// response arrived.
    Connect,
    /// The provider rejected the configured credential (`401`/`403`).
    Auth,
    /// The provider asked the caller to slow down (`429`/`529`).
    RateLimited,
    /// The provider's quota is exhausted (`insufficient_quota` and friends),
    /// so waiting on the same credential cannot help.
    QuotaExceeded,
    /// The provider returned a `5xx` or another retryable server failure.
    ServerError,
    /// The attempt exceeded its deadline before any response.
    Timeout,
    /// The request itself was unacceptable, so no other candidate can fix it.
    Rejected,
}

/// A failure while streaming a completion from a provider.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProviderError {
    /// The provider stopped the stream on purpose.
    #[error("provider aborted")]
    Aborted,
    /// The provider did not answer within its deadline.
    #[error("provider timeout")]
    ProviderTimeout,
    /// The provider endpoint could not be reached or refused the request.
    #[error("provider unavailable")]
    ProviderUnavailable,
    /// The provider rejected the configured credentials.
    #[error("provider authentication failed")]
    ProviderAuthError,
    /// The requested capability (tool use, vision, streaming) is unsupported.
    #[error("provider capability unsupported")]
    ProviderCapability,
    /// The provider rejected the request because the context is too large.
    ///
    /// This is the only signal feature 65 may use to trigger a compression
    /// retry (p38.0 §3.3). Diagnostics stay in the provider log.
    #[error("provider context overflow")]
    ContextOverflow,
    /// The body ended, or read failed, before a terminal frame arrived.
    #[error("provider stream ended without a terminal frame")]
    StreamInterrupted,
    /// The upstream sent an error frame mid-stream.
    #[error("provider reported an error mid-stream")]
    StreamError,
    /// A frame, event, or assembled tool call did not match the contract.
    #[error("provider stream could not be decoded")]
    DecodeError,
    /// Accumulated output passed `MAX_STREAM_OUTPUT_BYTES`.
    #[error("provider output exceeded the stream ceiling")]
    OutputCap,
    /// The provider failed for a reason it does not classify further.
    #[error("provider internal error")]
    InternalError,
    /// The HTTP or connection terminal state the routing layer may act on.
    #[error("provider classified failure")]
    Classified {
        /// The route-level failure category.
        failure: ProviderFailure,
        /// The server's `Retry-After`, in milliseconds.
        retry_after_ms: Option<u64>,
    },
}

impl ProviderError {
    /// The single source of the catalog code for a failure.
    ///
    /// `Aborted` returns `None` (expected cancellation, not a fault).
    #[must_use]
    pub fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Aborted => None,
            Self::ProviderTimeout => Some(ErrorCode::ProviderTimeout),
            Self::ProviderUnavailable => Some(ErrorCode::ProviderUnavailable),
            Self::ProviderAuthError => Some(ErrorCode::ProviderAuth),
            Self::ProviderCapability => Some(ErrorCode::ProviderCapability),
            // A context overflow has its own code so `turn.end` and the
            // diagnostics line distinguish it from a broken stream.
            Self::ContextOverflow => Some(ErrorCode::ProviderContextOverflow),
            Self::StreamInterrupted => Some(ErrorCode::ProviderStreamInterrupted),
            Self::StreamError => Some(ErrorCode::ProviderStreamError),
            Self::DecodeError => Some(ErrorCode::ProviderDecodeError),
            Self::OutputCap => Some(ErrorCode::ProviderOutputCap),
            Self::InternalError => Some(ErrorCode::InternalError),
            Self::Classified { failure, .. } => Some(match failure {
                ProviderFailure::Auth => ErrorCode::ProviderAuth,
                ProviderFailure::Timeout => ErrorCode::ProviderTimeout,
                ProviderFailure::Connect
                | ProviderFailure::RateLimited
                | ProviderFailure::ServerError => ErrorCode::ProviderUnavailable,
                ProviderFailure::QuotaExceeded => ErrorCode::ProviderQuotaExceeded,
                ProviderFailure::Rejected => ErrorCode::InternalError,
            }),
        }
    }
}

/// A failure while executing code in a sandbox.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SandboxError {
    /// No sandbox backend could be started.
    #[error("sandbox unavailable")]
    SandboxUnavailable,
    /// Execution exceeded its deadline and was stopped.
    #[error("sandbox timeout")]
    SandboxTimeout,
    /// The caller's `CancelToken` was triggered.
    #[error("sandbox cancelled")]
    Cancelled,
    /// The sandbox failed for a reason it does not classify further.
    #[error("sandbox internal error")]
    InternalError,
    /// The session proxy could not be started before the command ran.
    #[error("sandbox proxy unavailable")]
    ProxyUnavailable,
    /// The session proxy exited during the command.
    #[error("sandbox proxy failure")]
    ProxyFailure,
}

/// A failure while gathering context from a contributor.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContextError {
    /// One contributor could not answer; the request may proceed without it.
    #[error("contributor `{id}` unavailable: {message}")]
    ContributorUnavailable {
        /// The contributor that failed.
        id: ContributorId,
        /// Why it failed.
        message: String,
    },
    /// The request itself is malformed, so no contributor can be asked.
    #[error("invalid context request: {message}")]
    InvalidRequest {
        /// Why the request was rejected.
        message: String,
    },
}

/// A failure while registering an implementation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistrationError {
    /// The `(kind, id)` pair is already taken.
    #[error("conflict: {kind} `{id}`", kind = kind.as_str())]
    Conflict {
        /// Which registry the conflict is in.
        kind: RegistrationKind,
        /// The identifier that is already registered.
        id: String,
    },
    /// The registration payload is not acceptable.
    #[error("invalid registration spec: {message}")]
    InvalidSpec {
        /// Why the spec was rejected.
        message: String,
    },
}

/// A failure while disposing a registration.
///
/// Semantic cleanup is best effort: the kernel reports this error to the
/// caller and then drops the implementation anyway. `Drop` cannot report
/// anything, which is why `dispose` exists.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("dispose failed for registration {registration_id}: {message}")]
pub struct DisposeError {
    /// The registration whose cleanup failed.
    pub registration_id: u64,
    /// Why cleanup failed.
    pub message: String,
}

/// The state of a stream or event sink that is no longer accepting items.
///
/// Non-exhaustive so the kernel can add terminal states without breaking
/// extension code. `Copy` lets the caller inspect the state after handing it
/// to a helper that takes it by value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SinkClosed {
    /// The consumer cancelled; items are discarded.
    #[error("sink closed: cancelled")]
    Cancelled,
    /// The consumer finished or went away; items are discarded.
    #[error("sink closed: closed")]
    Closed,
}
