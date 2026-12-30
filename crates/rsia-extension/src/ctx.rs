//! `CallCtx` and `Limits`, the per-call context shared by the four traits.

use std::fmt;

use rsia_protocol::{ApprovalGrantScope, ErrorCode, ToolCallId, TurnId};

use crate::cancel::CancelToken;

/// The limits that apply to one call.
///
/// The kernel computes an effective limit by tightening the turn limit with
/// the tool or provider limit, so every layer can only make the budget
/// smaller.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Wall-clock budget for the call, in milliseconds.
    pub timeout_ms: u64,
    /// Largest output payload the call may return, in bytes.
    pub max_output_bytes: usize,
    /// How long a stop waits after SIGTERM before SIGKILL, in milliseconds.
    pub terminate_grace_ms: u64,
}

impl Limits {
    /// Creates a limit with the given budget and the session-wide grace.
    #[must_use]
    pub fn new(timeout_ms: u64, max_output_bytes: usize) -> Self {
        Self {
            timeout_ms,
            max_output_bytes,
            terminate_grace_ms: 2_000,
        }
    }

    /// Replaces the SIGTERM-to-SIGKILL grace.
    #[must_use]
    pub const fn with_terminate_grace_ms(mut self, milliseconds: u64) -> Self {
        self.terminate_grace_ms = milliseconds;
        self
    }

    /// Returns the element-wise minimum of `self` and `other`.
    ///
    /// Tightening is commutative and idempotent; applying it repeatedly never
    /// widens a budget.
    #[must_use]
    pub fn tighten(self, other: Limits) -> Limits {
        Limits {
            timeout_ms: self.timeout_ms.min(other.timeout_ms),
            max_output_bytes: self.max_output_bytes.min(other.max_output_bytes),
            terminate_grace_ms: self.terminate_grace_ms.min(other.terminate_grace_ms),
        }
    }

    /// Reports whether an output of `bytes` bytes is within the ceiling.
    ///
    /// The boundary is inclusive: exactly `max_output_bytes` is allowed.
    #[must_use]
    pub fn allows_output(&self, bytes: usize) -> bool {
        bytes <= self.max_output_bytes
    }
}

/// One failure that caused a retry to be scheduled.
#[derive(Debug, Clone, Copy)]
pub struct RetryFailure<'a> {
    /// The configured provider id.
    pub provider_id: &'a str,
    /// The requested model.
    pub model: &'a str,
    /// The catalog code of the failed attempt.
    pub code: ErrorCode,
    /// The HTTP status, when a response was received.
    pub status: Option<u16>,
}

/// Receives one event per scheduled retry.
///
/// The call is synchronous, non-blocking, and must not panic. It runs before
/// the wait or candidate switch starts, so the implementation only counts and
/// keeps the last failure's owned copy.
pub trait RetryRecorder: Send + Sync {
    /// Record one scheduled retry.
    fn scheduled(&self, failure: &RetryFailure<'_>);
}

/// The per-call context handed to a provider, tool, contributor, or sandbox.
///
/// It borrows the effective limits and the cancellation token, so a call
/// cannot outlive the call site that owns them.
#[non_exhaustive]
#[derive(Clone, Copy)]
pub struct CallCtx<'a> {
    /// The turn this call belongs to, when it is inside one.
    pub turn_id: Option<TurnId>,
    /// The tool call this call serves, when it is one.
    pub tool_call_id: Option<ToolCallId>,
    /// Effective limits for this call.
    pub limits: &'a Limits,
    /// Token that aborts the call when cancelled.
    pub cancel: &'a CancelToken,
    /// The per-call retry recorder, when one is attached.
    pub retries: Option<&'a dyn RetryRecorder>,
    /// The scope this call was approved at, when the gate prompted first
    /// (spec 305 §2.1 item 5). `None` means the call was covered by the rules
    /// without a prompt.
    pub approval: Option<ApprovalGrantScope>,
}

impl<'a> CallCtx<'a> {
    /// Builds a call context from its parts.
    #[must_use]
    pub fn new(
        turn_id: Option<TurnId>,
        tool_call_id: Option<ToolCallId>,
        limits: &'a Limits,
        cancel: &'a CancelToken,
    ) -> Self {
        Self {
            turn_id,
            tool_call_id,
            limits,
            cancel,
            retries: None,
            approval: None,
        }
    }

    /// Attach the per-call retry recorder.
    #[must_use]
    pub fn with_retry_recorder(mut self, retries: &'a dyn RetryRecorder) -> Self {
        self.retries = Some(retries);
        self
    }

    /// Attach the scope this call was approved at.
    #[must_use]
    pub fn with_approval(mut self, approval: Option<ApprovalGrantScope>) -> Self {
        self.approval = approval;
        self
    }
}

impl fmt::Debug for CallCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let retries = if self.retries.is_some() {
            "Some(..)"
        } else {
            "None"
        };
        f.debug_struct("CallCtx")
            .field("turn_id", &self.turn_id)
            .field("tool_call_id", &self.tool_call_id)
            .field("limits", &self.limits)
            .field("cancel", &self.cancel)
            .field("retries", &retries)
            .field("approval", &self.approval)
            .finish()
    }
}
