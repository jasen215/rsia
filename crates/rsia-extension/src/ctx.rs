//! `CallCtx` and `Limits`, the per-call context shared by the four traits.

use rsia_protocol::{ToolCallId, TurnId};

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

/// The per-call context handed to a provider, tool, contributor, or sandbox.
///
/// It borrows the effective limits and the cancellation token, so a call
/// cannot outlive the call site that owns them.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct CallCtx<'a> {
    /// The turn this call belongs to, when it is inside one.
    pub turn_id: Option<TurnId>,
    /// The tool call this call serves, when it is one.
    pub tool_call_id: Option<ToolCallId>,
    /// Effective limits for this call.
    pub limits: &'a Limits,
    /// Token that aborts the call when cancelled.
    pub cancel: &'a CancelToken,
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
        }
    }
}
