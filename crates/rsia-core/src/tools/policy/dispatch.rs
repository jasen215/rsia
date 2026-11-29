//! The execution and observation seams the gate dispatches through (spec 45
//! §5).

use rsia_extension::{CallCtx, SeamFuture, ToolCall, ToolError, ToolId, ToolResult};
use rsia_protocol::ToolCallId;

use crate::permissions::EffectiveRoots;

use super::cache::ApprovalKey;
use super::error::PolicyError;

/// Everything one `approval.audit event=request` line reports (spec 142 §3.8).
///
/// The facts are secret-free: the key is a digest, the rule ids name rules,
/// and a suggestion is a server-rendered matcher summary.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalRequestFacts<'a> {
    /// The id the request, its audit lines, and its events share.
    pub approval_id: rsia_protocol::ApprovalId,
    /// The normalized exact-argument key, when one was computed.
    pub key: Option<&'a ApprovalKey>,
    /// The `Ask` rule that decided the call, when one did.
    pub rule_id: Option<rsia_protocol::PermissionRuleId>,
    /// The hook verdict's finding ids.
    pub rule_ids: &'a [String],
    /// The model-declared escalation roots; empty for an ordinary approval.
    pub targets: &'a [String],
    /// The first storable suggestion, for the one-line rendering.
    pub suggestion: Option<&'a str>,
    /// How many suggestions the approver may persist.
    pub suggestions: usize,
    /// Whether this request may persist a rule (`a`).
    pub can_remember: bool,
    /// Whether this request may be remembered for the session.
    pub can_remember_session: bool,
    /// The approval reason code, for example `shell_risk`.
    pub reason: &'a str,
    /// The sandbox promise when the call was contained; `None` otherwise.
    pub containment: Option<&'a str>,
    /// The sandbox capability label; `None` renders as `-`.
    pub capabilities: Option<&'a str>,
}

/// Everything one `approval.audit event=allowed` line reports (spec 142 §3.8).
#[derive(Debug, Clone, Copy)]
pub struct ApprovalAllowedFacts<'a> {
    /// Why the call was allowed without a prompt: `rule` or `contained`.
    pub reason: &'a str,
    /// The rule ids (for a rule allow, the deciding rule).
    pub rule_ids: &'a [String],
    /// The sandbox promise when containment suppressed the prompt.
    pub containment: Option<&'a str>,
    /// The sandbox capability label; `None` renders as `-`.
    pub capabilities: Option<&'a str>,
    /// `-` for no grant, `session` once Task 12 adds session grants.
    pub grant: &'a str,
    /// The shell audit fingerprint, or `-` when no containment applies.
    pub fingerprint: &'a str,
}

/// Facts for one approval that terminated without a decision reaching the
/// gate (spec 45.8 §3.1).
#[derive(Debug, Clone, Copy)]
pub struct ApprovalDeniedFacts<'a> {
    /// The id of the terminated approval request.
    pub approval_id: rsia_protocol::ApprovalId,
    /// Why no decision arrived: the frozen `ApprovalDenyReason` wire value
    /// (`timeout` | `no_approver` | `route_failed` | `cancelled`).
    pub reason: &'a str,
    /// The approval key digest, when one was computed.
    pub key: Option<&'a str>,
    /// The hook verdict's finding ids (45.8 §3.3).
    pub rule_ids: &'a [String],
    /// The model-declared escalation roots (45.7).
    pub targets: &'a [String],
}

/// The seam the gate invokes a tool through once pre-approval passes.
///
/// Every method is defaulted so a minimal dispatch only implements
/// [`ToolDispatch::invoke`]; the timeout and partial-output methods are filled
/// in by the execution task.
pub trait ToolDispatch: Send + Sync {
    /// Runs one tool call against the effective limits carried by `ctx`.
    fn invoke<'a>(
        &'a self,
        call: ToolCall,
        ctx: &'a CallCtx<'_>,
        roots: &'a EffectiveRoots,
    ) -> SeamFuture<'a, Result<ToolResult, ToolError>>;

    /// Any partial output captured for an in-flight call, empty by default.
    fn partial_output(&self, _tool_call_id: ToolCallId) -> String {
        String::new()
    }

    /// Whether this dispatch observes cancellation for the given call.
    fn observes_cancel(&self, _tool_call_id: ToolCallId) -> bool {
        false
    }
}

/// The seam notified when a tool result arrives after the gate has moved on.
pub trait PolicyObserver: Send + Sync {
    /// Called when a late result for `tool_call_id` is dropped.
    fn late_result_dropped(&self, _tool_id: &ToolId, _tool_call_id: ToolCallId) {}

    /// Called when the gate is about to ask for one approval (spec 45.2 §4).
    ///
    /// The line is secret-free: the key is a digest, the rule ids name rules,
    /// and the suggestion is a server-rendered matcher summary, never raw
    /// arguments or command text.
    fn approval_requested(
        &self,
        _session_id: rsia_protocol::SessionId,
        _facts: &ApprovalRequestFacts<'_>,
    ) {
    }

    /// Called when a rule or containment allowed the call without a prompt.
    ///
    /// This is the only audit record for a suppressed (contained) prompt and
    /// for a rule-decided allow (spec 142 §3.8).
    fn approval_allowed(
        &self,
        _session_id: rsia_protocol::SessionId,
        _facts: &ApprovalAllowedFacts<'_>,
    ) {
    }

    /// Called when a pending approval ends without a decision (timeout, no
    /// approver, route failure, cancel). The line is secret-free.
    fn approval_denied(
        &self,
        _session_id: rsia_protocol::SessionId,
        _facts: &ApprovalDeniedFacts<'_>,
    ) {
    }
}

/// The seam that charges one tool call against the dispatch budget.
///
/// The gate charges immediately before [`ToolDispatch::invoke`], after every
/// precondition and the approval check have passed.
pub trait DispatchBudget: Send + Sync {
    /// Charges one tool call, or refuses execution.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::BudgetExceeded`] when the budget is exhausted.
    fn charge_tool_call(&self) -> Result<(), PolicyError>;
}
