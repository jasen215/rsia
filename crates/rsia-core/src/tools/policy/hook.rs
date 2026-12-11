//! The policy hook seam and the capability conjunction check (spec 45 §3, §5).

use rsia_extension::{ToolCall, ToolSpec};

use crate::context::turn_context::TurnContext;
use crate::permissions::EffectiveRoots;

use super::error::PolicyError;
use super::types::{ApprovalContext, ApprovalNeed, ApprovalRequestMeta, ToolPolicy};

/// A `PathCheck`'s access class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

/// One path the policy must authorise before a tool runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathCheck {
    pub path: String,
    pub access: Access,
    /// A model-declared escalation root (spec 45.7 §3.1).
    pub escalated: bool,
}

/// One call's facts, computed from one root view (spec 142 §3.1).
pub struct HookFacts {
    pub context: ApprovalContext,
    pub paths: Vec<PathCheck>,
    /// The sandbox promise and fingerprint when the shell hook suppressed a
    /// prompt; `None` for every other hook.
    pub containment: Option<Containment>,
    /// The shell verdict's finding ids, for the approval audit line.
    pub rule_ids: Vec<String>,
}

impl Default for HookFacts {
    fn default() -> Self {
        Self {
            context: ApprovalContext {
                need: ApprovalNeed::NotRequired,
                meta: ApprovalRequestMeta::none(),
                command: None,
                command_display: None,
            },
            paths: Vec::new(),
            containment: None,
            rule_ids: Vec::new(),
        }
    }
}

/// The one containment fact the gate logs (spec 142 §3.8).
pub struct Containment {
    /// `enforced`, `files_only`, `unavailable`, or `danger_full_access`.
    pub promise: &'static str,
    /// `label()`'s two-axis summary, for the audit line (spec 45.9 §3.3).
    pub capabilities: &'static str,
    /// Whether this call would have prompted outside the sandbox.
    pub suppressed: bool,
    /// The shell audit fingerprint.
    pub fingerprint: String,
}

/// The per-tool policy seam a tool layer can implement.
///
/// Every method is defaulted so a provider only overrides the checks it
/// actually performs: a tool that needs no approval, no path authorisation,
/// and no always-ask exemption implements nothing.
pub trait ToolPolicyHook: Send + Sync {
    /// The approval this call requires, or `NotRequired` to skip approval.
    fn approval_need(&self, _call: &ToolCall, _ctx: &TurnContext) -> ApprovalNeed {
        ApprovalNeed::NotRequired
    }

    /// The full hook verdict the rule layer consumes: the approval need and
    /// its metadata (spec 45.2 §3.6).
    ///
    /// The default keeps a hook that only declares a need working: no `a`
    /// option and no persistent rule may resolve the call.
    fn approval_context(&self, call: &ToolCall, ctx: &TurnContext) -> ApprovalContext {
        ApprovalContext {
            need: self.approval_need(call, ctx),
            meta: ApprovalRequestMeta::none(),
            command: None,
            command_display: None,
        }
    }

    /// The approval context under this invocation's root view.
    ///
    /// The default ignores `roots` and keeps the legacy hook behaviour.
    fn approval_context_with_roots(
        &self,
        call: &ToolCall,
        ctx: &TurnContext,
        _roots: &EffectiveRoots,
    ) -> ApprovalContext {
        self.approval_context(call, ctx)
    }

    /// A precondition refusal evaluated before any approval decision.
    ///
    /// The default refuses nothing. A hook returns an error for a call that
    /// must fail closed without consulting the rule layer or the approver.
    fn policy_error(&self, _call: &ToolCall, _ctx: &TurnContext) -> Option<PolicyError> {
        None
    }

    /// The paths this call touches, each with its access class.
    fn path_checks(&self, _call: &ToolCall, _ctx: &TurnContext) -> Vec<PathCheck> {
        Vec::new()
    }

    /// One call's only evaluation: the context and the path checks together.
    ///
    /// The default composes the two legacy entries; the shell hook overrides
    /// it to produce both from one plan (spec 142 §3.1).
    fn hook_facts(&self, call: &ToolCall, ctx: &TurnContext, roots: &EffectiveRoots) -> HookFacts {
        HookFacts {
            context: self.approval_context_with_roots(call, ctx, roots),
            paths: self.path_checks(call, ctx),
            containment: None,
            rule_ids: Vec::new(),
        }
    }

    /// Whether this call is exempt from the policy's `always_ask` set.
    fn always_exempt(&self, _call: &ToolCall, _ctx: &TurnContext) -> bool {
        false
    }
}

/// Returns the first capability the spec declares but the policy does not
/// grant. Every declared capability must be present (spec 45 rule 6).
pub fn check_capabilities(spec: &ToolSpec, policy: &ToolPolicy) -> Result<(), PolicyError> {
    for capability in &spec.capabilities {
        if !policy.capabilities.contains(capability) {
            return Err(PolicyError::Forbidden {
                capability: *capability,
            });
        }
    }
    Ok(())
}
