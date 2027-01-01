//! The policy hook seam and the capability conjunction check (spec 45 §3, §5).

use rsia_extension::{ToolCall, ToolSpec};

use crate::context::turn_context::TurnContext;
use crate::permissions::{ClassifiedPath, EffectiveRoots, SessionMemoryKey};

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

/// Whether one call may join a bounded concurrent segment (spec 52.8 §3 rule 1).
///
/// The shell hook publishes the fact from the same `Plan` evaluation that
/// produced the approval context; a hook that does not implement it leaves the
/// [`HookFacts`] default, which fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlapAdmission {
    /// The criteria hold; the call may enter the concurrent segment.
    Allow,
    /// The criteria do not hold (or the hook gave no fact); `reason` is written
    /// to the scheduling log.
    Barrier(OverlapReason),
}

impl Default for OverlapAdmission {
    /// The fail-closed fact: a hook that publishes nothing stays a barrier.
    fn default() -> Self {
        Self::Barrier(OverlapReason::FactsMissing)
    }
}

impl OverlapAdmission {
    /// The fact's fixed scheduling log name (spec 52.8 §3 rule 1).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Barrier(reason) => reason.as_str(),
        }
    }
}

/// The closed set of reasons a call stays an exclusive barrier (spec 52.8 §3 rule 1).
///
/// C1 to C4 come from `shell::admission::may_overlap`; `FactsMissing` is the
/// [`HookFacts`] default and not a criterion. A call that needs approval is not
/// in this enum: 44.4 §4.1 keeps it a barrier through its own rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlapReason {
    /// C1: the call sets `wait_for_previous: true`.
    Dependency,
    /// C2: the call carries an explicit `escalate` (and, once spec 52.1 lands,
    /// `yield_ms` or `pty`).
    Session,
    /// C3: the risk level is not `Safe`.
    NotSafe,
    /// C4: a finding carries `RiskKind::Network`.
    Network,
    /// The hook gave no admission fact (`facts_for` returned `None`, or the
    /// hook does not implement it).
    FactsMissing,
}

impl OverlapReason {
    /// The reason's fixed log name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dependency => "dependency",
            Self::Session => "session",
            Self::NotSafe => "not_safe",
            Self::Network => "network",
            Self::FactsMissing => "facts_missing",
        }
    }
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
    /// Whether the call may share a concurrent segment (spec 52.8 §3 rule 1).
    pub overlap: OverlapAdmission,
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
            overlap: OverlapAdmission::default(),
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
            overlap: OverlapAdmission::default(),
        }
    }

    /// Whether this call is exempt from the policy's `always_ask` set.
    fn always_exempt(&self, _call: &ToolCall, _ctx: &TurnContext) -> bool {
        false
    }

    /// The narrow session-memory key of this call, when the surface has one
    /// (spec 314.1 §3.1, §3.2; spec 302 §2.1 item 3).
    ///
    /// The default is `None`: a hook that does not implement it leaves its
    /// calls asking every time. `classified` is the gate's path
    /// classification before any one-shot root is applied, so a temporary root
    /// never enters a key. The key only decides whether a prompt is needed;
    /// every boundary is still evaluated on each call.
    fn session_grant_key(
        &self,
        _call: &ToolCall,
        _ctx: &TurnContext,
        _classified: &[ClassifiedPath],
    ) -> Option<SessionMemoryKey> {
        None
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
