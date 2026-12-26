//! Request and authorization decision types (spec 315.1 §3.3).

use serde::{Deserialize, Serialize};

use super::policy::{
    Action, PolicyDigest, PolicyEpoch, Principal, RequestDigest, ResourceSelector, SecuritySubject,
};
use super::surface::ExecutionSurfaceId;
use crate::ids::RequestId;
use crate::{ApprovalId, GrantId, SessionId, SnapshotId, WorkspaceId};

/// Normalized request submitted to the policy evaluator. The snapshot is bound
/// by `snapshot_id`; `policy_digest` is read from the snapshot, not carried
/// here (projections that need it, 320.1/321.1/321.2, carry it themselves).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityRequest {
    pub request_id: RequestId,
    pub subject: SecuritySubject,
    pub authorizer: Principal,
    pub required_effects: Vec<RequestedEffect>,
    pub execution_surface: ExecutionSurfaceId,
    pub session_binding: SessionBindingRef,
    pub snapshot_id: SnapshotId,
    pub request_digest: RequestDigest,
}

/// Binding of the request to the approval root, workspace and authoritative
/// cwd. `cwd` is the control-plane normalized absolute path (317.1 §3.2), the
/// same representation as `GrantConstraints.cwd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBindingRef {
    pub approval_root: SessionId,
    pub workspace_id: WorkspaceId,
    pub cwd: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedEffect {
    pub action: Action,
    pub resource: ResourceSelector,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationDecision {
    pub verdict: AuthorizationVerdict,
    pub snapshot_id: SnapshotId,
    pub policy_digest: PolicyDigest,
    pub policy_epoch: PolicyEpoch,
}

/// Every verdict names its deciding layer exactly once: `Allow`/`Ask` carry
/// `layer`, `Deny` carries it inside `PolicyDenyReason::Layer`. `Ask` carries
/// no approval payload: 317.1 builds 316.1 `ApprovalAsk` from the decision,
/// the request and the pending effects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationVerdict {
    Allow {
        authority: AuthorityRef,
        layer: PolicyLayer,
    },
    Ask {
        layer: PolicyLayer,
    },
    Deny(PolicyDenyReason),
}

/// What authorized an `Allow`. No identifier is derived: baseline authority is
/// fully described by `AuthorizationDecision.snapshot_id` plus
/// `SecurityRequest.request_digest`, so it carries no extra id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityRef {
    /// Baseline policy (L0–L2) allowed the effect.
    Baseline,
    /// One reusable scope grant (316.1 `GrantId`).
    Grant(GrantId),
    /// One original-request permit (316.1 `OneShotPermit.approval_id`).
    OneShot(ApprovalId),
}

/// The deciding layer (312 §2.1). Allow, Ask and Deny share this one
/// vocabulary, so no second enum names the same layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyLayer {
    /// L0 deployment/agent ceiling.
    Ceiling,
    /// L1 hard deny (credentials, data roots, system paths) or sensitive excludes.
    HardDeny,
    /// L0 protected deny.
    Protected,
    /// L2 profile/mode.
    Mode,
    /// L2 static rule or source/trust narrowing.
    Rule,
    /// L3 reusable scope grant.
    Grant,
    /// Original-request one-shot permit.
    OneShot,
}

/// Policy-layer denial reason (separate from 317 `EnforcementDenyReason` and
/// from existing `ApprovalDenyReason`; unknown wire values fail closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDenyReason {
    /// The named layer itself refuses the effect; no extra cause.
    Layer(PolicyLayer),
    /// Approval disallowed by policy or human answered deny/cancel/timeout.
    ApprovalDenied,
    /// Empty effect set, invalid/unmodifiable effect, or malformed request.
    InvalidEffect,
    /// Historical snapshot/digest/epoch/binding mismatch and not rebuildable.
    SnapshotMismatch,
}
