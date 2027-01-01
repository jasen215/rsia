//! Grant contract shapes referenced by 315.1 and 315.2.
//!
//! Owned by 316.1 §3.1; this module carries the v1 field shapes that
//! `CanonicalGrant`, `EvaluationInput` and `OneShotPermit` verification
//! reference. 316.1 adds the grant lifecycle and ledger on top and must keep
//! these wire shapes in lockstep.

use serde::{Deserialize, Serialize};

use super::policy::{
    Action, PolicyDigest, PolicyEpoch, Principal, RequestDigest, ResourceSelector, SecuritySubject,
};
use super::surface::ExecutionSurfaceId;
use crate::ids::{GrantId, RequestId, SnapshotId};
use crate::{ApprovalId, PathAccess, SessionId, Timestamp, TurnId, WorkspaceId};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantConstraints {
    /// Control-plane normalized absolute path (317.1 §3.2), same form as
    /// `SessionBindingRef.cwd` (315.1 §3.3).
    pub cwd: String,
    pub path_access: Option<PathAccess>,
    pub command_prefix: Option<Vec<String>>,
    pub exact_args_digest: Option<RequestDigest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantScope {
    Turn {
        turn_id: TurnId,
        workspace_id: WorkspaceId,
    },
    Session {
        approval_root: SessionId,
        workspace_id: WorkspaceId,
    },
}

/// One reusable scope grant (316.1 §3.1). v1 grants are revocable and not
/// delegable; v3 fields (`audience`, `parent_grant`, `delegable`) are not
/// pre-populated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityGrant {
    pub id: GrantId,
    pub subject: SecuritySubject,
    pub authorizer: Principal,
    pub action: Action,
    pub resource: ResourceSelector,
    pub execution_surface: ExecutionSurfaceId,
    pub constraints: GrantConstraints,
    pub scope: GrantScope,
    pub source_approval_id: ApprovalId,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
}

/// Immutable effective grant view at one `policy_epoch` (316.1 §3.1). Carries
/// only `Active` grants and never `OneShotPermit` records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantSnapshot {
    pub policy_epoch: PolicyEpoch,
    pub grants: Vec<CapabilityGrant>,
}

/// One original-request permit (316.1 §3.1). Bound to request facts and the
/// policy digest; `snapshot_id` is an audit association only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneShotPermit {
    pub approval_id: ApprovalId,
    pub request_id: RequestId,
    pub request_digest: RequestDigest,
    pub policy_digest: PolicyDigest,
    pub snapshot_id: SnapshotId,
    pub expires_at: Timestamp,
    pub state: PermitState,
}

/// `OneShotPermit` state (316.1 §3.1). `Consumed`, `Revoked` and `Expired`
/// are terminal tombstones that never authorize a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermitState {
    Issued,
    Consumed,
    Revoked,
    Expired,
}
