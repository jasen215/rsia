//! Approval domain projection (spec 316.1 §3.1).
//!
//! [`ApprovalPrompt`] is the single human-facing projection of one pending
//! approval. 317.1 builds it from the `AuthorizationVerdict::Ask` decision,
//! the request and the pending bundle before the approval is registered;
//! 316.2 projects it onto the `approval.requested` wire payload. It is never
//! embedded in the verdict, and v1 defines no `ApprovalResponse`: the answer
//! stays `ApprovalRespondParams` and the terminal word stays
//! `ApprovalDecidedPayload`.

use serde::{Deserialize, Serialize};

use super::decision::RequestedEffect;
use super::policy::{PolicyEpoch, RequestDigest};
use super::surface::ExecutionSurfaceId;
use crate::Timestamp;
use crate::ids::{RequestId, SnapshotId};
use crate::methods::approval::ApprovalDisplayView;

/// One pending approval as the control plane presents it (spec 316.1 §3.1).
///
/// `request_id`, `request_digest`, `snapshot_id`, `policy_epoch`, `surface`
/// and the whole `required_effects` bundle are frozen by 317.1 from the
/// decision and the request; `display_data` and `deadline` stay optional until
/// the approval is registered, so a prompt built early and one built late
/// serialize to the same fields with those two omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalPrompt {
    /// The security request id, not the JSON-RPC request id.
    pub request_id: RequestId,
    /// Frozen digest of the request facts (317.1 §3.2).
    pub request_digest: RequestDigest,
    /// The snapshot the decision was made under, as an audit association.
    pub snapshot_id: SnapshotId,
    /// The `policy_epoch` of that snapshot.
    pub policy_epoch: PolicyEpoch,
    /// The execution surface that asks.
    pub surface: ExecutionSurfaceId,
    /// The whole `required_effects` of the request; never split per `Ask`.
    pub bundle: Vec<RequestedEffect>,
    /// The operation type and target the approval surface renders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_data: Option<ApprovalDisplayView>,
    /// The absolute deadline, filled once the approval is registered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<Timestamp>,
}
