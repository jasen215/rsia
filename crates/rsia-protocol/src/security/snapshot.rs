//! Snapshot contract types (spec 315.1 §3.4).

use serde::{Deserialize, Serialize};

use super::policy::{
    EffectiveSecurityPolicy, EvaluatorVersion, PolicyDigest, PolicyEpoch, PolicyIntent,
    PolicyNarrowingReason, SecuritySubject,
};
use super::surface::ExecutionSurfaceReport;
use crate::{SnapshotId, Timestamp};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecuritySnapshot {
    pub snapshot_id: SnapshotId,
    /// Bound subject: identity, not policy content, excluded from `policy_digest`.
    /// `turn_id` is `None` here (per-turn grants live in `GrantScope::Turn`), so a
    /// new turn does not need a new snapshot.
    pub subject: SecuritySubject,
    pub policy_epoch: PolicyEpoch,
    /// Display-only: excluded from `policy_digest`, and narrowing reasons are
    /// not derived from it (§4).
    pub requested_policy: PolicyIntent,
    pub active_policy: EffectiveSecurityPolicy,
    pub policy_digest: PolicyDigest,
    pub evaluator_version: EvaluatorVersion,
    pub frozen_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecuritySnapshotView {
    pub snapshot: SecuritySnapshot,
    /// Assembled by 315.5 from the publication record (315.3 §3.1); not
    /// stored inside `SecuritySnapshot`.
    pub narrowed_reasons: Vec<PolicyNarrowingReason>,
    pub surface_reports: Vec<ExecutionSurfaceReport>,
}
