//! Snapshot contract types (spec 315.1 §3.4).

use serde::{Deserialize, Serialize};

use super::policy::{
    EffectiveSecurityPolicy, EvaluatorVersion, PolicyDigest, PolicyEpoch, PolicyIntent,
    SecuritySubject,
};
use crate::{SandboxMode, SnapshotId, Timestamp};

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
    /// L0 deployment/agent ceiling posture frozen at compile time. Excluded
    /// from `policy_digest` (it is an attribution input, not policy content):
    /// the evaluator reads it here instead of taking a second input, so
    /// `Layer(Ceiling)` attribution cannot disagree with the compiled policy.
    pub ceiling_profile: SandboxMode,
    pub policy_digest: PolicyDigest,
    pub evaluator_version: EvaluatorVersion,
    pub frozen_at: Timestamp,
}
