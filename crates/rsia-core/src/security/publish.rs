//! Security snapshot publication and `policy_epoch` lifecycle (spec 315.3).
//!
//! One [`SecurityPublication`] owns the process-wide `policy_epoch`, the
//! current [`GrantSnapshot`], and one record per subject: the last published
//! compile result plus the current-epoch `(snapshot, narrowed_reasons)` pair
//! materialized from it. Every read pairs the snapshot with the same-epoch
//! grant snapshot under one lock, so a reader never mixes epochs.
//!
//! Two entry points mutate state, both in the single serial boundary:
//! [`SecurityPublication::publish_policy`] (predecessor CAS) and
//! [`SecurityPublication::commit_grants`] (in-lock successor). A read
//! ([`SecurityPublication::snapshot_for`]) only materializes the missing
//! `(subject, policy_epoch)` snapshot and never advances the epoch.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rsia_protocol::security::{
    CapabilityGrant, EffectiveSecurityPolicy, EvaluatorVersion, GrantId, GrantScope, GrantSnapshot,
    PolicyDigest, PolicyEpoch, PolicyIntent, PolicyNarrowingReason, SecuritySnapshot,
    SecuritySubject, SnapshotId,
};
use rsia_protocol::{AgentId, SessionId, Timestamp, WorkspaceId};

use super::compile::reason_rank;
use super::{
    CanonicalGrant, CanonicalPolicyInput, CompiledPolicy, EVALUATOR_VERSION, PolicyCanonicalError,
    policy_digest,
};

/// One policy publication: the subject's compiled content and its request facts.
///
/// `subject.turn_id` is ignored: a snapshot binds `(agent_id, session_id)` and
/// stores `turn_id: None`, because per-turn grants live in `GrantScope::Turn`
/// and never change the snapshot subject (315.3 §3.1 rule 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPublication {
    pub subject: SecuritySubject,
    /// Workspace the control plane resolved for the session binding. It selects
    /// the `GrantScope::Session` grants that enter `policy_digest`.
    pub workspace_id: WorkspaceId,
    /// Requested intent before ceiling/origin tightening (`requested_policy`).
    pub requested: PolicyIntent,
    /// The 315.2 compile result for this subject.
    pub compiled: CompiledPolicy,
    /// Daemon trusted clock reading frozen into `frozen_at`.
    pub now: Timestamp,
}

/// A same-epoch read: the subject's snapshot with its paired narrowing reasons
/// and the global grant snapshot of that epoch.
#[derive(Debug, Clone)]
pub struct PublishedSnapshot {
    pub snapshot: Arc<SecuritySnapshot>,
    /// Frozen compile-time narrowing reasons for the same subject and
    /// `snapshot_id`; never stored inside [`SecuritySnapshot`] (315.5 reads it).
    pub narrowed_reasons: Arc<[PolicyNarrowingReason]>,
    /// The same-epoch global grant view; `grant_snapshot.policy_epoch` equals
    /// `snapshot.policy_epoch`.
    pub grant_snapshot: Arc<GrantSnapshot>,
}

/// Result of a policy publication attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyPublish {
    /// A new epoch and snapshot were installed for the subject.
    Published { epoch: PolicyEpoch },
    /// The content, evaluator version and workspace binding are unchanged;
    /// the epoch, snapshot identity and narrowing reasons stay as they were.
    Unchanged { epoch: PolicyEpoch },
}

/// Why a policy publication was refused (fail closed, no partial update).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyPublishError {
    /// `expected` is not the current epoch; the caller re-reads and recompiles.
    StalePredecessor { current: PolicyEpoch },
    /// `policy_epoch` would overflow `u64`.
    EpochOverflow,
    /// `policy_digest` refused the effective policy or the Session grant view.
    Canonical(PolicyCanonicalError),
    /// `narrowed_reasons` is not deduplicated or not in 315.2 fixed order.
    InvalidNarrowingReasons,
}

/// Why a snapshot could not be read or materialized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotError {
    /// No policy has been published for this subject yet.
    PolicyNotPublished,
    /// `policy_digest` refused the stored policy or the Session grant view;
    /// nothing is cached, so the next call after the input is fixed succeeds.
    Canonical(PolicyCanonicalError),
}

/// Why a grant commit was refused (fail closed, no partial update).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitGrantsError<E> {
    /// `policy_epoch` would overflow `u64`; the closure was not run.
    EpochOverflow,
    /// Two grants share one `GrantId`.
    DuplicateGrantId(GrantId),
    /// The caller's ledger mutation refused the commit.
    Rejected(E),
}

/// The single owner of the published security state (315.3 §5).
pub struct SecurityPublication {
    state: Mutex<PublishedState>,
}

/// The publication state behind one mutex.
struct PublishedState {
    epoch: PolicyEpoch,
    /// Invariant: `grants.policy_epoch == epoch`.
    grants: Arc<GrantSnapshot>,
    /// Last published compile result per subject.
    policies: HashMap<SubjectKey, SubjectPolicy>,
    /// Current-epoch materialized snapshot per subject; cleared on every epoch
    /// advance, so every entry belongs to `epoch`.
    snapshots: HashMap<SubjectKey, SubjectSnapshot>,
}

/// The subject identity that keys both records: `turn_id` is not part of it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SubjectKey {
    agent_id: AgentId,
    session_id: SessionId,
}

impl SubjectKey {
    fn from_subject(subject: &SecuritySubject) -> Self {
        Self {
            agent_id: subject.agent_id.clone(),
            session_id: subject.session_id,
        }
    }

    /// Whether `subject` names this key; `turn_id` is ignored.
    fn matches(&self, subject: &SecuritySubject) -> bool {
        self.agent_id == subject.agent_id && self.session_id == subject.session_id
    }

    /// The snapshot subject for this key: `turn_id` is always `None`.
    fn to_subject(&self) -> SecuritySubject {
        SecuritySubject {
            agent_id: self.agent_id.clone(),
            session_id: self.session_id,
            turn_id: None,
        }
    }
}

/// The last published compile result for one subject.
struct SubjectPolicy {
    workspace_id: WorkspaceId,
    requested: PolicyIntent,
    active: Arc<EffectiveSecurityPolicy>,
    narrowed_reasons: Arc<[PolicyNarrowingReason]>,
    /// Evaluator build that produced `active`; always `EVALUATOR_VERSION` in
    /// this build. The unchanged check compares it so an evaluator upgrade is
    /// caught by the same comparison instead of being masked by equal content.
    evaluator_version: EvaluatorVersion,
    /// Memoized `policy_digest` of `active` with this subject's Session grant
    /// view. The digest is a pure function of the policy content, the
    /// evaluator version and the Session grant projection, so it survives an
    /// epoch advance and is cleared only by a commit that changes that
    /// projection.
    digest: Option<PolicyDigest>,
}

/// The current-epoch paired record: snapshot and its narrowing reasons.
struct SubjectSnapshot {
    snapshot: Arc<SecuritySnapshot>,
    narrowed_reasons: Arc<[PolicyNarrowingReason]>,
}

impl Default for SecurityPublication {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityPublication {
    /// A fresh process-local publication: epoch 0 (nothing published yet), an
    /// empty grant set and no subject records. v1 never persists `policy_epoch`
    /// or grants across a restart; the first publish or commit installs epoch 1.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(PublishedState {
                epoch: PolicyEpoch(0),
                grants: Arc::new(GrantSnapshot {
                    policy_epoch: PolicyEpoch(0),
                    grants: Vec::new(),
                }),
                policies: HashMap::new(),
                snapshots: HashMap::new(),
            }),
        }
    }

    /// The current `policy_epoch` (0 before the first publication).
    #[must_use]
    pub fn epoch(&self) -> PolicyEpoch {
        lock(&self.state).epoch
    }

    /// The current global grant snapshot (empty at epoch 0).
    #[must_use]
    pub fn grant_snapshot(&self) -> Arc<GrantSnapshot> {
        Arc::clone(&lock(&self.state).grants)
    }

    /// Publish one subject's compiled policy (315.3 §3.1).
    ///
    /// The predecessor check, the content comparison, the successor, the
    /// digest and the `narrowed_reasons` check all run under the lock before
    /// anything is replaced; any failure leaves the state untouched.
    ///
    /// # Errors
    ///
    /// - [`PolicyPublishError::StalePredecessor`] when `expected` is not the
    ///   current epoch;
    /// - [`PolicyPublishError::EpochOverflow`] when `u64::MAX` is reached;
    /// - [`PolicyPublishError::Canonical`] when `policy_digest` refuses the
    ///   effective policy or the subject's Session grant view;
    /// - [`PolicyPublishError::InvalidNarrowingReasons`] when the reasons are
    ///   not deduplicated in 315.2 fixed order.
    pub fn publish_policy(
        &self,
        expected: PolicyEpoch,
        publication: &PolicyPublication,
    ) -> Result<PolicyPublish, PolicyPublishError> {
        let key = SubjectKey::from_subject(&publication.subject);
        let mut state = lock(&self.state);
        if expected != state.epoch {
            return Err(PolicyPublishError::StalePredecessor {
                current: state.epoch,
            });
        }
        let changed = match state.policies.get(&key) {
            None => true,
            Some(current) => {
                current.evaluator_version != EVALUATOR_VERSION
                    || *current.active != publication.compiled.effective
                    || current.workspace_id != publication.workspace_id
            }
        };
        if !changed {
            return Ok(PolicyPublish::Unchanged { epoch: state.epoch });
        }
        let next = successor(state.epoch).ok_or(PolicyPublishError::EpochOverflow)?;
        let reasons: Arc<[PolicyNarrowingReason]> =
            Arc::from(publication.compiled.narrowed_reasons.as_slice());
        let mut policy = SubjectPolicy {
            workspace_id: publication.workspace_id.clone(),
            requested: publication.requested.clone(),
            active: Arc::new(publication.compiled.effective.clone()),
            narrowed_reasons: Arc::clone(&reasons),
            evaluator_version: EVALUATOR_VERSION,
            digest: None,
        };
        let snapshot = materialize_snapshot(
            &key,
            &mut policy,
            next,
            publication.now,
            &state.grants.grants,
        )
        .map_err(PolicyPublishError::Canonical)?;
        if !validate_narrowed_reasons(&policy.narrowed_reasons) {
            return Err(PolicyPublishError::InvalidNarrowingReasons);
        }
        let lifted = GrantSnapshot {
            policy_epoch: next,
            grants: state.grants.grants.clone(),
        };
        state.epoch = next;
        state.grants = Arc::new(lifted);
        state.snapshots.clear();
        state.snapshots.insert(
            key.clone(),
            SubjectSnapshot {
                snapshot,
                narrowed_reasons: Arc::clone(&reasons),
            },
        );
        state.policies.insert(key, policy);
        Ok(PolicyPublish::Published { epoch: next })
    }

    /// Commit one ledger mutation under the same serial boundary (315.3 §3.1).
    ///
    /// The closure edits a draft of the current active grants. Overflow is
    /// checked first, then the closure runs on the draft, then ids are sorted
    /// and checked for duplicates, then the state is replaced once. A closure
    /// error, a duplicate id or an identical grant set return without touching
    /// the state; an identical set returns the current grant snapshot.
    ///
    /// The closure runs while the state mutex is held: it must not call back
    /// into the same [`SecurityPublication`], because the mutex is not
    /// reentrant. Panicking aborts the commit (no partial update) and poisons
    /// the lock, which [`lock`] recovers from with the pre-commit state intact.
    ///
    /// # Errors
    ///
    /// - [`CommitGrantsError::EpochOverflow`] when `u64::MAX` is reached (the
    ///   closure is not run);
    /// - [`CommitGrantsError::Rejected`] when the closure returns an error;
    /// - [`CommitGrantsError::DuplicateGrantId`] when the draft repeats a
    ///   `GrantId`.
    pub fn commit_grants<E>(
        &self,
        mutate: impl FnOnce(&mut Vec<CapabilityGrant>) -> Result<(), E>,
    ) -> Result<Arc<GrantSnapshot>, CommitGrantsError<E>> {
        let mut state = lock(&self.state);
        let next = successor(state.epoch).ok_or(CommitGrantsError::EpochOverflow)?;
        let mut draft = state.grants.grants.clone();
        mutate(&mut draft).map_err(CommitGrantsError::Rejected)?;
        draft.sort_by_key(|grant| grant.id);
        if let Some(window) = draft.windows(2).find(|pair| pair[0].id == pair[1].id) {
            return Err(CommitGrantsError::DuplicateGrantId(window[0].id));
        }
        if draft == state.grants.grants {
            return Ok(Arc::clone(&state.grants));
        }
        let session_view_changed =
            !session_projection(&draft).eq(session_projection(&state.grants.grants));
        let grants = Arc::new(GrantSnapshot {
            policy_epoch: next,
            grants: draft,
        });
        state.epoch = next;
        state.grants = Arc::clone(&grants);
        state.snapshots.clear();
        if session_view_changed {
            // Only `GrantScope::Session` grants enter a digest view, so an
            // unchanged Session projection leaves every memoized digest valid
            // while the snapshots themselves still belong to the old epoch.
            for policy in state.policies.values_mut() {
                policy.digest = None;
            }
        }
        Ok(grants)
    }

    /// Read the current snapshot for `subject`, materializing it once per
    /// `(subject, policy_epoch)` (315.3 §3.1).
    ///
    /// A cached snapshot is returned with the same `snapshot_id` and the
    /// `frozen_at` it was created with. Materialization never advances the
    /// epoch, never edits grants and never triggers expiry; `now` is only
    /// frozen into a snapshot created by this call. The returned grant
    /// snapshot was read under the same lock, so both carry one epoch.
    ///
    /// # Errors
    ///
    /// - [`SnapshotError::PolicyNotPublished`] when the subject has no published
    ///   policy;
    /// - [`SnapshotError::Canonical`] when `policy_digest` refuses the stored
    ///   policy or the Session grant view (nothing is cached).
    pub fn snapshot_for(
        &self,
        subject: &SecuritySubject,
        now: Timestamp,
    ) -> Result<PublishedSnapshot, SnapshotError> {
        let key = SubjectKey::from_subject(subject);
        let mut state = lock(&self.state);
        if let Some(cached) = state.snapshots.get(&key) {
            return Ok(PublishedSnapshot {
                snapshot: Arc::clone(&cached.snapshot),
                narrowed_reasons: Arc::clone(&cached.narrowed_reasons),
                grant_snapshot: Arc::clone(&state.grants),
            });
        }
        let (snapshot, reasons) = {
            // Destructure the guard so the mutable `policies` lookup and the
            // immutable epoch/grants reads are disjoint field borrows.
            let PublishedState {
                epoch,
                grants,
                policies,
                ..
            } = &mut *state;
            let Some(policy) = policies.get_mut(&key) else {
                return Err(SnapshotError::PolicyNotPublished);
            };
            let snapshot = materialize_snapshot(&key, policy, *epoch, now, &grants.grants)
                .map_err(SnapshotError::Canonical)?;
            (snapshot, Arc::clone(&policy.narrowed_reasons))
        };
        state.snapshots.insert(
            key,
            SubjectSnapshot {
                snapshot: Arc::clone(&snapshot),
                narrowed_reasons: Arc::clone(&reasons),
            },
        );
        Ok(PublishedSnapshot {
            snapshot,
            narrowed_reasons: reasons,
            grant_snapshot: Arc::clone(&state.grants),
        })
    }
}

/// Map one capability grant to its digest form (315.1 §3.5): the audit fields
/// (`source_approval_id`, `created_at`) and the subject never enter the digest.
/// 316.1 owns this mapping and reuses this one function.
#[must_use]
pub fn canonical_grant(grant: &CapabilityGrant) -> CanonicalGrant {
    CanonicalGrant {
        id: grant.id,
        authorizer: grant.authorizer.clone(),
        action: grant.action,
        resource: grant.resource.clone(),
        execution_surface: grant.execution_surface.clone(),
        constraints: grant.constraints.clone(),
        scope: grant.scope.clone(),
        expires_at: grant.expires_at,
    }
}

/// The subject's `GrantScope::Session` grant view for `policy_digest`
/// (315.3 §3.1 rule 1): subject match ignores `turn_id`, only `Session` scope
/// grants of the session workspace enter, and the view is sorted by `GrantId`.
/// `GrantSnapshot` only carries active grants, so no state check is needed.
fn digest_grants(
    grants: &[CapabilityGrant],
    key: &SubjectKey,
    workspace_id: &WorkspaceId,
) -> Vec<CanonicalGrant> {
    let mut view: Vec<CanonicalGrant> = grants
        .iter()
        .filter(|grant| {
            key.matches(&grant.subject)
                && matches!(
                    &grant.scope,
                    GrantScope::Session { workspace_id: bound, .. } if bound == workspace_id
                )
        })
        .map(canonical_grant)
        .collect();
    view.sort_by_key(|grant| grant.id);
    view
}

/// The `GrantScope::Session` subset of a grant set, in grant order. Only these
/// grants can enter any subject's digest view, so equal projections mean no
/// memoized digest can have changed (315.3 §3.1 rule 1).
fn session_projection(grants: &[CapabilityGrant]) -> impl Iterator<Item = &CapabilityGrant> {
    grants
        .iter()
        .filter(|grant| matches!(grant.scope, GrantScope::Session { .. }))
}

/// The canonical digest of one subject's stored policy and its Session grant
/// view (315.1 §3.5). Publication and materialization share this, so the
/// closed digest input is assembled in one place.
fn subject_policy_digest(
    grants: &[CapabilityGrant],
    key: &SubjectKey,
    workspace_id: &WorkspaceId,
    active: &EffectiveSecurityPolicy,
) -> Result<PolicyDigest, PolicyCanonicalError> {
    policy_digest(&CanonicalPolicyInput {
        evaluator_version: EVALUATOR_VERSION,
        policy: active.clone(),
        grants: digest_grants(grants, key, workspace_id),
    })
}

/// The subject's digest: reuse the memo, or recompute and memoize it. A failed
/// computation caches nothing, so a later call with fixed input succeeds.
fn resolve_digest(
    policy: &mut SubjectPolicy,
    grants: &[CapabilityGrant],
    key: &SubjectKey,
) -> Result<PolicyDigest, PolicyCanonicalError> {
    if let Some(digest) = &policy.digest {
        return Ok(digest.clone());
    }
    let digest = subject_policy_digest(grants, key, &policy.workspace_id, &policy.active)?;
    policy.digest = Some(digest.clone());
    Ok(digest)
}

/// Materialize one subject's snapshot at `epoch`: a fresh `snapshot_id`, the
/// stored policy content, the subject's digest and the frozen clock reading.
/// Shared by publication and by read materialization.
fn materialize_snapshot(
    key: &SubjectKey,
    policy: &mut SubjectPolicy,
    epoch: PolicyEpoch,
    now: Timestamp,
    grants: &[CapabilityGrant],
) -> Result<Arc<SecuritySnapshot>, PolicyCanonicalError> {
    let digest = resolve_digest(policy, grants, key)?;
    Ok(Arc::new(SecuritySnapshot {
        snapshot_id: SnapshotId::new(),
        subject: key.to_subject(),
        policy_epoch: epoch,
        requested_policy: policy.requested.clone(),
        active_policy: (*policy.active).clone(),
        policy_digest: digest,
        evaluator_version: EVALUATOR_VERSION,
        frozen_at: now,
    }))
}

/// 315.2 fixed order `Ceiling < Origin < Trust < PresetOrRule <
/// ReadScopeFallback`, deduplicated and strictly increasing. The rank table is
/// 315.2's `reason_rank`; this check only asserts the order that table encodes.
fn validate_narrowed_reasons(reasons: &[PolicyNarrowingReason]) -> bool {
    let mut last = None;
    reasons.iter().all(|reason| {
        let rank = reason_rank(*reason);
        let ordered = last.is_none_or(|prev| rank > prev);
        last = Some(rank);
        ordered
    })
}

/// The exact successor epoch, or `None` at `u64::MAX`: overflow fails closed
/// and installs nothing.
fn successor(epoch: PolicyEpoch) -> Option<PolicyEpoch> {
    epoch.0.checked_add(1).map(PolicyEpoch)
}

/// Lock the publication state. A panic while the lock is held can only come
/// from the caller's `commit_grants` closure, which edits a draft, so the
/// published state is never half updated: recovering the guard from a poison
/// error reads the pre-commit state.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use rsia_protocol::security::{
        Action, EffectiveSecurityPolicy, PolicyIntent, ReadScope, ResourcePolicy, SourceTrust,
    };
    use rsia_protocol::{
        AgentId, ApprovalPolicy, RootMode, SandboxMode, SessionId, Timestamp, WorkspaceId,
        WorkspaceRootView, WorkspaceTrust,
    };

    use super::*;

    const AGENT_ID: &str = "dev-agent";
    const SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1D";
    const WORKSPACE_ID: &str = "dev-project";
    const T0: i64 = 1_793_232_000_000;

    fn subject() -> SecuritySubject {
        SecuritySubject {
            agent_id: AgentId::parse(AGENT_ID).expect("valid agent id"),
            session_id: SessionId::parse(SESSION_ID).expect("valid session id"),
            turn_id: None,
        }
    }

    fn active_policy() -> EffectiveSecurityPolicy {
        EffectiveSecurityPolicy {
            profile: SandboxMode::WorkspaceWrite,
            source: SourceTrust::LocalInteractive,
            trust: WorkspaceTrust::Untrusted,
            read_scope: ReadScope::FullDisk,
            actions: vec![Action::FsRead, Action::FsWrite, Action::ShellExec],
            resources: ResourcePolicy {
                workspace_roots: vec![WorkspaceRootView {
                    path: "/Users/dev/project".to_owned(),
                    mode: RootMode::Rw,
                    primary: true,
                }],
                denied_paths: vec!["/Users/dev/project/.env".to_owned()],
            },
            approval: ApprovalPolicy::Ask,
        }
    }

    fn policy_publication() -> PolicyPublication {
        PolicyPublication {
            subject: subject(),
            workspace_id: WorkspaceId::parse(WORKSPACE_ID).expect("valid workspace id"),
            requested: PolicyIntent {
                profile: SandboxMode::DangerFullAccess,
                read_scope: ReadScope::FullDisk,
                approval: ApprovalPolicy::Ask,
            },
            compiled: CompiledPolicy {
                effective: active_policy(),
                narrowed_reasons: Vec::new(),
            },
            now: Timestamp::from_millis(T0),
        }
    }

    fn publication_at_max_epoch() -> SecurityPublication {
        SecurityPublication {
            state: Mutex::new(PublishedState {
                epoch: PolicyEpoch(u64::MAX),
                grants: Arc::new(GrantSnapshot {
                    policy_epoch: PolicyEpoch(u64::MAX),
                    grants: Vec::new(),
                }),
                policies: HashMap::new(),
                snapshots: HashMap::new(),
            }),
        }
    }

    #[test]
    fn publish_overflow_does_not_apply() {
        let publication = publication_at_max_epoch();
        let result = publication.publish_policy(PolicyEpoch(u64::MAX), &policy_publication());
        assert_eq!(result, Err(PolicyPublishError::EpochOverflow));
        let state = lock(&publication.state);
        assert_eq!(state.epoch, PolicyEpoch(u64::MAX));
        assert!(state.policies.is_empty());
        assert!(state.snapshots.is_empty());
    }

    #[test]
    fn commit_overflow_does_not_apply() {
        let publication = publication_at_max_epoch();
        let called = Cell::new(false);
        let result = publication.commit_grants(|_| -> Result<(), ()> {
            called.set(true);
            Ok(())
        });
        assert_eq!(result, Err(CommitGrantsError::EpochOverflow));
        assert!(!called.get(), "overflow is checked before the closure runs");
        let state = lock(&publication.state);
        assert_eq!(state.epoch, PolicyEpoch(u64::MAX));
        assert!(state.grants.grants.is_empty());
    }

    #[test]
    fn evaluator_version_change_triggers_publication() {
        let base = policy_publication();
        let publication = SecurityPublication {
            state: Mutex::new(PublishedState {
                epoch: PolicyEpoch(1),
                grants: Arc::new(GrantSnapshot {
                    policy_epoch: PolicyEpoch(1),
                    grants: Vec::new(),
                }),
                policies: HashMap::from([(
                    SubjectKey::from_subject(&subject()),
                    SubjectPolicy {
                        workspace_id: base.workspace_id,
                        requested: base.requested,
                        active: Arc::new(active_policy()),
                        narrowed_reasons: Arc::from(Vec::new()),
                        evaluator_version: EvaluatorVersion(2),
                        digest: None,
                    },
                )]),
                snapshots: HashMap::new(),
            }),
        };
        let result = publication.publish_policy(PolicyEpoch(1), &policy_publication());
        assert_eq!(
            result,
            Ok(PolicyPublish::Published {
                epoch: PolicyEpoch(2)
            })
        );
    }

    #[test]
    fn narrowing_reason_rank_requires_strictly_increasing_unique_order() {
        use PolicyNarrowingReason::{Ceiling, Origin, PresetOrRule, ReadScopeFallback, Trust};
        let valid: [&[PolicyNarrowingReason]; 3] = [
            &[],
            &[Ceiling, Origin, Trust, PresetOrRule, ReadScopeFallback],
            &[Ceiling, ReadScopeFallback],
        ];
        for reasons in valid {
            assert!(
                validate_narrowed_reasons(reasons),
                "{reasons:?} should be valid"
            );
        }
        let invalid: [&[PolicyNarrowingReason]; 3] =
            [&[Trust, Origin], &[Ceiling, Ceiling], &[Origin, Ceiling]];
        for reasons in invalid {
            assert!(
                !validate_narrowed_reasons(reasons),
                "{reasons:?} should be invalid"
            );
        }
    }
}
