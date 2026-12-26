//! 315.3 cross-slice checks: permit validity across other-subject epoch
//! advances, real-snapshot `SnapshotMismatch`, fixed clock expiry and compile
//! failure isolation. Covers X-01 to X-04 from the implementation plan.

mod security_snapshot_support;

use rsia_core::security::{
    CompileError, CompileInputs, EVALUATOR_VERSION, EvaluationInput, RuleDecision,
    SecurityPublication, canonical_grant, compile, evaluate, permit_valid, request_digest,
};
use rsia_protocol::security::{
    Action, AuthorizationVerdict, ExecutionSurfaceId, OneShotPermit, PermitState, PolicyDenyReason,
    PolicyDigest, PolicyEpoch, PolicyLayer, Principal, ReadScope, RequestId, RequestedEffect,
    ResourceSelector, SecurityRequest, SecuritySubject, SessionBindingRef, SnapshotId, SourceTrust,
};
use rsia_protocol::{
    ApprovalId, PathAccess, SandboxMode, SessionId, WorkspaceRootView, WorkspaceTrust,
};
use security_snapshot_support::*;

/// Zero digest used as the placeholder a sealed request overwrites.
const UNSET_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn read_effect() -> RequestedEffect {
    RequestedEffect {
        action: Action::FsRead,
        resource: ResourceSelector::Path {
            path: "/Users/dev/project/src/lib.rs".to_owned(),
            access: PathAccess::Read,
        },
    }
}

fn sealed_request(subject: &SecuritySubject, snapshot_id: SnapshotId) -> SecurityRequest {
    let mut request = SecurityRequest {
        request_id: RequestId::parse(REQUEST_ID).unwrap(),
        subject: subject.clone(),
        authorizer: Principal::User,
        required_effects: vec![read_effect()],
        execution_surface: ExecutionSurfaceId(ExecutionSurfaceId::FS.to_owned()),
        session_binding: SessionBindingRef {
            approval_root: SessionId::parse(SESSION_ID).unwrap(),
            workspace_id: workspace_id(WORKSPACE_ID),
            cwd: CWD.to_owned(),
        },
        snapshot_id,
        // The digest covers neither `request_id` nor `snapshot_id`, so it is
        // computed from the finished request below; this placeholder is a
        // zero reference that the recomputation replaces.
        request_digest: PolicyDigest::parse(UNSET_DIGEST).unwrap(),
    };
    request.request_digest = request_digest(&request).unwrap();
    request
}

#[test]
fn permit_validity_survives_only_other_subject_epoch_advance() {
    let publication = SecurityPublication::new();
    publish_initial(&publication);
    let first = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    let request = sealed_request(&subject_a(), first.snapshot.snapshot_id);
    let permit = OneShotPermit {
        approval_id: ApprovalId::parse(APPROVAL_ID).unwrap(),
        request_id: request.request_id,
        request_digest: request.request_digest.clone(),
        policy_digest: first.snapshot.policy_digest.clone(),
        snapshot_id: first.snapshot.snapshot_id,
        expires_at: timestamp(T2_MS + 60_000),
        state: PermitState::Issued,
    };

    publication
        .commit_grants(|draft| {
            draft.push(session_grant(GRANT_ID_B, &subject_b(), WORKSPACE_ID));
            Ok::<(), ()>(())
        })
        .unwrap();
    let second = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)));
    assert_eq!(second.snapshot.policy_epoch, PolicyEpoch(2));
    assert_eq!(second.snapshot.policy_digest, first.snapshot.policy_digest);
    assert_ne!(second.snapshot.snapshot_id, first.snapshot.snapshot_id);
    assert!(permit_valid(
        &permit,
        &request,
        &second.snapshot,
        timestamp(T1_MS)
    ));

    publication
        .commit_grants(|draft| {
            draft.push(session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID));
            Ok::<(), ()>(())
        })
        .unwrap();
    let third = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)));
    assert_ne!(third.snapshot.policy_digest, first.snapshot.policy_digest);
    assert!(!permit_valid(
        &permit,
        &request,
        &third.snapshot,
        timestamp(T1_MS)
    ));
}

#[test]
fn evaluate_against_published_snapshot_rejects_subject_mismatch() {
    let publication = SecurityPublication::new();
    publish_initial(&publication);
    let first = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));

    let other_subject_request = sealed_request(&subject_b(), first.snapshot.snapshot_id);
    let decision = evaluate(
        &other_subject_request,
        &EvaluationInput {
            snapshot: &first.snapshot,
            ceiling_profile: SandboxMode::WorkspaceWrite,
            rule_decisions: &[RuleDecision::FallThrough],
            grant_view: &first.grant_snapshot,
            once_permit: None,
            now: timestamp(T0_MS),
        },
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::SnapshotMismatch)
    );
    assert_eq!(decision.snapshot_id, first.snapshot.snapshot_id);
    assert_eq!(decision.policy_digest, first.snapshot.policy_digest);
    assert_eq!(decision.policy_epoch, first.snapshot.policy_epoch);

    publication
        .commit_grants(|draft| {
            draft.push(turn_grant(GRANT_ID, &subject_a(), WORKSPACE_ID, TURN_ID));
            Ok::<(), ()>(())
        })
        .unwrap();
    let current_grants = publication.grant_snapshot();
    let stale_request = sealed_request(&subject_a(), first.snapshot.snapshot_id);
    let stale = evaluate(
        &stale_request,
        &EvaluationInput {
            snapshot: &first.snapshot,
            ceiling_profile: SandboxMode::WorkspaceWrite,
            rule_decisions: &[RuleDecision::FallThrough],
            grant_view: &current_grants,
            once_permit: None,
            now: timestamp(T1_MS),
        },
    );
    assert_eq!(
        stale.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::SnapshotMismatch)
    );
    assert_eq!(stale.snapshot_id, first.snapshot.snapshot_id);
    assert_eq!(stale.policy_epoch, first.snapshot.policy_epoch);
}

#[test]
fn frozen_at_does_not_extend_an_expired_grant() {
    let publication = SecurityPublication::new();
    publish_initial(&publication);
    let active = active_policy();
    let mut expiring = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    expiring.expires_at = Some(timestamp(T1_MS));
    publication
        .commit_grants(|draft| {
            draft.push(expiring.clone());
            Ok::<(), ()>(())
        })
        .unwrap();

    let at_t0 = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    assert_eq!(at_t0.snapshot.policy_epoch, PolicyEpoch(2));
    assert_eq!(
        at_t0.snapshot.policy_digest,
        expected_digest(&active, vec![canonical_grant(&expiring)])
    );

    let request = sealed_request(&subject_a(), at_t0.snapshot.snapshot_id);
    let expired = evaluate(
        &request,
        &EvaluationInput {
            snapshot: &at_t0.snapshot,
            ceiling_profile: SandboxMode::WorkspaceWrite,
            rule_decisions: &[RuleDecision::Ask {
                grantable: true,
                rule_id: None,
            }],
            grant_view: &at_t0.grant_snapshot,
            once_permit: None,
            now: timestamp(T2_MS),
        },
    );
    assert_eq!(
        expired.verdict,
        AuthorizationVerdict::Ask {
            layer: PolicyLayer::Rule
        }
    );

    publication
        .commit_grants(|draft| {
            draft.retain(|entry| entry.id != expiring.id);
            Ok::<(), ()>(())
        })
        .unwrap();
    let committed = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T2_MS)));
    assert_eq!(committed.snapshot.policy_epoch, PolicyEpoch(3));
    assert_eq!(
        committed.snapshot.policy_digest,
        expected_digest(&active, Vec::new())
    );
    assert_ne!(committed.snapshot.snapshot_id, at_t0.snapshot.snapshot_id);

    let refreshed_request = sealed_request(&subject_a(), committed.snapshot.snapshot_id);
    let still_expired = evaluate(
        &refreshed_request,
        &EvaluationInput {
            snapshot: &committed.snapshot,
            ceiling_profile: SandboxMode::WorkspaceWrite,
            rule_decisions: &[RuleDecision::Ask {
                grantable: true,
                rule_id: None,
            }],
            grant_view: &committed.grant_snapshot,
            once_permit: None,
            now: timestamp(T2_MS),
        },
    );
    assert_eq!(
        still_expired.verdict,
        AuthorizationVerdict::Ask {
            layer: PolicyLayer::Rule
        }
    );
}

#[test]
fn compile_error_never_reaches_publication() {
    let publication = SecurityPublication::new();
    publish_initial(&publication);
    let before = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));

    let requested = requested_intent();
    let trust = WorkspaceTrust::Untrusted;
    let roots: [WorkspaceRootView; 0] = [];
    let denied_paths: [String; 0] = [];
    let inputs = CompileInputs {
        source: SourceTrust::Subagent,
        requested: &requested,
        read_scope_explicit: false,
        ceiling_profile: SandboxMode::DangerFullAccess,
        trust: &trust,
        roots: &roots,
        denied_paths: &denied_paths,
        read_scope_ceiling: ReadScope::FullDisk,
        parent_policy: None,
    };
    assert_eq!(compile(&inputs), Err(CompileError::MissingInput));
    assert_eq!(publication.epoch(), PolicyEpoch(1));
    let after = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    assert_eq!(after.snapshot.snapshot_id, before.snapshot.snapshot_id);
    assert_eq!(after.snapshot.evaluator_version, EVALUATOR_VERSION);
}
