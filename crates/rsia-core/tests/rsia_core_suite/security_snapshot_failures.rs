//! 315.3 §4 failure paths: digest failure, stale predecessor, missing policy,
//! invalid narrowing reasons and rejected grant commits.
//! Covers F-01 to F-08 from the implementation plan.

use crate::security_snapshot_support;

use rsia_core::security::{
    CommitGrantsError, MAX_WORKSPACE_ROOTS, PolicyCanonicalError, PolicyPublishError,
    SecurityPublication, SnapshotError,
};
use rsia_protocol::security::{EffectiveSecurityPolicy, PolicyEpoch, PolicyNarrowingReason};
use rsia_protocol::{RootMode, WorkspaceRootView};
use security_snapshot_support::*;

#[derive(Debug, PartialEq, Eq)]
enum Reject {
    Refused,
}

fn policy_with_too_many_roots() -> EffectiveSecurityPolicy {
    let mut active = active_policy();
    active.resources.workspace_roots = (0..=MAX_WORKSPACE_ROOTS)
        .map(|index| WorkspaceRootView {
            path: format!("/Users/dev/project/root-{index}"),
            mode: RootMode::Rw,
            primary: index == 0,
        })
        .collect();
    active
}

fn policy_with_relative_deny() -> EffectiveSecurityPolicy {
    let mut active = active_policy();
    active.resources.denied_paths = vec!["relative/path".to_owned()];
    active
}

#[test]
fn publish_digest_failure_does_not_advance_or_install() {
    let publication = SecurityPublication::new();
    publish_ok(
        &publication,
        0,
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy(),
            Vec::new(),
            T0_MS,
        ),
    );
    let before = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));

    let over_roots = publication.publish_policy(
        PolicyEpoch(1),
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            policy_with_too_many_roots(),
            Vec::new(),
            T1_MS,
        ),
    );
    assert_eq!(
        over_roots,
        Err(PolicyPublishError::Canonical(
            PolicyCanonicalError::LimitExceeded {
                field: "workspace_roots",
                limit: MAX_WORKSPACE_ROOTS,
            }
        ))
    );
    assert_eq!(publication.epoch(), PolicyEpoch(1));
    let after = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)));
    assert_eq!(after.snapshot.snapshot_id, before.snapshot.snapshot_id);
    assert_eq!(after.snapshot.active_policy, before.snapshot.active_policy);
    assert_eq!(after.snapshot.policy_digest, before.snapshot.policy_digest);

    let relative = publication.publish_policy(
        PolicyEpoch(1),
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            policy_with_relative_deny(),
            Vec::new(),
            T1_MS,
        ),
    );
    assert_eq!(
        relative,
        Err(PolicyPublishError::Canonical(
            PolicyCanonicalError::PathNotAbsolute
        ))
    );
    assert_eq!(publication.epoch(), PolicyEpoch(1));

    let valid = active_policy_always();
    publish_ok(
        &publication,
        1,
        &policy_publication(&subject_a(), WORKSPACE_ID, valid, Vec::new(), T1_MS),
    );
}

#[test]
fn stale_predecessor_is_rejected_without_partial_update() {
    let publication = SecurityPublication::new();
    publish_ok(
        &publication,
        0,
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy(),
            Vec::new(),
            T0_MS,
        ),
    );
    let before = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));

    let stale = publication.publish_policy(
        PolicyEpoch(0),
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy_always(),
            Vec::new(),
            T1_MS,
        ),
    );
    assert_eq!(
        stale,
        Err(PolicyPublishError::StalePredecessor {
            current: PolicyEpoch(1)
        })
    );
    assert_eq!(publication.epoch(), PolicyEpoch(1));
    let after = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)));
    assert_eq!(after.snapshot.snapshot_id, before.snapshot.snapshot_id);
    assert_eq!(after.snapshot.active_policy, before.snapshot.active_policy);
    assert_eq!(
        after.snapshot.requested_policy,
        before.snapshot.requested_policy
    );
    assert_eq!(after.narrowed_reasons, before.narrowed_reasons);

    publish_ok(
        &publication,
        1,
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy_always(),
            Vec::new(),
            T1_MS,
        ),
    );
}

#[test]
fn invalid_narrowed_reasons_are_rejected() {
    let publication = SecurityPublication::new();
    publish_ok(
        &publication,
        0,
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy(),
            Vec::new(),
            T0_MS,
        ),
    );

    let reversed = publication.publish_policy(
        PolicyEpoch(1),
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy_always(),
            vec![
                PolicyNarrowingReason::Origin,
                PolicyNarrowingReason::Ceiling,
            ],
            T1_MS,
        ),
    );
    assert_eq!(reversed, Err(PolicyPublishError::InvalidNarrowingReasons));
    assert_eq!(publication.epoch(), PolicyEpoch(1));

    let duplicated = publication.publish_policy(
        PolicyEpoch(1),
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy_always(),
            vec![
                PolicyNarrowingReason::Ceiling,
                PolicyNarrowingReason::Ceiling,
            ],
            T1_MS,
        ),
    );
    assert_eq!(duplicated, Err(PolicyPublishError::InvalidNarrowingReasons));
    assert_eq!(publication.epoch(), PolicyEpoch(1));

    let both_bad = publication.publish_policy(
        PolicyEpoch(1),
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            policy_with_relative_deny(),
            vec![
                PolicyNarrowingReason::Origin,
                PolicyNarrowingReason::Ceiling,
            ],
            T1_MS,
        ),
    );
    assert_eq!(
        both_bad,
        Err(PolicyPublishError::Canonical(
            PolicyCanonicalError::PathNotAbsolute
        ))
    );
    assert_eq!(publication.epoch(), PolicyEpoch(1));

    publish_ok(
        &publication,
        1,
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy_always(),
            vec![
                PolicyNarrowingReason::Ceiling,
                PolicyNarrowingReason::Origin,
            ],
            T1_MS,
        ),
    );
}

#[test]
fn snapshot_for_digest_failure_returns_error_without_caching() {
    let publication = SecurityPublication::new();
    let active = active_policy();
    publish_ok(
        &publication,
        0,
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active.clone(),
            Vec::new(),
            T0_MS,
        ),
    );

    let mut bad = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    bad.constraints.cwd = "relative/cwd".to_owned();
    publication
        .commit_grants(|draft| {
            draft.push(bad.clone());
            Ok::<(), ()>(())
        })
        .unwrap();
    assert_eq!(publication.epoch(), PolicyEpoch(2));

    let first = publication
        .snapshot_for(&subject_a(), timestamp(T0_MS))
        .unwrap_err();
    assert_eq!(
        first,
        SnapshotError::Canonical(PolicyCanonicalError::PathNotAbsolute)
    );
    let again = publication
        .snapshot_for(&subject_a(), timestamp(T0_MS))
        .unwrap_err();
    assert_eq!(again, first);

    publication
        .commit_grants(|draft| {
            draft.retain(|entry| entry.id != bad.id);
            Ok::<(), ()>(())
        })
        .unwrap();
    let recovered = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    assert_eq!(recovered.snapshot.policy_epoch, PolicyEpoch(3));
    assert_eq!(
        recovered.snapshot.policy_digest,
        expected_digest(&active, Vec::new())
    );
    assert_eq!(recovered.grant_snapshot.policy_epoch, PolicyEpoch(3));
}

#[test]
fn snapshot_for_before_any_publish_fails_closed() {
    let publication = SecurityPublication::new();
    let missing = publication
        .snapshot_for(&subject_a(), timestamp(T0_MS))
        .unwrap_err();
    assert_eq!(missing, SnapshotError::PolicyNotPublished);
    assert_eq!(publication.epoch(), PolicyEpoch(0));
    let missing_b = publication
        .snapshot_for(&subject_b(), timestamp(T0_MS))
        .unwrap_err();
    assert_eq!(missing_b, SnapshotError::PolicyNotPublished);

    let grants = publication
        .commit_grants(|draft| {
            draft.push(session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID));
            Ok::<(), ()>(())
        })
        .unwrap();
    assert_eq!(grants.policy_epoch, PolicyEpoch(1));
    assert_eq!(publication.epoch(), PolicyEpoch(1));
    let still_missing = publication
        .snapshot_for(&subject_a(), timestamp(T0_MS))
        .unwrap_err();
    assert_eq!(still_missing, SnapshotError::PolicyNotPublished);
}

#[test]
fn grant_commit_rejects_duplicate_grant_ids() {
    let publication = SecurityPublication::new();
    publish_ok(
        &publication,
        0,
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy(),
            Vec::new(),
            T0_MS,
        ),
    );
    let grant = session_grant(GRANT_ID, &subject_b(), WORKSPACE_ID);
    let result = publication.commit_grants(|draft| {
        draft.push(grant.clone());
        draft.push(grant.clone());
        Ok::<(), ()>(())
    });
    assert_eq!(
        result.unwrap_err(),
        CommitGrantsError::DuplicateGrantId(grant.id)
    );
    assert_eq!(publication.epoch(), PolicyEpoch(1));
    assert!(publication.grant_snapshot().grants.is_empty());
}

#[test]
fn grant_commit_rejection_discards_draft() {
    let publication = SecurityPublication::new();
    publish_ok(
        &publication,
        0,
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy(),
            Vec::new(),
            T0_MS,
        ),
    );
    let result = publication.commit_grants(|draft| {
        draft.push(session_grant(GRANT_ID, &subject_b(), WORKSPACE_ID));
        Err::<(), Reject>(Reject::Refused)
    });
    assert_eq!(
        result.unwrap_err(),
        CommitGrantsError::Rejected(Reject::Refused)
    );
    assert_eq!(publication.epoch(), PolicyEpoch(1));
    assert!(publication.grant_snapshot().grants.is_empty());
    assert_eq!(publication.grant_snapshot().policy_epoch, PolicyEpoch(1));
}

#[test]
fn grant_commit_without_change_does_not_advance_epoch() {
    let publication = SecurityPublication::new();
    publish_ok(
        &publication,
        0,
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy(),
            Vec::new(),
            T0_MS,
        ),
    );
    let before = publication.grant_snapshot();

    let after_empty = publication
        .commit_grants(|_draft| Ok::<(), ()>(()))
        .unwrap();
    assert!(std::sync::Arc::ptr_eq(&after_empty, &before));
    assert_eq!(publication.epoch(), PolicyEpoch(1));

    let grant = session_grant(GRANT_ID, &subject_b(), WORKSPACE_ID);
    let after_round_trip = publication
        .commit_grants(|draft| {
            draft.push(grant.clone());
            draft.retain(|entry| entry.id != grant.id);
            Ok::<(), ()>(())
        })
        .unwrap();
    assert!(std::sync::Arc::ptr_eq(&after_round_trip, &before));
    assert_eq!(publication.epoch(), PolicyEpoch(1));
}
