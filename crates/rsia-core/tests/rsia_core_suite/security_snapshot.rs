//! 315.3 §3.1 snapshot lifecycle, identity, digest scope and epoch readings.
//! Covers S-01 to S-16 from the implementation plan.

use crate::security_snapshot_support;

use std::sync::Arc;

use rsia_core::security::{EVALUATOR_VERSION, PolicyPublish, SecurityPublication, canonical_grant};
use rsia_protocol::ApprovalPolicy;
use rsia_protocol::security::{
    PolicyEpoch, PolicyIntent, PolicyNarrowingReason, SecuritySubject, SnapshotId,
};
use security_snapshot_support::*;

#[test]
fn first_publish_installs_epoch_one_and_returns_the_installed_snapshot() {
    let publication = SecurityPublication::new();
    assert_eq!(publication.epoch(), PolicyEpoch(0));
    assert_eq!(publication.grant_snapshot().policy_epoch, PolicyEpoch(0));
    assert!(publication.grant_snapshot().grants.is_empty());

    let active = active_policy();
    let request = policy_publication(
        &subject_a(),
        WORKSPACE_ID,
        active.clone(),
        Vec::new(),
        T0_MS,
    );
    let epoch = publish_ok(&publication, 0, &request);
    assert_eq!(epoch, PolicyEpoch(1));
    assert_eq!(publication.epoch(), PolicyEpoch(1));

    let read = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    let snapshot = &read.snapshot;
    assert_eq!(snapshot.policy_epoch, PolicyEpoch(1));
    assert_eq!(snapshot.subject, subject_a());
    assert_eq!(snapshot.subject.turn_id, None);
    assert_eq!(snapshot.requested_policy, requested_intent());
    assert_eq!(snapshot.active_policy, active);
    assert_eq!(snapshot.evaluator_version, EVALUATOR_VERSION);
    assert_eq!(snapshot.frozen_at, timestamp(T0_MS));
    assert_eq!(snapshot.policy_digest, expected_digest(&active, Vec::new()));
    let parsed = SnapshotId::parse(&snapshot.snapshot_id.to_string()).unwrap();
    assert_eq!(parsed, snapshot.snapshot_id);
    assert!(read.narrowed_reasons.is_empty());
    assert_eq!(read.grant_snapshot.policy_epoch, PolicyEpoch(1));
    assert!(Arc::ptr_eq(
        &read.grant_snapshot,
        &publication.grant_snapshot()
    ));
}

#[test]
fn reads_do_not_advance_epoch_and_reuse_snapshot_identity_and_frozen_at() {
    let publication = SecurityPublication::new();
    let request = policy_publication(
        &subject_a(),
        WORKSPACE_ID,
        active_policy(),
        Vec::new(),
        T0_MS,
    );
    publish_ok(&publication, 0, &request);
    let grants_before = publication.grant_snapshot();

    let first = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    let second = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)));
    assert_eq!(first.snapshot.policy_epoch, PolicyEpoch(1));
    assert_eq!(first.snapshot.snapshot_id, second.snapshot.snapshot_id);
    assert!(Arc::ptr_eq(&first.snapshot, &second.snapshot));
    assert_eq!(second.snapshot.frozen_at, timestamp(T0_MS));
    assert_eq!(publication.epoch(), PolicyEpoch(1));
    assert!(Arc::ptr_eq(&publication.grant_snapshot(), &grants_before));
}

#[test]
fn turn_scope_grant_change_keeps_epoch_and_snapshot_identity() {
    let publication = SecurityPublication::new();
    let request = policy_publication(
        &subject_a(),
        WORKSPACE_ID,
        active_policy(),
        Vec::new(),
        T0_MS,
    );
    publish_ok(&publication, 0, &request);
    let first = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));

    // `GrantScope::Turn` grants never enter a snapshot or the digest, so their
    // lifecycle neither advances the epoch nor mints a new snapshot identity
    // (315.3 §3.1 rule 3).
    let grants = publication
        .commit_grants(|draft| {
            draft.push(turn_grant(GRANT_ID, &subject_a(), WORKSPACE_ID, TURN_ID));
            Ok::<(), ()>(())
        })
        .unwrap();
    assert_eq!(grants.policy_epoch, PolicyEpoch(1));

    let second = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)));
    assert_eq!(second.snapshot.policy_epoch, PolicyEpoch(1));
    assert_eq!(second.snapshot.snapshot_id, first.snapshot.snapshot_id);
    assert_eq!(second.snapshot.policy_digest, first.snapshot.policy_digest);
    assert_eq!(second.snapshot.frozen_at, timestamp(T0_MS));
    assert_eq!(second.grant_snapshot.grants.len(), 1);
}

#[test]
fn policy_change_with_new_content_advances_epoch_and_changes_digest() {
    let publication = SecurityPublication::new();
    let first_active = active_policy();
    let request = policy_publication(&subject_a(), WORKSPACE_ID, first_active, Vec::new(), T0_MS);
    publish_ok(&publication, 0, &request);
    let first = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));

    let second_active = active_policy_always();
    let mut second_request = policy_publication(
        &subject_a(),
        WORKSPACE_ID,
        second_active.clone(),
        Vec::new(),
        T1_MS,
    );
    second_request.requested = PolicyIntent {
        approval: ApprovalPolicy::Always,
        ..requested_intent()
    };
    publish_ok(&publication, 1, &second_request);

    let second = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)));
    assert_eq!(second.snapshot.policy_epoch, PolicyEpoch(2));
    assert_ne!(second.snapshot.snapshot_id, first.snapshot.snapshot_id);
    assert_eq!(second.snapshot.active_policy, second_active);
    assert_eq!(
        second.snapshot.policy_digest,
        expected_digest(&second_active, Vec::new())
    );
    assert_ne!(second.snapshot.policy_digest, first.snapshot.policy_digest);
    assert_eq!(second.snapshot.requested_policy, second_request.requested);
}

#[test]
fn identical_policy_content_returns_unchanged_without_bump() {
    let publication = SecurityPublication::new();
    let first_request = policy_publication(
        &subject_a(),
        WORKSPACE_ID,
        active_policy(),
        vec![PolicyNarrowingReason::Ceiling],
        T0_MS,
    );
    publish_ok(&publication, 0, &first_request);
    let first = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));

    let second_request = policy_publication(
        &subject_a(),
        WORKSPACE_ID,
        active_policy(),
        vec![PolicyNarrowingReason::Origin],
        T1_MS,
    );
    assert_eq!(
        publication.publish_policy(PolicyEpoch(1), &second_request),
        Ok(PolicyPublish::Unchanged {
            epoch: PolicyEpoch(1)
        })
    );
    assert_eq!(publication.epoch(), PolicyEpoch(1));

    let second = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)));
    assert_eq!(second.snapshot.snapshot_id, first.snapshot.snapshot_id);
    assert_eq!(second.snapshot.frozen_at, timestamp(T0_MS));
    assert_eq!(
        second.narrowed_reasons.as_ref(),
        &[PolicyNarrowingReason::Ceiling]
    );
}

#[test]
fn workspace_change_republishes_and_changes_the_digest_view() {
    let publication = SecurityPublication::new();
    let active = active_policy();
    let request = policy_publication(
        &subject_a(),
        WORKSPACE_ID,
        active.clone(),
        Vec::new(),
        T0_MS,
    );
    publish_ok(&publication, 0, &request);

    let grant = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    publication
        .commit_grants(|draft| {
            draft.push(grant.clone());
            Ok::<(), ()>(())
        })
        .unwrap();
    let granted = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)));
    assert_eq!(granted.snapshot.policy_epoch, PolicyEpoch(2));
    assert_eq!(
        granted.snapshot.policy_digest,
        expected_digest(&active, vec![canonical_grant(&grant)])
    );

    let moved_request = policy_publication(
        &subject_a(),
        OTHER_WORKSPACE_ID,
        active.clone(),
        Vec::new(),
        T2_MS,
    );
    publish_ok(&publication, 2, &moved_request);
    let moved = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T2_MS)));
    assert_eq!(moved.snapshot.policy_epoch, PolicyEpoch(3));
    assert_eq!(
        moved.snapshot.policy_digest,
        expected_digest(&active, Vec::new())
    );
    assert_ne!(moved.snapshot.policy_digest, granted.snapshot.policy_digest);
    assert_ne!(moved.snapshot.snapshot_id, granted.snapshot.snapshot_id);
}

#[test]
fn session_grant_view_filters_subject_session_scope_and_workspace() {
    let publication = SecurityPublication::new();
    let active = active_policy();
    let request = policy_publication(
        &subject_a(),
        WORKSPACE_ID,
        active.clone(),
        Vec::new(),
        T0_MS,
    );
    publish_ok(&publication, 0, &request);

    let session_ok = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    let turn = turn_grant(GRANT_ID_B, &subject_a(), WORKSPACE_ID, TURN_ID);
    let mut agent_ok_with_turn =
        session_grant(&grant_id(2).to_string(), &subject_a(), WORKSPACE_ID);
    agent_ok_with_turn.subject.turn_id = Some(turn_id());
    let other_agent = session_grant(
        &grant_id(3).to_string(),
        &subject(OTHER_AGENT_ID, SESSION_ID),
        WORKSPACE_ID,
    );
    let other_session = session_grant(
        &grant_id(4).to_string(),
        &subject(AGENT_ID, SESSION_B_ID),
        WORKSPACE_ID,
    );
    let other_workspace = session_grant(&grant_id(5).to_string(), &subject_a(), OTHER_WORKSPACE_ID);

    publication
        .commit_grants(|draft| {
            draft.push(session_ok.clone());
            draft.push(turn);
            draft.push(agent_ok_with_turn.clone());
            draft.push(other_agent);
            draft.push(other_session);
            draft.push(other_workspace);
            Ok::<(), ()>(())
        })
        .unwrap();

    let read = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)));
    assert_eq!(read.snapshot.policy_epoch, PolicyEpoch(2));
    assert_eq!(
        read.snapshot.policy_digest,
        expected_digest(&active, canonical_grants(&[session_ok, agent_ok_with_turn]))
    );

    let by_turn = SecuritySubject {
        turn_id: Some(turn_id()),
        ..subject_a()
    };
    let turn_read = expect_snapshot(publication.snapshot_for(&by_turn, timestamp(T1_MS)));
    assert_eq!(turn_read.snapshot.snapshot_id, read.snapshot.snapshot_id);
    assert_eq!(turn_read.snapshot.subject.turn_id, None);
}

#[test]
fn session_grant_lifecycle_changes_digest_and_epoch() {
    let publication = SecurityPublication::new();
    let active = active_policy();
    let request = policy_publication(
        &subject_a(),
        WORKSPACE_ID,
        active.clone(),
        Vec::new(),
        T0_MS,
    );
    publish_ok(&publication, 0, &request);
    let base = expected_digest(&active, Vec::new());
    assert_eq!(
        expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)))
            .snapshot
            .policy_digest,
        base
    );

    let grant = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    publication
        .commit_grants(|draft| {
            draft.push(grant.clone());
            Ok::<(), ()>(())
        })
        .unwrap();
    let granted = expected_digest(&active, vec![canonical_grant(&grant)]);
    assert_eq!(
        expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)))
            .snapshot
            .policy_digest,
        granted
    );
    assert_ne!(granted, base);

    publication
        .commit_grants(|draft| {
            draft.retain(|entry| entry.id != grant.id);
            Ok::<(), ()>(())
        })
        .unwrap();
    assert_eq!(
        expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)))
            .snapshot
            .policy_digest,
        base
    );

    let mut expiring = session_grant(GRANT_ID_B, &subject_a(), WORKSPACE_ID);
    expiring.expires_at = Some(timestamp(T1_MS));
    publication
        .commit_grants(|draft| {
            draft.push(expiring.clone());
            Ok::<(), ()>(())
        })
        .unwrap();
    let reported = expected_digest(&active, vec![canonical_grant(&expiring)]);
    assert_eq!(
        expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T2_MS)))
            .snapshot
            .policy_digest,
        reported
    );

    publication
        .commit_grants(|draft| {
            draft.retain(|entry| entry.id != expiring.id);
            Ok::<(), ()>(())
        })
        .unwrap();
    let final_read = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T2_MS)));
    assert_eq!(final_read.snapshot.policy_epoch, PolicyEpoch(5));
    assert_eq!(final_read.snapshot.policy_digest, base);
}

#[test]
fn turn_grant_lifecycle_never_advances_epoch_or_changes_digest() {
    let publication = SecurityPublication::new();
    let request = policy_publication(
        &subject_a(),
        WORKSPACE_ID,
        active_policy(),
        Vec::new(),
        T0_MS,
    );
    publish_ok(&publication, 0, &request);
    let first = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));

    let turn = turn_grant(GRANT_ID, &subject_a(), WORKSPACE_ID, TURN_ID);
    publication
        .commit_grants(|draft| {
            draft.push(turn.clone());
            Ok::<(), ()>(())
        })
        .unwrap();
    let added = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)));
    assert_eq!(added.snapshot.policy_epoch, PolicyEpoch(1));
    assert_eq!(added.snapshot.snapshot_id, first.snapshot.snapshot_id);
    assert_eq!(added.snapshot.policy_digest, first.snapshot.policy_digest);
    assert_eq!(added.grant_snapshot.grants.len(), 1);

    publication
        .commit_grants(|draft| {
            draft.retain(|entry| entry.id != turn.id);
            Ok::<(), ()>(())
        })
        .unwrap();
    let removed = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T2_MS)));
    assert_eq!(removed.snapshot.policy_epoch, PolicyEpoch(1));
    assert_eq!(removed.snapshot.snapshot_id, first.snapshot.snapshot_id);
    assert_eq!(removed.snapshot.policy_digest, first.snapshot.policy_digest);
    assert!(removed.grant_snapshot.grants.is_empty());
}

#[test]
fn other_subject_change_advances_epoch_but_keeps_this_subject_digest() {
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
    publish_ok(
        &publication,
        1,
        &policy_publication(
            &subject_b(),
            WORKSPACE_ID,
            active.clone(),
            Vec::new(),
            T0_MS,
        ),
    );

    let a_before = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    let grant_b = session_grant(GRANT_ID_B, &subject_b(), WORKSPACE_ID);
    publication
        .commit_grants(|draft| {
            draft.push(grant_b.clone());
            Ok::<(), ()>(())
        })
        .unwrap();

    let a_after = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)));
    assert_eq!(a_after.snapshot.policy_epoch, PolicyEpoch(3));
    assert_ne!(a_after.snapshot.snapshot_id, a_before.snapshot.snapshot_id);
    assert_eq!(
        a_after.snapshot.policy_digest,
        a_before.snapshot.policy_digest
    );

    let b_after = expect_snapshot(publication.snapshot_for(&subject_b(), timestamp(T1_MS)));
    assert_eq!(
        b_after.snapshot.policy_digest,
        expected_digest(&active, vec![canonical_grant(&grant_b)])
    );
    assert_ne!(
        b_after.snapshot.policy_digest,
        a_before.snapshot.policy_digest
    );
}

#[test]
fn subject_key_ignores_turn_id_on_publish_and_read() {
    let publication = SecurityPublication::new();
    let mut request = policy_publication(
        &subject_a(),
        WORKSPACE_ID,
        active_policy(),
        Vec::new(),
        T0_MS,
    );
    request.subject.turn_id = Some(turn_id());
    publish_ok(&publication, 0, &request);

    let by_none = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    assert_eq!(by_none.snapshot.subject.turn_id, None);
    let by_turn = expect_snapshot(publication.snapshot_for(&request.subject, timestamp(T0_MS)));
    assert_eq!(by_turn.snapshot.snapshot_id, by_none.snapshot.snapshot_id);
}

#[test]
fn digest_is_scoped_to_the_subject_grant_view() {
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
    publish_ok(
        &publication,
        1,
        &policy_publication(
            &subject_b(),
            WORKSPACE_ID,
            active.clone(),
            Vec::new(),
            T0_MS,
        ),
    );

    let empty = expected_digest(&active, Vec::new());
    assert_eq!(
        expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)))
            .snapshot
            .policy_digest,
        empty
    );
    assert_eq!(
        expect_snapshot(publication.snapshot_for(&subject_b(), timestamp(T0_MS)))
            .snapshot
            .policy_digest,
        empty
    );

    let grant_a = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    publication
        .commit_grants(|draft| {
            draft.push(grant_a.clone());
            Ok::<(), ()>(())
        })
        .unwrap();
    assert_eq!(
        expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)))
            .snapshot
            .policy_digest,
        expected_digest(&active, vec![canonical_grant(&grant_a)])
    );
    assert_eq!(
        expect_snapshot(publication.snapshot_for(&subject_b(), timestamp(T1_MS)))
            .snapshot
            .policy_digest,
        empty
    );

    let grant_b = session_grant(GRANT_ID_B, &subject_b(), WORKSPACE_ID);
    publication
        .commit_grants(|draft| {
            draft.push(grant_b.clone());
            Ok::<(), ()>(())
        })
        .unwrap();
    let digest_a = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T2_MS)))
        .snapshot
        .policy_digest
        .clone();
    let digest_b = expect_snapshot(publication.snapshot_for(&subject_b(), timestamp(T2_MS)))
        .snapshot
        .policy_digest
        .clone();
    assert_eq!(
        digest_b,
        expected_digest(&active, vec![canonical_grant(&grant_b)])
    );
    assert_ne!(digest_b, digest_a);
}

#[test]
fn narrowed_reasons_stay_paired_with_subject_and_snapshot_id() {
    let publication = SecurityPublication::new();
    let reasons_a = vec![
        PolicyNarrowingReason::Ceiling,
        PolicyNarrowingReason::Origin,
    ];
    let reasons_b = vec![PolicyNarrowingReason::Origin];
    publish_ok(
        &publication,
        0,
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy(),
            reasons_a.clone(),
            T0_MS,
        ),
    );
    publish_ok(
        &publication,
        1,
        &policy_publication(
            &subject_b(),
            WORKSPACE_ID,
            active_policy(),
            reasons_b.clone(),
            T0_MS,
        ),
    );

    let first_a = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    let first_b = expect_snapshot(publication.snapshot_for(&subject_b(), timestamp(T0_MS)));
    assert_eq!(first_a.narrowed_reasons.as_ref(), reasons_a.as_slice());
    assert_eq!(first_b.narrowed_reasons.as_ref(), reasons_b.as_slice());
    assert_ne!(first_a.snapshot.snapshot_id, first_b.snapshot.snapshot_id);

    publication
        .commit_grants(|draft| {
            draft.push(session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID));
            Ok::<(), ()>(())
        })
        .unwrap();
    let second_a = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)));
    assert_ne!(second_a.snapshot.snapshot_id, first_a.snapshot.snapshot_id);
    assert_eq!(second_a.narrowed_reasons.as_ref(), reasons_a.as_slice());

    let value = serde_json::to_value(&*second_a.snapshot).unwrap();
    let object = value.as_object().unwrap();
    assert!(!object.contains_key("narrowed_reasons"));
}

#[test]
fn materializing_does_not_mutate_grants_or_epoch() {
    let publication = SecurityPublication::new();
    let grant = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    publication
        .commit_grants(|draft| {
            draft.push(grant.clone());
            Ok::<(), ()>(())
        })
        .unwrap();
    publish_ok(
        &publication,
        1,
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy(),
            Vec::new(),
            T0_MS,
        ),
    );
    let epoch_before = publication.epoch();
    let grants_before = publication.grant_snapshot();

    for _ in 0..4 {
        expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    }
    assert_eq!(publication.epoch(), epoch_before);
    assert!(Arc::ptr_eq(&publication.grant_snapshot(), &grants_before));
    assert_eq!(publication.grant_snapshot().grants, vec![grant]);
}

#[test]
fn frozen_at_tracks_the_passed_clock_and_not_the_wall_clock() {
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
    let first = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    assert_eq!(first.snapshot.frozen_at, timestamp(T0_MS));

    publication
        .commit_grants(|draft| {
            draft.push(session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID));
            Ok::<(), ()>(())
        })
        .unwrap();
    let at_t1 = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)));
    assert_eq!(at_t1.snapshot.frozen_at, timestamp(T1_MS));
    let at_t2 = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T2_MS)));
    assert_eq!(at_t2.snapshot.frozen_at, timestamp(T1_MS));
    assert_eq!(at_t2.snapshot.snapshot_id, at_t1.snapshot.snapshot_id);
    assert_ne!(
        first.snapshot.policy_digest, at_t1.snapshot.policy_digest,
        "the Session grant enters the digest view (315.1 §3.5 rule 8)"
    );
    assert_eq!(at_t1.snapshot.policy_digest, at_t2.snapshot.policy_digest);
}

#[test]
fn restarted_publication_starts_at_epoch_one_with_fresh_identity() {
    let old = SecurityPublication::new();
    publish_ok(
        &old,
        0,
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy(),
            Vec::new(),
            T0_MS,
        ),
    );
    old.commit_grants(|draft| {
        draft.push(session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID));
        Ok::<(), ()>(())
    })
    .unwrap();
    let old_read = expect_snapshot(old.snapshot_for(&subject_a(), timestamp(T0_MS)));
    assert_eq!(old_read.snapshot.policy_epoch, PolicyEpoch(2));

    let new = SecurityPublication::new();
    assert_eq!(new.epoch(), PolicyEpoch(0));
    assert!(new.grant_snapshot().grants.is_empty());
    publish_ok(
        &new,
        0,
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy(),
            Vec::new(),
            T0_MS,
        ),
    );
    let new_read = expect_snapshot(new.snapshot_for(&subject_a(), timestamp(T0_MS)));
    assert_eq!(new_read.snapshot.policy_epoch, PolicyEpoch(1));
    assert_ne!(new_read.snapshot.snapshot_id, old_read.snapshot.snapshot_id);
    assert_eq!(
        new_read.snapshot.policy_digest,
        expected_digest(&active_policy(), Vec::new()),
        "a fresh process starts from the base policy digest"
    );
    assert_ne!(
        new_read.snapshot.policy_digest, old_read.snapshot.policy_digest,
        "the old publication still carries its Session grant in the digest view"
    );
    assert_eq!(old_read.snapshot.policy_epoch, PolicyEpoch(2));
    assert!(new.grant_snapshot().grants.is_empty());
}
