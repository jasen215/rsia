//! `GrantLedger` lifecycle, atomicity and epoch tests (spec 316.1 AC-3, AC-5).
//!
//! The plan's L-10 (`EpochOverflow`) has no integration test: `SecurityPublication`
//! always starts at epoch 0 and exposes no setter, so only the unit test
//! `commit_overflow_does_not_apply` in `publish.rs` can reach `u64::MAX`.

#[path = "security_snapshot_support/mod.rs"]
mod support;

use std::sync::Arc;

use rsia_core::security::{
    GrantFilter, GrantLedger, GrantRejected, LedgerError, RevokeOutcome, SESSION_GRANT_LIMIT,
    SecurityPublication,
};
use rsia_protocol::security::{CapabilityGrant, GrantId, GrantScope, Principal, ResourceSelector};
use rsia_protocol::{PathAccess, SessionId, TurnId};
use support::*;

fn ledger() -> (Arc<SecurityPublication>, GrantLedger) {
    let publication = Arc::new(SecurityPublication::new());
    publish_initial(&publication);
    let ledger = GrantLedger::new(Arc::clone(&publication));
    (publication, ledger)
}

fn grant_by_id(ledger: &GrantLedger, id: &str) -> Vec<CapabilityGrant> {
    ledger
        .active()
        .grants
        .iter()
        .filter(|grant| grant.id == GrantId::parse(id).unwrap())
        .cloned()
        .collect()
}

fn ulid(index: usize) -> String {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let high = DIGITS[(index / 32) % 32] as char;
    let low = DIGITS[index % 32] as char;
    format!("01JCE7Y8Z6QK4M2N8V3T5B9X{high}{low}")
}

const OTHER_TURN_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1F";

fn expired_grant(id: &str, at_ms: i64) -> CapabilityGrant {
    let mut grant = session_grant(id, &subject_a(), WORKSPACE_ID);
    grant.expires_at = Some(timestamp(at_ms));
    grant
}

#[test]
fn l01_a_committed_session_grant_is_active() {
    let (_publication, ledger) = ledger();
    let grant = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    let commit = ledger
        .commit_grants(std::slice::from_ref(&grant), timestamp(T0_MS))
        .expect("commit");
    assert_eq!(commit.added, 1);
    assert_eq!(ledger.active().grants, vec![grant]);
}

#[test]
fn l02_a_bundle_with_one_invalid_grant_lands_nothing() {
    let (_publication, ledger) = ledger();
    let good = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    let mut bad = session_grant(GRANT_ID_B, &subject_a(), WORKSPACE_ID);
    bad.constraints.cwd = "relative/path".to_owned();
    let error = ledger
        .commit_grants(&[good, bad], timestamp(T0_MS))
        .expect_err("the bundle must be refused");
    assert_eq!(error, LedgerError::Rejected(GrantRejected::CwdNotAbsolute));
    assert!(ledger.active().grants.is_empty());
}

#[test]
fn l03_a_duplicate_grant_id_in_one_bundle_is_refused() {
    let (_publication, ledger) = ledger();
    let first = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    let mut second = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    second.resource = ResourceSelector::Path {
        path: "/Users/dev/project/tests".to_owned(),
        access: PathAccess::Read,
    };
    let error = ledger
        .commit_grants(&[first, second], timestamp(T0_MS))
        .expect_err("a repeated id must be refused");
    assert_eq!(
        error,
        LedgerError::Conflict(GrantId::parse(GRANT_ID).unwrap())
    );
    assert!(ledger.active().grants.is_empty());
}

#[test]
fn l04_an_equal_grant_is_idempotent_and_keeps_the_epoch() {
    let (publication, ledger) = ledger();
    let grant = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    ledger
        .commit_grants(std::slice::from_ref(&grant), timestamp(T0_MS))
        .expect("first commit");
    let epoch = publication.epoch();
    let repeat = ledger
        .commit_grants(std::slice::from_ref(&grant), timestamp(T0_MS))
        .expect("repeat commit");
    assert_eq!(repeat.added, 0);
    assert_eq!(publication.epoch(), epoch);
}

#[test]
fn l05_the_same_id_with_different_content_is_a_conflict() {
    let (_publication, ledger) = ledger();
    let grant = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    ledger
        .commit_grants(std::slice::from_ref(&grant), timestamp(T0_MS))
        .expect("first commit");
    let mut changed = grant.clone();
    changed.resource = ResourceSelector::Path {
        path: "/Users/dev/project/tests".to_owned(),
        access: PathAccess::Read,
    };
    let extra = session_grant(GRANT_ID_B, &subject_a(), WORKSPACE_ID);
    let error = ledger
        .commit_grants(&[changed, extra], timestamp(T0_MS))
        .expect_err("a conflicting id must be refused");
    assert_eq!(
        error,
        LedgerError::Conflict(GrantId::parse(GRANT_ID).unwrap())
    );
    assert_eq!(ledger.active().grants, vec![grant]);
}

#[test]
fn l06_the_session_grant_limit_refuses_the_next_bundle() {
    let (_publication, ledger) = ledger();
    for index in 0..SESSION_GRANT_LIMIT {
        let grant = session_grant(&ulid(index), &subject_a(), WORKSPACE_ID);
        ledger
            .commit_grants(std::slice::from_ref(&grant), timestamp(T0_MS))
            .expect("within the limit");
    }
    assert!(!ledger.capacity_ok(SessionId::parse(SESSION_ID).unwrap()));
    let over = session_grant(&ulid(SESSION_GRANT_LIMIT), &subject_a(), WORKSPACE_ID);
    let error = ledger
        .commit_grants(std::slice::from_ref(&over), timestamp(T0_MS))
        .expect_err("the limit must refuse the next grant");
    assert_eq!(
        error,
        LedgerError::Capacity {
            approval_root: SessionId::parse(SESSION_ID).unwrap()
        }
    );
    assert_eq!(ledger.active().grants.len(), SESSION_GRANT_LIMIT);
}

#[test]
fn l07_a_session_grant_advances_the_epoch_and_changes_the_snapshot_id() {
    let (publication, ledger) = ledger();
    let before = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    let epoch = publication.epoch();
    let grant = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    ledger
        .commit_grants(std::slice::from_ref(&grant), timestamp(T0_MS))
        .expect("commit");
    assert_eq!(publication.epoch().0, epoch.0 + 1);
    let after = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    assert_ne!(after.snapshot.snapshot_id, before.snapshot.snapshot_id);
}

#[test]
fn l08_a_turn_grant_keeps_the_epoch_and_the_snapshot_id() {
    let (publication, ledger) = ledger();
    let before = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    let epoch = publication.epoch();
    let grant = turn_grant(GRANT_ID, &subject_a(), WORKSPACE_ID, TURN_ID);
    ledger
        .commit_grants(std::slice::from_ref(&grant), timestamp(T0_MS))
        .expect("commit");
    assert_eq!(publication.epoch(), epoch);
    let after = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T0_MS)));
    assert_eq!(after.snapshot.snapshot_id, before.snapshot.snapshot_id);
    // The grant view did change: a new snapshot at the same epoch.
    assert_ne!(after.grant_snapshot, before.grant_snapshot);
    assert_eq!(after.grant_snapshot.grants, vec![grant]);
}

#[test]
fn l09_revoking_a_turn_grant_keeps_the_epoch() {
    let (publication, ledger) = ledger();
    let grant = turn_grant(GRANT_ID, &subject_a(), WORKSPACE_ID, TURN_ID);
    ledger
        .commit_grants(std::slice::from_ref(&grant), timestamp(T0_MS))
        .expect("commit");
    let epoch = publication.epoch();
    let outcome = ledger
        .revoke(
            GrantId::parse(GRANT_ID).unwrap(),
            "operator revoked",
            timestamp(T1_MS),
        )
        .expect("revoke");
    assert!(matches!(outcome, RevokeOutcome::Revoked { .. }));
    assert_eq!(publication.epoch(), epoch);
    assert!(ledger.active().grants.is_empty());
}

#[test]
fn l11_revoking_removes_the_grant_and_keeps_its_tombstone() {
    let (publication, ledger) = ledger();
    let grant = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    ledger
        .commit_grants(std::slice::from_ref(&grant), timestamp(T0_MS))
        .expect("commit");
    let outcome = ledger
        .revoke(
            GrantId::parse(GRANT_ID).unwrap(),
            "user revoked",
            timestamp(T1_MS),
        )
        .expect("revoke");
    let RevokeOutcome::Revoked { tombstone, .. } = outcome else {
        panic!("the grant must be revoked");
    };
    assert_eq!(tombstone.grant_id, GrantId::parse(GRANT_ID).unwrap());
    assert_eq!(tombstone.reason, "user revoked");
    assert_eq!(tombstone.at, timestamp(T1_MS));
    assert!(ledger.active().grants.is_empty());
    assert_eq!(
        ledger.tombstone(GrantId::parse(GRANT_ID).unwrap()),
        Some(tombstone)
    );
    assert_eq!(
        ledger
            .tombstones(SessionId::parse(SESSION_ID).unwrap())
            .len(),
        1
    );
    assert!(
        !publication
            .grant_snapshot()
            .grants
            .iter()
            .any(|grant| { grant.id == GrantId::parse(GRANT_ID).unwrap() })
    );
}

#[test]
fn l12_a_tombstone_never_enters_the_grant_snapshot_or_the_digest() {
    let (publication, ledger) = ledger();
    let kept = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    let removed = session_grant(GRANT_ID_B, &subject_a(), WORKSPACE_ID);
    ledger
        .commit_grants(&[kept.clone(), removed.clone()], timestamp(T0_MS))
        .expect("commit");
    ledger
        .revoke(
            GrantId::parse(GRANT_ID_B).unwrap(),
            "user revoked",
            timestamp(T1_MS),
        )
        .expect("revoke");
    let snapshot = expect_snapshot(publication.snapshot_for(&subject_a(), timestamp(T1_MS)));
    assert_eq!(
        log_grants(&snapshot.grant_snapshot.grants),
        vec![kept.clone()]
    );
    let expected = expected_digest(&active_policy(), canonical_grants(&[kept]));
    assert_eq!(snapshot.snapshot.policy_digest, expected);
}

fn log_grants(grants: &[CapabilityGrant]) -> Vec<CapabilityGrant> {
    let mut sorted = grants.to_vec();
    sorted.sort_by_key(|grant| grant.id);
    sorted
}

#[test]
fn l13_clearing_a_session_drops_its_grants_and_tombstones_only() {
    let (_publication, ledger) = ledger();
    let mine = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    let mut other = session_grant(GRANT_ID_B, &subject_a(), WORKSPACE_ID);
    other.scope = GrantScope::Session {
        approval_root: SessionId::parse(SESSION_B_ID).unwrap(),
        workspace_id: workspace_id(WORKSPACE_ID),
    };
    ledger
        .commit_grants(&[mine, other.clone()], timestamp(T0_MS))
        .expect("commit");
    ledger
        .revoke(
            GrantId::parse(GRANT_ID).unwrap(),
            "user revoked",
            timestamp(T1_MS),
        )
        .expect("revoke");
    let dropped = ledger
        .clear_session(SessionId::parse(SESSION_ID).unwrap(), timestamp(T1_MS))
        .expect("clear");
    assert_eq!(dropped, 0);
    assert_eq!(ledger.active().grants, vec![other]);
    assert!(
        ledger
            .tombstones(SessionId::parse(SESSION_ID).unwrap())
            .is_empty()
    );
    assert!(
        ledger
            .tombstone(GrantId::parse(GRANT_ID).unwrap())
            .is_none()
    );
}

#[test]
fn l14_ending_a_turn_drops_only_that_turns_grants() {
    let (_publication, ledger) = ledger();
    let mine = turn_grant(GRANT_ID, &subject_a(), WORKSPACE_ID, TURN_ID);
    let other_turn = turn_grant(GRANT_ID_B, &subject_a(), WORKSPACE_ID, OTHER_TURN_ID);
    let session = session_grant(&ulid(2), &subject_a(), WORKSPACE_ID);
    ledger
        .commit_grants(
            &[mine, other_turn.clone(), session.clone()],
            timestamp(T0_MS),
        )
        .expect("commit");
    let dropped = ledger
        .end_turn(turn_id(), timestamp(T1_MS))
        .expect("end turn");
    assert_eq!(dropped, 1);
    let active = log_grants(&ledger.active().grants);
    assert_eq!(active.len(), 2);
    assert!(active.contains(&other_turn));
    assert!(active.contains(&session));
}

#[test]
fn l15_the_expiry_sweep_drops_expired_grants_and_reads_do_not() {
    let (_publication, ledger) = ledger();
    let later = expired_grant(GRANT_ID, T1_MS);
    let kept = expired_grant(GRANT_ID_B, T2_MS);
    ledger
        .commit_grants(&[later.clone(), kept.clone()], timestamp(T0_MS))
        .expect("commit");
    // Reads never advance expiry.
    assert_eq!(ledger.grants_for(&GrantFilter::All).len(), 2);
    assert_eq!(
        ledger
            .grants_for(&GrantFilter::ApprovalRoot(
                SessionId::parse(SESSION_ID).unwrap()
            ))
            .len(),
        2
    );
    let swept = ledger.expire_due(timestamp(T1_MS)).expect("sweep");
    assert_eq!(swept, 1);
    assert_eq!(ledger.active().grants, vec![kept]);
}

#[test]
fn l16_a_commit_sweeps_expired_grants_in_the_same_commit() {
    let (_publication, ledger) = ledger();
    let expired = expired_grant(GRANT_ID, T1_MS);
    ledger
        .commit_grants(std::slice::from_ref(&expired), timestamp(T0_MS))
        .expect("commit");
    let fresh = session_grant(GRANT_ID_B, &subject_a(), WORKSPACE_ID);
    ledger
        .commit_grants(std::slice::from_ref(&fresh), timestamp(T1_MS))
        .expect("commit");
    assert_eq!(ledger.active().grants, vec![fresh]);
}

#[test]
fn l17_an_expired_grant_cannot_be_revoked() {
    let (_publication, ledger) = ledger();
    let expired = expired_grant(GRANT_ID, T1_MS);
    ledger
        .commit_grants(std::slice::from_ref(&expired), timestamp(T0_MS))
        .expect("commit");
    let outcome = ledger
        .revoke(
            GrantId::parse(GRANT_ID).unwrap(),
            "user revoked",
            timestamp(T1_MS),
        )
        .expect("revoke");
    assert!(matches!(outcome, RevokeOutcome::NotFound));
    assert!(ledger.active().grants.is_empty());
}

#[test]
fn l18_commit_validation_refuses_each_malformed_shape() {
    let (_publication, ledger) = ledger();
    let base = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);

    let mut unnormalized = base.clone();
    unnormalized.constraints.cwd = "/Users/dev/project/".to_owned();
    assert_eq!(
        ledger
            .commit_grants(&[unnormalized], timestamp(T0_MS))
            .expect_err("unnormalized cwd"),
        LedgerError::Rejected(GrantRejected::CwdNotNormalized)
    );

    let mut missing = base.clone();
    missing.constraints.path_access = None;
    assert_eq!(
        ledger
            .commit_grants(&[missing], timestamp(T0_MS))
            .expect_err("missing path access"),
        LedgerError::Rejected(GrantRejected::MissingConstraint)
    );

    let mut unexpected = base.clone();
    unexpected.constraints.command_prefix = Some(vec!["cargo".to_owned()]);
    assert_eq!(
        ledger
            .commit_grants(&[unexpected], timestamp(T0_MS))
            .expect_err("a path grant cannot carry a command prefix"),
        LedgerError::Rejected(GrantRejected::UnexpectedConstraint)
    );

    let mut mismatch = base.clone();
    mismatch.action = rsia_protocol::security::Action::ShellExec;
    assert_eq!(
        ledger
            .commit_grants(&[mismatch], timestamp(T0_MS))
            .expect_err("shell action needs a command resource"),
        LedgerError::Rejected(GrantRejected::ResourceActionMismatch)
    );

    let mut expired = base.clone();
    expired.expires_at = Some(timestamp(T0_MS));
    assert_eq!(
        ledger
            .commit_grants(&[expired], timestamp(T0_MS))
            .expect_err("expiry is not after now"),
        LedgerError::Rejected(GrantRejected::InvalidExpiry)
    );

    let mut wrong_turn = turn_grant(GRANT_ID, &subject_a(), WORKSPACE_ID, TURN_ID);
    let mut subject_with_turn = subject_a();
    subject_with_turn.turn_id = Some(TurnId::parse(OTHER_TURN_ID).unwrap());
    wrong_turn.subject = subject_with_turn;
    assert_eq!(
        ledger
            .commit_grants(&[wrong_turn], timestamp(T0_MS))
            .expect_err("turn scope must match the subject turn"),
        LedgerError::Rejected(GrantRejected::ScopeSubjectMismatch)
    );
    assert!(ledger.active().grants.is_empty());
}

#[test]
fn l19_a_command_grant_commits_and_lists_by_workspace() {
    let (_publication, ledger) = ledger();
    let grant = turn_grant(GRANT_ID, &subject_a(), WORKSPACE_ID, TURN_ID);
    let mut command = turn_grant(GRANT_ID_B, &subject_a(), WORKSPACE_ID, TURN_ID);
    command.action = rsia_protocol::security::Action::ShellExec;
    command.resource = ResourceSelector::Command {
        argv: vec!["cargo".to_owned(), "test".to_owned()],
    };
    command.constraints.path_access = None;
    command.constraints.command_prefix = Some(vec!["cargo".to_owned(), "test".to_owned()]);
    assert_eq!(command.authorizer, Principal::User);
    ledger
        .commit_grants(&[grant, command], timestamp(T0_MS))
        .expect("commit");
    assert_eq!(
        ledger
            .grants_for(&GrantFilter::Workspace(workspace_id(WORKSPACE_ID)))
            .len(),
        2
    );
    assert_eq!(ledger.grants_for(&GrantFilter::Turn(turn_id())).len(), 2);
}

#[test]
fn l20_clear_all_drops_every_grant_and_tombstone() {
    let (_publication, ledger) = ledger();
    let grant = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    ledger
        .commit_grants(&[grant], timestamp(T0_MS))
        .expect("commit");
    ledger
        .revoke(
            GrantId::parse(GRANT_ID).unwrap(),
            "user revoked",
            timestamp(T1_MS),
        )
        .expect("revoke");
    let cleared = ledger.clear_all(timestamp(T1_MS)).expect("clear all");
    assert_eq!(cleared, 0);
    assert!(ledger.active().grants.is_empty());
    assert!(
        ledger
            .tombstones(SessionId::parse(SESSION_ID).unwrap())
            .is_empty()
    );
}

#[test]
fn l21_a_committed_grant_reads_back_unchanged() {
    let (_publication, ledger) = ledger();
    let grant = session_grant(GRANT_ID, &subject_a(), WORKSPACE_ID);
    ledger
        .commit_grants(std::slice::from_ref(&grant), timestamp(T0_MS))
        .expect("commit");
    assert_eq!(grant_by_id(&ledger, GRANT_ID), vec![grant]);
    assert_eq!(
        ledger
            .grants_for(&GrantFilter::ApprovalRoot(
                SessionId::parse(SESSION_ID).unwrap()
            ))
            .len(),
        1
    );
}
