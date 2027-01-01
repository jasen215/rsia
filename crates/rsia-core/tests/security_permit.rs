//! `PermitStore` lifecycle, verification and cleanup tests (spec 316.1 §3.2
//! rule 2, §3.3).

#[path = "security_snapshot_support/mod.rs"]
mod support;

use std::sync::Arc;

use rsia_core::security::{Consumed, GrantLedger, PermitError, PermitStore, SecurityPublication};
use rsia_protocol::ids::RequestId;
use rsia_protocol::security::{OneShotPermit, PermitState};
use rsia_protocol::{ApprovalId, BlobRef, SnapshotId};
use support::*;

const REQUEST_ID_B: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1M";
const SNAPSHOT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1N";
const EXPIRES_MS: i64 = T0_MS + 300_000;

fn digest(byte: char) -> BlobRef {
    BlobRef::parse(&byte.to_string().repeat(64)).expect("a 64-hex digest")
}

fn request_id(raw: &str) -> RequestId {
    RequestId::parse(raw).expect("a request id")
}

fn permit(expires_ms: i64) -> OneShotPermit {
    OneShotPermit {
        approval_id: ApprovalId::parse(APPROVAL_ID).expect("an approval id"),
        request_id: request_id(REQUEST_ID),
        request_digest: digest('a'),
        policy_digest: digest('b'),
        snapshot_id: SnapshotId::parse(SNAPSHOT_ID).expect("a snapshot id"),
        expires_at: timestamp(expires_ms),
        state: PermitState::Issued,
    }
}

fn issue_at(store: &PermitStore, expires_ms: i64, now_ms: i64) -> OneShotPermit {
    let permit = permit(expires_ms);
    store
        .issue(permit.clone(), timestamp(now_ms))
        .expect("issue");
    permit
}

fn consume_at(
    store: &PermitStore,
    permit: &OneShotPermit,
    now_ms: i64,
) -> Result<Consumed, PermitError> {
    store.consume(
        &permit.approval_id,
        &permit.request_id,
        &permit.request_digest,
        &permit.policy_digest,
        timestamp(now_ms),
    )
}

#[test]
fn pm01_an_issued_permit_is_looked_up_as_issued() {
    let store = PermitStore::new();
    let permit = issue_at(&store, EXPIRES_MS, T0_MS);
    assert_eq!(
        store.lookup(&request_id(REQUEST_ID), timestamp(T0_MS)),
        Some(permit)
    );
    assert_eq!(
        store
            .lookup(&request_id(REQUEST_ID), timestamp(T0_MS))
            .map(|found| found.state),
        Some(PermitState::Issued)
    );
    assert_eq!(
        store.lookup(&request_id(REQUEST_ID_B), timestamp(T0_MS)),
        None
    );
}

#[test]
fn pm02_a_permit_consumes_once_and_then_reports_consumed() {
    let store = PermitStore::new();
    let permit = issue_at(&store, EXPIRES_MS, T0_MS);
    assert_eq!(consume_at(&store, &permit, T0_MS), Ok(Consumed));
    assert_eq!(
        store
            .lookup(&request_id(REQUEST_ID), timestamp(T0_MS))
            .map(|found| found.state),
        Some(PermitState::Consumed)
    );
    assert_eq!(
        consume_at(&store, &permit, T0_MS),
        Err(PermitError::Consumed)
    );
}

#[test]
fn pm03_any_mismatched_dimension_refuses_without_consuming() {
    let store = PermitStore::new();
    let permit = issue_at(&store, EXPIRES_MS, T0_MS);

    let mut other_approval = permit.clone();
    other_approval.approval_id = ApprovalId::parse(GRANT_ID).expect("an approval id");
    assert_eq!(
        consume_at(&store, &other_approval, T0_MS),
        Err(PermitError::Mismatch)
    );

    let mut other_request_digest = permit.clone();
    other_request_digest.request_digest = digest('c');
    assert_eq!(
        consume_at(&store, &other_request_digest, T0_MS),
        Err(PermitError::Mismatch)
    );

    let mut other_policy_digest = permit.clone();
    other_policy_digest.policy_digest = digest('d');
    assert_eq!(
        consume_at(&store, &other_policy_digest, T0_MS),
        Err(PermitError::Mismatch)
    );

    // A different request_id selects a different record: refused, not matched
    // by digest equality.
    let mut other_request = permit.clone();
    other_request.request_id = request_id(REQUEST_ID_B);
    assert_eq!(
        consume_at(&store, &other_request, T0_MS),
        Err(PermitError::NotFound)
    );

    assert_eq!(
        store
            .lookup(&request_id(REQUEST_ID), timestamp(T0_MS))
            .map(|found| found.state),
        Some(PermitState::Issued)
    );
    assert_eq!(consume_at(&store, &permit, T0_MS), Ok(Consumed));
}

#[test]
fn pm04_the_permit_lifecycle_never_touches_the_publication() {
    let publication = Arc::new(SecurityPublication::new());
    publish_initial(&publication);
    let ledger = GrantLedger::new(Arc::clone(&publication));
    let store = PermitStore::new();
    let epoch = publication.epoch();
    let grants = publication.grant_snapshot();

    let permit = issue_at(&store, EXPIRES_MS, T0_MS);
    assert_eq!(consume_at(&store, &permit, T0_MS), Ok(Consumed));
    let second = OneShotPermit {
        request_id: request_id(REQUEST_ID_B),
        ..permit.clone()
    };
    store.issue(second, timestamp(T0_MS)).expect("issue");
    assert!(store.revoke(&request_id(REQUEST_ID_B)));
    store.expire_due(timestamp(EXPIRES_MS + 1));

    assert_eq!(publication.epoch(), epoch);
    assert_eq!(publication.grant_snapshot(), grants);
    assert!(ledger.active().grants.is_empty());
}

#[test]
fn pm05_a_revoked_permit_reports_revoked_and_never_consumes() {
    let store = PermitStore::new();
    let permit = issue_at(&store, EXPIRES_MS, T0_MS);
    assert!(store.revoke(&request_id(REQUEST_ID)));
    assert_eq!(
        store
            .lookup(&request_id(REQUEST_ID), timestamp(T0_MS))
            .map(|found| found.state),
        Some(PermitState::Revoked)
    );
    assert_eq!(
        consume_at(&store, &permit, T0_MS),
        Err(PermitError::Revoked)
    );
    assert!(!store.revoke(&request_id(REQUEST_ID)));
    assert!(!store.revoke(&request_id(REQUEST_ID_B)));
}

#[test]
fn pm06_a_permit_past_its_deadline_reports_expired() {
    let store = PermitStore::new();
    let permit = issue_at(&store, EXPIRES_MS, T0_MS);
    assert_eq!(
        consume_at(&store, &permit, EXPIRES_MS),
        Err(PermitError::Expired)
    );
    assert_eq!(
        store
            .lookup(&request_id(REQUEST_ID), timestamp(EXPIRES_MS))
            .map(|found| found.state),
        Some(PermitState::Expired)
    );
    assert_eq!(store.expire_due(timestamp(EXPIRES_MS)), 1);
    assert_eq!(
        store
            .lookup(&request_id(REQUEST_ID), timestamp(EXPIRES_MS))
            .map(|found| found.state),
        Some(PermitState::Expired)
    );
    assert_eq!(
        consume_at(&store, &permit, EXPIRES_MS),
        Err(PermitError::Expired)
    );
}

#[test]
fn pm07_a_terminal_record_survives_until_strictly_past_its_deadline() {
    let store = PermitStore::new();
    let permit = issue_at(&store, EXPIRES_MS, T0_MS);
    assert_eq!(consume_at(&store, &permit, T0_MS), Ok(Consumed));

    assert_eq!(store.expire_due(timestamp(EXPIRES_MS)), 0);
    assert_eq!(
        store
            .lookup(&request_id(REQUEST_ID), timestamp(EXPIRES_MS))
            .map(|found| found.state),
        Some(PermitState::Consumed)
    );

    assert_eq!(store.expire_due(timestamp(EXPIRES_MS + 1)), 0);
    assert_eq!(
        store.lookup(&request_id(REQUEST_ID), timestamp(EXPIRES_MS + 1)),
        None
    );
}

#[test]
fn pm08_issue_is_idempotent_conflicts_and_refuses_an_expired_permit() {
    let store = PermitStore::new();
    let permit = issue_at(&store, EXPIRES_MS, T0_MS);
    assert_eq!(store.issue(permit.clone(), timestamp(T0_MS)), Ok(()));

    let mut changed = permit.clone();
    changed.policy_digest = digest('e');
    assert_eq!(
        store.issue(changed, timestamp(T0_MS)),
        Err(PermitError::Conflict(request_id(REQUEST_ID)))
    );

    let mut terminal = permit.clone();
    terminal.state = PermitState::Consumed;
    assert_eq!(
        store.issue(terminal, timestamp(T0_MS)),
        Err(PermitError::NotIssued)
    );

    let expired = OneShotPermit {
        request_id: request_id(REQUEST_ID_B),
        expires_at: timestamp(T0_MS),
        ..permit
    };
    assert_eq!(
        store.issue(expired, timestamp(T0_MS)),
        Err(PermitError::Expired)
    );
    assert_eq!(
        store.lookup(&request_id(REQUEST_ID_B), timestamp(T0_MS)),
        None
    );
}
