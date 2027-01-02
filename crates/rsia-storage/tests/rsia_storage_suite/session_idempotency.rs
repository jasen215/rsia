#![allow(dead_code, unused_imports)]
//! Idempotent session creation (plan Task 8): the same `(agent_id, key)`
//! inside the ten-minute window replays the stored handle without re-running
//! validation, a changed request is a version conflict, and a row-write
//! failure still records the key.

use crate::support;

use rsia_protocol::ErrorCode;
use rsia_storage::registry::{Registry, RegistryError, builtin_preset_id, minimal_preset_id};

use support::session::{delete_preset_generation, fail_session_inserts, fixture_with_clock};

#[test]
fn the_same_key_and_params_replay_one_session() {
    let f = fixture_with_clock();
    let mut request = f.request();
    request.idempotency_key = Some("k1".into());
    let first = f.service.create_session(request.clone()).expect("first");
    let second = f.service.create_session(request).expect("second");
    assert_eq!(first, second);
    assert_eq!(f.session_dirs().count(), 1);
}

#[test]
fn the_same_key_with_different_params_is_a_version_conflict() {
    let f = fixture_with_clock();
    let mut request = f.request();
    request.idempotency_key = Some("k1".into());
    f.service.create_session(request.clone()).expect("first");
    request.preset_id = Some(minimal_preset_id());
    request.preset_generation = Some(1);
    let error = f.service.create_session(request).expect_err("conflict");
    assert!(matches!(error, RegistryError::Domain(e) if e.code == ErrorCode::VersionConflict));
    assert_eq!(f.session_dirs().count(), 1);
}

#[test]
fn a_replay_skips_validation_after_the_preset_is_deleted() {
    let f = fixture_with_clock();
    let mut request = f.request();
    request.idempotency_key = Some("k1".into());
    let first = f.service.create_session(request.clone()).expect("first");
    delete_preset_generation(&f, builtin_preset_id(), 1);
    f.service
        .remove_workspace(f.workspace.clone())
        .expect("remove");
    assert_eq!(f.service.create_session(request).expect("replay"), first);
    assert_eq!(f.session_dirs().count(), 1);
}

#[test]
fn after_the_window_the_key_may_create_a_second_session() {
    let f = fixture_with_clock();
    let mut request = f.request();
    request.idempotency_key = Some("k1".into());
    f.service.create_session(request.clone()).expect("first");
    f.advance_minutes(11);
    f.service.create_session(request).expect("second");
    assert_eq!(f.session_dirs().count(), 2);
}

#[test]
fn a_row_write_failure_still_records_the_key() {
    let f = fixture_with_clock();
    fail_session_inserts(&f);
    let mut request = f.request();
    request.idempotency_key = Some("k1".into());
    let first = f
        .service
        .create_session(request.clone())
        .expect("header wins");
    assert_eq!(f.session_dirs().count(), 1);
    assert_eq!(f.service.create_session(request).expect("replay"), first);
    assert_eq!(f.session_dirs().count(), 1);
}
