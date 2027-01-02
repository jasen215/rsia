#![allow(dead_code, unused_imports)]
//! Workspace generation validation in `create_session` (spec 27 §rule 9, plan
//! Task 6): a request pins the current generation when omitted, rejects a stale
//! one before writing anything, and resolves the generation definition before
//! the preset checks run.

use crate::support;

use rsia_protocol::RootMode;
use rsia_storage::registry::{Registry, RegistryError};

use support::session::{change_root_mode, delete_workspace_generation, fixture};

#[test]
fn an_omitted_workspace_generation_pins_the_current_one() {
    let f = fixture();
    change_root_mode(&f, RootMode::Ro);
    let mut request = f.request();
    request.workspace_generation = None;
    let handle = f.service.create_session(request).expect("create");
    assert_eq!(handle.workspace_generation, 2);
}

#[test]
fn an_unknown_explicit_workspace_generation_writes_nothing() {
    let f = fixture();
    change_root_mode(&f, RootMode::Ro);
    let mut request = f.request();
    request.workspace_generation = Some(0);
    let error = f.service.create_session(request).expect_err("unknown");
    assert!(matches!(
        error,
        RegistryError::NotFound {
            what: "workspace_generation",
            ..
        }
    ));
    assert_eq!(f.session_dirs().count(), 0);
}

#[test]
fn a_missing_generation_definition_is_not_found() {
    let f = fixture();
    delete_workspace_generation(&f, 1);
    let error = f.service.create_session(f.request()).expect_err("missing");
    assert!(matches!(
        error,
        RegistryError::NotFound {
            what: "workspace_generation",
            ..
        }
    ));
    assert_eq!(f.session_dirs().count(), 0);
}

#[test]
fn the_workspace_checks_come_before_the_preset_checks() {
    let f = fixture();
    let mut request = f.request();
    request.workspace_generation = Some(9);
    request.preset_generation = Some(1); // also invalid
    let error = f
        .service
        .create_session(request)
        .expect_err("workspace first");
    assert!(matches!(
        error,
        RegistryError::NotFound {
            what: "workspace_generation",
            ..
        }
    ));
}
