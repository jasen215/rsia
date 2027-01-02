#![allow(dead_code, unused_imports)]
//! The capability subset check against the registry grant (plan Task 7).

use crate::support;

use rsia_core::Capability;
use rsia_protocol::PresetRef;
use rsia_storage::registry::{Registry, RegistryError, minimal_preset_id};

use support::session::fixture_with_grant;

#[test]
fn capabilities_beyond_the_grant_are_refused_with_the_missing_items() {
    let f = fixture_with_grant(vec![Capability::FsRead]);
    let request = f.request_for(minimal_preset_id(), 2);
    let error = f.service.create_session(request).expect_err("forbidden");
    let RegistryError::CapabilityExceeded { missing, .. } = error else {
        panic!("capability")
    };
    assert_eq!(missing, vec![Capability::CodeExecute]);
}

#[test]
fn an_empty_requested_set_inherits_the_grant_for_tool_visibility() {
    let f = fixture_with_grant(vec![Capability::FsRead, Capability::FsWrite]);
    let resolved = f
        .service
        .tool_capabilities(PresetRef {
            preset_id: minimal_preset_id(),
            generation: 1,
        })
        .expect("capabilities");
    assert_eq!(resolved, vec![Capability::FsRead, Capability::FsWrite]);
}

#[test]
fn requested_capabilities_are_intersected_with_the_grant() {
    let f = fixture_with_grant(vec![Capability::FsRead]);
    let resolved = f
        .service
        .tool_capabilities(PresetRef {
            preset_id: minimal_preset_id(),
            generation: 2,
        })
        .expect("capabilities");
    assert_eq!(resolved, vec![Capability::FsRead]);
}
