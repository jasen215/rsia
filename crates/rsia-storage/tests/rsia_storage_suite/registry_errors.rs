#![allow(dead_code, unused_imports)]
//! Every registry error maps onto a frozen wire code, and a cursor binds to
//! the list that issued it (spec 26 §5, plan Task 4).

use rsia_core::{Capability, StorageError};
use rsia_protocol::{DomainError, ErrorCode, PresetId};
use rsia_storage::registry::{RegistryError, decode_cursor, encode_cursor};

#[test]
fn every_registry_error_maps_onto_a_frozen_code() {
    let cases = [
        (
            RegistryError::NotFound {
                what: "agent",
                id: "x".into(),
            },
            ErrorCode::NotFound_,
        ),
        (
            RegistryError::Conflict {
                reason: "name_taken",
                detail: "x".into(),
            },
            ErrorCode::Conflict_,
        ),
        (
            RegistryError::Validation {
                field: "name",
                detail: "x".into(),
            },
            ErrorCode::Validation_,
        ),
        (
            RegistryError::Forbidden {
                reason: "preset_not_allowed",
                detail: "x".into(),
            },
            ErrorCode::Forbidden,
        ),
        (
            RegistryError::VersionConflict {
                expected: 1,
                actual: 2,
            },
            ErrorCode::VersionConflict,
        ),
        (
            RegistryError::PathEscaped {
                path: "/x".into(),
                reason: "not_absolute",
            },
            ErrorCode::PathEscaped,
        ),
    ];
    for (error, code) in cases {
        let domain: DomainError = error.into();
        assert_eq!(domain.code, code);
        assert!(domain.details.is_some(), "the reason must survive");
    }
    let storage: DomainError = RegistryError::Storage(StorageError::Database {
        detail: "secret".into(),
    })
    .into();
    assert_eq!(storage.code, ErrorCode::InternalError);
    assert!(!storage.message.contains("secret"));
}

#[test]
fn a_cursor_for_another_list_is_rejected() {
    let cursor = encode_cursor("sessions", "42");
    assert!(decode_cursor(&cursor, "agents").is_err());
    assert_eq!(
        decode_cursor(&cursor, "sessions").expect("decode"),
        "42".to_string()
    );
}

#[test]
fn page_limits_reject_zero_and_above_the_cap() {
    use rsia_storage::registry::{MAX_LIMIT, page_bounds};
    assert_eq!(page_bounds(50).expect("ok"), 50);
    for bad in [0, MAX_LIMIT + 1] {
        let domain: DomainError = page_bounds(bad).expect_err("bad limit").into();
        assert_eq!(domain.code, ErrorCode::InvalidParams);
    }
}

#[test]
fn a_foreign_cursor_maps_onto_cursor_invalid() {
    let cursor = encode_cursor("agents", "x|y");
    let domain: DomainError = decode_cursor(&cursor, "sessions")
        .expect_err("foreign cursor")
        .into();
    assert_eq!(domain.code, ErrorCode::CursorInvalid);
}

#[test]
fn not_found_reasons_name_the_subject() {
    let cases = [
        ("agent", "agent_not_found"),
        ("workspace", "workspace_not_found"),
        ("workspace_generation", "workspace_generation_missing"),
        ("preset", "preset_unavailable"),
        ("path", "path_not_found"),
    ];
    for (what, expected) in cases {
        let domain: DomainError = RegistryError::NotFound {
            what,
            id: "x".into(),
        }
        .into();
        assert_eq!(domain.code, ErrorCode::NotFound_);
        assert_eq!(
            domain.details.expect("details")["reason"],
            serde_json::json!(expected)
        );
    }
}

#[test]
fn capabilities_beyond_the_grant_name_the_missing_ones() {
    let error = RegistryError::CapabilityExceeded {
        preset_id: PresetId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X21").expect("id"),
        missing: vec![Capability::McpConnect, Capability::CodeExecute],
    };
    let domain: DomainError = error.into();
    assert_eq!(domain.code, ErrorCode::Forbidden);
    let details = domain.details.expect("details");
    assert_eq!(
        details["reason"],
        serde_json::json!("capability_exceeds_grant")
    );
    assert_eq!(
        details["missing"],
        serde_json::json!(["mcp_connect", "code_execute"])
    );
    assert_eq!(
        details["preset_id"],
        serde_json::json!("01JCE7Y8Z6QK4M2N8V3T5B9X21")
    );
}

#[test]
fn a_protocol_error_passes_through_unchanged() {
    let original = DomainError::new(ErrorCode::Validation_, "bad key")
        .with_details(serde_json::json!({"field": "idempotency_key"}));
    let domain: DomainError = RegistryError::Domain(original.clone()).into();
    assert_eq!(domain, original);
}
