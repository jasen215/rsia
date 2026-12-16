#![allow(dead_code, unused_imports)]
//! The registry domain types serialize with the frozen wire spellings
//! (spec 26 §3, plan Task 1).

use std::path::PathBuf;

use rsia_core::domain::{SessionStatus, Workspace, WorkspaceMode, WorkspaceRoot};
use rsia_protocol::{RootMode, Timestamp, WorkspaceId, WorkspaceTrust};

#[test]
fn domain_enums_have_the_frozen_wire_forms() {
    assert_eq!(
        serde_json::to_string(&SessionStatus::Active).unwrap(),
        "\"active\""
    );
    assert_eq!(
        serde_json::to_string(&WorkspaceMode::Follow).unwrap(),
        "\"follow\""
    );
}

#[test]
fn a_workspace_root_carries_the_protocol_root_mode() {
    let root = WorkspaceRoot {
        path: "/tmp/x".into(),
        mode: RootMode::Rw,
        primary: true,
    };
    assert!(root.primary);
    assert_eq!(root.mode, RootMode::Rw);
}

#[test]
fn workspace_carries_primary_root_and_no_kind_or_status() {
    let workspace = Workspace {
        id: WorkspaceId::parse("workspace-a").unwrap(),
        name: "rsia".into(),
        primary_root: PathBuf::from("/Users/me/rsia"),
        roots: vec![WorkspaceRoot {
            path: PathBuf::from("/Users/me/rsia"),
            mode: RootMode::Rw,
            primary: true,
        }],
        default_agent_id: None,
        generation: 1,
        trust: WorkspaceTrust::Untrusted,
        created_at: Timestamp::from_millis(1),
        missing: false,
    };
    let json = serde_json::to_value(&workspace).unwrap();
    assert_eq!(json["primary_root"], "/Users/me/rsia");
    assert_eq!(json["trust"], "untrusted");
    assert!(json.get("kind").is_none());
    assert!(json.get("status").is_none());
    assert!(json.get("owner_agent_id").is_none());
}
