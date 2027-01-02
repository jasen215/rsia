#![allow(dead_code, unused_imports)]
//! Wire contract golden tests for pure-display workspace v2 protocol (spec 280).

use rsia_protocol::{
    Method, WorkspaceAddParams, WorkspaceListParams, WorkspaceRemovedView, WorkspaceRenameParams,
    WorkspaceSummary, validate_params,
};
use serde_json::json;

#[test]
fn workspace_summary_is_pure_display() {
    let summary = WorkspaceSummary {
        handle: "w_rsia".into(),
        name: "rsia".into(),
        path: "/w/rsia".into(),
    };
    let value = serde_json::to_value(&summary).unwrap();
    let obj = value.as_object().unwrap();
    assert_eq!(obj.len(), 3);
    assert_eq!(value["handle"], "w_rsia");
    assert_eq!(value["name"], "rsia");
    assert_eq!(value["path"], "/w/rsia");
    for forbidden in [
        "roots",
        "default_agent_id",
        "trust",
        "generation",
        "aliases",
    ] {
        assert!(obj.get(forbidden).is_none(), "forbidden field {forbidden}");
    }
}

#[test]
fn workspace_add_accepts_only_path_and_optional_name() {
    let minimal: WorkspaceAddParams = validate_params(&json!({"path": "/w/rsia"})).unwrap();
    assert_eq!(minimal.path, "/w/rsia");
    assert_eq!(minimal.name, None);
    let minimal_wire = serde_json::to_value(&minimal).unwrap();
    assert_eq!(minimal_wire, json!({"path": "/w/rsia"}));

    let named: WorkspaceAddParams =
        validate_params(&json!({"path": "/w/rsia", "name": "rsia"})).unwrap();
    assert_eq!(named.name.as_deref(), Some("rsia"));

    for removed in ["to", "id", "mode", "trust"] {
        let err = validate_params::<WorkspaceAddParams>(&json!({
            "path": "/w/rsia",
            removed: "x"
        }))
        .expect_err("removed field must be rejected");
        assert_eq!(err.details.unwrap()["field"], removed);
    }
}

#[test]
fn workspace_list_keeps_cursor_and_has_no_recent() {
    let empty: WorkspaceListParams = validate_params(&json!({})).unwrap();
    assert_eq!(empty.cursor, None);
    let err = validate_params::<WorkspaceListParams>(&json!({"recent": true}))
        .expect_err("recent is out of scope");
    assert_eq!(err.details.unwrap()["field"], "recent");
}

#[test]
fn workspace_rename_is_in_table_and_requires_handle_and_name() {
    let method = Method::find("workspace.rename").expect("workspace.rename registered");
    assert_eq!(method.params_type, "WorkspaceRenameParams");
    assert_eq!(method.result_type, "WorkspaceSummary");

    let params: WorkspaceRenameParams =
        validate_params(&json!({"handle": "w_rsia", "name": "rsia-v2"})).unwrap();
    assert_eq!(params.handle, "w_rsia");
    assert_eq!(params.name, "rsia-v2");

    assert!(Method::find("workspace.get").is_none());
    assert!(Method::find("workspace.update").is_none());
}

#[test]
fn workspace_remove_view_returns_id_and_path_only() {
    let view = WorkspaceRemovedView {
        workspace_id: rsia_protocol::WorkspaceId::parse("w_rsia").unwrap(),
        path: "/w/rsia".into(),
    };
    let value = serde_json::to_value(&view).unwrap();
    let obj = value.as_object().unwrap();
    assert_eq!(obj.len(), 2);
    assert_eq!(value["workspace_id"], "w_rsia");
    assert_eq!(value["path"], "/w/rsia");
}
