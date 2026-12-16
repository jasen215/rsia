#![allow(dead_code, unused_imports)]
//! Rendering and error mapping for pure-display `rsia workspace ...` (spec 280).

use std::path::Path;

use rsia_cli::commands::{
    CliError, WorkspaceRow, render_list, render_view, status_of, success_envelope,
};
use rsia_cli::workspace::RootWarnings;
use rsia_client::ClientError;
use rsia_protocol::{ErrorCode, WorkspaceId, WorkspaceSummary};
use serde_json::json;
use tempfile::TempDir;

fn id(text: &str) -> WorkspaceId {
    WorkspaceId::parse(text).expect("id")
}

fn summary(missing: bool) -> (WorkspaceSummary, TempDir) {
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("proj");
    if !missing {
        std::fs::create_dir_all(&path).expect("dir");
    }
    (
        WorkspaceSummary {
            handle: id("workspace-a").to_string(),
            name: "proj".into(),
            path: path.display().to_string(),
        },
        temp,
    )
}

#[test]
fn status_reports_ok_for_existing_dir_and_missing_otherwise() {
    let (missing, _m) = summary(true);
    assert_eq!(status_of(&missing), "missing");
    let (ok, _o) = summary(false);
    assert_eq!(status_of(&ok), "ok");
}

#[test]
fn a_stale_generation_maps_to_exit_seven() {
    let error = CliError::from_client(ClientError::Server {
        code: ErrorCode::VersionConflict,
        class: ErrorCode::VersionConflict.class(),
        retryable: false,
        message: String::new(),
        data: Some(json!({"details": {"reason": "version_conflict", "expected": 3, "actual": 4}})),
    });
    assert_eq!(error.exit_code(), 7);
    assert!(error.to_string().contains("generation"), "{error}");
    assert!(error.to_string().contains('3'), "{error}");
    assert!(error.to_string().contains('4'), "{error}");
}

#[test]
fn a_server_detail_survives_into_the_message() {
    let error = CliError::from_client(ClientError::Server {
        code: ErrorCode::InvalidParams,
        class: ErrorCode::InvalidParams.class(),
        retryable: false,
        message: "invalid params".into(),
        data: Some(json!({
            "details": {
                "field": "path",
                "reason": "invalid_type",
                "detail": "expected string"
            }
        })),
    });
    let text = error.to_string();
    assert!(text.contains("expected string"), "{text}");
    assert_eq!(error.exit_code(), 2);
}

#[test]
fn a_server_error_without_a_detail_keeps_its_message() {
    let error = CliError::from_client(ClientError::Server {
        code: ErrorCode::InvalidParams,
        class: ErrorCode::InvalidParams.class(),
        retryable: false,
        message: "invalid params".into(),
        data: None,
    });
    assert!(error.to_string().contains("invalid params"));
}

#[test]
fn missing_roots_warn_once_per_process() {
    let warnings = RootWarnings::default();
    let id = id("workspace-a");
    assert!(warnings.warn_once(&id));
    assert!(!warnings.warn_once(&id));
}

#[test]
fn list_marks_the_current_workspace() {
    let temp = tempfile::tempdir().expect("tempdir");
    let rows = vec![
        WorkspaceRow {
            id: id("workspace-a"),
            name: "first".into(),
            primary: temp.path().join("a"),
            status: "ok",
        },
        WorkspaceRow {
            id: id("workspace-b"),
            name: "second".into(),
            primary: temp.path().join("b"),
            status: "ok",
        },
    ];
    let text = render_list(&rows, Some(rows[1].id.clone()));
    assert!(
        text.lines().nth(1).expect("second").starts_with('*'),
        "{text}"
    );
    assert!(!text.lines().next().expect("first").starts_with('*'));
}

#[test]
fn success_envelope_carries_schema_version() {
    assert_eq!(
        success_envelope(json!({"workspaces": []}))["schema_version"],
        1
    );
}

#[test]
fn render_view_displays_pure_display_fields_only() {
    let summary = WorkspaceSummary {
        handle: id("workspace-a").to_string(),
        name: "proj".into(),
        path: "/w/proj".into(),
    };
    let text = render_view(&summary);
    assert_eq!(text, "id workspace-a\nname proj\npath /w/proj");
    assert!(!text.contains("trust"), "{text}");
    assert!(!text.contains("roots"), "{text}");
    assert!(!text.contains("generation"), "{text}");
    let _ = Path::new("/w/proj");
}
