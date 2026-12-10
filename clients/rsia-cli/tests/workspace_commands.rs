//! Builders, rendering, and exit codes for `rsia workspace ...`.

use std::path::{Path, PathBuf};

use rsia_cli::commands::{
    CliError, WorkspaceRow, render_list, render_view, status_of, success_envelope, update_params,
};
use rsia_cli::workspace::RootWarnings;
use rsia_client::ClientError;
use rsia_protocol::{
    ErrorCode, RootMode, WorkspaceId, WorkspaceRootView, WorkspaceSummary, WorkspaceTrust,
    WorkspaceView,
};
use serde_json::json;
use tempfile::TempDir;

fn id(text: &str) -> WorkspaceId {
    WorkspaceId::parse(text).expect("id")
}

fn root(path: &Path, mode: RootMode, primary: bool) -> WorkspaceRootView {
    WorkspaceRootView {
        path: path.display().to_string(),
        mode,
        primary,
    }
}

fn view(primary: &Path, aux: &Path) -> WorkspaceView {
    WorkspaceView {
        handle: id("workspace-a").to_string(),
        name: "proj".into(),
        roots: vec![
            root(primary, RootMode::Rw, true),
            root(aux, RootMode::Ro, false),
        ],
        default_agent_id: None,
        generation: 3,
        trust: WorkspaceTrust::Untrusted,
    }
}

fn summary(missing: &[bool]) -> (WorkspaceSummary, TempDir) {
    let temp = tempfile::tempdir().expect("tempdir");
    let roots = missing
        .iter()
        .enumerate()
        .map(|(index, missing)| {
            let path = temp.path().join(format!("root{index}"));
            if !missing {
                std::fs::create_dir_all(&path).expect("root");
            }
            root(&path, RootMode::Rw, index == 0)
        })
        .collect();
    (
        WorkspaceSummary {
            handle: id("workspace-a").to_string(),
            name: "proj".into(),
            roots,
            trust: WorkspaceTrust::Untrusted,
        },
        temp,
    )
}

fn server_error(code: ErrorCode, reason: &str) -> ClientError {
    ClientError::Server {
        code,
        class: code.class(),
        retryable: false,
        message: code.default_message().into(),
        data: Some(json!({"details": {"reason": reason}})),
    }
}

#[test]
fn update_replaces_one_root_mode_and_keeps_the_others() {
    let temp = tempfile::tempdir().expect("tempdir");
    let primary = temp.path().join("proj");
    let aux = temp.path().join("aux");
    let view = view(&primary, &aux);

    let params = update_params(&view, Some(&aux), Some(RootMode::Rw), None, None).expect("build");
    let roots = params.roots.expect("roots");
    assert_eq!(roots.len(), 2);
    assert_eq!(roots[0].mode, RootMode::Rw);
    assert_eq!(roots[1].mode, RootMode::Rw);
    assert_eq!(params.expected_generation, Some(view.generation));
}

#[test]
fn update_without_a_root_edits_the_primary() {
    let temp = tempfile::tempdir().expect("tempdir");
    let primary = temp.path().join("proj");
    let aux = temp.path().join("aux");
    let view = view(&primary, &aux);

    let params = update_params(&view, None, Some(RootMode::Ro), None, None).expect("build");
    assert_eq!(params.roots.expect("roots")[0].mode, RootMode::Ro);
}

#[test]
fn update_rejects_an_unknown_root() {
    let temp = tempfile::tempdir().expect("tempdir");
    let view = view(&temp.path().join("proj"), &temp.path().join("aux"));
    let error = update_params(
        &view,
        Some(Path::new("/elsewhere")),
        Some(RootMode::Ro),
        None,
        None,
    )
    .expect_err("unknown root");
    assert_eq!(error.exit_code(), 2);
}

#[test]
fn update_requires_a_change() {
    let temp = tempfile::tempdir().expect("tempdir");
    let view = view(&temp.path().join("proj"), &temp.path().join("aux"));
    assert_eq!(
        update_params(&view, None, None, None, None)
            .unwrap_err()
            .exit_code(),
        2
    );
}

#[test]
fn a_default_agent_change_pins_the_generation() {
    let temp = tempfile::tempdir().expect("tempdir");
    let view = view(&temp.path().join("proj"), &temp.path().join("aux"));
    let agent = rsia_protocol::AgentId::parse("agent-a").expect("agent");
    let params = update_params(&view, None, None, Some(agent), None).expect("build");
    assert_eq!(params.roots, None);
    assert_eq!(params.expected_generation, Some(view.generation));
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
fn status_prefers_missing_then_degraded() {
    let (missing, _m) = summary(&[true, true]);
    assert_eq!(status_of(&missing), "missing");
    let (degraded, _d) = summary(&[false, true]);
    assert_eq!(status_of(&degraded), "degraded");
    let (ok, _o) = summary(&[false, false]);
    assert_eq!(status_of(&ok), "ok");
    let (empty, _e) = summary(&[]);
    assert_eq!(status_of(&empty), "missing");
}

#[test]
fn a_root_overlap_message_suggests_another_path() {
    let error = CliError::from_client(server_error(ErrorCode::Conflict_, "root_overlap"));
    let text = error.to_string();
    assert!(text.contains("overlap"), "{text}");
    assert!(
        !text.contains("worktrees must live outside every registered workspace root"),
        "the write lease is derived from the target path, so worktrees need no relocation: {text}"
    );
    assert_eq!(error.exit_code(), 6);
}

/// A server error that names no `reason` keeps its `detail` in the message.
///
/// The daemon reports every `--add-dir` rejection as `InvalidParams` with the
/// cause under `details.detail`. Dropping it made a missing directory, an
/// unusable path, and a protected one all print the same `invalid params`, so
/// the user could not tell what to change.
#[test]
fn a_server_detail_survives_into_the_message() {
    let error = CliError::from_client(ClientError::Server {
        code: ErrorCode::InvalidParams,
        class: ErrorCode::InvalidParams.class(),
        retryable: false,
        message: "invalid params".into(),
        data: Some(json!({
            "details": {
                "path": "params.add_dirs[0].path",
                "detail": "/tmp/x cannot be canonicalized: No such file or directory"
            }
        })),
    });
    let text = error.to_string();
    assert!(text.starts_with("invalid params: "), "{text}");
    assert!(text.contains("No such file or directory"), "{text}");
    assert!(text.contains("/tmp/x"), "{text}");
    // The exit code is unchanged: this is presentation only.
    assert_eq!(error.exit_code(), 2);
}

#[test]
fn a_named_reason_wins_over_a_detail() {
    // A rule-mapped message stays intact even when the server also sends a
    // free-form detail, so the friendly wording is not diluted.
    let error = CliError::from_client(ClientError::Server {
        code: ErrorCode::Conflict_,
        class: ErrorCode::Conflict_.class(),
        retryable: false,
        message: "conflict".into(),
        data: Some(json!({
            "details": {"reason": "root_overlap", "detail": "internal detail"}
        })),
    });
    let text = error.to_string();
    assert!(text.contains("overlap"), "{text}");
    assert!(!text.contains("internal detail"), "{text}");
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
    assert_eq!(error.to_string(), "invalid params");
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
            roots: vec![temp.path().join("a")],
            status: "ok",
        },
        WorkspaceRow {
            id: id("workspace-b"),
            name: "second".into(),
            primary: temp.path().join("b"),
            roots: vec![temp.path().join("b")],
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
fn render_list_shows_every_root_count() {
    let rows = vec![WorkspaceRow {
        id: id("workspace-a"),
        name: "proj".into(),
        primary: PathBuf::from("/w/proj"),
        roots: vec![PathBuf::from("/w/proj"), PathBuf::from("/w/aux")],
        status: "degraded",
    }];
    let text = render_list(&rows, None);
    assert!(text.contains("roots=2"), "{text}");
    assert!(text.contains("degraded"), "{text}");
}

#[test]
fn a_trust_change_alone_is_a_valid_update_and_renders_in_the_view() {
    let temp = tempfile::tempdir().expect("tempdir");
    let view = view(&temp.path().join("proj"), &temp.path().join("aux"));
    let params =
        update_params(&view, None, None, None, Some(WorkspaceTrust::Trusted)).expect("build");
    assert_eq!(params.trust.as_deref(), Some("trusted"));
    assert_eq!(params.roots, None);
    assert_eq!(params.expected_generation, Some(view.generation));

    assert!(render_view(&view).contains("trust untrusted"));
}
