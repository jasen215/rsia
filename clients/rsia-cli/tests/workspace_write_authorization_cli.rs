//! `rsia workspace authorize|write-authorization|revoke-write` (spec p250).
//!
//! The fake daemon pins the wire contract: the CLI must send exactly the
//! `workspace.write_authorization` params the daemon expects, never an
//! `expires_in_seconds` on a session grant, and it must render the view the
//! daemon returned without inventing a success line on a `Forbidden`.

#![cfg(unix)]

mod support;

use std::path::Path;
use std::process::Output;

use rsia_protocol::{WriteAuthorizationLifetime, WriteAuthorizationOutcome};
use serde_json::{Value, json};
use support::fake_daemon::{
    FakeDaemon, Script, forbid_write_authorization, on_write_authorization,
    write_authorization_view,
};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");
const SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";

fn authorized_workspace() -> Value {
    write_authorization_view(
        WriteAuthorizationOutcome::Authorized,
        Some(WriteAuthorizationLifetime::Workspace),
        Some(1_793_836_800),
        None,
    )
}

fn revoked_workspace() -> Value {
    write_authorization_view(
        WriteAuthorizationOutcome::Revoked,
        None,
        None,
        Some("the operator revoked the workspace write grant"),
    )
}

fn authorized_session() -> Value {
    write_authorization_view(
        WriteAuthorizationOutcome::Authorized,
        Some(WriteAuthorizationLifetime::Session),
        None,
        None,
    )
}

async fn run_at(root: &Path, args: &[&str]) -> Output {
    let bin = BIN.to_string();
    let mut argv: Vec<String> = vec!["--root".to_string(), root.display().to_string()];
    argv.extend(args.iter().map(|arg| (*arg).to_string()));
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(argv)
            .output()
            .expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The request body, without the `protocol_version` the client adds to every
/// frame. Comparing the rest exactly pins the params the daemon decodes.
fn body(params: &Value) -> Value {
    let mut params = params.clone();
    if let Some(object) = params.as_object_mut() {
        object.remove("protocol_version");
    }
    params
}

/// A daemon whose authorization answers are `grant`, `status`, and `revoke`.
fn scripted(grant: Value, status: Value, revoke: Value) -> (FakeDaemon, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("a temp root");
    let mut script = Script::new();
    on_write_authorization(&mut script, grant, status, revoke);
    (script.start(dir.path()), dir)
}

#[tokio::test]
async fn authorize_sends_grant_with_the_selected_lifetime() {
    let (daemon, _dir) = scripted(
        authorized_workspace(),
        authorized_workspace(),
        revoked_workspace(),
    );

    let out = run_at(
        &daemon.root(),
        &[
            "workspace",
            "authorize",
            "workspace-a",
            "--for",
            "workspace",
            "--expires-in",
            "1d",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "workspace write: authorized\nscope: workspace-write\nexpires: 1793836800\n"
    );
    let requests = daemon.requests_named("workspace.write_authorization");
    assert_eq!(requests.len(), 1);
    assert_eq!(
        body(&requests[0].params),
        json!({
            "action": "grant",
            "handle": "workspace-a",
            "lifetime": "workspace",
            "expires_in_seconds": 86_400,
        })
    );

    // A workspace grant with no --expires-in sends the seven-day default.
    let (daemon, _dir) = scripted(
        authorized_workspace(),
        authorized_workspace(),
        revoked_workspace(),
    );
    let out = run_at(
        &daemon.root(),
        &[
            "workspace",
            "authorize",
            "workspace-a",
            "--for",
            "workspace",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        body(&daemon.requests_named("workspace.write_authorization")[0].params),
        json!({
            "action": "grant",
            "handle": "workspace-a",
            "lifetime": "workspace",
            "expires_in_seconds": 604_800,
        })
    );

    // A session grant never carries an expiry.
    let (daemon, _dir) = scripted(
        authorized_session(),
        authorized_session(),
        revoked_workspace(),
    );
    let out = run_at(
        &daemon.root(),
        &[
            "workspace",
            "authorize",
            "workspace-a",
            "--for",
            "session",
            "--session",
            SESSION_ID,
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "workspace write: authorized\nscope: workspace-write\nexpires: session\n"
    );
    assert_eq!(
        body(&daemon.requests_named("workspace.write_authorization")[0].params),
        json!({
            "action": "grant",
            "handle": "workspace-a",
            "lifetime": "session",
            "session_id": SESSION_ID,
        })
    );

    // Without --session the daemon falls back to the connection's session, so
    // the CLI says nothing at all.
    let (daemon, _dir) = scripted(
        authorized_session(),
        authorized_session(),
        revoked_workspace(),
    );
    let out = run_at(
        &daemon.root(),
        &["workspace", "authorize", "workspace-a", "--for", "session"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        body(&daemon.requests_named("workspace.write_authorization")[0].params),
        json!({"action": "grant", "handle": "workspace-a", "lifetime": "session"})
    );
}

#[tokio::test]
async fn status_renders_authorized_and_expiry() {
    let (daemon, _dir) = scripted(
        authorized_workspace(),
        authorized_workspace(),
        revoked_workspace(),
    );
    let out = run_at(
        &daemon.root(),
        &["workspace", "write-authorization", "workspace-a"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "workspace write: authorized\nscope: workspace-write\nexpires: 1793836800\n"
    );
    assert_eq!(
        body(&daemon.requests_named("workspace.write_authorization")[0].params),
        json!({"action": "status", "handle": "workspace-a"})
    );

    // --session adds the id; --json prints the view unchanged under `data`.
    let (daemon, _dir) = scripted(
        authorized_workspace(),
        authorized_session(),
        revoked_workspace(),
    );
    let out = run_at(
        &daemon.root(),
        &[
            "--json",
            "workspace",
            "write-authorization",
            "workspace-a",
            "--session",
            SESSION_ID,
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        body(&daemon.requests_named("workspace.write_authorization")[0].params),
        json!({"action": "status", "handle": "workspace-a", "session_id": SESSION_ID})
    );
    let printed: Value = serde_json::from_str(stdout(&out).trim()).expect("one JSON object");
    assert_eq!(printed["ok"], json!(true));
    assert_eq!(printed["data"], authorized_session());
}

#[tokio::test]
async fn revoke_sends_revoke_and_renders_revoked() {
    let (daemon, _dir) = scripted(
        authorized_workspace(),
        authorized_workspace(),
        revoked_workspace(),
    );
    let out = run_at(
        &daemon.root(),
        &["workspace", "revoke-write", "workspace-a"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "workspace write: revoked\nscope: workspace-write\n\
         reason: the operator revoked the workspace write grant\n"
    );
    assert_eq!(
        body(&daemon.requests_named("workspace.write_authorization")[0].params),
        json!({"action": "revoke", "handle": "workspace-a", "lifetime": "workspace"})
    );

    let (daemon, _dir) = scripted(
        authorized_workspace(),
        authorized_workspace(),
        authorized_session(),
    );
    let out = run_at(
        &daemon.root(),
        &[
            "workspace",
            "revoke-write",
            "workspace-a",
            "--session",
            SESSION_ID,
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        body(&daemon.requests_named("workspace.write_authorization")[0].params),
        json!({
            "action": "revoke",
            "handle": "workspace-a",
            "lifetime": "session",
            "session_id": SESSION_ID,
        })
    );
}

#[tokio::test]
async fn a_daemon_forbidden_is_rendered_without_a_success_line() {
    let dir = tempfile::tempdir().expect("a temp root");
    let mut script = Script::new();
    forbid_write_authorization(&mut script);
    let daemon = script.start(dir.path());

    let out = run_at(
        &daemon.root(),
        &[
            "workspace",
            "authorize",
            "workspace-a",
            "--for",
            "workspace",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(4), "stderr: {}", stderr(&out));
    let printed = stdout(&out);
    assert!(printed.is_empty(), "{printed}");
    assert!(
        stderr(&out).contains("local-operator only"),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        daemon.requests_named("workspace.write_authorization")[0].params["action"],
        json!("grant")
    );
}

#[tokio::test]
async fn a_workspace_grant_refuses_a_session_flag_before_connecting() {
    let dir = tempfile::tempdir().expect("a temp root");
    let out = run_at(
        dir.path(),
        &[
            "workspace",
            "authorize",
            "workspace-a",
            "--for",
            "workspace",
            "--session",
            SESSION_ID,
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("--session is only valid with --for session"),
        "{}",
        stderr(&out)
    );
}
