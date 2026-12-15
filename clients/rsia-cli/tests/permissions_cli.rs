#![allow(dead_code, unused_imports)]
//! `rsia permissions list|add|revoke` (spec 45.2 §3.8).
//!
//! The fake daemon pins the wire contract: the CLI must send the same request
//! the TUI parser builds, it must create and attach a short-lived session
//! before a rule method (the daemon reads the workspace from the attachment),
//! mutations must carry a fresh idempotency key, and the printed forms are the
//! shared `rule_rows`, `added_row`, and `revoked_row` strings.

#![cfg(unix)]

mod support;

use std::path::Path;
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rsia_protocol::{
    ErrorCode, EventId, NotificationEnvelope, PermissionEffect, PermissionMatcherView,
    PermissionRuleId, PermissionRuleView, PermissionScope, RulesListResult, RulesRevokeResult,
    SessionId, Timestamp,
};
use serde_json::{Value, json};
use support::fake_daemon::{Conn, FakeDaemon, Reply, Script};
use support::write_catalog;

const BIN: &str = env!("CARGO_BIN_EXE_rsia");
const SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
const WORKSPACE_ID: &str = "workspace-a";
const PRESET_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1G";
const ATTACHMENT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1E";

fn session_handle() -> Value {
    json!({
        "session_id": SESSION_ID,
        "workspace_id": WORKSPACE_ID,
        "preset_id": PRESET_ID,
        "preset_generation": 0,
        "preset_prompt_hash": "0".repeat(64),
        "workspace_generation": 0,
        "last_seq": 0,
    })
}

fn queue_opened(conn: &Conn, seq: &AtomicU64) {
    let replayed = seq.load(Ordering::SeqCst);
    let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
    let envelope = NotificationEnvelope::session(
        "attachment.opened",
        "1.0",
        EventId::new(),
        SessionId::parse(SESSION_ID).expect("the fixture session id is valid"),
        n,
        Timestamp::from_millis(1_793_232_000_000),
        json!({"attachment_id": ATTACHMENT_ID, "replayed_through": replayed, "last_seq": replayed}),
    );
    conn.notify("attachment.opened", envelope.to_notification().params);
}

/// Every daemon in this file needs the session handshake: the rule methods
/// read the attached workspace.
fn base_script() -> Script {
    let seq = Arc::new(AtomicU64::new(0));
    let mut script = Script::new();
    script.on("session.create", |_, _| Reply::Value(session_handle()));
    script.on("session.delete", |_, _| Reply::Value(json!({})));
    script.on("session.attach", move |_, conn| {
        queue_opened(conn, &seq);
        Reply::Value(json!({"attachment_id": ATTACHMENT_ID, "last_seq": 0}))
    });
    script
}

fn view(id: PermissionRuleId, scope: PermissionScope) -> PermissionRuleView {
    PermissionRuleView {
        id,
        effect: PermissionEffect::Allow,
        scope,
        matcher: PermissionMatcherView::CommandPrefix {
            argv: vec!["cargo".into(), "test".into()],
        },
        created_at: Timestamp::from_millis(0),
        expires_at: None,
        active: true,
        summary: "cargo test".into(),
    }
}

fn listing(id: PermissionRuleId) -> Value {
    serde_json::to_value(RulesListResult {
        generation: 1,
        rules: vec![view(id, PermissionScope::Project)],
        errors: Vec::new(),
        session_grants: Vec::new(),
    })
    .expect("the list result serializes")
}

fn added(id: PermissionRuleId, scope: PermissionScope) -> Value {
    serde_json::to_value(view(id, scope)).expect("the rule view serializes")
}

fn revoked(count: u32) -> Value {
    serde_json::to_value(RulesRevokeResult { revoked: count }).expect("the result serializes")
}

async fn run_at(root: &Path, args: &[&str]) -> Output {
    let bin = BIN.to_string();
    // Prepending `--root` exercises the global-flag prefix form; a trailing
    // `--root` would now be rule text after `--`.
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

fn scripted(
    list: Option<Value>,
    add: Option<Value>,
    revoke: Option<Value>,
) -> (FakeDaemon, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("a temp root");
    write_catalog(dir.path());
    let mut script = base_script();
    if let Some(list) = list {
        script.on("approval.rules.list", move |_, _| {
            Reply::Value(list.clone())
        });
    }
    if let Some(add) = add {
        script.on("approval.rules.add", move |_, _| Reply::Value(add.clone()));
    }
    if let Some(revoke) = revoke {
        script.on("approval.rules.revoke", move |_, _| {
            Reply::Value(revoke.clone())
        });
    }
    (script.start(dir.path()), dir)
}

#[tokio::test]
async fn list_prints_the_scope_effect_matcher_and_summary() {
    let id = PermissionRuleId::new();
    let (daemon, _dir) = scripted(Some(listing(id)), None, None);
    let out = run_at(&daemon.root(), &["permissions", "list"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let stdout = stdout(&out);
    assert!(stdout.contains(&id.to_string()), "{stdout}");
    assert!(stdout.contains("project"), "{stdout}");
    assert!(stdout.contains("allow"), "{stdout}");
    assert!(
        stdout.contains("command_prefix [\"cargo\",\"test\"]"),
        "{stdout}"
    );
    // A query does not need an idempotency key.
    let requests = daemon.requests_named("approval.rules.list");
    assert_eq!(requests.len(), 1);
    assert!(requests[0].params.get("idempotency_key").is_none());
}

#[tokio::test]
async fn add_defaults_to_project_and_allows_scope_user() {
    let id = PermissionRuleId::new();
    let (daemon, _dir) = scripted(None, Some(added(id, PermissionScope::Project)), None);
    let out = run_at(
        &daemon.root(),
        &["permissions", "add", "--", "cargo", "test"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "added project rule with effect allow: cargo test\n"
    );
    let requests = daemon.requests_named("approval.rules.add");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].params["scope"], "project");
    assert_eq!(requests[0].params["effect"], "allow");
    assert_eq!(requests[0].params["matcher"]["type"], "command_prefix");
    assert_eq!(
        requests[0].params["matcher"]["argv"],
        json!(["cargo", "test"])
    );
    assert!(
        requests[0].params["idempotency_key"].is_string(),
        "a mutation carries a fresh key: {}",
        requests[0].params
    );

    let user_id = PermissionRuleId::new();
    let (daemon, _dir) = scripted(None, Some(added(user_id, PermissionScope::User)), None);
    let out = run_at(
        &daemon.root(),
        &[
            "permissions",
            "add",
            "--allow-path",
            "/tmp/x",
            "--scope",
            "user",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let requests = daemon.requests_named("approval.rules.add");
    assert_eq!(requests[0].params["scope"], "user");
    assert_eq!(requests[0].params["matcher"]["type"], "path");
    assert_eq!(requests[0].params["matcher"]["access"], "read");
}

#[tokio::test]
async fn add_tool_sends_an_exact_tool_matcher() {
    let id = PermissionRuleId::new();
    let (daemon, _dir) = scripted(None, Some(added(id, PermissionScope::Project)), None);
    let out = run_at(&daemon.root(), &["permissions", "add", "--tool", "mcp.x.q"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let requests = daemon.requests_named("approval.rules.add");
    assert_eq!(requests[0].params["matcher"]["type"], "tool");
    assert_eq!(requests[0].params["matcher"]["tool_id"], "mcp.x.q");
}

#[tokio::test]
async fn add_effect_ask_or_deny_is_accepted() {
    for effect in ["ask", "deny"] {
        let id = PermissionRuleId::new();
        let (daemon, _dir) = scripted(None, Some(added(id, PermissionScope::Project)), None);
        let out = run_at(
            &daemon.root(),
            &[
                "permissions",
                "add",
                "--effect",
                effect,
                "--",
                "cargo",
                "test",
            ],
        )
        .await;
        assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
        let requests = daemon.requests_named("approval.rules.add");
        assert_eq!(requests[0].params["effect"], effect);
    }
}

#[tokio::test]
async fn a_protected_path_is_forbidden_and_writes_no_rule() {
    let dir = tempfile::tempdir().expect("a temp root");
    write_catalog(dir.path());
    let mut script = base_script();
    script.on("approval.rules.add", |_, _| Reply::Error {
        code: ErrorCode::Forbidden,
        message: "the path is forbidden".into(),
    });
    let daemon = script.start(dir.path());
    let out = run_at(&daemon.root(), &["permissions", "add", "--allow-path", "/"]).await;
    assert_eq!(out.status.code(), Some(4), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("forbidden"), "{}", stderr(&out));
    assert_eq!(daemon.requests_named("approval.rules.add").len(), 1);
}

#[tokio::test]
async fn revoke_last_and_revoke_all_are_distinct_requests() {
    let (daemon, _dir) = scripted(None, None, Some(revoked(1)));
    let out = run_at(&daemon.root(), &["permissions", "revoke", "last"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "revoked 1 rule\n");
    let requests = daemon.requests_named("approval.rules.revoke");
    assert_eq!(requests[0].params["scope"], "project");
    assert_eq!(requests[0].params["all"], false);
    assert!(requests[0].params.get("rule_id").is_none() || requests[0].params["rule_id"].is_null());
    assert!(requests[0].params["idempotency_key"].is_string());

    let (daemon, _dir) = scripted(None, None, Some(revoked(2)));
    let out = run_at(
        &daemon.root(),
        &["permissions", "revoke", "--all", "--scope", "user"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "revoked 2 rules\n");
    let requests = daemon.requests_named("approval.rules.revoke");
    assert_eq!(requests[0].params["scope"], "user");
    assert_eq!(requests[0].params["all"], true);
}

#[tokio::test]
async fn json_mode_wraps_the_decoded_result() {
    let id = PermissionRuleId::new();
    let (daemon, _dir) = scripted(Some(listing(id)), None, None);
    let out = run_at(&daemon.root(), &["permissions", "--json", "list"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let envelope: Value = serde_json::from_str(&stdout(&out)).expect("one JSON envelope");
    assert_eq!(envelope["data"]["generation"], 1);
    assert_eq!(envelope["data"]["rules"][0]["id"], id.to_string());
}

#[tokio::test]
async fn a_write_path_add_sends_write_access() {
    let id = PermissionRuleId::new();
    let (daemon, _dir) = scripted(None, Some(added(id, PermissionScope::Project)), None);
    let out = run_at(
        &daemon.root(),
        &["permissions", "add", "--allow-path", "/tmp/x", "--write"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let requests = daemon.requests_named("approval.rules.add");
    assert_eq!(requests[0].params["matcher"]["access"], "write");
    assert_eq!(requests[0].params["matcher"]["path"], "/tmp/x");
}

#[tokio::test]
async fn a_rule_call_creates_and_attaches_a_session_first() {
    let id = PermissionRuleId::new();
    let (daemon, _dir) = scripted(Some(listing(id)), None, None);
    let out = run_at(&daemon.root(), &["permissions", "list"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let methods: Vec<String> = daemon
        .requests()
        .into_iter()
        .map(|request| request.method)
        .collect();
    let create = methods
        .iter()
        .position(|method| method == "session.create")
        .expect("the CLI creates a session");
    let attach = methods
        .iter()
        .position(|method| method == "session.attach")
        .expect("the CLI attaches the session");
    let list = methods
        .iter()
        .position(|method| method == "approval.rules.list")
        .expect("the CLI lists rules");
    let delete = methods
        .iter()
        .rposition(|method| method == "session.delete")
        .expect("the CLI archives the short-lived session");
    assert!(
        create < attach && attach < list && list < delete,
        "{methods:?}"
    );
}

#[tokio::test]
async fn a_global_looking_word_after_the_boundary_is_rule_text() {
    let id = PermissionRuleId::new();
    let (daemon, _dir) = scripted(None, Some(added(id, PermissionScope::Project)), None);
    let out = run_at(
        &daemon.root(),
        &["permissions", "add", "--", "cargo", "test", "--json"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    // Plain output: `--json` stayed inside the rule.
    assert_eq!(
        stdout(&out),
        "added project rule with effect allow: cargo test\n"
    );
    let requests = daemon.requests_named("approval.rules.add");
    assert_eq!(
        requests[0].params["matcher"]["argv"],
        json!(["cargo", "test", "--json"])
    );
}

#[tokio::test]
async fn a_global_before_the_boundary_stays_global() {
    let id = PermissionRuleId::new();
    let (daemon, _dir) = scripted(None, Some(added(id, PermissionScope::Project)), None);
    let out = run_at(
        &daemon.root(),
        &["permissions", "add", "--json", "--", "cargo", "test"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let envelope: Value = serde_json::from_str(&stdout(&out)).expect("one JSON envelope");
    assert_eq!(envelope["data"]["id"], id.to_string());
    let requests = daemon.requests_named("approval.rules.add");
    assert_eq!(
        requests[0].params["matcher"]["argv"],
        json!(["cargo", "test"])
    );
}

#[test]
fn the_old_command_exits_two_without_connecting() {
    let output = std::process::Command::new(BIN)
        .args([
            "approvals",
            "list",
            "--socket",
            "/nonexistent/rsia-permissions.sock",
        ])
        .output()
        .expect("spawn rsia");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unknown command: approvals; use permissions"),
        "{stderr}"
    );
}
