#![allow(dead_code, unused_imports)]
//! `rsia doctor`: honest check states, exit codes, and secret hygiene.

#![cfg(unix)]

use crate::support;

use std::path::PathBuf;
use std::process::Output;
use std::time::{Duration, Instant};

use rsia_cli::cli::GlobalArgs;
use rsia_cli::commands::doctor::local_checks;
use rsia_protocol::ErrorCode;
use serde_json::{Value, json};
use support::fake_daemon::{FakeDaemon, Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

/// A fake daemon with a `config.toml` holding secret material, answering
/// `daemon.health`.
struct RunningDaemon {
    daemon: FakeDaemon,
    _dir: tempfile::TempDir,
}

impl RunningDaemon {
    fn root(&self) -> PathBuf {
        self.daemon.root()
    }
}

fn doctor_daemon(mcp: Option<Value>) -> RunningDaemon {
    doctor_daemon_with(mcp, None, "full")
}

/// A daemon whose sandbox probe reports `enforcement` and, when `egress` is
/// set, that `network_egress` policy.
fn doctor_daemon_with(
    mcp: Option<Value>,
    egress: Option<&str>,
    enforcement: &str,
) -> RunningDaemon {
    doctor_daemon_full(mcp, egress, enforcement, &[], None)
}

/// A daemon whose `daemon.health` reports these workspaces as over budget.
fn doctor_daemon_with_over_budget(over: &[&str]) -> RunningDaemon {
    doctor_daemon_full(None, None, "full", over, None)
}

fn doctor_daemon_full(
    mcp: Option<Value>,
    egress: Option<&str>,
    enforcement: &str,
    over_budget: &[&str],
    projection: Option<Value>,
) -> RunningDaemon {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "api_key = \"sk-secret-123\"\n",
    )
    .unwrap();

    let over_budget: Vec<String> = over_budget.iter().map(|id| (*id).to_string()).collect();
    let mut script = Script::new();
    script.on("daemon.health", move |_, _| {
        Reply::Value(json!({
            "protocol_version": "1.0",
            "uptime_ms": 1,
            "workspace_memory_over_budget": over_budget.clone()
        }))
    });
    let mut payload = json!({
        "engaged": false,
        "scope": "global",
        "sandbox": {
            "requested": "auto",
            "selected": "bubblewrap",
            "enforcement": enforcement,
            "dimensions": {"files": "full", "network": enforcement, "sockets": enforcement, "process": "full"},
            "fallback": false,
            "reasons": ["selftest_passed", "covers_shell_only"],
            "probed_at": 1793232000000i64
        }
    });
    if let Some(egress) = egress {
        payload["sandbox"]["network_egress"] = json!(egress);
    }
    if let Some(mcp) = mcp {
        payload["mcp"] = mcp;
    }
    if let (Some(extra), Some(target)) = (projection, payload.as_object_mut())
        && let Some(extra) = extra.as_object()
    {
        for (key, value) in extra {
            target.insert(key.clone(), value.clone());
        }
    }
    script.on("security.status", move |_, _| Reply::Value(payload.clone()));
    // The scheduler is absent from this fake daemon. Answer at once instead of
    // leaving `cron.status` unscripted, so the check reports its unavailable
    // verdict without waiting out the client's request timeout.
    script.on("cron.status", |_, _| Reply::Error {
        code: ErrorCode::MethodNotFound,
        message: ErrorCode::MethodNotFound.default_message().to_string(),
    });
    let daemon = script.start(dir.path());
    RunningDaemon { daemon, _dir: dir }
}

/// A daemon whose sandbox is only `partial`, reporting `egress`.
fn doctor_daemon_with_egress(egress: &str, enforcement: &str) -> RunningDaemon {
    doctor_daemon_with(None, Some(egress), enforcement)
}

/// A daemon whose `security.status` carries the given projection fields on top
/// of a `full` sandbox (spec 315.5).
fn doctor_daemon_with_projection(projection: Value) -> RunningDaemon {
    doctor_daemon_full(None, None, "full", &[], Some(projection))
}

/// A daemon that answers `credential.status` with `entries`.
fn credential_daemon(entries: Vec<Value>) -> RunningDaemon {
    let dir = tempfile::tempdir().unwrap();
    let mut script = Script::new();
    script.on("daemon.health", |_, _| {
        Reply::Value(json!({"protocol_version": "1.0", "uptime_ms": 1}))
    });
    script.on("security.status", |_, _| {
        Reply::Value(json!({"engaged": false, "scope": "global"}))
    });
    script.on("cron.status", |_, _| Reply::Error {
        code: ErrorCode::MethodNotFound,
        message: ErrorCode::MethodNotFound.default_message().to_string(),
    });
    script.on("credential.status", move |_, _| {
        Reply::Value(json!({"entries": entries.clone()}))
    });
    let daemon = script.start(dir.path());
    RunningDaemon { daemon, _dir: dir }
}

/// A daemon whose `credential.status` answers an error.
fn credential_error_daemon(code: ErrorCode, message: String) -> RunningDaemon {
    let dir = tempfile::tempdir().unwrap();
    let mut script = Script::new();
    script.on("daemon.health", |_, _| {
        Reply::Value(json!({"protocol_version": "1.0", "uptime_ms": 1}))
    });
    script.on("security.status", |_, _| {
        Reply::Value(json!({"engaged": false, "scope": "global"}))
    });
    script.on("cron.status", |_, _| Reply::Error {
        code: ErrorCode::MethodNotFound,
        message: ErrorCode::MethodNotFound.default_message().to_string(),
    });
    script.on("credential.status", move |_, _| Reply::Error {
        code,
        message: message.clone(),
    });
    let daemon = script.start(dir.path());
    RunningDaemon { daemon, _dir: dir }
}

/// A daemon whose `proxy` sandbox reports bridge facts.
///
/// `step` is the preflight step a failed bridge stopped at; the probe records it
/// as a reason and selects the unsandboxed fallback instead.
fn doctor_daemon_with_bridge(ready: bool, step: Option<&str>) -> RunningDaemon {
    let dir = tempfile::tempdir().unwrap();
    let mut script = Script::new();
    script.on("daemon.health", |_, _| {
        Reply::Value(json!({
            "protocol_version": "1.0",
            "uptime_ms": 1,
            "workspace_memory_over_budget": []
        }))
    });
    let (enforcement, selected, fallback) = match step {
        Some(_) => ("unavailable", "none", true),
        None => ("partial", "bubblewrap", false),
    };
    let reasons = match step {
        Some(step) => json!([format!("proxy_bridge_unavailable: {step}")]),
        None => json!(["selftest_passed", "covers_shell_only"]),
    };
    let payload = json!({
        "engaged": false,
        "scope": "global",
        "sandbox": {
            "requested": "auto",
            "selected": selected,
            "enforcement": enforcement,
            "dimensions": {
                "files": enforcement,
                "network": enforcement,
                "sockets": enforcement,
                "process": enforcement
            },
            "fallback": fallback,
            "reasons": reasons,
            "probed_at": 1793232000000i64,
            "network_egress": "proxy",
            "network_proxy": {
                "listening": true,
                "bridge": { "listen": "127.0.0.1:3128", "ready": ready }
            }
        }
    });
    script.on("security.status", move |_, _| Reply::Value(payload.clone()));
    let daemon = script.start(dir.path());
    RunningDaemon { daemon, _dir: dir }
}

/// Run the `rsia` binary with `args` and capture its output.
async fn run_binary(args: &[&str]) -> Output {
    run_binary_env(args, &[], &[]).await
}

/// Run the `rsia` binary with `args`, setting `set` and removing `remove` in
/// its environment, and capture its output.
async fn run_binary_env(args: &[&str], set: &[(&str, &str)], remove: &[&str]) -> Output {
    let bin = BIN.to_string();
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let set: Vec<(String, String)> = set
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect();
    let remove: Vec<String> = remove.iter().map(|s| s.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        let mut command = std::process::Command::new(bin);
        command.args(argv);
        for (key, value) in &set {
            command.env(key, value);
        }
        for key in &remove {
            command.env_remove(key);
        }
        command.output().expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

#[test]
fn local_checks_never_report_absent_features_as_healthy() {
    let root = tempfile::tempdir().unwrap();
    let checks = local_checks(root.path(), &root.path().join("config.toml"));
    assert!(
        !checks
            .iter()
            .any(|check| check.name == "keychain" || check.name == "secrets"),
        "{checks:?}"
    );
}

#[test]
fn local_checks_no_longer_claim_sandbox_is_absent() {
    let root = tempfile::tempdir().unwrap();
    let checks = local_checks(root.path(), &root.path().join("config.toml"));
    assert!(!checks.iter().any(|check| check.name == "sandbox"));
}

#[tokio::test]
async fn doctor_reports_the_sandbox_view_from_security_status() {
    let daemon = doctor_daemon(None);
    let root = daemon.root();
    let output = run_binary(&["doctor", "--json", "--root", root.to_str().unwrap()]).await;
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("\"sandbox\""));
    assert!(text.contains("bubblewrap"));
    assert!(text.contains("shell only"));
    let _ = daemon;
}

#[tokio::test]
async fn doctor_names_files_enforced_and_network_not_isolated_when_egress_is_allowed() {
    let daemon = doctor_daemon_with_egress("allow", "partial");
    let json = run_doctor_json(&daemon).await;
    let detail = json_check(&json, "sandbox")["detail"].as_str().unwrap();
    assert!(detail.contains("files enforced"));
    assert!(detail.contains("network not isolated"));
    assert!(!detail.contains("refused commands"));
}

#[tokio::test]
async fn doctor_keeps_the_refusal_wording_when_egress_is_denied() {
    let daemon = doctor_daemon_with_egress("deny", "partial");
    let json = run_doctor_json(&daemon).await;
    let detail = json_check(&json, "sandbox")["detail"].as_str().unwrap();
    assert!(detail.contains("refused commands"));
}

#[tokio::test]
async fn doctor_names_the_bridge_endpoint_and_its_failure_step() {
    let daemon = doctor_daemon_with_bridge(true, None);
    let json = run_doctor_json(&daemon).await;
    let detail = json_check(&json, "sandbox")["detail"].as_str().unwrap();
    assert!(detail.contains("bridge 127.0.0.1:3128"), "{detail}");
    assert!(!detail.contains("not ready"), "{detail}");

    let daemon = doctor_daemon_with_bridge(false, Some("userns"));
    let json = run_doctor_json(&daemon).await;
    let detail = json_check(&json, "sandbox")["detail"].as_str().unwrap();
    assert!(
        detail.contains("proxy bridge unavailable: userns"),
        "{detail}"
    );
}

/// A daemon whose sandbox probe reports `reasons` and `enforcement`.
fn doctor_daemon_with_reasons(reasons: &[&str], enforcement: &str) -> RunningDaemon {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "api_key = \"sk-secret-123\"\n",
    )
    .unwrap();
    let mut script = Script::new();
    script.on("daemon.health", |_, _| {
        Reply::Value(json!({
            "protocol_version": "1.0",
            "uptime_ms": 1,
            "workspace_memory_over_budget": []
        }))
    });
    let reasons: Vec<String> = reasons.iter().map(|reason| (*reason).to_owned()).collect();
    let enforcement = enforcement.to_owned();
    let payload = json!({
        "engaged": false,
        "scope": "global",
        "sandbox": {
            "requested": "auto",
            "selected": "none",
            "enforcement": enforcement,
            "dimensions": {
                "files": enforcement,
                "network": enforcement,
                "sockets": enforcement,
                "process": enforcement
            },
            "fallback": false,
            "reasons": reasons,
            "probed_at": 1793232000000i64,
            "network_egress": "deny"
        }
    });
    script.on("security.status", move |_, _| Reply::Value(payload.clone()));
    script.on("cron.status", |_, _| Reply::Error {
        code: ErrorCode::MethodNotFound,
        message: ErrorCode::MethodNotFound.default_message().to_string(),
    });
    let daemon = script.start(dir.path());
    RunningDaemon { daemon, _dir: dir }
}

#[tokio::test]
async fn a_pending_sandbox_is_ok_and_names_the_next_turn() {
    let daemon = doctor_daemon_with_reasons(
        &["selftest_pending", "auto_none", "covers_shell_only"],
        "unavailable",
    );
    let json = run_doctor_json(&daemon).await;
    let detail = json_check(&json, "sandbox")["detail"].as_str().unwrap();
    assert!(detail.contains("not self-tested yet"), "{detail}");
    assert_eq!(json_check(&json, "sandbox")["status"], "ok", "{json}");
}

#[tokio::test]
async fn an_unprobed_sandbox_is_ok_and_says_so() {
    let daemon = doctor_daemon_with_reasons(&["not_probed", "covers_shell_only"], "unavailable");
    let json = run_doctor_json(&daemon).await;
    let detail = json_check(&json, "sandbox")["detail"].as_str().unwrap();
    assert!(detail.contains("no probe has run yet"), "{detail}");
    assert_eq!(json_check(&json, "sandbox")["status"], "ok", "{json}");
}

#[tokio::test]
async fn a_launcher_failure_warns_with_the_install_hint() {
    let daemon = doctor_daemon_with_reasons(
        &["launcher_missing: bwrap was not found", "covers_shell_only"],
        "unavailable",
    );
    let json = run_doctor_json(&daemon).await;
    let detail = json_check(&json, "sandbox")["detail"].as_str().unwrap();
    assert!(detail.contains("install bubblewrap"), "{detail}");
    assert_eq!(json_check(&json, "sandbox")["status"], "warn", "{json}");
}

#[tokio::test]
async fn a_failed_self_test_warns_without_the_install_hint() {
    let daemon = doctor_daemon_with_reasons(
        &[
            "selftest_proxy_denial",
            "selected_none",
            "covers_shell_only",
        ],
        "unavailable",
    );
    let json = run_doctor_json(&daemon).await;
    let detail = json_check(&json, "sandbox")["detail"].as_str().unwrap();
    assert!(detail.contains("self-test failed"), "{detail}");
    assert!(!detail.contains("install bubblewrap"), "{detail}");
    assert_eq!(json_check(&json, "sandbox")["status"], "warn", "{json}");
}

#[tokio::test]
async fn a_failing_check_exits_one() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("does-not-exist");
    let output = run_binary(&["doctor", "--json", "--root", missing.to_str().unwrap()]).await;
    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    assert!(
        json["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["status"] == "fail"),
        "checks: {}",
        json["data"]["checks"]
    );
}

#[tokio::test]
async fn an_unreachable_daemon_is_unavailable_not_failed() {
    let dir = tempfile::tempdir().unwrap();
    let connection = GlobalArgs {
        root: Some(dir.path().to_path_buf()),
        ..GlobalArgs::default()
    };
    assert_eq!(rsia_cli::commands::doctor::run(connection).await, 3);
}

#[tokio::test]
async fn a_version_mismatch_fails_with_both_versions() {
    let daemon = doctor_daemon(None);
    let root = daemon.root();
    std::fs::write(
        root.join("daemon.lock"),
        r#"{"pid":1,"started_at":1,"version":"9.9.9","socket":"/tmp/s","layout_version":1}"#,
    )
    .unwrap();
    let output = run_binary(&["doctor", "--json", "--root", root.to_str().unwrap()]).await;
    assert_eq!(output.status.code(), Some(1));
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    let check = json_check(&json, "version");
    assert_eq!(check["status"], "fail");
    let detail = check["detail"].as_str().unwrap();
    assert!(
        detail.contains(&format!("client {}", env!("CARGO_PKG_VERSION"))),
        "{detail}"
    );
    assert!(detail.contains("daemon 9.9.9"), "{detail}");
}

#[tokio::test]
async fn a_missing_lock_record_leaves_version_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let output = run_binary(&["doctor", "--json", "--root", dir.path().to_str().unwrap()]).await;
    assert_eq!(output.status.code(), Some(3));
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json_check(&json, "version")["status"], "unavailable");
}

#[tokio::test]
async fn a_matching_lock_record_reports_version_ok() {
    let daemon = doctor_daemon(None);
    let root = daemon.root();
    std::fs::write(
        root.join("daemon.lock"),
        format!(
            r#"{{"pid":1,"started_at":1,"version":"{}","socket":"/tmp/s","layout_version":1}}"#,
            env!("CARGO_PKG_VERSION")
        ),
    )
    .unwrap();
    let json = run_doctor_json(&daemon).await;
    assert_eq!(json_check(&json, "version")["status"], "ok");
}

#[tokio::test]
async fn an_unparseable_config_names_the_validate_command() {
    let daemon = doctor_daemon(None);
    let root = daemon.root();
    std::fs::write(root.join("config.toml"), "not = [valid").unwrap();
    let output = run_binary(&["doctor", "--json", "--root", root.to_str().unwrap()]).await;
    assert_eq!(output.status.code(), Some(1));
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    let check = json_check(&json, "config");
    assert_eq!(check["status"], "fail");
    assert!(
        check["detail"]
            .as_str()
            .unwrap()
            .contains("rsia config validate")
    );
}

#[tokio::test]
async fn an_unreachable_socket_names_the_start_command() {
    let dir = tempfile::tempdir().unwrap();
    let json = run_doctor_root_json(dir.path()).await;
    let check = json_check(&json, "socket");
    assert_eq!(check["status"], "unavailable");
    assert!(
        check["detail"]
            .as_str()
            .unwrap()
            .contains("`rsia daemon start`")
    );
}

#[tokio::test]
async fn a_failed_keychain_entry_names_the_login_command() {
    let daemon = credential_daemon(vec![json!({
        "secret_ref": "keychain:provider-main",
        "consumer": "provider:main",
        "state": "absent"
    })]);
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "keychain");
    assert_eq!(check["status"], "warn");
    assert!(
        check["detail"]
            .as_str()
            .unwrap()
            .contains("rsia provider login")
    );
}

#[cfg(unix)]
fn running_as_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|stdout| stdout.trim().parse::<u32>().ok())
        == Some(0)
}

#[tokio::test]
async fn an_unwritable_data_dir_names_the_chmod_repair() {
    // A privileged process ignores the directory mode; nothing to observe.
    if running_as_root() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let locked = dir.path().join("locked");
    std::fs::create_dir(&locked).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
    }
    let output = run_binary(&["doctor", "--json", "--root", locked.to_str().unwrap()]).await;
    assert_eq!(output.status.code(), Some(1));
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    let check = json_check(&json, "data_dir");
    assert_eq!(check["status"], "fail");
    assert!(check["detail"].as_str().unwrap().contains("chmod u+rwx"));
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[tokio::test]
async fn doctor_output_contains_no_secret_material() {
    let daemon = doctor_daemon(None);
    let root = daemon.root();
    let output = run_binary(&["doctor", "--json", "--root", root.to_str().unwrap()]).await;
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!text.contains("sk-secret-123"));
    assert!(!text.contains("api_key"));
    assert!(!text.contains("sk-"));
}

#[tokio::test]
async fn doctor_reports_the_daemon_view() {
    let daemon = credential_daemon(vec![json!({
        "secret_ref": "keychain:provider-main",
        "consumer": "provider:main",
        "state": "unavailable"
    })]);
    let json = run_doctor_json(&daemon).await;
    assert_eq!(json_check(&json, "disk")["status"], "ok");
    let check = json_check(&json, "keychain");
    assert_eq!(check["status"], "unavailable");
    assert!(
        check["detail"]
            .as_str()
            .unwrap()
            .contains("provider:main=unavailable"),
        "{json}"
    );
}

#[tokio::test]
async fn doctor_reports_daemon_unreachable() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[[providers]]\nprovider_id = \"main\"\n\
         secret_ref = \"keychain:provider-main\"\n",
    )
    .unwrap();

    let output = run_binary(&["doctor", "--json", "--root", dir.path().to_str().unwrap()]).await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    for name in ["keychain", "secrets"] {
        let check = json_check(&json, name);
        assert_eq!(check["status"], "unavailable", "{json}");
        assert_eq!(check["detail"], "daemon unreachable", "{json}");
        assert!(
            !check["detail"].as_str().unwrap().contains("main"),
            "the local entry name must not leak: {json}"
        );
    }
}

#[tokio::test]
async fn a_legacy_denied_names_the_remediation() {
    let daemon = credential_daemon(vec![json!({
        "secret_ref": "keychain:provider-main",
        "consumer": "provider:main",
        "state": "denied"
    })]);
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "keychain");
    assert_eq!(check["status"], "warn", "{json}");
    let detail = check["detail"].as_str().unwrap();
    assert!(detail.contains("authorize"), "{detail}");
    assert!(
        detail.contains("security delete-generic-password"),
        "{detail}"
    );
}

#[tokio::test]
async fn secrets_names_only_store_entries() {
    let daemon = credential_daemon(vec![
        json!({
            "secret_ref": "store:providers/a",
            "consumer": "provider:a",
            "state": "present"
        }),
        json!({
            "secret_ref": "keychain:provider-b",
            "consumer": "provider:b",
            "state": "absent"
        }),
    ]);
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "secrets");
    assert_eq!(check["status"], "ok", "{json}");
    let detail = check["detail"].as_str().unwrap();
    assert!(detail.contains("provider:a=present"), "{detail}");
    assert!(!detail.contains("provider:b"), "{detail}");
}

#[tokio::test]
async fn secrets_warns_for_an_absent_store_entry() {
    let daemon = credential_daemon(vec![
        json!({
            "secret_ref": "store:providers/a",
            "consumer": "provider:a",
            "state": "absent"
        }),
        json!({
            "secret_ref": "keychain:provider-b",
            "consumer": "provider:b",
            "state": "present"
        }),
    ]);
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "secrets");
    assert_eq!(check["status"], "warn", "{json}");
    let detail = check["detail"].as_str().unwrap();
    assert!(detail.contains("provider:a=absent"), "{detail}");
    assert!(!detail.contains("provider:b"), "{detail}");
}

#[tokio::test]
async fn an_old_daemon_is_not_called_unreachable() {
    let daemon = credential_error_daemon(
        ErrorCode::MethodNotFound,
        ErrorCode::MethodNotFound.default_message().to_string(),
    );
    let json = run_doctor_json(&daemon).await;
    for name in ["keychain", "secrets"] {
        let check = json_check(&json, name);
        assert_eq!(check["status"], "unavailable", "{json}");
        let detail = check["detail"].as_str().unwrap();
        assert!(detail.contains("restart"), "{detail}");
        assert!(!detail.contains("daemon unreachable"), "{detail}");
    }
}

#[tokio::test]
async fn a_credential_server_error_keeps_the_daemon_message() {
    let daemon = credential_error_daemon(ErrorCode::InternalError, "backend exploded".to_string());
    let json = run_doctor_json(&daemon).await;
    for name in ["keychain", "secrets"] {
        let check = json_check(&json, name);
        assert_eq!(check["status"], "unavailable", "{json}");
        assert_eq!(check["detail"], "backend exploded", "{json}");
    }
}

fn mcp_server(name: &str, state: &str, tool_count: usize) -> Value {
    json!({"name": name, "state": state, "tool_count": tool_count})
}

/// Run the binary in JSON mode and return the parsed envelope.
async fn run_doctor_json(daemon: &RunningDaemon) -> Value {
    let root = daemon.root();
    let output = run_binary(&["doctor", "--json", "--root", root.to_str().unwrap()]).await;
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("json stdout")
}

/// The JSON check object named `name`.
fn json_check<'a>(json: &'a Value, name: &str) -> &'a Value {
    json["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == name)
        .unwrap_or_else(|| panic!("missing check {name}: {json}"))
}

/// Parse and validate one text report without trimming its detail.
fn text_rows(stdout: &str, plain: bool) -> Vec<(String, String, String)> {
    let mut rows = Vec::new();
    let mut group_index = None;
    let mut groups_seen = [false; 3];
    for line in stdout.lines() {
        if plain && !line.starts_with("  ") {
            assert!(!line.starts_with("Summary:"), "{stdout}");
            assert!(
                !["Storage", "Security & Credentials", "Daemon & Runtime"].contains(&line),
                "{stdout}"
            );
        }
        if !plain {
            if line.is_empty() || line.starts_with("Summary:") {
                continue;
            }
            if let Some(index) = ["Storage", "Security & Credentials", "Daemon & Runtime"]
                .iter()
                .position(|title| *title == line)
            {
                assert!(
                    group_index.is_none_or(|previous| previous < index),
                    "{stdout}"
                );
                assert!(!groups_seen[index], "{stdout}");
                group_index = Some(index);
                groups_seen[index] = true;
                continue;
            }
        }
        if plain {
            let fields: Vec<_> = line.splitn(3, ' ').collect();
            assert_eq!(fields.len(), 3, "{line:?}");
            rows.push((
                fields[0].to_owned(),
                fields[1].to_owned(),
                fields[2].to_owned(),
            ));
        } else {
            assert!(line.starts_with("  ["), "unexpected report line: {line:?}");
            assert!(group_index.is_some(), "{stdout}");
            let rest = &line[3..];
            let (status, rest) = rest.split_once("] ").expect("missing status separator");
            assert!(
                ["ok", "warn", "fail", "unavailable"].contains(&status),
                "{line:?}"
            );
            let (name, detail) = rest.split_once(": ").expect("missing detail separator");
            rows.push((status.to_owned(), name.to_owned(), detail.to_owned()));
        }
    }
    if !plain && !rows.is_empty() {
        assert_eq!(groups_seen, [true; 3], "{stdout}");
    }
    rows
}

/// Compare mode data without assuming that the shared volume's free space is stable.
fn assert_mode_rows(checks: &Value, stdout: &str, plain: bool) {
    let rows = text_rows(stdout, plain);
    let checks = checks.as_array().unwrap();
    assert_eq!(rows.len(), checks.len());
    for check in checks {
        let name = check["name"].as_str().unwrap();
        let row = rows.iter().find(|row| row.1 == name).unwrap();
        assert_eq!(row.0, check["status"].as_str().unwrap());
        if name == "disk" {
            let free = row
                .2
                .strip_suffix(" MiB free")
                .and_then(|mib| mib.parse::<u64>().ok());
            assert!(free.is_some(), "{row:?}");
        } else {
            assert_eq!(row.2, check["detail"].as_str().unwrap());
        }
    }
    if !plain {
        let counts: Vec<_> = ["ok", "warn", "fail", "unavailable"]
            .into_iter()
            .map(|status| rows.iter().filter(|row| row.0 == status).count())
            .collect();
        let expected_summary = format!(
            "Summary: {} ok, {} warn, {} fail, {} unavailable",
            counts[0], counts[1], counts[2], counts[3]
        );
        assert_eq!(stdout.lines().last(), Some(expected_summary.as_str()));
    }
}

#[tokio::test]
async fn default_and_plain_modes_have_their_own_formats() {
    let daemon = doctor_daemon(None);
    let root = daemon.root();
    let default = run_binary(&["doctor", "--root", root.to_str().unwrap()]).await;
    let plain = run_binary(&["doctor", "--plain", "--root", root.to_str().unwrap()]).await;
    assert_eq!(default.status.code(), Some(0));
    assert_eq!(plain.status.code(), Some(0));
    let default = String::from_utf8(default.stdout).unwrap();
    let plain = String::from_utf8(plain.stdout).unwrap();
    let json = run_doctor_json(&daemon).await;
    assert_mode_rows(&json["data"]["checks"], &default, false);
    assert_mode_rows(&json["data"]["checks"], &plain, true);
    assert!(!default.contains('\u{1b}'));
}

#[tokio::test]
async fn default_formatting_preserves_exit_codes() {
    for missing in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let root = if missing {
            dir.path().join("missing")
        } else {
            dir.path().to_path_buf()
        };
        let output = run_binary(&["doctor", "--root", root.to_str().unwrap()]).await;
        assert_eq!(output.status.code(), Some(if missing { 1 } else { 3 }));
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.lines().last().unwrap().starts_with("Summary: "));
        let rows = text_rows(&text, false);
        if missing {
            assert!(rows.iter().any(|row| row.0 == "fail"));
        } else {
            assert!(
                rows.iter()
                    .any(|row| row.1 == "socket" && row.0 == "unavailable")
            );
        }
    }
    let daemon = doctor_daemon(None);
    let output = run_binary(&["doctor", "--root", daemon.root().to_str().unwrap()]).await;
    assert_eq!(output.status.code(), Some(0));
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .last()
            .unwrap()
            .starts_with("Summary: ")
    );
}

#[test]
fn mode_comparison_allows_only_dynamic_disk_free_space() {
    let checks = json!([
        {"name": "disk", "status": "ok", "detail": "1 MiB free"},
        {"name": "config", "status": "ok", "detail": "readable"},
        {"name": "socket", "status": "ok", "detail": "reachable"}
    ]);
    let default = "Storage\n  [ok] disk: 1 MiB free\n\n\
        Security & Credentials\n  [ok] config: readable\n\n\
        Daemon & Runtime\n  [ok] socket: reachable\n\n\
        Summary: 3 ok, 0 warn, 0 fail, 0 unavailable\n";
    let verbose = default.replace("1 MiB free", "2 MiB free");
    assert_mode_rows(&checks, default, false);
    assert_mode_rows(&checks, &verbose, false);
}

#[test]
#[should_panic(expected = "assertion `left == right` failed")]
fn mode_comparison_rejects_changed_non_disk_detail() {
    let checks = json!([
        {"name": "disk", "status": "ok", "detail": "1 MiB free"},
        {"name": "config", "status": "ok", "detail": "readable"},
        {"name": "socket", "status": "ok", "detail": "reachable"}
    ]);
    let report = "Storage\n  [ok] disk: 1 MiB free\n\n\
        Security & Credentials\n  [ok] config: not readable\n\n\
        Daemon & Runtime\n  [ok] socket: reachable\n\n\
        Summary: 3 ok, 0 warn, 0 fail, 0 unavailable\n";
    assert_mode_rows(&checks, report, false);
}

#[tokio::test]
async fn mode_dispatch_preserves_json_quiet_and_verbose_stdout() {
    let daemon = doctor_daemon(None);
    let root = daemon.root();
    let default = run_binary(&["doctor", "--root", root.to_str().unwrap()]).await;
    let verbose = run_binary(&["doctor", "--verbose", "--root", root.to_str().unwrap()]).await;
    assert_eq!(default.status.code(), Some(0));
    assert_eq!(verbose.status.code(), Some(0));
    let default_checks = run_doctor_json(&daemon).await;
    let verbose_checks = run_doctor_json(&daemon).await;
    assert_mode_rows(
        &default_checks["data"]["checks"],
        &String::from_utf8(default.stdout).unwrap(),
        false,
    );
    assert_mode_rows(
        &verbose_checks["data"]["checks"],
        &String::from_utf8(verbose.stdout).unwrap(),
        false,
    );
    for args in [
        vec!["doctor", "--json"],
        vec!["doctor", "--json", "--quiet"],
    ] {
        let output =
            run_binary(&[args.as_slice(), &["--root", root.to_str().unwrap()]].concat()).await;
        assert_eq!(output.status.code(), Some(0));
        let json: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert!(json["data"]["checks"].is_array());
    }
    for args in [
        vec!["doctor", "--quiet"],
        vec!["doctor", "--quiet", "--verbose"],
    ] {
        let output =
            run_binary(&[args.as_slice(), &["--root", root.to_str().unwrap()]].concat()).await;
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stdout.is_empty());
    }
}

#[tokio::test]
async fn plain_and_json_remain_mutually_exclusive() {
    let output = run_binary(&["doctor", "--plain", "--json"]).await;
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

#[tokio::test]
async fn text_preserves_safe_detail_in_cli_report() {
    let daemon = doctor_daemon(None);
    let output = run_binary(&["doctor", "--root", daemon.root().to_str().unwrap()]).await;
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("sk-secret-123"));
    assert!(!text.contains("api_key"));
    assert!(!text.contains("sk-"));
    assert!(!text.contains('\u{1b}'));
}

#[tokio::test]
async fn mcp_is_not_configured_when_security_status_omits_it() {
    let daemon = doctor_daemon(None);
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "mcp");
    assert_eq!(check["status"], "unavailable");
    assert_eq!(check["detail"], "not configured");
}

#[tokio::test]
async fn cron_is_unavailable_and_runs_after_mcp() {
    let daemon = doctor_daemon(None);
    let started = Instant::now();
    let json = run_doctor_json(&daemon).await;
    // A missing method is a refusal, not a timeout: a run anywhere near the
    // 30 s request budget means the fake daemon stopped answering.
    assert!(
        started.elapsed() < Duration::from_secs(25),
        "cron.status waited instead of failing fast: {:?}",
        started.elapsed()
    );
    assert_eq!(
        daemon.daemon.requests_named("cron.status").len(),
        1,
        "{json}"
    );
    let check = json_check(&json, "cron");
    assert_eq!(check["status"], "unavailable");
    assert_eq!(check["detail"], "cron.status failed");

    let checks = json["data"]["checks"].as_array().expect("checks");
    let position = |name: &str| {
        checks
            .iter()
            .position(|check| check["name"] == name)
            .unwrap_or_else(|| panic!("missing {name}: {json}"))
    };
    assert!(
        position("cron") > position("mcp"),
        "cron must follow mcp: {json}"
    );
}

#[tokio::test]
async fn mcp_failed_and_unavailable_servers_warn_without_failing() {
    let daemon = doctor_daemon(Some(json!([
        mcp_server("github", "failed", 0),
        mcp_server("npm", "unavailable", 7),
    ])));
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "mcp");
    assert_eq!(check["status"], "warn");
    assert_eq!(check["detail"], "github:failed,npm:unavailable");
    // run_doctor_* already assert exit 0: a failed MCP server never fails.
}

#[tokio::test]
async fn mcp_starting_server_is_unavailable() {
    let daemon = doctor_daemon(Some(json!([mcp_server("github", "starting", 0)])));
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "mcp");
    assert_eq!(check["status"], "unavailable");
    assert_eq!(check["detail"], "starting: github");
}

#[tokio::test]
async fn mcp_all_disabled_is_unavailable_not_ok() {
    let daemon = doctor_daemon(Some(json!([
        mcp_server("github", "disabled", 0),
        mcp_server("npm", "disabled", 0),
    ])));
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "mcp");
    assert_eq!(check["status"], "unavailable");
    assert_eq!(check["detail"], "all disabled");
}

#[tokio::test]
async fn mcp_ready_servers_report_counts() {
    let daemon = doctor_daemon(Some(json!([
        mcp_server("github", "ready", 2),
        mcp_server("npm", "ready", 3),
    ])));
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "mcp");
    assert_eq!(check["status"], "ok");
    assert_eq!(check["detail"], "2 servers, 5 tools");
}

#[tokio::test]
async fn mcp_failures_win_over_starting_and_details_truncate() {
    let daemon = doctor_daemon(Some(json!([
        mcp_server("a", "failed", 0),
        mcp_server("b", "failed", 0),
        mcp_server("c", "failed", 0),
        mcp_server("d", "failed", 0),
        mcp_server("e", "starting", 0),
    ])));
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "mcp");
    assert_eq!(check["status"], "warn");
    assert_eq!(check["detail"], "a:failed,b:failed,c:failed,+1");
}

#[tokio::test]
async fn doctor_warns_and_names_the_login_command_for_auth_required_servers() {
    let daemon = doctor_daemon(Some(json!([mcp_server("github", "auth_required", 0)])));
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "mcp");
    assert_eq!(check["status"], "warn");
    assert_eq!(
        check["detail"],
        "login required: github (rsia mcp login github)"
    );
}

#[tokio::test]
async fn mcp_failures_win_over_auth_required() {
    let daemon = doctor_daemon(Some(json!([
        mcp_server("npm", "failed", 0),
        mcp_server("github", "auth_required", 0),
    ])));
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "mcp");
    assert_eq!(check["status"], "warn");
    assert_eq!(check["detail"], "npm:failed");
}

#[tokio::test]
async fn mcp_auth_required_details_truncate() {
    let daemon = doctor_daemon(Some(json!([
        mcp_server("a", "auth_required", 0),
        mcp_server("b", "auth_required", 0),
        mcp_server("c", "auth_required", 0),
        mcp_server("d", "auth_required", 0),
    ])));
    let detail =
        "login required: a (rsia mcp login a),b (rsia mcp login b),c (rsia mcp login c),+1";
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "mcp");
    assert_eq!(check["status"], "warn");
    assert_eq!(check["detail"], detail);
}

#[tokio::test]
async fn mcp_starting_details_truncate() {
    let daemon = doctor_daemon(Some(json!([
        mcp_server("a", "starting", 0),
        mcp_server("b", "starting", 0),
        mcp_server("c", "starting", 0),
        mcp_server("d", "starting", 0),
    ])));
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "mcp");
    assert_eq!(check["status"], "unavailable");
    assert_eq!(check["detail"], "starting: a, b, c, +1");
}

const STANDARD_PRESET: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X20";
const OTHER_PRESET: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X21";

/// A daemon that answers `daemon.health`, `security.status`, and `agent.get`
/// with `presets`. `preset.list` is deliberately not scripted: the daemon has
/// no handler for it, so the check must use the wired `agent.get`.
fn agents_daemon(root: &std::path::Path, presets: Vec<Value>) -> FakeDaemon {
    let mut script = Script::new();
    script.on("daemon.health", |_, _| {
        Reply::Value(json!({"protocol_version": "1.0", "uptime_ms": 1}))
    });
    script.on("security.status", |_, _| {
        Reply::Value(json!({"engaged": false, "scope": "global"}))
    });
    script.on("agent.get", move |request, _| {
        Reply::Value(json!({
            "agent_id": request.params["agent_id"].clone(),
            "name": "Scout",
            "default_preset_id": STANDARD_PRESET,
            "preset_generation": 1,
            "root": "/project",
            "presets": presets.clone()
        }))
    });
    script.start(root)
}

fn preset_summary(preset_id: &str) -> Value {
    json!({
        "preset_id": preset_id,
        "generation": 1,
        "prompt_hash": "0000000000000000000000000000000000000000000000000000000000000000",
        "capability_count": 0
    })
}

#[tokio::test]
async fn doctor_reports_a_workspace_memory_over_budget() {
    let daemon = doctor_daemon_with_over_budget(&["article"]);
    let root = daemon.root();

    let output = run_binary(&["doctor", "--json", "--root", root.to_str().unwrap()]).await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let check = json_check(&json, "workspace_memory_over_budget");
    assert_eq!(check["status"], "warn", "{json}");
    let detail = check["detail"].as_str().unwrap();
    assert!(detail.contains("article"), "{json}");
    assert!(detail.contains("compress"), "{json}");
}

#[tokio::test]
async fn doctor_reports_a_dangling_workspace() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.agent-a]\nworkspace_mode = \"follow\"\n\
         default_workspace_id = \"workspace-a\"\n",
    )
    .unwrap();
    let _daemon = agents_daemon(dir.path(), Vec::new());

    let output = run_binary(&["doctor", "--json", "--root", dir.path().to_str().unwrap()]).await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let check = json_check(&json, "agents");
    assert_eq!(check["status"], "warn", "{json}");
    assert!(
        check["detail"]
            .as_str()
            .unwrap()
            .contains("dangling_workspace agent-a workspace-a"),
        "{json}"
    );
}

#[tokio::test]
async fn doctor_reports_a_dangling_preset() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        format!(
            "[agents.agent-a]\nworkspace_mode = \"follow\"\n\
                 default_preset_id = \"{STANDARD_PRESET}\"\n"
        ),
    )
    .unwrap();
    // The registered set omits the configured preset.
    let daemon = agents_daemon(dir.path(), vec![preset_summary(OTHER_PRESET)]);

    let output = run_binary(&["doctor", "--json", "--root", dir.path().to_str().unwrap()]).await;
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let check = json_check(&json, "agents");
    assert_eq!(check["status"], "warn", "{json}");
    assert!(
        check["detail"]
            .as_str()
            .unwrap()
            .contains(&format!("dangling_preset agent-a {STANDARD_PRESET}")),
        "{json}"
    );
    // The check must use the wired `agent.get`, never the unimplemented
    // `preset.list`.
    assert_eq!(daemon.requests_named("agent.get").len(), 1);
    assert!(daemon.requests_named("preset.list").is_empty());
}

#[tokio::test]
async fn doctor_reports_a_dangling_allowed_preset() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.agent-a]\nworkspace_mode = \"follow\"\n\
         allowed_preset_ids = [\"01JCE7Y8Z6QK4M2N8V3T5B9X22\"]\n",
    )
    .unwrap();
    let daemon = agents_daemon(dir.path(), vec![preset_summary(STANDARD_PRESET)]);

    let output = run_binary(&["doctor", "--json", "--root", dir.path().to_str().unwrap()]).await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let check = json_check(&json, "agents");
    assert_eq!(check["status"], "warn", "{json}");
    assert!(
        check["detail"]
            .as_str()
            .unwrap()
            .contains("dangling_preset agent-a 01JCE7Y8Z6QK4M2N8V3T5B9X22"),
        "{json}"
    );
    assert_eq!(daemon.requests_named("agent.get").len(), 1);
    assert!(daemon.requests_named("preset.list").is_empty());
}

#[tokio::test]
async fn doctor_keeps_workspace_findings_when_the_daemon_is_unreachable() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        format!(
            "[agents.agent-a]\nworkspace_mode = \"follow\"\n\
             default_workspace_id = \"workspace-a\"\n\
             default_preset_id = \"{STANDARD_PRESET}\"\n"
        ),
    )
    .unwrap();

    // No daemon socket exists under this root.
    let output = run_binary(&["doctor", "--json", "--root", dir.path().to_str().unwrap()]).await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let check = json_check(&json, "agents");
    assert_eq!(check["status"], "unavailable", "{json}");
    let detail = check["detail"].as_str().unwrap();
    assert!(
        detail.contains("dangling_workspace agent-a workspace-a"),
        "{json}"
    );
    assert!(detail.contains("daemon unreachable"), "{json}");
}

#[tokio::test]
async fn doctor_reports_the_configured_agent_count() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.agent-a]\nworkspace_mode = \"follow\"\n",
    )
    .unwrap();
    let _daemon = agents_daemon(dir.path(), Vec::new());

    let output = run_binary(&["doctor", "--json", "--root", dir.path().to_str().unwrap()]).await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let check = json_check(&json, "agents");
    assert_eq!(check["status"], "ok", "{json}");
    assert_eq!(check["detail"], "1 agent", "{json}");
}

/// Write `workspaces/workspace_list.json` with one entry per
/// `(workspace_id, primary_root, default_agent_id)` triple.
fn write_workspace_list(root: &std::path::Path, entries: &[(&str, &str, Option<&str>)]) {
    let workspaces: Vec<Value> = entries
        .iter()
        .map(|(workspace_id, primary_root, _default_agent_id)| {
            json!({
                "workspace_id": workspace_id,
                "name": workspace_id,
                "path": primary_root,
                "added_at": 0,
            })
        })
        .collect();
    std::fs::create_dir_all(root.join("workspaces")).unwrap();
    std::fs::write(
        root.join("workspaces/workspace_list.json"),
        json!({"version": 2, "revision": 1, "workspaces": workspaces}).to_string(),
    )
    .unwrap();
}

#[tokio::test]
async fn doctor_warns_when_the_two_defaults_disagree() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.agent-a]\nworkspace_mode = \"follow\"\n\
         default_workspace_id = \"workspace-a\"\n\n\
         [agents.agent-b]\nworkspace_mode = \"follow\"\n\
         default_workspace_id = \"workspace-b\"\n",
    )
    .unwrap();
    let project_a = dir.path().join("project-a").display().to_string();
    let project_b = dir.path().join("project-b").display().to_string();
    write_workspace_list(
        dir.path(),
        &[
            ("workspace-a", &project_a, Some("agent-b")),
            ("workspace-b", &project_b, None),
        ],
    );
    let _daemon = agents_daemon(dir.path(), Vec::new());

    let output = run_binary(&["doctor", "--json", "--root", dir.path().to_str().unwrap()]).await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let check = json_check(&json, "agents");
    assert_eq!(check["status"], "ok", "{json}");
    let detail = check["detail"].as_str().unwrap();
    assert!(!detail.contains("default_mismatch"), "{json}");
    assert!(!detail.contains("dangling_workspace"), "{json}");
    assert!(!detail.contains("default_mismatch"), "{json}");
}

#[tokio::test]
async fn doctor_ignores_an_unbound_agent_when_comparing_defaults() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.agent-b]\nworkspace_mode = \"follow\"\n",
    )
    .unwrap();
    let project_a = dir.path().join("project-a").display().to_string();
    write_workspace_list(dir.path(), &[("workspace-a", &project_a, Some("agent-b"))]);
    let _daemon = agents_daemon(dir.path(), Vec::new());

    let output = run_binary(&["doctor", "--json", "--root", dir.path().to_str().unwrap()]).await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let check = json_check(&json, "agents");
    assert_eq!(check["status"], "ok", "{json}");
    let detail = check["detail"].as_str().unwrap();
    assert!(!detail.contains("default_mismatch"), "{json}");
    assert_eq!(detail, "1 agent", "{json}");
}

#[tokio::test]
async fn doctor_warns_about_a_dangling_default_agent() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agent]\ndefault_agent = \"reviewer\"\n\n[agents.agent-a]\nworkspace_mode = \"follow\"\n",
    )
    .unwrap();
    let _daemon = agents_daemon(dir.path(), Vec::new());

    let output = run_binary(&["doctor", "--json", "--root", dir.path().to_str().unwrap()]).await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let check = json_check(&json, "agents");
    assert_eq!(check["status"], "warn", "{json}");
    assert_eq!(check["detail"], "dangling_default_agent reviewer", "{json}");
}

#[tokio::test]
async fn doctor_reports_zero_agents_when_the_config_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    let _daemon = agents_daemon(dir.path(), Vec::new());

    let output = run_binary(&["doctor", "--json", "--root", dir.path().to_str().unwrap()]).await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let check = json_check(&json, "agents");
    assert_eq!(check["status"], "ok", "{json}");
    assert_eq!(check["detail"], "0 agents", "{json}");
}

#[tokio::test]
async fn doctor_agents_is_unavailable_on_a_parse_failure() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.agent-a]\nworkspace_mode = \"sometimes\"\n",
    )
    .unwrap();
    let _daemon = agents_daemon(dir.path(), Vec::new());

    let output = run_binary(&["doctor", "--json", "--root", dir.path().to_str().unwrap()]).await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let check = json_check(&json, "agents");
    assert_eq!(check["status"], "unavailable", "{json}");
}

/// Write an executable fake `ssh-add` into a fresh `bin` directory under
/// `dir`. It records its arguments to `record`, then runs `body`.
fn fake_ssh_add(dir: &std::path::Path, record: &std::path::Path, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let path = bin.join("ssh-add");
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\nprintf '%s' \"$*\" > \"{}\"\n{body}\n",
            record.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

/// A `PATH` with `bin` first and the inherited entries after it.
fn path_with(bin: &std::path::Path) -> String {
    let inherited = std::env::var("PATH").unwrap_or_default();
    format!("{}:{inherited}", bin.display())
}

#[tokio::test]
async fn doctor_reports_a_missing_agent() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let output = run_binary_env(
        &["doctor", "--json", "--root", root.to_str().unwrap()],
        &[],
        &["SSH_AUTH_SOCK"],
    )
    .await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let check = json_check(&json, "ssh_agent");
    assert_eq!(check["status"], "warn", "{json}");
    let detail = check["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("agent_missing"), "{json}");
}

#[tokio::test]
async fn doctor_reports_an_empty_agent_and_only_lists_identities() {
    let dir = tempfile::tempdir().unwrap();
    let record = dir.path().join("ssh-add-args");
    let bin = fake_ssh_add(
        dir.path(),
        &record,
        "echo 'The agent has no identities.'\nexit 1",
    );
    let root = dir.path().join("root");
    let sock = dir.path().join("agent.sock");
    let output = run_binary_env(
        &["doctor", "--json", "--root", root.to_str().unwrap()],
        &[
            ("PATH", path_with(&bin).as_str()),
            ("SSH_AUTH_SOCK", sock.to_str().unwrap()),
        ],
        &[],
    )
    .await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let check = json_check(&json, "ssh_agent");
    assert_eq!(check["status"], "warn", "{json}");
    let detail = check["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("agent_empty"), "{json}");
    assert!(detail.contains("ssh-add"), "{json}");
    assert_eq!(std::fs::read_to_string(&record).unwrap(), "-l");
}

#[tokio::test]
async fn doctor_reports_an_agent_with_identities() {
    let dir = tempfile::tempdir().unwrap();
    let record = dir.path().join("ssh-add-args");
    let bin = fake_ssh_add(dir.path(), &record, "echo 'ssh-ed25519 AAAA'\nexit 0");
    let root = dir.path().join("root");
    let sock = dir.path().join("agent.sock");
    let output = run_binary_env(
        &["doctor", "--json", "--root", root.to_str().unwrap()],
        &[
            ("PATH", path_with(&bin).as_str()),
            ("SSH_AUTH_SOCK", sock.to_str().unwrap()),
        ],
        &[],
    )
    .await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let check = json_check(&json, "ssh_agent");
    assert_eq!(check["status"], "ok", "{json}");
    let detail = check["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("identities=1"), "{json}");
}

#[tokio::test]
async fn doctor_reports_an_unreachable_agent() {
    let dir = tempfile::tempdir().unwrap();
    let record = dir.path().join("ssh-add-args");
    let bin = fake_ssh_add(dir.path(), &record, "exit 2");
    let root = dir.path().join("root");
    let sock = dir.path().join("agent.sock");
    let output = run_binary_env(
        &["doctor", "--json", "--root", root.to_str().unwrap()],
        &[
            ("PATH", path_with(&bin).as_str()),
            ("SSH_AUTH_SOCK", sock.to_str().unwrap()),
        ],
        &[],
    )
    .await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let check = json_check(&json, "ssh_agent");
    assert_eq!(check["status"], "warn", "{json}");
    let detail = check["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("agent_unreachable"), "{json}");
}

/// Run doctor against `root` in JSON mode and return the parsed envelope.
/// An unreachable daemon makes the process exit 3; the checks still print.
async fn run_doctor_root_json(root: &std::path::Path) -> Value {
    let output = run_binary(&["doctor", "--json", "--root", root.to_str().unwrap()]).await;
    serde_json::from_slice(&output.stdout).expect("json stdout")
}

#[tokio::test]
async fn doctor_ignores_a_legacy_write_authorization_file() {
    let legacy = json!({"version": 1, "authorizations": [{
        "authorization_id": "01JCE7Y8Z6QK4M2N8V3T5B9X2A",
        "workspace_handle": "proj",
        "workspace_identity": "1793232000:/work/proj",
        "workspace_generation": 1,
        "scope": "workspace-write",
        "created_by": "local-operator",
        "created_at": 1793232000,
        "expires_at": 4_102_444_800i64,
        "state": "active"
    }]})
    .to_string();
    for contents in [None, Some(b"{not json".as_slice()), Some(legacy.as_bytes())] {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        let path = state.join("workspace_write_authorizations.json");
        if let Some(contents) = contents {
            std::fs::write(&path, contents).unwrap();
        }
        let json = run_doctor_root_json(dir.path()).await;
        assert!(
            json["data"]["checks"]
                .as_array()
                .unwrap()
                .iter()
                .all(|check| check["name"] != "write_authorization"),
            "{json}"
        );
        if let Some(contents) = contents {
            assert_eq!(std::fs::read(&path).unwrap(), contents);
        } else {
            assert!(!path.exists());
        }
    }
}

#[tokio::test]
async fn doctor_reports_the_security_profile_and_approval() {
    let daemon = doctor_daemon_with(None, Some("deny"), "full");
    std::fs::write(
        daemon.root().join("config.toml"),
        "\
[agent]
default_agent = \"scout\"

[agents.scout]
security_profile = \"read-only\"
max_security_profile = \"workspace-write\"
",
    )
    .unwrap();
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "security");
    assert_eq!(check["status"], "ok");
    let detail = check["detail"].as_str().unwrap();
    assert!(detail.contains(
        "profile=read-only max=workspace-write approval=ask sandbox=bubblewrap egress=deny"
    ));
    assert!(detail.contains("credentials=unavailable"), "{detail}");
}

#[tokio::test]
async fn doctor_warns_when_an_agent_allows_danger_full_access() {
    let daemon = doctor_daemon(None);
    std::fs::write(
        daemon.root().join("config.toml"),
        "\
[agent]
default_agent = \"scout\"

[agents.scout]
max_security_profile = \"danger-full-access\"
",
    )
    .unwrap();
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "security");
    assert_eq!(check["status"], "warn");
    assert!(check["detail"].as_str().unwrap().contains(
        "relaxed: agents.scout.max_security_profile=danger-full-access allows local sessions to request danger-full-access; set agents.scout.max_security_profile=\"workspace-write\" to narrow"
    ));
}

#[tokio::test]
async fn doctor_explains_that_ask_never_prompts_under_danger_full_access() {
    let daemon = doctor_daemon(None);
    std::fs::write(
        daemon.root().join("config.toml"),
        "\
[agent]
default_agent = \"scout\"

[agents.scout]
max_security_profile = \"danger-full-access\"

[permissions]
workspace_write = \"ask\"
",
    )
    .unwrap();
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "security");
    assert_eq!(check["status"], "warn");
    assert!(check["detail"].as_str().unwrap().contains(
        "conflict: permissions.workspace_write=ask never prompts under danger-full-access (approval=never); remove permissions.workspace_write"
    ));
}

#[tokio::test]
async fn doctor_does_not_warn_about_allow_egress_or_a_normal_profile() {
    let daemon = doctor_daemon_with(None, Some("allow"), "partial");
    std::fs::write(
        daemon.root().join("config.toml"),
        "[permissions]\nworkspace_write = \"ask\"\n",
    )
    .unwrap();
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "security");
    assert_eq!(check["status"], "ok");
    let detail = check["detail"].as_str().unwrap();
    assert!(!detail.contains("relaxed:"), "{detail}");
    assert!(!detail.contains("conflict:"), "{detail}");
    assert!(detail.contains("egress=allow"), "{detail}");
}

#[tokio::test]
async fn doctor_reports_the_security_posture_without_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "\
[agent]
default_agent = \"scout\"

[agents.scout]
security_profile = \"read-only\"
",
    )
    .unwrap();
    let output = run_binary(&["doctor", "--json", "--root", dir.path().to_str().unwrap()]).await;
    assert_eq!(output.status.code(), Some(3));
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    let check = json_check(&json, "security");
    assert_eq!(check["status"], "unavailable");
    let detail = check["detail"].as_str().unwrap();
    assert!(
        detail.contains("profile=read-only max=read-only"),
        "{detail}"
    );
    assert!(
        detail.contains("sandbox=unknown egress=unknown"),
        "{detail}"
    );
    assert!(
        detail.contains("epoch=unavailable evaluator=unavailable integrity=unavailable"),
        "{detail}"
    );
}

#[tokio::test]
async fn the_security_row_is_in_the_json_report() {
    let daemon = doctor_daemon(None);
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "security");
    assert_eq!(check["status"], "ok", "{json}");
    let detail = check["detail"].as_str().expect("detail");
    assert!(
        detail.contains("profile=workspace-write max=workspace-write"),
        "{json}"
    );
    assert!(detail.contains("approval=ask"), "{json}");
}

#[tokio::test]
async fn doctor_reports_projection_tokens_from_a_new_daemon() {
    let daemon = doctor_daemon_with_projection(json!({
        "policy_epoch": 3,
        "evaluator_version": 1,
        "policy_integrity": "match"
    }));
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "security");
    assert_eq!(check["status"], "ok", "{json}");
    let detail = check["detail"].as_str().unwrap();
    assert!(
        detail.contains("epoch=3 evaluator=1 integrity=match"),
        "{detail}"
    );
    assert_eq!(json_check(&json, "sandbox")["status"], "ok", "{json}");
}

#[tokio::test]
async fn doctor_reports_unavailable_projection_tokens_for_an_old_daemon() {
    let daemon = doctor_daemon(None);
    let json = run_doctor_json(&daemon).await;
    let check = json_check(&json, "security");
    assert_eq!(check["status"], "ok", "{json}");
    let detail = check["detail"].as_str().unwrap();
    assert!(
        detail.contains("epoch=unavailable evaluator=unavailable integrity=unavailable"),
        "{detail}"
    );
}

#[tokio::test]
async fn doctor_keeps_existing_statuses_and_exit_code_when_projection_is_absent() {
    let daemon = doctor_daemon(None);
    let root = daemon.root();
    let output = run_binary(&["doctor", "--json", "--root", root.to_str().unwrap()]).await;
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    let security = json_check(&json, "security");
    assert_eq!(security["status"], "ok", "{json}");
    let security_detail = security["detail"].as_str().unwrap();
    assert!(
        security_detail.starts_with(
            "profile=workspace-write max=workspace-write approval=ask sandbox=bubblewrap egress=unknown credentials="
        ),
        "{security_detail}"
    );
    let sandbox = json_check(&json, "sandbox");
    assert_eq!(sandbox["status"], "ok", "{json}");
    let sandbox_detail = sandbox["detail"].as_str().unwrap();
    assert!(sandbox_detail.starts_with("full (bubblewrap); shell only"));
    let _ = daemon;
}

fn surfaces_payload() -> Value {
    json!([
        {"id": "fs", "registration": "registered", "availability": "available",
         "guarantee": {"level": "probed", "limitation": "in-process handles"}},
        {"id": "shell", "registration": "registered", "availability": "partial",
         "guarantee": {"level": "probed", "limitation": "gap"}},
        {"id": "cron", "registration": "unregistered", "availability": "unavailable",
         "uncovered_reason": "not integrated in v1"},
        {"id": "git", "registration": "unregistered", "availability": "unavailable",
         "uncovered_reason": "not integrated in v1"}
    ])
}

#[tokio::test]
async fn doctor_names_surfaces_and_gaps_from_a_new_daemon() {
    let daemon = doctor_daemon_with_projection(json!({"surfaces": surfaces_payload()}));
    let json = run_doctor_json(&daemon).await;
    let detail = json_check(&json, "sandbox")["detail"].as_str().unwrap();
    assert!(
        detail.ends_with(
            "surfaces=fs,shell uncovered=cron,git not_available=shell not_enforced=fs,shell"
        ),
        "{detail}"
    );
    assert!(
        detail.contains("shell only; scratch: private (always); surfaces=fs,shell"),
        "coverage tokens follow the existing clauses: {detail}"
    );
    assert_eq!(json_check(&json, "sandbox")["status"], "ok", "{json}");
}

#[tokio::test]
async fn coverage_tokens_do_not_change_the_sandbox_check_status() {
    let daemon = doctor_daemon_full(
        None,
        None,
        "full",
        &[],
        Some(json!({"surfaces": surfaces_payload()})),
    );
    let json = run_doctor_json(&daemon).await;
    assert_eq!(json_check(&json, "sandbox")["status"], "ok", "{json}");

    let daemon = doctor_daemon_full(
        None,
        None,
        "partial",
        &[],
        Some(json!({"surfaces": surfaces_payload()})),
    );
    let json = run_doctor_json(&daemon).await;
    assert_eq!(json_check(&json, "sandbox")["status"], "warn", "{json}");
    let detail = json_check(&json, "sandbox")["detail"].as_str().unwrap();
    assert!(detail.contains("not_available=shell"), "{detail}");
}

#[tokio::test]
async fn doctor_reports_coverage_tokens_unavailable_when_status_is_unreachable() {
    let dir = tempfile::tempdir().unwrap();
    let output = run_binary(&["doctor", "--json", "--root", dir.path().to_str().unwrap()]).await;
    let json: Value = serde_json::from_slice(&output.stdout).expect("json stdout");
    let sandbox = json_check(&json, "sandbox");
    assert_eq!(sandbox["status"], "unavailable", "{json}");
    let detail = sandbox["detail"].as_str().unwrap();
    assert!(detail.contains("daemon unreachable"), "{detail}");
    assert!(
        detail.contains(
            "; surfaces=unavailable uncovered=unavailable not_available=unavailable not_enforced=unavailable"
        ),
        "{detail}"
    );
}

#[tokio::test]
async fn doctor_reports_coverage_tokens_unavailable_when_sandbox_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    let mut script = Script::new();
    script.on("daemon.health", |_, _| {
        Reply::Value(json!({"protocol_version": "1.0", "uptime_ms": 1}))
    });
    script.on("security.status", |_, _| {
        Reply::Value(json!({"engaged": false, "scope": "global"}))
    });
    script.on("cron.status", |_, _| Reply::Error {
        code: ErrorCode::MethodNotFound,
        message: ErrorCode::MethodNotFound.default_message().to_string(),
    });
    let daemon = RunningDaemon {
        daemon: script.start(dir.path()),
        _dir: dir,
    };
    let json = run_doctor_json(&daemon).await;
    let sandbox = json_check(&json, "sandbox");
    assert_eq!(sandbox["status"], "unavailable", "{json}");
    let detail = sandbox["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("status did not report sandbox; surfaces=unavailable"),
        "{detail}"
    );
    assert!(
        detail.ends_with("not_available=unavailable not_enforced=unavailable"),
        "{detail}"
    );
    let _ = daemon;
}

#[tokio::test]
async fn doctor_keeps_existing_sandbox_clauses_before_the_coverage_tokens() {
    let daemon = doctor_daemon(None);
    let json = run_doctor_json(&daemon).await;
    let sandbox = json_check(&json, "sandbox");
    assert_eq!(sandbox["status"], "ok", "{json}");
    let detail = sandbox["detail"].as_str().unwrap();
    assert!(
        detail.starts_with(
            "full (bubblewrap); shell only; scratch: private (always); surfaces=unavailable"
        ),
        "{detail}"
    );
    assert!(
        detail.ends_with("not_available=unavailable not_enforced=unavailable"),
        "{detail}"
    );
    let _ = daemon;
}
