#![allow(dead_code, unused_imports)]
//! `ssh.exec` acceptance against a local sshd (spec 263 §5).

use crate::support;

use std::path::PathBuf;
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex};

use rsia_core::config::ResolvedSshHost;
use rsia_core::host_ssh::resolve_ssh;
use rsia_core::tools::ssh::{SshAuditSink, SshExecToolConfig, execute_ssh};
use rsia_extension::tool::output::RedactionMode;
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolId};
use rsia_protocol::{SessionId, ToolCallId, TurnId};
use serde_json::Value;
use support::ssh::{SshdFixture, start_sshd_without_agent, wrong_known_hosts};

#[derive(Clone, Default)]
struct RecordingSink(Arc<Mutex<Vec<String>>>);

impl SshAuditSink for RecordingSink {
    fn record(&self, record: &rsia_core::host_ssh::audit::HostAuditRecord) {
        self.0.lock().expect("the sink lock").push(record.line());
    }
}

fn profile(
    sshd: &SshdFixture,
    identity: Option<PathBuf>,
    known: Option<PathBuf>,
    port: Option<u16>,
) -> ResolvedSshHost {
    ResolvedSshHost {
        id: "local".into(),
        address: "127.0.0.1".into(),
        user: sshd.user.clone(),
        port: port.unwrap_or(sshd.port),
        identity_file: identity.unwrap_or_else(|| sshd.client_key.clone()),
        known_hosts: known.unwrap_or_else(|| sshd.known_hosts.clone()),
        timeout_ms: 10_000,
    }
}

fn config(profile: ResolvedSshHost) -> Arc<SshExecToolConfig> {
    config_with_audit(profile, Arc::new(RecordingSink::default()))
}

fn config_with_audit(
    profile: ResolvedSshHost,
    audit: Arc<RecordingSink>,
) -> Arc<SshExecToolConfig> {
    Arc::new(SshExecToolConfig {
        profiles: Arc::new([("local".to_owned(), profile)].into()),
        ssh: resolve_ssh(),
        platform_supported: cfg!(unix),
        write_roots: Vec::new(),
        session_id: SessionId::new(),
        audit,
        redaction: rsia_core::tools::output::default_policy(
            rsia_extension::tool::output::SourceKind::Terminal,
            RedactionMode::Sentinel,
        ),
    })
}

async fn invoke(
    config: &SshExecToolConfig,
    command: &[&str],
    cwd: Option<&str>,
    timeout_ms: u64,
    cancel: CancelToken,
) -> (Value, bool) {
    let limits = Limits::new(60_000, 64 * 1024);
    let ctx = CallCtx::new(
        Some(TurnId::new()),
        Some(ToolCallId::new()),
        &limits,
        &cancel,
    );
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("ssh.exec").expect("the id"),
        serde_json::json!({
            "host": "local",
            "command": command,
            "cwd": cwd,
            "timeout_ms": timeout_ms
        }),
    );
    let result = execute_ssh(config, call, &ctx)
        .await
        .expect("the tool returns a result");
    (
        serde_json::from_str(&result.output).expect("the result is JSON"),
        result.is_error,
    )
}

async fn run(config: &SshExecToolConfig, command: &[&str], cwd: Option<&str>) -> (Value, bool) {
    invoke(config, command, cwd, 10_000, CancelToken::new()).await
}

#[tokio::test]
async fn a_registered_file_identity_executes_a_command_without_an_agent() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let config = config(profile(&sshd, None, None, None));
    let (value, is_error) = run(&config, &["uname", "-s"], None).await;
    assert!(!is_error, "{value}");
    assert_eq!(value["status"], "succeeded", "{value}");
    assert!(!value["stdout"].as_str().unwrap_or_default().is_empty());
    assert_eq!(value["execution_target"], "host");
    assert_eq!(value["transport"], "ssh");
}

#[tokio::test]
async fn the_result_carries_stdout_stderr_and_exit_code() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let config = config(profile(&sshd, None, None, None));
    let (value, is_error) = run(
        &config,
        &["sh", "-c", "printf out; printf err >&2; exit 7"],
        None,
    )
    .await;
    assert!(is_error);
    assert_eq!(value["status"], "failed");
    assert_eq!(value["exit_code"], 7);
    assert_eq!(value["error"], "remote_command_failed");
    assert!(value["stdout"].as_str().unwrap().contains("out"), "{value}");
    assert!(value["stderr"].as_str().unwrap().contains("err"), "{value}");
    assert_eq!(value["remote_outcome_unknown"], false);
}

#[tokio::test]
async fn cwd_changes_the_remote_working_directory() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let config = config(profile(&sshd, None, None, None));
    let (value, is_error) = run(&config, &["pwd"], Some("/tmp")).await;
    assert!(!is_error, "{value}");
    assert_eq!(value["stdout"].as_str().unwrap().trim(), "/tmp");
}

#[tokio::test]
async fn shell_metacharacters_do_not_become_extra_commands() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let config = config(profile(&sshd, None, None, None));
    let (value, is_error) = run(&config, &["printf", "%s", "x; echo INJECTED"], None).await;
    assert!(!is_error, "{value}");
    assert_eq!(value["stdout"], "x; echo INJECTED");
}

#[tokio::test]
async fn a_remote_exit_255_is_not_a_transport_failure() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let config = config(profile(&sshd, None, None, None));
    let (value, is_error) = run(&config, &["sh", "-c", "exit 255"], None).await;
    assert!(is_error);
    assert_eq!(value["exit_code"], 255);
    assert_eq!(value["error"], "remote_command_failed", "{value}");
    assert_eq!(value["remote_outcome_unknown"], false);
}

#[tokio::test]
async fn a_missing_cwd_fails_without_reporting_success() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let config = config(profile(&sshd, None, None, None));
    let missing = root.path().join("missing-directory");
    let (value, is_error) = run(&config, &["true"], Some(&missing.display().to_string())).await;
    assert!(is_error);
    assert_eq!(value["status"], "failed");
    assert_eq!(value["exit_code"], 125);
    assert_eq!(value["error"], "remote_command_failed");
}

#[tokio::test]
async fn an_unknown_host_key_is_rejected() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let Some(wrong) = wrong_known_hosts(root.path(), sshd.port) else {
        return;
    };
    let config = config(profile(&sshd, None, Some(wrong), None));
    let (value, is_error) = run(&config, &["true"], None).await;
    assert!(is_error);
    assert_eq!(value["error"], "host_key_rejected", "{value}");
    assert_eq!(value["exit_code"], 255);
}

#[tokio::test]
async fn an_unreachable_port_is_network_denied() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
    let port = listener.local_addr().expect("the address").port();
    drop(listener);
    let config = config(profile(&sshd, None, None, Some(port)));
    let (value, is_error) = run(&config, &["true"], None).await;
    assert!(is_error);
    assert_eq!(value["error"], "network_denied", "{value}");
}

#[tokio::test]
async fn an_encrypted_identity_fails_fast_with_authentication_required() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let Some(keygen) = find_keygen() else {
        return;
    };
    let encrypted = root.path().join("encrypted_key");
    let status = StdCommand::new(keygen)
        .args(["-q", "-t", "ed25519", "-N", "secret", "-f"])
        .arg(&encrypted)
        .status();
    if !status.is_ok_and(|status| status.success()) {
        return;
    }
    let config = config(profile(&sshd, Some(encrypted), None, None));
    let (value, is_error) = invoke(&config, &["true"], None, 2_000, CancelToken::new()).await;
    assert!(is_error);
    assert_eq!(value["error"], "authentication_required", "{value}");
    assert_eq!(value["status"], "failed");
}

#[tokio::test]
async fn a_timeout_marks_the_remote_outcome_unknown() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let config = config(profile(&sshd, None, None, None));
    let (value, is_error) = invoke(&config, &["sleep", "30"], None, 500, CancelToken::new()).await;
    assert!(is_error);
    assert_eq!(value["status"], "timed_out", "{value}");
    assert_eq!(value["error"], "process_timeout");
    assert_eq!(value["remote_outcome_unknown"], true);
}

#[tokio::test]
async fn a_cancel_marks_the_remote_outcome_unknown() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let config = config(profile(&sshd, None, None, None));
    let cancel = CancelToken::new();
    let trigger = cancel.clone();
    let task = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        trigger.cancel();
    });
    let (value, is_error) = invoke(&config, &["sleep", "30"], None, 10_000, cancel).await;
    let _ = task.await;
    assert!(is_error);
    assert_eq!(value["status"], "cancelled", "{value}");
    assert_eq!(value["error"], "process_cancelled");
    assert_eq!(value["remote_outcome_unknown"], true);
}

#[tokio::test]
async fn no_marker_or_secret_reaches_the_result_or_audit() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let audit = Arc::new(RecordingSink::default());
    let config = config_with_audit(profile(&sshd, None, None, None), Arc::clone(&audit));
    let (value, is_error) = run(
        &config,
        &[
            "sh",
            "-c",
            "printf 'sk-abcdefghijklmnopqrstuvwx'; printf '%s' '-----BEGIN PRIVATE KEY-----TEST-----END PRIVATE KEY-----' >&2",
        ],
        None,
    )
    .await;
    assert!(!is_error, "{value}");
    let stdout = value["stdout"].as_str().unwrap_or_default();
    let stderr = value["stderr"].as_str().unwrap_or_default();
    assert!(!stdout.contains("sk-abcdefghijklmnopqrstuvwx"), "{value}");
    assert!(!stderr.contains("BEGIN PRIVATE KEY"), "{value}");
    let lines = audit.0.lock().expect("the sink lock").join("\n");
    assert!(!lines.contains("sk-abcdefghijklmnopqrstuvwx"), "{lines}");
    assert!(!lines.contains("BEGIN PRIVATE KEY"), "{lines}");
}

#[tokio::test]
async fn a_local_ssh_that_skips_the_marker_cannot_report_success() {
    let root = tempfile::tempdir().unwrap();
    let script = root.path().join("ssh");
    std::fs::write(&script, "#!/bin/sh\nprintf 'no marker'\nexit 0\n").expect("the fake ssh");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("the fake ssh is executable");
    }
    let identity = root.path().join("id");
    let known = root.path().join("known_hosts");
    std::fs::write(&identity, b"key").expect("the key fixture");
    std::fs::write(&known, b"host ssh-ed25519 AAAA\n").expect("the known_hosts fixture");
    let profile = ResolvedSshHost {
        id: "local".into(),
        address: "127.0.0.1".into(),
        user: "git".into(),
        port: 22,
        identity_file: identity,
        known_hosts: known,
        timeout_ms: 10_000,
    };
    let mut config = (*config(profile)).clone();
    config.ssh = Some(script);
    let (value, is_error) = run(&config, &["true"], None).await;
    assert!(is_error);
    assert_eq!(value["status"], "failed");
    assert_eq!(value["error"], "remote_command_failed", "{value}");
    assert_eq!(value["remote_outcome_unknown"], true);
    assert!(
        value["stderr"]
            .as_str()
            .unwrap_or_default()
            .contains("remote status unavailable"),
        "{value}"
    );
}

fn find_keygen() -> Option<PathBuf> {
    ["/usr/bin/ssh-keygen", "/usr/local/bin/ssh-keygen"]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
}
