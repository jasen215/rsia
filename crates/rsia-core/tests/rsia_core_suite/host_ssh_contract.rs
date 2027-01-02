#![allow(dead_code, unused_imports)]
//! Executable host SSH contracts against a local sshd (spec 259 §10).

use crate::support;

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use rsia_core::config::{ResolvedSshHost, SshHostConfig, SshProfileTable};
use rsia_core::host_ssh::{
    ExecutionTarget, HostAuditRecord, HostErrorCategory, HostExecutionResult, HostExecutionStatus,
    Transport, classify_ssh_failure, git_ssh_command, non_interactive_git_env, posix_quote,
    resolve_ssh, ssh_exec_argv,
};
use rsia_extension::CancelToken;
use rsia_protocol::ErrorCode;
use support::sandbox::git_program;
use support::ssh::{SshdFixture, start_sshd_without_agent, wrong_known_hosts};

fn profile(
    sshd: &SshdFixture,
    identity: Option<PathBuf>,
    known: Option<PathBuf>,
) -> ResolvedSshHost {
    ResolvedSshHost {
        id: "local".into(),
        address: "127.0.0.1".into(),
        user: sshd.user.clone(),
        port: sshd.port,
        identity_file: identity.unwrap_or_else(|| sshd.client_key.clone()),
        known_hosts: known.unwrap_or_else(|| sshd.known_hosts.clone()),
        timeout_ms: 10_000,
    }
}

fn ssh(profile: &ResolvedSshHost, command: Option<&str>) -> Vec<std::ffi::OsString> {
    let ssh = resolve_ssh().expect("a host OpenSSH client");
    ssh_exec_argv(&ssh, profile, command.map(OsStr::new))
}

async fn run(
    argv: &[std::ffi::OsString],
    timeout_ms: u64,
) -> rsia_core::process::exec::ProcessCapture {
    let mut command = tokio::process::Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    rsia_core::process::exec::run(
        &mut command,
        timeout_ms,
        CancelToken::new(),
        64 * 1024,
        1_000,
    )
    .await
    .expect("the ssh child is observable")
}

fn text(capture: &rsia_core::process::capture::CapturedStream) -> String {
    String::from_utf8_lossy(&capture.tail).into_owned()
}

#[tokio::test]
async fn a_registered_file_identity_reaches_the_local_sshd_without_an_agent() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let profile = profile(&sshd, None, None);
    let capture = run(&ssh(&profile, Some("uname -s")), 10_000).await;
    assert_eq!(capture.status, 0, "stderr: {}", text(&capture.stderr));
    assert!(!capture.stdout.tail.is_empty(), "stdout must not be empty");
}

#[tokio::test]
async fn git_ls_remote_uses_the_fixed_command_without_an_agent() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let git = git_program();
    let repo = root.path().join("repo");
    let status = StdCommand::new(&git)
        .args(["init", "-q"])
        .arg(&repo)
        .status()
        .unwrap();
    assert!(status.success());
    let status = StdCommand::new(&git)
        .args(["-C"])
        .arg(&repo)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "init",
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let bare = root.path().join("bare.git");
    let status = StdCommand::new(&git)
        .args(["clone", "-q", "--bare"])
        .arg(&repo)
        .arg(&bare)
        .status()
        .unwrap();
    assert!(status.success());

    let profile = profile(&sshd, None, None);
    let ssh = resolve_ssh().expect("a host OpenSSH client");
    let command = git_ssh_command(&ssh, &profile).expect("a quotable ssh command");
    let empty = root.path().join("empty-config");
    fs::write(&empty, b"").unwrap();
    let home = root.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let url = format!(
        "ssh://{}@127.0.0.1:{}/{}",
        sshd.user,
        sshd.port,
        bare.display()
    );
    let mut child = tokio::process::Command::new(&git);
    child
        .args(["ls-remote", &url])
        .env_clear()
        .env("PATH", "/usr/bin:/bin");
    for (key, value) in non_interactive_git_env(&empty, &home, &command) {
        child.env(key, value);
    }
    child
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let capture =
        rsia_core::process::exec::run(&mut child, 10_000, CancelToken::new(), 64 * 1024, 1_000)
            .await
            .expect("git is observable");
    assert_eq!(capture.status, 0, "stderr: {}", text(&capture.stderr));
    assert!(
        text(&capture.stdout).contains("HEAD"),
        "{}",
        text(&capture.stdout)
    );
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
    let profile = profile(&sshd, None, Some(wrong));
    let capture = run(&ssh(&profile, Some("true")), 10_000).await;
    assert_ne!(capture.status, 0);
    let stderr = text(&capture.stderr);
    assert!(stderr.contains("Host key verification failed"), "{stderr}");
    assert_eq!(
        classify_ssh_failure(capture.status, &stderr),
        HostErrorCategory::HostKeyRejected
    );
}

#[test]
fn a_missing_identity_is_reported_before_spawning() {
    let config = SshHostConfig {
        address: "127.0.0.1".into(),
        user: "git".into(),
        port: 22,
        identity_file: "/nonexistent/rsia-identity".into(),
        known_hosts: "/nonexistent/rsia-known-hosts".into(),
        timeout_ms: 30_000,
    };
    let table = SshProfileTable {
        hosts: [("local".to_owned(), config)].into(),
    };
    let profiles = table.resolve_with_home(None).expect("syntax is valid");
    let profile = profiles.get("local").expect("the profile resolves");
    let error = profile
        .validate_files()
        .expect_err("the identity is missing");
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert_eq!(error.field(), Some("ssh.hosts.local.identity_file"));
}

#[test]
fn a_remote_command_cannot_inject_an_ssh_option() {
    let profile = ResolvedSshHost {
        id: "local".into(),
        address: "127.0.0.1".into(),
        user: "git".into(),
        port: 22,
        identity_file: "/tmp/id".into(),
        known_hosts: "/tmp/known".into(),
        timeout_ms: 30_000,
    };
    let argv = ssh_exec_argv(
        Path::new("/usr/bin/ssh"),
        &profile,
        Some(OsStr::new("-L 1:2:3")),
    );
    let separator = argv.iter().position(|arg| arg == "--").unwrap();
    assert_eq!(argv[separator + 1], "127.0.0.1");
    assert_eq!(argv[separator + 2], "-L 1:2:3");
    assert_eq!(argv.iter().filter(|arg| *arg == "-L 1:2:3").count(), 1);
    assert_eq!(posix_quote("a b").as_deref(), Some("'a b'"));
}

#[test]
fn an_audit_record_built_from_a_result_carries_no_output() {
    let result = HostExecutionResult {
        status: HostExecutionStatus::Failed,
        tool: "ssh_exec".into(),
        operation: "exec".into(),
        execution_target: ExecutionTarget::Host,
        transport: Transport::Ssh,
        exit_code: Some(1),
        stdout: "PRIVATE KEY".into(),
        stderr: "ghp_secret".into(),
        duration_ms: 1,
        redactions: vec!["known_secret".into()],
        remote_outcome_unknown: false,
    };
    let record = HostAuditRecord {
        request_id: "req".into(),
        session_id: "session".into(),
        turn_id: None,
        tool_id: result.tool.clone(),
        operation: result.operation.clone(),
        execution_target: result.execution_target,
        transport: result.transport,
        target: "local".into(),
        branch: None,
        approval: "granted".into(),
        credential_ref: "host_identity_file".into(),
        started_at: 0,
        ended_at: 1,
        duration_ms: result.duration_ms,
        status: result.status,
        error: Some(HostErrorCategory::RemoteCommandFailed),
        remote_outcome_unknown: result.remote_outcome_unknown,
    };
    let line = record.line();
    assert!(!line.contains("PRIVATE KEY"), "{line}");
    assert!(!line.contains("ghp_secret"), "{line}");
    assert!(!line.contains("stdout="), "{line}");
    assert!(!line.contains("stderr="), "{line}");
    assert_eq!(result.redactions, ["known_secret"]);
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
        .status()
        .unwrap();
    if !status.success() {
        return;
    }
    let profile = profile(&sshd, Some(encrypted), None);
    let capture = run(&ssh(&profile, Some("true")), 2_000).await;
    assert!(
        !capture.timed_out,
        "the client must not wait for a passphrase"
    );
    assert_ne!(capture.status, 0);
    assert_eq!(
        classify_ssh_failure(capture.status, &text(&capture.stderr)),
        HostErrorCategory::AuthenticationRequired
    );
}

#[tokio::test]
async fn a_remote_command_returns_stdout_stderr_and_exit_code() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let profile = profile(&sshd, None, None);
    let capture = run(
        &ssh(&profile, Some("printf out; printf err >&2; exit 7")),
        10_000,
    )
    .await;
    assert_eq!(capture.status, 7);
    assert!(
        text(&capture.stdout).contains("out"),
        "{}",
        text(&capture.stdout)
    );
    assert!(
        text(&capture.stderr).contains("err"),
        "{}",
        text(&capture.stderr)
    );
}

fn find_keygen() -> Option<PathBuf> {
    ["/usr/bin/ssh-keygen", "/usr/local/bin/ssh-keygen"]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
}
