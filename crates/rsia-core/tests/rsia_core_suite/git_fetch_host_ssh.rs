#![allow(dead_code, unused_imports)]
//! Executable `git.fetch` contracts against a local sshd (spec 260 §7).
//!
//! Every test runs without an SSH agent. The fixture skips the test when the
//! host has no usable `sshd`, which is a skip and not a pass.

use crate::support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use rsia_core::config::{GitUrl, ResolvedGitRemote, ResolvedSshHost};
use rsia_core::domain::WorkspaceRoot;
use rsia_core::host_ssh::resolve_ssh;
use rsia_core::permissions::EffectiveRoots;
use rsia_core::tools::git::{
    GitFetchArgs, GitFetchFreeze, GitFetchTool, GitFetchToolConfig, HostGitRemote,
    NoopGitFetchAudit,
};
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolId, ToolResult};
use rsia_protocol::{RootMode, SessionId, ToolCallId};
use support::sandbox::git_program;
use support::ssh::{SshdFixture, start_sshd_without_agent, wrong_known_hosts};

fn git() -> PathBuf {
    git_program().into()
}

fn run_git(args: &[&str], cwd: &Path) {
    let status = Command::new(git())
        .args(args)
        .current_dir(cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .status()
        .expect("host git must run");
    assert!(status.success(), "git {args:?} failed in {}", cwd.display());
}

fn repository(root: &Path) {
    fs::create_dir_all(root).expect("repository directory");
    run_git(&["init", "-q", "-b", "main"], root);
}

fn remote_repo(root: &Path) -> (PathBuf, String) {
    let work = root.join("work");
    repository(&work);
    fs::write(work.join("README.md"), "one\n").expect("fixture file");
    run_git(&["add", "README.md"], &work);
    run_git(&["commit", "-q", "-m", "first"], &work);
    let head = rev_parse(&work, "HEAD");
    let bare = root.join("remote.git");
    run_git(&["init", "-q", "--bare", bare.to_str().unwrap()], root);
    run_git(
        &["push", "-q", bare.to_str().unwrap(), "main:refs/heads/main"],
        &work,
    );
    run_git(
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "symbolic-ref",
            "HEAD",
            "refs/heads/main",
        ],
        root,
    );
    (bare, head)
}

fn rev_parse(repo: &Path, rev: &str) -> String {
    let output = Command::new(git())
        .args(["rev-parse", rev])
        .current_dir(repo)
        .output()
        .expect("rev-parse runs");
    assert!(output.status.success(), "rev-parse {rev} failed");
    String::from_utf8(output.stdout)
        .expect("rev-parse output")
        .trim()
        .to_owned()
}

fn profile(sshd: &SshdFixture, identity: PathBuf, known: PathBuf) -> ResolvedSshHost {
    ResolvedSshHost {
        id: "local".into(),
        address: "127.0.0.1".into(),
        user: sshd.user.clone(),
        port: sshd.port,
        identity_file: identity,
        known_hosts: known,
        timeout_ms: 10_000,
    }
}

fn remote(profile: ResolvedSshHost, bare: &Path) -> ResolvedGitRemote {
    let url = format!(
        "ssh://{}@{}:{}{}",
        profile.user,
        profile.address,
        profile.port,
        bare.display()
    );
    ResolvedGitRemote {
        id: "origin".into(),
        url: GitUrl {
            text: url,
            host: profile.address.clone(),
            port: profile.port,
            user: profile.user.clone(),
            path: bare.display().to_string(),
        },
        ssh_host: profile,
    }
}

fn writable(workspace: &Path) -> EffectiveRoots {
    EffectiveRoots {
        workspace: vec![WorkspaceRoot {
            path: workspace.to_path_buf(),
            mode: RootMode::Rw,
            primary: true,
        }],
        ..EffectiveRoots::default()
    }
}

fn tool(remote: ResolvedGitRemote, cwd: &Path, temp_base: PathBuf) -> GitFetchTool {
    let config = Arc::new(GitFetchToolConfig {
        remotes: Arc::new([(remote.id.clone(), HostGitRemote::configured(remote))].into()),
        cwd: cwd.to_path_buf(),
        git: Some(git()),
        ssh: resolve_ssh(),
        platform_supported: true,
        write_roots: vec![cwd.to_path_buf()],
        session_id: SessionId::new(),
        audit: Arc::new(NoopGitFetchAudit),
    });
    GitFetchTool::new(config, Arc::new(GitFetchFreeze::default()))
        .with_allowed_protocols("ssh")
        .with_temp_base(temp_base)
}

async fn run(
    tool: &GitFetchTool,
    call_id: ToolCallId,
    args: serde_json::Value,
    roots: &EffectiveRoots,
) -> ToolResult {
    let parsed: GitFetchArgs =
        serde_json::from_value(args.clone()).expect("the test args match the contract");
    let _ = tool.freeze(call_id, &parsed, roots);
    let call = ToolCall::new(
        call_id,
        ToolId::new("git.fetch").expect("the static id"),
        args,
    );
    let limits = Limits::new(60_000, 65_536);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, Some(call_id), &limits, &cancel);
    tool.execute(call, &ctx, roots)
        .await
        .expect("execution returns a tool result")
}

fn output(result: &ToolResult) -> serde_json::Value {
    serde_json::from_str(&result.output).expect("the output is JSON")
}

fn sshd(root: &Path) -> Option<SshdFixture> {
    if resolve_ssh().is_none() {
        eprintln!("skipping: a host OpenSSH client is required");
        return None;
    }
    start_sshd_without_agent(root)
}

#[tokio::test]
async fn a_file_identity_fetches_from_a_local_sshd_without_an_agent() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = sshd(root.path()) else {
        return;
    };
    let workspace = root.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    repository(&workspace.join("repo"));
    let (bare, head) = remote_repo(root.path());
    let profile = profile(&sshd, sshd.client_key.clone(), sshd.known_hosts.clone());
    let tool = tool(remote(profile, &bare), &workspace, root.path().join("tmp"));
    let roots = writable(&workspace);
    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "fetch", "repo": "repo", "remote": "origin", "branch": "main"}),
        &roots,
    )
    .await;
    let value = output(&result);
    assert!(!result.is_error, "{value}");
    assert_eq!(value["commit"], head);
    assert_eq!(
        rev_parse(&workspace.join("repo"), "refs/remotes/origin/main"),
        head
    );
}

#[tokio::test]
async fn a_file_identity_clone_creates_a_checkout_without_an_agent() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = sshd(root.path()) else {
        return;
    };
    let workspace = root.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let (bare, head) = remote_repo(root.path());
    let profile = profile(&sshd, sshd.client_key.clone(), sshd.known_hosts.clone());
    let tool = tool(remote(profile, &bare), &workspace, root.path().join("tmp"));
    let roots = writable(&workspace);
    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "clone", "repo": "checkout", "remote": "origin", "branch": "main"}),
        &roots,
    )
    .await;
    let value = output(&result);
    assert!(!result.is_error, "{value}");
    assert_eq!(rev_parse(&workspace.join("checkout"), "HEAD"), head);
    assert!(workspace.join("checkout/README.md").exists());
}

#[tokio::test]
async fn an_unknown_host_key_is_rejected_and_known_hosts_is_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = sshd(root.path()) else {
        return;
    };
    let Some(wrong) = wrong_known_hosts(root.path(), sshd.port) else {
        return;
    };
    let before = fs::read(&wrong).unwrap();
    let workspace = root.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    repository(&workspace.join("repo"));
    let (bare, _head) = remote_repo(root.path());
    let profile = profile(&sshd, sshd.client_key.clone(), wrong.clone());
    let tool = tool(remote(profile, &bare), &workspace, root.path().join("tmp"));
    let roots = writable(&workspace);
    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "fetch", "repo": "repo", "remote": "origin", "branch": "main"}),
        &roots,
    )
    .await;
    let value = output(&result);
    assert_eq!(value["code"], "host_key_rejected", "{value}");
    assert_eq!(fs::read(&wrong).unwrap(), before);
}

#[tokio::test]
async fn an_encrypted_identity_fails_fast_without_a_prompt() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = sshd(root.path()) else {
        return;
    };
    let Some(ssh_keygen) = support::ssh::find("ssh-keygen", &["/usr/bin/ssh-keygen"]) else {
        return;
    };
    let encrypted = root.path().join("encrypted_key");
    let status = Command::new(ssh_keygen)
        .args(["-q", "-t", "ed25519", "-N", "secret", "-f"])
        .arg(&encrypted)
        .status()
        .expect("ssh-keygen runs");
    assert!(status.success());
    let public = fs::read_to_string(root.path().join("encrypted_key.pub")).unwrap();
    let authorized = root.path().join("authorized_keys");
    let mut keys = fs::read_to_string(&authorized).unwrap_or_default();
    keys.push_str(&public);
    fs::write(&authorized, keys).unwrap();
    fs::set_permissions(&authorized, fs::Permissions::from_mode(0o644)).unwrap();

    let workspace = root.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    repository(&workspace.join("repo"));
    let (bare, _head) = remote_repo(root.path());
    let profile = profile(&sshd, encrypted, sshd.known_hosts.clone());
    let tool = tool(remote(profile, &bare), &workspace, root.path().join("tmp"));
    let roots = writable(&workspace);
    let started = std::time::Instant::now();
    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "fetch", "repo": "repo", "remote": "origin", "branch": "main"}),
        &roots,
    )
    .await;
    let value = output(&result);
    assert_eq!(value["code"], "authentication_required", "{value}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "an encrypted key must fail without waiting for a prompt"
    );
    let text = result.output.to_ascii_lowercase();
    assert!(!text.contains("passphrase"), "{text}");
}

#[tokio::test]
async fn no_agent_or_key_content_reaches_the_environment_or_result() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    repository(&workspace.join("repo"));
    let marker = root.path().join("ssh-env");
    let fake = root.path().join("fake-ssh");
    fs::write(
        &fake,
        format!("#!/bin/sh\nenv > '{}'\nexit 1\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let identity = root.path().join("id");
    let known = root.path().join("known_hosts");
    fs::write(&identity, b"PRIVATE KEY\n").unwrap();
    fs::write(&known, b"host ssh-ed25519 AAAA\n").unwrap();
    let remote = ResolvedGitRemote {
        id: "origin".into(),
        url: GitUrl {
            text: "ssh://git@127.0.0.1:22/owner/repo.git".into(),
            host: "127.0.0.1".into(),
            port: 22,
            user: "git".into(),
            path: "owner/repo.git".into(),
        },
        ssh_host: ResolvedSshHost {
            id: "local".into(),
            address: "127.0.0.1".into(),
            user: "git".into(),
            port: 22,
            identity_file: identity,
            known_hosts: known,
            timeout_ms: 5_000,
        },
    };
    let mut config = GitFetchToolConfig {
        remotes: Arc::new([(remote.id.clone(), HostGitRemote::configured(remote))].into()),
        cwd: workspace.clone(),
        git: Some(git()),
        ssh: Some(fake),
        platform_supported: true,
        write_roots: vec![workspace.clone()],
        session_id: SessionId::new(),
        audit: Arc::new(NoopGitFetchAudit),
    };
    config.platform_supported = true;
    let tool = GitFetchTool::new(Arc::new(config), Arc::new(GitFetchFreeze::default()))
        .with_allowed_protocols("ssh")
        .with_temp_base(root.path().join("tmp"));
    let roots = writable(&workspace);
    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "fetch", "repo": "repo", "remote": "origin", "branch": "main"}),
        &roots,
    )
    .await;
    let env = fs::read_to_string(&marker).expect("the fake ssh records its environment");
    assert!(!env.contains("SSH_AUTH_SOCK"), "{env}");
    assert!(!result.output.contains("PRIVATE KEY"), "{}", result.output);
}
