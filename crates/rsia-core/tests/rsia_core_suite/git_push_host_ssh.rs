#![allow(dead_code, unused_imports)]
//! Host-side SSH push against a real local sshd (spec 258 §6, AC-4/5/9).
//!
//! The fixture starts a real `sshd`; nothing about the SSH layer is mocked.
//! The identity files, `known_hosts`, and the bare repository live outside the
//! workspace root, where the tool requires them, and the workspace holds only
//! the repository being pushed.

use crate::support;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;

use rsia_core::config::{GitUrl, ResolvedGitRemote, ResolvedSshHost};
use rsia_core::domain::WorkspaceRoot;
use rsia_core::host_ssh::resolve_ssh;
use rsia_core::permissions::EffectiveRoots;
use rsia_core::tools::git::{
    GitPushArgs, GitPushFreeze, GitPushTool, HostGitRemote, NoopGitPushAudit,
};
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolId, ToolResult};
use rsia_protocol::{RootMode, ToolCallId};
use support::sandbox::git_program;
use support::ssh::{SshdFixture, start_sshd_without_agent, wrong_known_hosts};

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
    ResolvedGitRemote {
        id: "origin".into(),
        url: GitUrl {
            text: format!(
                "ssh://{}@127.0.0.1:{}/{}",
                profile.user,
                profile.port,
                bare.display()
            ),
            host: "127.0.0.1".into(),
            port: profile.port,
            user: profile.user.clone(),
            path: bare.display().to_string(),
        },
        ssh_host: profile,
    }
}

fn writable(path: &Path) -> EffectiveRoots {
    EffectiveRoots {
        workspace: vec![WorkspaceRoot {
            path: path.to_path_buf(),
            mode: RootMode::Rw,
            primary: true,
        }],
        ..EffectiveRoots::default()
    }
}

fn git(args: &[&str], cwd: &Path) {
    let status = Command::new(git_program())
        .args(args)
        .current_dir(cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .status()
        .expect("host git must run");
    assert!(status.success(), "git {args:?} failed in {}", cwd.display());
}

fn rev_parse(repo: &Path, rev: &str) -> String {
    let output = Command::new(git_program())
        .args(["rev-parse", rev])
        .current_dir(repo)
        .output()
        .expect("host git must run");
    assert!(output.status.success(), "git rev-parse {rev} failed");
    String::from_utf8(output.stdout)
        .expect("rev-parse output is UTF-8")
        .trim()
        .to_owned()
}

fn remote_ref(bare: &Path, reference: &str) -> Option<String> {
    let output = Command::new(git_program())
        .arg(format!("--git-dir={}", bare.display()))
        .args(["rev-parse", "--verify", reference])
        .output()
        .expect("host git must run");
    output.status.success().then(|| {
        String::from_utf8(output.stdout)
            .expect("rev-parse output is UTF-8")
            .trim()
            .to_owned()
    })
}

fn repository(root: &Path) -> PathBuf {
    fs::create_dir_all(root.join("src")).expect("repository directory");
    fs::write(root.join("src").join("lib.rs"), "pub fn value() {}\n").expect("source file");
    git(&["init", "-q", "-b", "main"], root);
    git(&["add", "."], root);
    git(&["commit", "-q", "-m", "first"], root);
    fs::canonicalize(root).expect("canonical repository root")
}

fn bare_repository(root: &Path) -> PathBuf {
    fs::create_dir_all(root).expect("bare repository directory");
    git(&["init", "-q", "--bare"], root);
    fs::canonicalize(root).expect("canonical bare repository")
}

fn push_tool(remote: ResolvedGitRemote, cwd: &Path, ssh: PathBuf) -> GitPushTool {
    let mut remotes = BTreeMap::new();
    remotes.insert("origin".to_owned(), HostGitRemote::configured(remote));
    GitPushTool::new(
        remotes,
        cwd.to_path_buf(),
        None,
        Arc::new(GitPushFreeze::default()),
        Arc::new(NoopGitPushAudit),
    )
    .with_programs(PathBuf::from(git_program()), ssh)
}

async fn run(
    tool: &GitPushTool,
    call_id: ToolCallId,
    args: serde_json::Value,
    roots: &EffectiveRoots,
) -> ToolResult {
    let parsed: GitPushArgs =
        serde_json::from_value(args.clone()).expect("the test args match the contract");
    let _ = tool.freeze(call_id, &parsed, roots);
    let call = ToolCall::new(
        call_id,
        ToolId::new("git.push").expect("the static id is valid"),
        args,
    );
    let limits = Limits::new(600_000, 65_536);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, Some(call_id), &limits, &cancel);
    tool.execute(call, &ctx, roots)
        .await
        .expect("execution returns a tool result")
}

fn output(result: &ToolResult) -> serde_json::Value {
    serde_json::from_str(&result.output).expect("the output is JSON")
}

fn push_args() -> serde_json::Value {
    serde_json::json!({"repo": "repo", "remote": "origin", "branch": "agent/fix"})
}

/// Give the sshd login account write access to a tree the runner owns.
///
/// With a root runner the fixture creates a separate login user, so both the
/// bare repository and every directory above it must be traversable and
/// writable by that user.
#[cfg(unix)]
fn make_world_writable(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if metadata.file_type().is_symlink() {
        return;
    }
    let mode = if metadata.is_dir() { 0o777 } else { 0o666 };
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    if metadata.is_dir()
        && let Ok(entries) = fs::read_dir(path)
    {
        for entry in entries.flatten() {
            make_world_writable(&entry.path());
        }
    }
}

#[cfg(not(unix))]
fn make_world_writable(_path: &Path) {}

/// AC-4: a registered file identity pushes without an agent.
#[tokio::test]
async fn a_file_identity_pushes_to_a_local_sshd_without_an_agent() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let Some(ssh) = resolve_ssh() else {
        eprintln!("skipping: a host OpenSSH client is required for the ssh push test");
        return;
    };
    let workspace = root.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let workspace = fs::canonicalize(&workspace).unwrap();
    let repo = repository(&workspace.join("repo"));
    let bare = bare_repository(&root.path().join("remote.git"));
    make_world_writable(&bare);

    let host = profile(&sshd, sshd.client_key.clone(), sshd.known_hosts.clone());
    let tool = push_tool(remote(host, &bare), &workspace, ssh);
    let roots = writable(&workspace);
    let head = rev_parse(&repo, "HEAD");

    let result = run(&tool, ToolCallId::new(), push_args(), &roots).await;

    assert!(!result.is_error, "{}", result.output);
    let value = output(&result);
    assert_eq!(value["status"], "pushed", "{}", result.output);
    assert_eq!(value["commit"], head);
    assert_eq!(
        remote_ref(&bare, "refs/heads/agent/fix").as_deref(),
        Some(head.as_str()),
        "the remote branch tip must equal the frozen commit"
    );
}

/// AC-5: an unknown host key fails closed, writes nothing, and creates no ref.
#[tokio::test]
async fn an_unknown_host_key_is_rejected_and_known_hosts_is_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let Some(ssh) = resolve_ssh() else {
        eprintln!("skipping: a host OpenSSH client is required for the ssh push test");
        return;
    };
    let Some(wrong) = wrong_known_hosts(root.path(), sshd.port) else {
        eprintln!("skipping: ssh-keygen is required to build the wrong host key");
        return;
    };
    let workspace = root.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let workspace = fs::canonicalize(&workspace).unwrap();
    repository(&workspace.join("repo"));
    let bare = bare_repository(&root.path().join("remote.git"));
    make_world_writable(&bare);

    let before = fs::read(&wrong).unwrap();
    let host = profile(&sshd, sshd.client_key.clone(), wrong.clone());
    let tool = push_tool(remote(host, &bare), &workspace, ssh);
    let roots = writable(&workspace);

    let result = run(&tool, ToolCallId::new(), push_args(), &roots).await;

    assert!(result.is_error, "{}", result.output);
    let value = output(&result);
    assert_eq!(value["code"], "host_key_rejected", "{}", result.output);
    assert_eq!(
        fs::read(&wrong).unwrap(),
        before,
        "known_hosts must not be written or updated"
    );
    assert_eq!(
        remote_ref(&bare, "refs/heads/agent/fix"),
        None,
        "a rejected host key must not push a ref"
    );
}

/// AC-9: an encrypted identity without a passphrase source fails fast and
/// without an interactive prompt.
#[tokio::test]
async fn an_encrypted_identity_fails_fast_without_a_prompt() {
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        return;
    };
    let Some(ssh) = resolve_ssh() else {
        eprintln!("skipping: a host OpenSSH client is required for the ssh push test");
        return;
    };
    let Some(keygen) = support::ssh::find(
        "ssh-keygen",
        &["/usr/bin/ssh-keygen", "/usr/local/bin/ssh-keygen"],
    ) else {
        eprintln!("skipping: ssh-keygen is required to build the encrypted key");
        return;
    };
    let encrypted = root.path().join("encrypted_key");
    let status = Command::new(keygen)
        .args(["-q", "-t", "ed25519", "-N", "secret", "-f"])
        .arg(&encrypted)
        .status()
        .expect("ssh-keygen must run");
    if !status.success() {
        eprintln!("skipping: ssh-keygen could not create the encrypted key");
        return;
    }
    let public = fs::read_to_string(root.path().join("encrypted_key.pub")).unwrap();
    let authorized = root.path().join("authorized_keys");
    let mut keys = fs::read_to_string(&authorized).unwrap();
    keys.push_str(&public);
    fs::write(&authorized, keys).unwrap();

    let workspace = root.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let workspace = fs::canonicalize(&workspace).unwrap();
    repository(&workspace.join("repo"));
    let bare = bare_repository(&root.path().join("remote.git"));
    make_world_writable(&bare);

    let host = profile(&sshd, encrypted, sshd.known_hosts.clone());
    let tool = push_tool(remote(host, &bare), &workspace, ssh);
    let roots = writable(&workspace);

    let started = Instant::now();
    let result = run(&tool, ToolCallId::new(), push_args(), &roots).await;
    let elapsed = started.elapsed();

    assert!(result.is_error, "{}", result.output);
    let value = output(&result);
    assert_eq!(
        value["code"], "authentication_required",
        "{}",
        result.output
    );
    assert!(
        elapsed.as_secs() < 5,
        "the push must fail fast, took {elapsed:?}"
    );
    let stderr = value["stderr"].as_str().unwrap_or_default();
    for prompt in [
        "Enter passphrase",
        "passphrase for",
        "Are you sure you want to continue connecting",
        "(yes/no)",
        "Password:",
    ] {
        assert!(
            !stderr.contains(prompt),
            "stderr must not contain an interactive prompt {prompt:?}: {stderr}"
        );
    }
    assert_eq!(remote_ref(&bare, "refs/heads/agent/fix"), None);
}
