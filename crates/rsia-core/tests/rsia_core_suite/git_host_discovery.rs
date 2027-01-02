#![allow(dead_code, unused_imports)]
//! Discovered-remote push execution against a local sshd (spec 264 §5-§8).
//!
//! The fixture starts a real `sshd`; the discovered SSH command is a small
//! script that answers `-G` and otherwise hands the connection to the real
//! OpenSSH client with the fixture identity. This exercises the discovered
//! URL, HOME, safety options, and frozen target without mocking Git.

use crate::support;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::host_ssh::resolve_ssh;
use rsia_core::permissions::EffectiveRoots;
use rsia_core::tools::git::{
    DiscoveryOptions, GitFetchArgs, GitFetchDecision, GitFetchFreeze, GitFetchTool,
    GitFetchToolConfig, GitPushArgs, GitPushDecision, GitPushFreeze, GitPushTool, HostGitRemote,
    NoopGitFetchAudit, NoopGitPushAudit, discover_remotes,
};
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolId, ToolResult};
use rsia_protocol::{RootMode, ToolCallId};
use support::sandbox::git_program;
use support::ssh::{SshdFixture, start_sshd_without_agent};

fn git() -> PathBuf {
    PathBuf::from(git_program())
}

fn run_git(repo: &Path, args: &[&str]) {
    let status = Command::new(git())
        .current_dir(repo)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .status()
        .expect("git runs");
    assert!(status.success(), "git {args:?} failed");
}

fn rev_parse(repo: &Path, rev: &str) -> String {
    let output = Command::new(git())
        .args(["rev-parse", rev])
        .current_dir(repo)
        .output()
        .expect("git runs");
    assert!(output.status.success(), "git rev-parse {rev} failed");
    String::from_utf8(output.stdout)
        .expect("rev-parse output is UTF-8")
        .trim()
        .to_owned()
}

fn remote_ref(bare: &Path, reference: &str) -> Option<String> {
    let output = Command::new(git())
        .arg(format!("--git-dir={}", bare.display()))
        .args(["rev-parse", "--verify", reference])
        .output()
        .expect("git runs");
    output.status.success().then(|| {
        String::from_utf8(output.stdout)
            .expect("rev-parse output is UTF-8")
            .trim()
            .to_owned()
    })
}

fn bare_repository(root: &Path) -> PathBuf {
    fs::create_dir_all(root).expect("bare repository directory");
    run_git(root, &["init", "-q", "--bare"]);
    fs::canonicalize(root).expect("canonical bare repository")
}

fn repository(root: &Path) -> PathBuf {
    fs::create_dir_all(root.join("src")).expect("repository directory");
    fs::write(root.join("src").join("lib.rs"), "pub fn value() {}\n").expect("source file");
    run_git(root, &["init", "-q", "-b", "main"]);
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-q", "-m", "first"]);
    fs::canonicalize(root).expect("canonical repository root")
}

/// Give the sshd login account write access to a tree the runner owns.
fn make_world_writable(path: &Path) {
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

fn fake_ssh(dir: &Path, sshd: &SshdFixture, real_ssh: &Path) -> PathBuf {
    let script = dir.join("discovered-ssh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"-G\" ]; then printf 'hostname 127.0.0.1\\nuser %s\\nport %s\\n' '{}' '{}'; exit 0; fi\nexec '{}' -i '{}' -o UserKnownHostsFile='{}' -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o BatchMode=yes -o PreferredAuthentications=publickey -o IdentitiesOnly=yes \"$@\"\n",
            sshd.user,
            sshd.port,
            real_ssh.display(),
            sshd.client_key.display(),
            sshd.known_hosts.display()
        ),
    )
    .expect("fake ssh script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).expect("fake ssh executable");
    script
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

struct PushFixture {
    temp: tempfile::TempDir,
    repo: PathBuf,
    bare: PathBuf,
    head: String,
    remotes: BTreeMap<String, HostGitRemote>,
    ssh: PathBuf,
    roots: EffectiveRoots,
}

impl PushFixture {
    async fn new(root: &Path, sshd: &SshdFixture, real_ssh: &Path) -> Self {
        let temp = tempfile::tempdir_in(root).expect("fixture temp");
        let repo = repository(&temp.path().join("repo"));
        let bare = bare_repository(&temp.path().join("remote.git"));
        make_world_writable(temp.path());
        let head = rev_parse(&repo, "HEAD");
        run_git(
            &repo,
            &[
                "remote",
                "add",
                "origin",
                &format!(
                    "ssh://{}@127.0.0.1:{}{}",
                    sshd.user,
                    sshd.port,
                    bare.display()
                ),
            ],
        );
        let ssh = fake_ssh(temp.path(), sshd, real_ssh);
        let options = DiscoveryOptions::from_pairs([
            ("HOME".into(), temp.path().as_os_str().to_owned()),
            ("PATH".into(), std::env::var_os("PATH").unwrap_or_default()),
        ]);
        let remotes =
            discover_remotes(Some(&git()), Some(&ssh), &repo, &BTreeSet::new(), &options).await;
        let roots = writable(&repo);
        Self {
            temp,
            repo,
            bare,
            head,
            remotes,
            ssh,
            roots,
        }
    }

    fn tool(&self) -> GitPushTool {
        GitPushTool::new(
            self.remotes.clone(),
            self.repo.clone(),
            None,
            Arc::new(GitPushFreeze::default()),
            Arc::new(NoopGitPushAudit),
        )
        .with_programs(git(), self.ssh.clone())
    }

    fn args(&self) -> GitPushArgs {
        GitPushArgs {
            repo: ".".into(),
            remote: "origin".into(),
            branch: "agent/fix".into(),
        }
    }

    async fn execute(&self, tool: &GitPushTool) -> ToolResult {
        let call_id = ToolCallId::new();
        let args = self.args();
        let decision = tool.freeze(call_id, &args, &self.roots);
        assert!(
            matches!(decision, GitPushDecision::Planned(_)),
            "{decision:?}"
        );
        let call = ToolCall::new(
            call_id,
            ToolId::new("git.push").expect("the static id is valid"),
            serde_json::json!({
                "repo": args.repo,
                "remote": args.remote,
                "branch": args.branch,
            }),
        );
        let limits = Limits::new(600_000, 65_536);
        let cancel = CancelToken::new();
        let ctx = CallCtx::new(None, Some(call_id), &limits, &cancel);
        tool.execute(call, &ctx, &self.roots)
            .await
            .expect("execution returns a tool result")
    }
}

#[tokio::test]
async fn a_discovered_remote_pushes_to_a_local_sshd() {
    let root = tempfile::tempdir().expect("root");
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        eprintln!("skipping: a host OpenSSH client and sshd are required");
        return;
    };
    let Some(real_ssh) = resolve_ssh() else {
        eprintln!("skipping: a host OpenSSH client is required");
        return;
    };
    let fixture = PushFixture::new(root.path(), &sshd, &real_ssh).await;
    let tool = fixture.tool();
    let result = fixture.execute(&tool).await;
    assert!(!result.is_error, "{}", result.output);
    assert_eq!(
        remote_ref(&fixture.bare, "refs/heads/agent/fix"),
        Some(fixture.head.clone())
    );
}

#[tokio::test]
async fn a_frozen_discovered_plan_uses_the_approved_url_after_the_remote_changes() {
    let root = tempfile::tempdir().expect("root");
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        eprintln!("skipping: a host OpenSSH client and sshd are required");
        return;
    };
    let Some(real_ssh) = resolve_ssh() else {
        eprintln!("skipping: a host OpenSSH client is required");
        return;
    };
    let fixture = PushFixture::new(root.path(), &sshd, &real_ssh).await;
    let tool = fixture.tool();
    let call_id = ToolCallId::new();
    let args = fixture.args();
    let decision = tool.freeze(call_id, &args, &fixture.roots);
    assert!(
        matches!(decision, GitPushDecision::Planned(_)),
        "{decision:?}"
    );
    run_git(
        &fixture.repo,
        &[
            "remote",
            "set-url",
            "origin",
            "git@elsewhere.invalid:x/y.git",
        ],
    );
    let call = ToolCall::new(
        call_id,
        ToolId::new("git.push").expect("the static id is valid"),
        serde_json::json!({
            "repo": args.repo,
            "remote": args.remote,
            "branch": args.branch,
        }),
    );
    let limits = Limits::new(600_000, 65_536);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, Some(call_id), &limits, &cancel);
    let result = tool
        .execute(call, &ctx, &fixture.roots)
        .await
        .expect("execution returns a tool result");
    assert!(!result.is_error, "{}", result.output);
    assert_eq!(
        remote_ref(&fixture.bare, "refs/heads/agent/fix"),
        Some(fixture.head.clone())
    );
    let _ = &fixture.temp;
}

#[tokio::test]
async fn a_hostile_repository_config_cannot_choose_the_ssh_program() {
    let root = tempfile::tempdir().expect("root");
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        eprintln!("skipping: a host OpenSSH client and sshd are required");
        return;
    };
    let Some(real_ssh) = resolve_ssh() else {
        eprintln!("skipping: a host OpenSSH client is required");
        return;
    };
    let fixture = PushFixture::new(root.path(), &sshd, &real_ssh).await;
    let marker = fixture.temp.path().join("hostile-ran");
    run_git(
        &fixture.repo,
        &[
            "config",
            "core.sshCommand",
            &format!("sh -c 'touch {}'", marker.display()),
        ],
    );
    let tool = fixture.tool();
    let result = fixture.execute(&tool).await;
    assert!(!result.is_error, "{}", result.output);
    assert!(!marker.exists(), "core.sshCommand ran");
    assert_eq!(
        remote_ref(&fixture.bare, "refs/heads/agent/fix"),
        Some(fixture.head.clone())
    );
}

struct DiscoveryFetchFixture {
    _temp: tempfile::TempDir,
    repo: PathBuf,
    head: String,
    remotes: BTreeMap<String, HostGitRemote>,
    ssh: PathBuf,
    roots: EffectiveRoots,
}

impl DiscoveryFetchFixture {
    async fn new(root: &Path, sshd: &SshdFixture, real_ssh: &Path) -> Self {
        let temp = tempfile::tempdir_in(root).expect("fixture temp");
        let repo = repository(&temp.path().join("repo"));
        let bare = bare_repository(&temp.path().join("remote.git"));
        let head = rev_parse(&repo, "HEAD");
        let bare_url = bare.display().to_string();
        run_git(&repo, &["push", "-q", &bare_url, "main:refs/heads/main"]);
        make_world_writable(temp.path());
        run_git(
            &repo,
            &[
                "remote",
                "add",
                "origin",
                &format!(
                    "ssh://{}@127.0.0.1:{}{}",
                    sshd.user,
                    sshd.port,
                    bare.display()
                ),
            ],
        );
        let ssh = fake_ssh(temp.path(), sshd, real_ssh);
        let options = DiscoveryOptions::from_pairs([
            ("HOME".into(), temp.path().as_os_str().to_owned()),
            ("PATH".into(), std::env::var_os("PATH").unwrap_or_default()),
        ]);
        let remotes =
            discover_remotes(Some(&git()), Some(&ssh), &repo, &BTreeSet::new(), &options).await;
        let roots = writable(&repo);
        Self {
            _temp: temp,
            repo,
            head,
            remotes,
            ssh,
            roots,
        }
    }

    fn fetch_tool(&self) -> GitFetchTool {
        let config = Arc::new(GitFetchToolConfig {
            remotes: Arc::new(self.remotes.clone()),
            cwd: self.repo.clone(),
            git: Some(git()),
            ssh: Some(self.ssh.clone()),
            platform_supported: true,
            write_roots: vec![self.repo.clone()],
            session_id: rsia_protocol::SessionId::new(),
            audit: Arc::new(NoopGitFetchAudit),
        });
        GitFetchTool::new(config, Arc::new(GitFetchFreeze::default()))
    }

    fn args(&self) -> GitFetchArgs {
        GitFetchArgs {
            operation: "fetch".into(),
            repo: ".".into(),
            remote: "origin".into(),
            branch: Some("main".into()),
            timeout_ms: None,
        }
    }

    fn clone_args(&self) -> GitFetchArgs {
        GitFetchArgs {
            operation: "clone".into(),
            repo: "clone-target".into(),
            remote: "origin".into(),
            branch: Some("main".into()),
            timeout_ms: None,
        }
    }

    fn call(&self, operation: &str, repo: &str) -> ToolCall {
        let call_id = ToolCallId::new();
        ToolCall::new(
            call_id,
            ToolId::new("git.fetch").expect("the static id is valid"),
            serde_json::json!({
                "operation": operation,
                "repo": repo,
                "remote": "origin",
                "branch": "main",
            }),
        )
    }

    fn clone_call(&self) -> ToolCall {
        self.call("clone", "clone-target")
    }

    fn remote_ref(&self, reference: &str) -> Option<String> {
        let output = Command::new(git())
            .arg("-C")
            .arg(&self.repo)
            .args(["rev-parse", "--verify", reference])
            .output()
            .expect("git runs");
        output.status.success().then(|| {
            String::from_utf8(output.stdout)
                .expect("rev-parse output is UTF-8")
                .trim()
                .to_owned()
        })
    }

    fn rev_parse_in_checkout(&self, rev: &str) -> String {
        rev_parse(&self.repo.join("clone-target"), rev)
    }
}

#[tokio::test]
async fn a_discovered_remote_fetches_from_a_local_sshd() {
    let root = tempfile::tempdir().expect("root");
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        eprintln!("skipping: a host OpenSSH client and sshd are required");
        return;
    };
    let Some(real_ssh) = resolve_ssh() else {
        eprintln!("skipping: a host OpenSSH client is required");
        return;
    };
    let fixture = DiscoveryFetchFixture::new(root.path(), &sshd, &real_ssh).await;
    let tool = fixture.fetch_tool();
    let call = fixture.call("fetch", ".");
    let decision = tool.freeze(call.id, &fixture.args(), &fixture.roots);
    assert!(matches!(decision, GitFetchDecision::NotRequired));
    let limits = Limits::new(600_000, 65_536);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, Some(call.id), &limits, &cancel);
    let result = tool
        .execute(call, &ctx, &fixture.roots)
        .await
        .expect("execution returns a tool result");
    assert!(!result.is_error, "{}", result.output);
    assert_eq!(
        fixture.remote_ref("refs/remotes/origin/main"),
        Some(fixture.head.clone())
    );
}

#[tokio::test]
async fn a_frozen_discovered_clone_uses_the_approved_endpoint() {
    let root = tempfile::tempdir().expect("root");
    let Some(sshd) = start_sshd_without_agent(root.path()) else {
        eprintln!("skipping: a host OpenSSH client and sshd are required");
        return;
    };
    let Some(real_ssh) = resolve_ssh() else {
        eprintln!("skipping: a host OpenSSH client is required");
        return;
    };
    let fixture = DiscoveryFetchFixture::new(root.path(), &sshd, &real_ssh).await;
    let tool = fixture.fetch_tool();
    let call = fixture.clone_call();
    let decision = tool.freeze(call.id, &fixture.clone_args(), &fixture.roots);
    assert!(
        matches!(decision, GitFetchDecision::Planned(_)),
        "{decision:?}"
    );
    run_git(
        &fixture.repo,
        &[
            "remote",
            "set-url",
            "origin",
            "git@elsewhere.invalid:x/y.git",
        ],
    );
    let limits = Limits::new(600_000, 65_536);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, Some(call.id), &limits, &cancel);
    let result = tool
        .execute(call, &ctx, &fixture.roots)
        .await
        .expect("execution returns a tool result");
    assert!(!result.is_error, "{}", result.output);
    assert_eq!(fixture.rev_parse_in_checkout("HEAD"), fixture.head);
}
