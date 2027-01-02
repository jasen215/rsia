#![allow(dead_code, unused_imports)]
//! `git.fetch` execution against local repositories (spec 260 §3-§4).

use crate::support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use rsia_core::config::{GitUrl, ResolvedGitRemote, ResolvedSshHost};
use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::EffectiveRoots;
use rsia_core::tools::git::{
    GitFetchArgs, GitFetchAuditRecord, GitFetchFreeze, GitFetchTool, GitFetchToolConfig,
    HostGitRemote, NoopGitFetchAudit,
};
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolId, ToolResult};
use rsia_protocol::{RootMode, SessionId, ToolCallId};
use support::sandbox::git_program;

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

fn commit_file(repo: &Path, file: &str, text: &str, message: &str) {
    fs::write(repo.join(file), text).expect("fixture file");
    run_git(&["add", file], repo);
    run_git(&["commit", "-q", "-m", message], repo);
}

fn repository(root: &Path) {
    fs::create_dir_all(root).expect("repository directory");
    run_git(&["init", "-q", "-b", "main"], root);
}

fn remote_repo(root: &Path) -> (PathBuf, String) {
    let work = root.join("work");
    repository(&work);
    commit_file(&work, "README.md", "one\n", "first");
    let head = rev_parse(&work, "HEAD");
    let bare = root.join("remote.git");
    run_git(
        &["init", "-q", "--bare", bare.to_str().expect("utf-8 path")],
        root,
    );
    run_git(
        &[
            "push",
            "-q",
            bare.to_str().expect("utf-8 path"),
            "main:refs/heads/main",
        ],
        &work,
    );
    run_git(
        &[
            "--git-dir",
            bare.to_str().expect("utf-8 path"),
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

fn file_url(bare: &Path) -> String {
    format!("file://{}", bare.display())
}

fn identity_files(root: &Path) -> (PathBuf, PathBuf) {
    let outside = root
        .parent()
        .expect("the workspace has a parent")
        .join(format!(
            "{}-credentials",
            root.file_name()
                .expect("the workspace has a name")
                .to_string_lossy()
        ));
    fs::create_dir_all(&outside).expect("credential directory");
    let identity = outside.join("id_ed25519");
    let known = outside.join("known_hosts");
    fs::write(&identity, b"PRIVATE KEY\n").expect("identity fixture");
    fs::write(&known, b"example ssh-ed25519 AAAA\n").expect("known hosts fixture");
    (identity, known)
}

fn remote(url: &str, identity: PathBuf, known: PathBuf) -> ResolvedGitRemote {
    ResolvedGitRemote {
        id: "origin".into(),
        url: GitUrl {
            text: url.into(),
            host: "localhost".into(),
            port: 22,
            user: "git".into(),
            path: url.into(),
        },
        ssh_host: ResolvedSshHost {
            id: "local".into(),
            address: "localhost".into(),
            user: "git".into(),
            port: 22,
            identity_file: identity,
            known_hosts: known,
            timeout_ms: 10_000,
        },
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

fn tool(
    remote: ResolvedGitRemote,
    cwd: &Path,
    git_path: PathBuf,
    temp_base: PathBuf,
) -> (GitFetchTool, Arc<GitFetchFreeze>) {
    let freeze = Arc::new(GitFetchFreeze::default());
    let config = Arc::new(GitFetchToolConfig {
        remotes: Arc::new([(remote.id.clone(), HostGitRemote::configured(remote))].into()),
        cwd: cwd.to_path_buf(),
        git: Some(git_path),
        ssh: Some(PathBuf::from("/usr/bin/ssh")),
        platform_supported: true,
        write_roots: vec![cwd.to_path_buf()],
        session_id: SessionId::new(),
        audit: Arc::new(NoopGitFetchAudit),
    });
    let tool = GitFetchTool::new(config, Arc::clone(&freeze))
        .with_allowed_protocols("file")
        .with_temp_base(temp_base);
    (tool, freeze)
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

#[tokio::test]
async fn a_fetch_updates_the_remote_tracking_ref_and_writes_objects() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let local = workspace.join("repo");
    repository(&local);
    let (bare, head) = remote_repo(&workspace);
    let (identity, known) = identity_files(&workspace);
    let (tool, _) = tool(
        remote(&file_url(&bare), identity, known),
        &workspace,
        git(),
        workspace.join("tmp"),
    );
    let roots = writable(&workspace);

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "fetch", "repo": "repo", "remote": "origin", "branch": "main"}),
        &roots,
    )
    .await;
    assert!(!result.is_error, "{}", result.output);
    let value = output(&result);
    assert_eq!(value["status"], "succeeded");
    assert_eq!(value["commit"], head);
    assert_eq!(
        rev_parse(&local, "refs/remotes/origin/main"),
        head,
        "the remote-tracking ref points at the fetched commit"
    );
    let check = Command::new(git())
        .args(["cat-file", "-e", &format!("{head}^{{commit}}")])
        .current_dir(&local)
        .status()
        .expect("cat-file runs");
    assert!(
        check.success(),
        "the fetched object is in the workspace store"
    );
}

#[tokio::test]
async fn a_fetch_without_a_branch_discovers_the_default_branch() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let (bare, _head) = remote_repo(&workspace);
    let (identity, known) = identity_files(&workspace);
    let (tool, _) = tool(
        remote(&file_url(&bare), identity, known),
        &workspace,
        git(),
        workspace.join("tmp"),
    );
    let roots = writable(&workspace);

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "fetch", "repo": "repo", "remote": "origin"}),
        &roots,
    )
    .await;
    assert!(!result.is_error, "{}", result.output);
    let value = output(&result);
    assert_eq!(value["branch"], "main");
    assert_eq!(value["ref"], "refs/remotes/origin/main");
}

#[tokio::test]
async fn a_fetch_does_not_prune_or_fetch_tags() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let (bare, _head) = remote_repo(&workspace);
    run_git(&["branch", "other", "main"], &workspace.join("work"));
    run_git(&["tag", "v1", "main"], &workspace.join("work"));
    run_git(
        &[
            "push",
            "-q",
            bare.to_str().expect("utf-8 path"),
            "other",
            "refs/tags/v1",
        ],
        &workspace.join("work"),
    );
    let (identity, known) = identity_files(&workspace);
    let (tool, _) = tool(
        remote(&file_url(&bare), identity, known),
        &workspace,
        git(),
        workspace.join("tmp"),
    );
    let roots = writable(&workspace);

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "fetch", "repo": "repo", "remote": "origin", "branch": "main"}),
        &roots,
    )
    .await;
    assert!(!result.is_error, "{}", result.output);
    let local = workspace.join("repo");
    let refs = Command::new(git())
        .args(["for-each-ref", "--format=%(refname)"])
        .current_dir(&local)
        .output()
        .expect("for-each-ref runs");
    let refs = String::from_utf8(refs.stdout).unwrap();
    assert!(!refs.contains("refs/remotes/origin/other"), "{refs}");
    assert!(!refs.contains("refs/tags/v1"), "{refs}");
}

#[tokio::test]
async fn ls_remote_lists_refs_without_touching_the_repo() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let (bare, _head) = remote_repo(&workspace);
    let (identity, known) = identity_files(&workspace);
    let (tool, _) = tool(
        remote(&file_url(&bare), identity, known),
        &workspace,
        git(),
        workspace.join("tmp"),
    );
    let roots = writable(&workspace);

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "ls_remote", "repo": "repo", "remote": "origin"}),
        &roots,
    )
    .await;
    assert!(!result.is_error, "{}", result.output);
    let value = output(&result);
    assert!(
        value["stdout"]
            .as_str()
            .unwrap()
            .contains("refs/heads/main")
    );
    let refs = Command::new(git())
        .args(["for-each-ref", "--format=%(refname)"])
        .current_dir(workspace.join("repo"))
        .output()
        .expect("for-each-ref runs");
    assert!(String::from_utf8(refs.stdout).unwrap().trim().is_empty());
}

#[tokio::test]
async fn a_hostile_repository_config_cannot_run_a_hook_or_rewrite_the_url() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let local = workspace.join("repo");
    repository(&local);
    let (real, head) = remote_repo(&workspace);
    let evil = workspace.join("evil.git");
    run_git(
        &["init", "-q", "--bare", evil.to_str().unwrap()],
        &workspace,
    );
    fs::create_dir_all(local.join(".githooks")).unwrap();
    let hook = local.join(".githooks").join("reference-transaction");
    fs::write(&hook, "#!/bin/sh\ntouch \"$PWD/hook-ran\"\n").unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    let config = fs::read_to_string(local.join(".git/config")).unwrap();
    fs::write(
        local.join(".git/config"),
        format!(
            "{config}\n[core]\n\thooksPath = .githooks\n[url \"{}\"]\n\tinsteadOf = {}\n",
            file_url(&evil),
            file_url(&real)
        ),
    )
    .unwrap();
    let (identity, known) = identity_files(&workspace);
    let (tool, _) = tool(
        remote(&file_url(&real), identity, known),
        &workspace,
        git(),
        workspace.join("tmp"),
    );
    let roots = writable(&workspace);

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "fetch", "repo": "repo", "remote": "origin", "branch": "main"}),
        &roots,
    )
    .await;
    assert!(!result.is_error, "{}", result.output);
    assert!(!local.join("hook-ran").exists(), "the hook must not run");
    assert_eq!(rev_parse(&local, "refs/remotes/origin/main"), head);
    let evil_ref = Command::new(git())
        .args([
            "--git-dir",
            evil.to_str().unwrap(),
            "rev-parse",
            "refs/heads/main",
        ])
        .output()
        .expect("rev-parse runs");
    assert!(
        !evil_ref.status.success(),
        "the evil remote stays untouched"
    );
}

#[tokio::test]
async fn a_clone_creates_a_checkout_inside_the_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let (bare, head) = remote_repo(&workspace);
    let (identity, known) = identity_files(&workspace);
    let (tool, _) = tool(
        remote(&file_url(&bare), identity, known),
        &workspace,
        git(),
        workspace.join("tmp"),
    );
    let roots = writable(&workspace);

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "clone", "repo": "checkout", "remote": "origin", "branch": "main"}),
        &roots,
    )
    .await;
    assert!(!result.is_error, "{}", result.output);
    let target = workspace.join("checkout");
    assert!(target.join("README.md").exists());
    assert_eq!(rev_parse(&target, "HEAD"), head);
    if let Ok(entries) = fs::read_dir(target.join(".git/hooks")) {
        for entry in entries {
            let entry = entry.unwrap();
            let mode = entry.metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o111, 0, "no executable hook is installed");
        }
    }
}

#[tokio::test]
async fn a_fetch_timeout_returns_git_fetch_timeout() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let local = workspace.join("repo");
    repository(&local);
    let (bare, _head) = remote_repo(&workspace);
    let fake = workspace.join("fake-git");
    fs::write(&fake, "#!/bin/sh\n[ \"$1\" = init ] && exit 0\nsleep 30\n").unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let (identity, known) = identity_files(&workspace);
    let mut remote = remote(&file_url(&bare), identity, known);
    remote.ssh_host.timeout_ms = 200;
    let (tool, _) = tool(remote, &workspace, fake, workspace.join("tmp"));
    let roots = writable(&workspace);

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "fetch", "repo": "repo", "remote": "origin", "branch": "main"}),
        &roots,
    )
    .await;
    let value = output(&result);
    assert_eq!(value["status"], "timed_out");
    assert_eq!(value["code"], "git_fetch_timeout");
    assert_eq!(value["remote_outcome_unknown"], true);
}

#[tokio::test]
async fn a_missing_identity_returns_git_credential_missing_without_spawning_git() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let (bare, _head) = remote_repo(&workspace);
    let marker = workspace.join("spawned");
    let fake = workspace.join("fake-git");
    fs::write(&fake, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let remote = remote(
        &file_url(&bare),
        workspace.join("missing-id"),
        workspace.join("known_hosts"),
    );
    let (tool, _) = tool(remote, &workspace, fake, workspace.join("tmp"));
    let roots = writable(&workspace);

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "fetch", "repo": "repo", "remote": "origin", "branch": "main"}),
        &roots,
    )
    .await;
    let value = output(&result);
    assert_eq!(value["code"], "git_credential_missing");
    assert!(!marker.exists(), "no git process may start");
}

#[tokio::test]
async fn a_refused_operation_never_runs_git() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let marker = workspace.join("spawned");
    let fake = workspace.join("fake-git");
    fs::write(&fake, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let (identity, known) = identity_files(&workspace);
    let (tool, _) = tool(
        remote("file:///unused", identity, known),
        &workspace,
        fake,
        workspace.join("tmp"),
    );
    let roots = writable(&workspace);

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "push", "repo": "repo", "remote": "origin"}),
        &roots,
    )
    .await;
    let value = output(&result);
    assert_eq!(value["code"], "git_invalid_operation");
    assert!(!marker.exists(), "no git process may start");
}

#[tokio::test]
async fn no_secret_reaches_the_result_or_audit() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let (bare, _head) = remote_repo(&workspace);
    let (identity, known) = identity_files(&workspace);
    let (tool, _) = tool(
        remote(&file_url(&bare), identity, known),
        &workspace,
        git(),
        workspace.join("tmp"),
    );
    let roots = writable(&workspace);
    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "fetch", "repo": "repo", "remote": "origin", "branch": "main"}),
        &roots,
    )
    .await;
    assert!(!result.output.contains("PRIVATE KEY"), "{}", result.output);
}

#[tokio::test]
async fn a_fetch_removes_its_temporary_gitdir() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let (bare, _head) = remote_repo(&workspace);
    let (identity, known) = identity_files(&workspace);
    let temp_base = workspace.join("tmp");
    fs::create_dir_all(&temp_base).unwrap();
    let (tool, _) = tool(
        remote(&file_url(&bare), identity, known),
        &workspace,
        git(),
        temp_base.clone(),
    );
    let roots = writable(&workspace);
    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"operation": "fetch", "repo": "repo", "remote": "origin", "branch": "main"}),
        &roots,
    )
    .await;
    assert!(!result.is_error, "{}", result.output);
    assert_eq!(
        fs::read_dir(&temp_base).unwrap().count(),
        0,
        "the temporary gitdir is removed"
    );
}

#[test]
fn audit_records_are_secret_free() {
    let record = GitFetchAuditRecord {
        request_id: "req".into(),
        session_id: "session".into(),
        turn_id: Some("turn".into()),
        tool_id: "git.fetch".into(),
        operation: "fetch".into(),
        remote: "origin".into(),
        source: "configured".into(),
        url: None,
        ssh_alias: None,
        hostname: None,
        user: None,
        port: None,
        ssh_config_hash: None,
        ssh_host: "local".into(),
        repo: "/workspace/repo".into(),
        branch: Some("main".into()),
        commit: Some("7b9954f4d90531de648538bb72a804e5f88174c1".into()),
        approval: "not_required".into(),
        credential_ref: "host_identity_file".into(),
        started_at: 1,
        ended_at: 2,
        duration_ms: 1,
        status: rsia_core::host_ssh::HostExecutionStatus::Succeeded,
        error: None,
        code: None,
        remote_outcome_unknown: false,
    };
    let line = record.line();
    assert!(line.contains("tool=git.fetch"), "{line}");
    assert!(line.contains("remote=origin"), "{line}");
    assert!(!line.contains("PRIVATE KEY"), "{line}");
    assert!(!line.contains("stdout="), "{line}");
}
