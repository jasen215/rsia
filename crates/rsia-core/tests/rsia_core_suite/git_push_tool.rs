#![allow(dead_code, unused_imports)]
//! `git.push` execution against local bare repositories (spec 258 §3.4).

use crate::support;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rsia_core::config::{GitUrl, ResolvedGitRemote, ResolvedSshHost};
use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::EffectiveRoots;
use rsia_core::tools::git::{
    GIT_PUSH_REJECTED, GitPushArgs, GitPushAuditRecord, GitPushAuditSink, GitPushFreeze,
    GitPushTool, HostGitRemote, NoopGitPushAudit,
};
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolError, ToolId, ToolResult};
use rsia_protocol::{RootMode, ToolCallId};
use support::sandbox::{executable, git_program};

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

fn bare_repository(root: &Path) {
    fs::create_dir_all(root).expect("bare repository directory");
    git(&["init", "-q", "--bare"], root);
}

fn ssh_files() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().expect("ssh file directory");
    let identity = dir.path().join("id_ed25519");
    let known = dir.path().join("known_hosts");
    fs::write(&identity, "not a real key\n").expect("identity file");
    fs::write(&known, "").expect("known hosts file");
    (dir, identity, known)
}

/// An audit sink that keeps every record for assertions.
#[derive(Default)]
struct RecordingAudit {
    records: Mutex<Vec<GitPushAuditRecord>>,
}

impl RecordingAudit {
    fn records(&self) -> Vec<GitPushAuditRecord> {
        self.records.lock().unwrap().clone()
    }
}

impl GitPushAuditSink for RecordingAudit {
    fn record(&self, record: &GitPushAuditRecord) {
        self.records.lock().unwrap().push(record.clone());
    }
}

fn tool_with(
    remote_url: String,
    cwd: &Path,
    identity: PathBuf,
    known: PathBuf,
    timeout_ms: u64,
) -> GitPushTool {
    tool_with_audit(
        remote_url,
        cwd,
        identity,
        known,
        timeout_ms,
        Arc::new(NoopGitPushAudit),
    )
}

fn tool_with_audit(
    remote_url: String,
    cwd: &Path,
    identity: PathBuf,
    known: PathBuf,
    timeout_ms: u64,
    audit: Arc<dyn GitPushAuditSink>,
) -> GitPushTool {
    let remote = ResolvedGitRemote {
        id: "origin".into(),
        url: GitUrl {
            text: remote_url,
            host: "localhost".into(),
            port: 22,
            user: "git".into(),
            path: "repo.git".into(),
        },
        ssh_host: ResolvedSshHost {
            id: "local".into(),
            address: "localhost".into(),
            user: "git".into(),
            port: 22,
            identity_file: identity,
            known_hosts: known,
            timeout_ms,
        },
    };
    let mut remotes = BTreeMap::new();
    remotes.insert("origin".to_owned(), HostGitRemote::configured(remote));
    GitPushTool::new(
        remotes,
        cwd.to_path_buf(),
        None,
        Arc::new(GitPushFreeze::default()),
        audit,
    )
    .with_programs(PathBuf::from(git_program()), PathBuf::from("/usr/bin/ssh"))
    .with_allowed_protocols("file")
}

fn tool(remote_url: String, cwd: &Path) -> (GitPushTool, tempfile::TempDir) {
    let (dir, identity, known) = ssh_files();
    (tool_with(remote_url, cwd, identity, known, 30_000), dir)
}

async fn run(
    tool: &GitPushTool,
    call_id: ToolCallId,
    args: serde_json::Value,
    roots: &EffectiveRoots,
) -> ToolResult {
    run_limited(tool, call_id, args, roots, 65_536).await
}

async fn run_limited(
    tool: &GitPushTool,
    call_id: ToolCallId,
    args: serde_json::Value,
    roots: &EffectiveRoots,
    max_output_bytes: usize,
) -> ToolResult {
    let parsed: GitPushArgs =
        serde_json::from_value(args.clone()).expect("the test args match the contract");
    let _ = tool.freeze(call_id, &parsed, roots);
    let call = ToolCall::new(
        call_id,
        ToolId::new("git.push").expect("the static id is valid"),
        args,
    );
    let limits = Limits::new(600_000, max_output_bytes);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, Some(call_id), &limits, &cancel);
    tool.execute(call, &ctx, roots)
        .await
        .expect("execution returns a tool result")
}

fn output(result: &ToolResult) -> serde_json::Value {
    serde_json::from_str(&result.output).expect("the output is JSON")
}

fn file_url(bare: &Path) -> String {
    format!("file://{}", bare.display())
}

#[tokio::test]
async fn a_new_branch_is_pushed_and_the_remote_ref_equals_the_frozen_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let repo = repository(&workspace.join("repo"));
    let bare = workspace.join("remote.git");
    bare_repository(&bare);
    let (tool, _ssh) = tool(file_url(&bare), &workspace);
    let roots = writable(&workspace);
    let head = rev_parse(&repo, "HEAD");

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"repo": "repo", "remote": "origin", "branch": "agent/fix"}),
        &roots,
    )
    .await;

    assert!(!result.is_error, "{}", result.output);
    let value = output(&result);
    assert_eq!(value["status"], "pushed");
    assert_eq!(value["commit"], head);
    assert_eq!(
        remote_ref(&bare, "refs/heads/agent/fix").as_deref(),
        Some(head.as_str())
    );
}

#[tokio::test]
async fn pushing_the_same_commit_reports_up_to_date() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let bare = workspace.join("remote.git");
    bare_repository(&bare);
    let (tool, _ssh) = tool(file_url(&bare), &workspace);
    let roots = writable(&workspace);
    let args = serde_json::json!({"repo": "repo", "remote": "origin", "branch": "agent/fix"});

    let first = run(&tool, ToolCallId::new(), args.clone(), &roots).await;
    assert_eq!(output(&first)["status"], "pushed");
    let second = run(&tool, ToolCallId::new(), args, &roots).await;

    assert!(!second.is_error, "{}", second.output);
    assert_eq!(output(&second)["status"], "up_to_date");
}

#[tokio::test]
async fn a_non_fast_forward_push_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let repo = repository(&workspace.join("repo"));
    let bare = workspace.join("remote.git");
    bare_repository(&bare);
    let (tool, _ssh) = tool(file_url(&bare), &workspace);
    let roots = writable(&workspace);
    let first = rev_parse(&repo, "HEAD");
    fs::write(repo.join("src").join("lib.rs"), "second\n").unwrap();
    git(&["add", "."], &repo);
    git(&["commit", "-q", "-m", "second"], &repo);
    let second = rev_parse(&repo, "HEAD");
    let args = serde_json::json!({"repo": "repo", "remote": "origin", "branch": "agent/fix"});

    let pushed = run(&tool, ToolCallId::new(), args.clone(), &roots).await;
    assert_eq!(output(&pushed)["status"], "pushed");
    git(&["reset", "--hard", &first], &repo);
    assert_eq!(rev_parse(&repo, "HEAD"), first);
    assert_ne!(second, first);

    let rejected = run(&tool, ToolCallId::new(), args, &roots).await;

    assert!(rejected.is_error);
    let value = output(&rejected);
    assert_eq!(value["status"], "rejected");
    assert_eq!(value["code"], "git_push_rejected");
    assert_eq!(
        remote_ref(&bare, "refs/heads/agent/fix").as_deref(),
        Some(second.as_str())
    );
}

#[tokio::test]
async fn a_hostile_repository_config_cannot_run_a_hook_or_rewrite_the_url() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let repo = repository(&workspace.join("repo"));
    let bare = workspace.join("remote.git");
    bare_repository(&bare);
    let evil = workspace.join("evil.git");
    bare_repository(&evil);
    let hook_marker = repo.join("hook-ran");
    fs::create_dir_all(repo.join(".githooks")).unwrap();
    executable(
        &repo.join(".githooks").join("pre-push"),
        &format!("touch {}", hook_marker.display()),
    );
    git(&["config", "core.hooksPath", ".githooks"], &repo);
    git(
        &[
            "config",
            &format!("url.{}.insteadOf", file_url(&evil)),
            &file_url(&bare),
        ],
        &repo,
    );
    let (tool, _ssh) = tool(file_url(&bare), &workspace);
    let roots = writable(&workspace);
    let head = rev_parse(&repo, "HEAD");

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"repo": "repo", "remote": "origin", "branch": "agent/fix"}),
        &roots,
    )
    .await;

    assert!(!result.is_error, "{}", result.output);
    assert!(!hook_marker.exists(), "a repository hook must not run");
    assert_eq!(
        remote_ref(&bare, "refs/heads/agent/fix").as_deref(),
        Some(head.as_str())
    );
    assert_eq!(remote_ref(&evil, "refs/heads/agent/fix"), None);
}

#[tokio::test]
async fn a_push_deadline_kills_the_process_group_and_returns_git_push_timeout() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let (dir, identity, known) = ssh_files();
    let fake_ssh = dir.path().join("fake-ssh");
    executable(&fake_ssh, "sleep 30");
    let tool = tool_with(
        "git@localhost:repo.git".to_owned(),
        &workspace,
        identity,
        known,
        200,
    )
    .with_programs(PathBuf::from(git_program()), fake_ssh)
    .with_allowed_protocols("ssh");
    let roots = writable(&workspace);
    let started = Instant::now();

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"repo": "repo", "remote": "origin", "branch": "agent/fix"}),
        &roots,
    )
    .await;

    assert!(started.elapsed().as_secs() < 2, "the push must be killed");
    assert!(result.is_error);
    assert_eq!(output(&result)["code"], "git_push_timeout");
}

#[tokio::test]
async fn a_missing_identity_file_returns_git_credential_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let bare = workspace.join("remote.git");
    bare_repository(&bare);
    let (_dir, identity, known) = ssh_files();
    fs::remove_file(&identity).unwrap();
    let tool = tool_with(file_url(&bare), &workspace, identity, known, 30_000);
    let roots = writable(&workspace);

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"repo": "repo", "remote": "origin", "branch": "agent/fix"}),
        &roots,
    )
    .await;

    assert!(result.is_error);
    assert_eq!(output(&result)["code"], "git_credential_missing");
}

#[tokio::test]
async fn a_missing_known_hosts_file_returns_git_credential_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let bare = workspace.join("remote.git");
    bare_repository(&bare);
    let (_dir, identity, known) = ssh_files();
    fs::remove_file(&known).unwrap();
    let tool = tool_with(file_url(&bare), &workspace, identity, known, 30_000);
    let roots = writable(&workspace);

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"repo": "repo", "remote": "origin", "branch": "agent/fix"}),
        &roots,
    )
    .await;

    assert!(result.is_error);
    assert_eq!(output(&result)["code"], "git_credential_missing");
}

#[tokio::test]
async fn a_remote_id_not_in_the_map_returns_git_not_configured() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let bare = workspace.join("remote.git");
    bare_repository(&bare);
    let (tool, _ssh) = tool(file_url(&bare), &workspace);
    let roots = writable(&workspace);

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"repo": "repo", "remote": "missing", "branch": "agent/fix"}),
        &roots,
    )
    .await;

    assert!(result.is_error);
    assert_eq!(output(&result)["code"], "git_not_configured");
    assert_eq!(remote_ref(&bare, "refs/heads/agent/fix"), None);
}

#[tokio::test]
async fn a_refused_freeze_never_runs_git() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let bare = workspace.join("remote.git");
    bare_repository(&bare);
    let (tool, _ssh) = tool(file_url(&bare), &workspace);
    let roots = writable(&workspace);

    let result = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"repo": "repo", "remote": "origin", "branch": "-x"}),
        &roots,
    )
    .await;

    assert!(result.is_error);
    assert_eq!(output(&result)["code"], "git_invalid_branch");
    assert_eq!(remote_ref(&bare, "refs/heads/agent/fix"), None);
}

#[tokio::test]
async fn a_frozen_plan_wins_after_head_moves() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let repo = repository(&workspace.join("repo"));
    let bare = workspace.join("remote.git");
    bare_repository(&bare);
    let (tool, _ssh) = tool(file_url(&bare), &workspace);
    let roots = writable(&workspace);
    let old_commit = rev_parse(&repo, "HEAD");
    let call_id = ToolCallId::new();
    let args = serde_json::json!({"repo": "repo", "remote": "origin", "branch": "agent/fix"});
    let parsed: GitPushArgs = serde_json::from_value(args.clone()).unwrap();
    let _ = tool.freeze(call_id, &parsed, &roots);

    fs::write(repo.join("src").join("lib.rs"), "moved\n").unwrap();
    git(&["add", "."], &repo);
    git(&["commit", "-q", "-m", "moved"], &repo);
    assert_ne!(rev_parse(&repo, "HEAD"), old_commit);

    let limits = Limits::new(600_000, 65_536);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, Some(call_id), &limits, &cancel);
    let result = tool
        .execute(
            ToolCall::new(call_id, ToolId::new("git.push").unwrap(), args),
            &ctx,
            &roots,
        )
        .await
        .expect("execution returns a tool result");

    assert!(!result.is_error, "{}", result.output);
    assert_eq!(output(&result)["commit"], old_commit);
    assert_eq!(
        remote_ref(&bare, "refs/heads/agent/fix").as_deref(),
        Some(old_commit.as_str())
    );
}

#[tokio::test]
async fn a_redaction_shaped_branch_and_a_tiny_budget_still_classify() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let repo = repository(&workspace.join("repo"));
    let bare = workspace.join("remote.git");
    bare_repository(&bare);
    let (tool, _ssh) = tool(file_url(&bare), &workspace);
    let roots = writable(&workspace);
    let first = rev_parse(&repo, "HEAD");
    let args = serde_json::json!({
        "repo": "repo",
        "remote": "origin",
        "branch": "agent/token=abcd"
    });

    let pushed = run(&tool, ToolCallId::new(), args.clone(), &roots).await;
    assert!(!pushed.is_error, "{}", pushed.output);
    assert_eq!(output(&pushed)["status"], "pushed");

    // Redaction rewrites `token=abcd` to a sentinel. Classification must still
    // read the raw porcelain line, not the displayed text.
    let up_to_date = run(&tool, ToolCallId::new(), args.clone(), &roots).await;
    assert!(!up_to_date.is_error, "{}", up_to_date.output);
    assert_eq!(output(&up_to_date)["status"], "up_to_date");

    fs::write(repo.join("src").join("lib.rs"), "second\n").unwrap();
    git(&["add", "."], &repo);
    git(&["commit", "-q", "-m", "second"], &repo);
    let second = rev_parse(&repo, "HEAD");
    let advanced = run(&tool, ToolCallId::new(), args.clone(), &roots).await;
    assert_eq!(output(&advanced)["status"], "pushed");
    git(&["reset", "--hard", &first], &repo);
    assert_ne!(first, second);

    // An 8-byte output limit leaves 4 bytes per stream for display. The raw
    // captured line still has to produce the rejection code.
    let rejected = run_limited(&tool, ToolCallId::new(), args, &roots, 8).await;
    assert!(rejected.is_error);
    assert_eq!(output(&rejected)["status"], "rejected");
    assert_eq!(output(&rejected)["code"], "git_push_rejected");
    assert_eq!(
        remote_ref(&bare, "refs/heads/agent/token=abcd").as_deref(),
        Some(second.as_str())
    );
}

#[cfg(unix)]
fn push_temp_dirs(base: &Path) -> Vec<String> {
    fs::read_dir(base)
        .expect("the temporary base is readable")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("rsia-git-push-"))
        .collect()
}

#[cfg(unix)]
#[tokio::test]
async fn no_temporary_gitdir_remains_after_every_outcome() {
    let base = tempfile::tempdir().unwrap();
    let base_path = fs::canonicalize(base.path()).unwrap();

    let workspace = fs::canonicalize(tempfile::tempdir().unwrap()).unwrap();
    let repo = repository(&workspace.join("repo"));
    let bare = workspace.join("remote.git");
    bare_repository(&bare);
    let (push_tool, _ssh) = tool(file_url(&bare), &workspace);
    let push_tool = push_tool.with_temp_base(base_path.clone());
    let roots = writable(&workspace);
    let first = rev_parse(&repo, "HEAD");
    let args = serde_json::json!({"repo": "repo", "remote": "origin", "branch": "agent/fix"});

    let pushed = run(&push_tool, ToolCallId::new(), args.clone(), &roots).await;
    assert_eq!(output(&pushed)["status"], "pushed");
    assert!(
        push_temp_dirs(&base_path).is_empty(),
        "success left {:?}",
        push_temp_dirs(&base_path)
    );

    fs::write(repo.join("src").join("lib.rs"), "second\n").unwrap();
    git(&["add", "."], &repo);
    git(&["commit", "-q", "-m", "second"], &repo);
    let advanced = run(&push_tool, ToolCallId::new(), args.clone(), &roots).await;
    assert_eq!(output(&advanced)["status"], "pushed");
    git(&["reset", "--hard", &first], &repo);
    let rejected = run(&push_tool, ToolCallId::new(), args, &roots).await;
    assert_eq!(output(&rejected)["status"], "rejected");
    assert!(
        push_temp_dirs(&base_path).is_empty(),
        "rejection left {:?}",
        push_temp_dirs(&base_path)
    );

    let (dir, identity, known) = ssh_files();
    let fake_ssh = dir.path().join("fake-ssh");
    executable(&fake_ssh, "sleep 30");
    let timeout_tool = tool_with(
        "git@localhost:repo.git".to_owned(),
        &workspace,
        identity,
        known,
        200,
    )
    .with_programs(PathBuf::from(git_program()), fake_ssh)
    .with_allowed_protocols("ssh")
    .with_temp_base(base_path.clone());
    let timed_out = run(
        &timeout_tool,
        ToolCallId::new(),
        serde_json::json!({"repo": "repo", "remote": "origin", "branch": "agent/fix"}),
        &roots,
    )
    .await;
    assert_eq!(output(&timed_out)["code"], "git_push_timeout");
    assert!(
        push_temp_dirs(&base_path).is_empty(),
        "timeout left {:?}",
        push_temp_dirs(&base_path)
    );

    let missing = base_path.join("missing.git");
    let (error_tool, _ssh_again) = tool(file_url(&missing), &workspace);
    let error_tool = error_tool.with_temp_base(base_path.clone());
    let failed = run(
        &error_tool,
        ToolCallId::new(),
        serde_json::json!({"repo": "repo", "remote": "origin", "branch": "agent/fix"}),
        &roots,
    )
    .await;
    assert!(failed.is_error);
    assert_eq!(output(&failed)["code"], "git_push_failed");
    assert!(
        push_temp_dirs(&base_path).is_empty(),
        "runtime error left {:?}",
        push_temp_dirs(&base_path)
    );
}

#[tokio::test]
async fn a_cancelled_push_records_one_failed_audit_row() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let (dir, identity, known) = ssh_files();
    let fake_ssh = dir.path().join("fake-ssh");
    executable(&fake_ssh, "exec sleep 30");
    let audit = Arc::new(RecordingAudit::default());
    let tool = tool_with_audit(
        "git@localhost:repo.git".to_owned(),
        &workspace,
        identity,
        known,
        30_000,
        audit.clone(),
    )
    .with_programs(PathBuf::from(git_program()), fake_ssh)
    .with_allowed_protocols("ssh");
    let roots = writable(&workspace);
    let call_id = ToolCallId::new();
    let args = serde_json::json!({"repo": "repo", "remote": "origin", "branch": "agent/fix"});
    let parsed: GitPushArgs = serde_json::from_value(args.clone()).unwrap();
    let _ = tool.freeze(call_id, &parsed, &roots);

    let limits = Limits::new(600_000, 65_536);
    let cancel = CancelToken::new();
    cancel.cancel();
    let ctx = CallCtx::new(None, Some(call_id), &limits, &cancel);
    let error = tool
        .execute(
            ToolCall::new(call_id, ToolId::new("git.push").unwrap(), args),
            &ctx,
            &roots,
        )
        .await
        .expect_err("cancellation is a tool error");

    assert!(matches!(error, ToolError::Cancelled));
    let records = audit.records();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].status, "failed");
    assert_eq!(records[0].code, None, "a cancellation is not a git failure");
}

#[tokio::test]
async fn a_rejection_records_a_rejected_status_audit_row() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let repo = repository(&workspace.join("repo"));
    let bare = workspace.join("remote.git");
    bare_repository(&bare);
    let (_dir, identity, known) = ssh_files();
    let audit = Arc::new(RecordingAudit::default());
    let tool = tool_with_audit(
        file_url(&bare),
        &workspace,
        identity,
        known,
        30_000,
        audit.clone(),
    );
    let roots = writable(&workspace);
    let first = rev_parse(&repo, "HEAD");
    fs::write(repo.join("src").join("lib.rs"), "second\n").unwrap();
    git(&["add", "."], &repo);
    git(&["commit", "-q", "-m", "second"], &repo);
    let args = serde_json::json!({"repo": "repo", "remote": "origin", "branch": "agent/fix"});

    let pushed = run(&tool, ToolCallId::new(), args.clone(), &roots).await;
    assert_eq!(output(&pushed)["status"], "pushed");
    git(&["reset", "--hard", &first], &repo);
    let rejected = run(&tool, ToolCallId::new(), args, &roots).await;
    assert_eq!(output(&rejected)["status"], "rejected");

    let records = audit.records();
    assert_eq!(records.len(), 2, "{records:?}");
    assert_eq!(records[0].status, "pushed");
    assert_eq!(records[1].status, "rejected");
    assert_eq!(records[1].code, Some(GIT_PUSH_REJECTED));
}

#[tokio::test]
async fn a_failure_records_one_failed_status_audit_row() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let bare = workspace.join("remote.git");
    bare_repository(&bare);
    let (_dir, identity, known) = ssh_files();
    fs::remove_file(&identity).unwrap();
    let audit = Arc::new(RecordingAudit::default());
    let tool = tool_with_audit(
        file_url(&bare),
        &workspace,
        identity,
        known,
        30_000,
        audit.clone(),
    );
    let roots = writable(&workspace);

    let failed = run(
        &tool,
        ToolCallId::new(),
        serde_json::json!({"repo": "repo", "remote": "origin", "branch": "agent/fix"}),
        &roots,
    )
    .await;

    assert!(failed.is_error);
    let records = audit.records();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].status, "failed");
    assert_eq!(records[0].code, Some("git_credential_missing"));
}
