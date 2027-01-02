#![allow(dead_code, unused_imports)]
//! Git push plan resolution and commit freeze (spec 258 §3.3, §3.6).

use crate::support;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use rsia_core::config::{GitUrl, ResolvedGitRemote, ResolvedSshHost};
use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::EffectiveRoots;
use rsia_core::tools::git::{
    GIT_INVALID_BRANCH, GIT_NOT_A_REPOSITORY, GIT_PATH_OUTSIDE_WORKSPACE, GIT_UNKNOWN_COMMIT,
    GitPushDecision, GitPushFreeze, GitPushPlan, HostGitRemote,
};
use rsia_protocol::{RootMode, ToolCallId};
use support::sandbox::git_program;

fn remote() -> HostGitRemote {
    HostGitRemote::configured(ResolvedGitRemote {
        id: "origin".into(),
        url: GitUrl {
            text: "git@github.com:owner/repo.git".into(),
            host: "github.com".into(),
            port: 22,
            user: "git".into(),
            path: "owner/repo.git".into(),
        },
        ssh_host: ResolvedSshHost {
            id: "github".into(),
            address: "github.com".into(),
            user: "git".into(),
            port: 22,
            identity_file: PathBuf::from("/keys/id_ed25519"),
            known_hosts: PathBuf::from("/keys/known_hosts"),
            timeout_ms: 30_000,
        },
    })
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

fn repository(root: &Path) -> PathBuf {
    fs::create_dir_all(root.join("src")).expect("repository directory");
    fs::write(root.join("src").join("lib.rs"), "pub fn value() {}\n").expect("source file");
    git(&["init", "-q", "-b", "main"], root);
    git(&["add", "."], root);
    git(&["commit", "-q", "-m", "first"], root);
    fs::canonicalize(root).expect("canonical repository root")
}

fn resolve(
    cwd: &Path,
    roots: &EffectiveRoots,
    repo: &str,
) -> Result<GitPushPlan, rsia_core::tools::git::GitPushError> {
    GitPushPlan::resolve(
        Path::new(&git_program()),
        cwd,
        roots,
        &remote(),
        "main",
        repo,
    )
}

#[test]
fn a_repository_at_the_checkout_root_freezes_head() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let repo = repository(&workspace.join("repo"));
    let roots = writable(&workspace);

    let plan = resolve(&workspace, &roots, "repo").expect("the checkout root resolves");

    assert_eq!(plan.repo, repo);
    assert_eq!(plan.commit, rev_parse(&repo, "HEAD"));
    assert_eq!(plan.commit.len(), 40);
    assert!(
        plan.commit
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert!(plan.git_dir.is_absolute());
    assert!(plan.objects.is_absolute());
    assert_eq!(plan.git_dir, repo.join(".git"));
    assert_eq!(plan.objects, repo.join(".git").join("objects"));
}

#[test]
fn a_subdirectory_is_not_a_checkout_root() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let roots = writable(&workspace);

    let error = resolve(&workspace, &roots, "repo/src").expect_err("a subdirectory is refused");

    assert_eq!(error.code, GIT_NOT_A_REPOSITORY);
    assert_eq!(error.field, Some("repo"));
}

#[test]
#[cfg(unix)]
fn a_symlink_outside_the_write_roots_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let workspace = base.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let outside = repository(&base.join("outside"));
    std::os::unix::fs::symlink(&outside, workspace.join("link")).unwrap();
    let roots = writable(&workspace);

    let error = resolve(&workspace, &roots, "link").expect_err("a symlink escape is refused");

    assert_eq!(error.code, GIT_PATH_OUTSIDE_WORKSPACE);
    assert_eq!(error.field, Some("repo"));
}

#[test]
fn a_repository_outside_every_write_root_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let workspace = base.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let outside = repository(&base.join("outside"));
    let roots = writable(&workspace);

    let error = resolve(
        &workspace,
        &roots,
        outside.to_str().expect("UTF-8 temp path"),
    )
    .expect_err("a repository outside the write roots is refused");

    assert_eq!(error.code, GIT_PATH_OUTSIDE_WORKSPACE);
    assert_eq!(error.field, Some("repo"));
}

#[test]
fn a_read_only_workspace_root_is_not_a_write_root() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let roots = EffectiveRoots {
        workspace: vec![WorkspaceRoot {
            path: workspace.clone(),
            mode: RootMode::Ro,
            primary: true,
        }],
        ..EffectiveRoots::default()
    };

    let error = resolve(&workspace, &roots, "repo").expect_err("a read-only root refuses a push");

    assert_eq!(error.code, GIT_PATH_OUTSIDE_WORKSPACE);
}

#[test]
fn a_missing_or_unborn_head_is_an_unknown_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let repo = workspace.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&["init", "-q", "-b", "main"], &repo);
    let roots = writable(&workspace);

    let error = resolve(&workspace, &roots, "repo").expect_err("an unborn HEAD has no commit");

    assert_eq!(error.code, GIT_UNKNOWN_COMMIT);
}

#[test]
fn a_detached_head_freezes_the_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let repo = repository(&workspace.join("repo"));
    let detached = rev_parse(&repo, "HEAD");
    git(&["checkout", "-q", "--detach"], &repo);
    let roots = writable(&workspace);

    let plan = resolve(&workspace, &roots, "repo").expect("a detached HEAD still freezes");

    assert_eq!(plan.commit, detached);
}

#[test]
fn a_linked_worktree_freezes_the_common_objects_path() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let main = repository(&workspace.join("main"));
    let worktree = workspace.join("linked");
    git(
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            worktree.to_str().expect("UTF-8 temp path"),
        ],
        &main,
    );
    let roots = writable(&workspace);

    let plan = resolve(&workspace, &roots, "linked").expect("a linked worktree resolves");

    let git_dir = plan.git_dir.to_string_lossy();
    assert!(
        git_dir.contains(".git/worktrees/") || git_dir.contains(".git\\worktrees\\"),
        "git dir should identify the linked worktree, got {git_dir}"
    );
    assert_eq!(plan.objects, main.join(".git").join("objects"));
}

#[test]
fn an_invalid_branch_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let roots = writable(&workspace);

    for branch in [
        "",
        "-x",
        "refs/heads/x",
        "a..b",
        "a b",
        "a~b",
        "a^b",
        "a:b",
        "a?b",
        "a*b",
        "a[b",
        "a\\b",
        "a@{b",
        "a.lock",
        "a/",
        "a.",
    ] {
        let error = GitPushPlan::resolve(
            Path::new(&git_program()),
            &workspace,
            &roots,
            &remote(),
            branch,
            "repo",
        )
        .expect_err("an invalid branch is refused");
        assert_eq!(error.code, GIT_INVALID_BRANCH, "branch {branch:?}");
        assert_eq!(error.field, Some("branch"), "branch {branch:?}");
    }
}

#[test]
fn an_empty_or_control_character_repository_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let roots = writable(&workspace);

    for repo in ["", "re\u{1}po"] {
        let error =
            resolve(&workspace, &roots, repo).expect_err("a malformed repository is refused");
        assert_eq!(error.code, GIT_NOT_A_REPOSITORY, "repo {repo:?}");
        assert_eq!(error.field, Some("repo"), "repo {repo:?}");
    }
}

#[test]
fn the_freeze_slot_keeps_the_frozen_commit_after_head_moves() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let repo = repository(&workspace.join("repo"));
    let roots = writable(&workspace);
    let plan = resolve(&workspace, &roots, "repo").expect("the plan resolves");
    let old_commit = plan.commit.clone();
    let freeze = GitPushFreeze::default();
    let call = ToolCallId::new();
    freeze.store(call, GitPushDecision::Planned(plan.clone()));

    fs::write(repo.join("src").join("lib.rs"), "changed\n").unwrap();
    git(&["add", "."], &repo);
    git(&["commit", "-q", "-m", "second"], &repo);
    assert_ne!(rev_parse(&repo, "HEAD"), old_commit);

    let taken = freeze.take(call).expect("the slot is returned");
    assert_eq!(taken, GitPushDecision::Planned(plan));
    match taken {
        GitPushDecision::Planned(frozen) => {
            assert_eq!(frozen.commit, old_commit);
            assert_eq!(frozen.commit, rev_parse(&repo, "HEAD^"));
        }
        GitPushDecision::Refused(error) => panic!("expected a plan, got {error:?}"),
    }
}
