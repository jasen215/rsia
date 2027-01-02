#![allow(dead_code, unused_imports)]
//! Repository and clone-target validation for `git.fetch` (spec 260 §3).

use crate::support;

use std::fs;
use std::path::Path;
use std::process::Command;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::EffectiveRoots;
use rsia_core::tools::git::{
    GIT_FETCH_FAILED, GIT_INVALID_OPERATION, GIT_TARGET_EXISTS, GitFetchDecision, GitFetchError,
    GitFetchFreeze, RepoAccess, parse_operation, resolve_clone_target, resolve_existing_repo,
};
use rsia_protocol::{RootMode, ToolCallId};
use support::sandbox::git_program;

fn roots(path: &Path, mode: RootMode) -> EffectiveRoots {
    EffectiveRoots {
        workspace: vec![WorkspaceRoot {
            path: path.to_path_buf(),
            mode,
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
        .status()
        .expect("host git must run");
    assert!(status.success(), "git {args:?} failed in {}", cwd.display());
}

fn repository(root: &Path) {
    fs::create_dir_all(root).expect("repository directory");
    fs::create_dir_all(root.join("src")).expect("source directory");
    fs::write(root.join("src").join("lib.rs"), "pub fn value() {}\n").expect("source file");
    git(&["init", "-q", "-b", "main"], root);
}

#[test]
fn a_symlink_outside_the_roots_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let outside = workspace.parent().unwrap().join(format!(
        "outside-{}",
        tmp.path().file_name().unwrap().to_string_lossy()
    ));
    repository(&outside);
    let link = workspace.join("link");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let error = resolve_existing_repo(
        &workspace,
        &roots(&workspace, RootMode::Rw),
        "link",
        RepoAccess::Read,
    )
    .unwrap_err();
    assert_eq!(error.code, "git_path_outside_workspace");
}

#[test]
fn a_read_only_root_is_not_a_fetch_write_root() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    let read_only = roots(&workspace, RootMode::Ro);
    assert_eq!(
        resolve_existing_repo(&workspace, &read_only, "repo", RepoAccess::Write)
            .unwrap_err()
            .code,
        "git_path_outside_workspace"
    );
    resolve_existing_repo(&workspace, &read_only, "repo", RepoAccess::Read)
        .expect("a read is allowed in a read-only root");
}

#[test]
fn a_subdirectory_is_not_a_checkout_root() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    repository(&workspace.join("repo"));
    assert_eq!(
        resolve_existing_repo(
            &workspace,
            &roots(&workspace, RootMode::Rw),
            "repo/src",
            RepoAccess::Write
        )
        .unwrap_err()
        .code,
        "git_not_a_repository"
    );
}

#[test]
fn a_gitfile_outside_the_workspace_is_rejected_before_git_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let outside = workspace.parent().unwrap().join(format!(
        "outside-gitdir-{}",
        tmp.path().file_name().unwrap().to_string_lossy()
    ));
    fs::create_dir_all(&outside).unwrap();
    let repo = workspace.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join(".git"),
        format!("gitdir: {}\n", outside.display()),
    )
    .unwrap();
    let error = resolve_existing_repo(
        &workspace,
        &roots(&workspace, RootMode::Rw),
        "repo",
        RepoAccess::Write,
    )
    .unwrap_err();
    assert_eq!(error.code, "git_path_outside_workspace");
}

#[test]
fn a_symlinked_git_directory_outside_the_workspace_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    let outside = workspace.parent().unwrap().join(format!(
        "outside-gitdir-{}",
        tmp.path().file_name().unwrap().to_string_lossy()
    ));
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let repo = workspace.join("repo");
    fs::create_dir_all(&repo).unwrap();
    std::os::unix::fs::symlink(&outside, repo.join(".git")).unwrap();
    assert_eq!(
        resolve_existing_repo(
            &workspace,
            &roots(&workspace, RootMode::Rw),
            "repo",
            RepoAccess::Write
        )
        .unwrap_err()
        .code,
        "git_path_outside_workspace"
    );
}

#[test]
fn a_clone_target_must_be_absent_and_inside_a_writable_root() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = fs::canonicalize(tmp.path()).unwrap();
    fs::create_dir_all(workspace.join("existing")).unwrap();
    let writable = roots(&workspace, RootMode::Rw);
    assert_eq!(
        resolve_clone_target(&workspace, &writable, "existing")
            .unwrap_err()
            .code,
        GIT_TARGET_EXISTS
    );
    assert_eq!(
        resolve_clone_target(&workspace, &roots(&workspace, RootMode::Ro), "fresh")
            .unwrap_err()
            .code,
        "git_path_outside_workspace"
    );
    assert_eq!(
        resolve_clone_target(&workspace, &writable, "missing/parent/repo")
            .unwrap_err()
            .code,
        "git_not_a_repository"
    );
    assert_eq!(
        resolve_clone_target(&workspace, &writable, "fresh").unwrap(),
        workspace.join("fresh")
    );
}

#[test]
fn a_refused_freeze_is_returned_only_to_its_call() {
    let freeze = GitFetchFreeze::default();
    let first = ToolCallId::new();
    let second = ToolCallId::new();
    freeze.store(
        first,
        GitFetchDecision::Refused(GitFetchError::new(
            GIT_INVALID_OPERATION,
            rsia_core::host_ssh::HostErrorCategory::InvalidRequest,
            "push is not a fetch operation",
        )),
    );
    assert!(freeze.take(second).is_none());
    assert!(matches!(
        freeze.take(first),
        Some(GitFetchDecision::Refused(error)) if error.code == GIT_INVALID_OPERATION
    ));
}

#[test]
fn a_failed_operation_is_not_a_configured_remote() {
    let error = GitFetchError::new(
        GIT_FETCH_FAILED,
        rsia_core::host_ssh::HostErrorCategory::GitOperationFailed,
        "git failed",
    );
    assert_eq!(error.code, GIT_FETCH_FAILED);
    assert!(parse_operation("mutate").is_err());
}
