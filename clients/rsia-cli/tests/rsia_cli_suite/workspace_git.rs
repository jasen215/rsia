#![allow(dead_code, unused_imports)]
//! Git-root discovery (spec 40 §3 step 4).

use std::path::PathBuf;

use rsia_cli::workspace::git_root;
use tempfile::TempDir;

fn canonical(path: PathBuf) -> PathBuf {
    std::fs::canonicalize(path).expect("canonical")
}

fn deep_project(temp: &TempDir) -> (PathBuf, PathBuf) {
    let project = temp.path().join("project");
    let deep = project.join("src/deep");
    std::fs::create_dir_all(&deep).expect("deep");
    (canonical(project), canonical(deep))
}

#[test]
fn git_root_stops_at_the_directory_holding_dot_git() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (project, deep) = deep_project(&temp);
    std::fs::create_dir(project.join(".git")).expect("git dir");

    assert_eq!(git_root(&deep).expect("git root"), project);
}

#[test]
fn a_dot_git_file_counts_as_a_worktree_root() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (project, _) = deep_project(&temp);
    let src = project.join("src");
    std::fs::write(project.join(".git"), "gitdir: /elsewhere\n").expect("git file");

    assert_eq!(git_root(&src).expect("git root"), project);
}

#[test]
fn no_git_ancestor_is_none() {
    let temp = tempfile::tempdir().expect("tempdir");
    let plain = temp.path().join("plain");
    std::fs::create_dir_all(&plain).expect("plain");

    assert!(git_root(&plain).is_none());
}
