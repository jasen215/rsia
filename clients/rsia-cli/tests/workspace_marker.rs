//! Marker and git-root discovery (spec 40 §3 steps 4-5).

use std::path::{Path, PathBuf};

use rsia_cli::workspace::{MarkerError, find_marker, git_root};
use rsia_protocol::WorkspaceId;
use tempfile::TempDir;

const PROJ: &str = "workspace-a";

fn id() -> WorkspaceId {
    WorkspaceId::parse(PROJ).expect("id")
}

fn canonical(path: PathBuf) -> PathBuf {
    std::fs::canonicalize(path).expect("canonical")
}

fn deep_project(temp: &TempDir) -> (PathBuf, PathBuf) {
    let project = temp.path().join("project");
    let deep = project.join("src/deep");
    std::fs::create_dir_all(&deep).expect("deep");
    (canonical(project), canonical(deep))
}

fn write_marker(project: &Path, text: &str) {
    let dir = project.join(".rsia");
    std::fs::create_dir_all(&dir).expect("marker dir");
    std::fs::write(dir.join("WORKSPACE.md"), text).expect("marker");
}

#[test]
fn finds_the_marker_in_a_parent_directory() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (project, deep) = deep_project(&temp);
    write_marker(
        &project,
        &format!(
            "---\nschema: rsia.workspace-marker/v1\nworkspace_id: {}\n---\n",
            id()
        ),
    );

    let found = find_marker(&deep).expect("walk").expect("marker");
    assert_eq!(found.workspace_id, id());
}

#[test]
fn extra_marker_fields_are_ignored() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (project, deep) = deep_project(&temp);
    write_marker(
        &project,
        &format!(
            "---\nschema: rsia.workspace-marker/v1\nworkspace_id: {}\nnotes: hello\n---\n# Project\n",
            id()
        ),
    );

    assert_eq!(
        find_marker(&deep)
            .expect("walk")
            .expect("marker")
            .workspace_id,
        id()
    );
}

#[test]
fn a_marker_with_the_wrong_schema_is_an_error() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (project, deep) = deep_project(&temp);
    write_marker(
        &project,
        &format!(
            "---\nschema: rsia.workspace/v1\nworkspace_id: {}\n---\n",
            id()
        ),
    );

    let error = find_marker(&deep).expect("walk").expect_err("schema");
    assert!(matches!(error, MarkerError::UnsupportedSchema { .. }));
    assert!(error.to_string().contains("marker"));
}

#[test]
fn a_marker_without_an_id_is_an_error() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (project, deep) = deep_project(&temp);
    write_marker(&project, "---\nschema: rsia.workspace-marker/v1\n---\n");

    let error = find_marker(&deep).expect("walk").expect_err("missing id");
    assert!(matches!(error, MarkerError::Corrupt { .. }));
}

#[test]
fn a_marker_without_front_matter_is_an_error() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (project, deep) = deep_project(&temp);
    write_marker(&project, "# Project\n");

    assert!(matches!(
        find_marker(&deep).expect("walk").expect_err("framing"),
        MarkerError::Corrupt { .. }
    ));
}

#[test]
fn a_crlf_marker_is_corrupt_not_accepted() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (project, deep) = deep_project(&temp);
    write_marker(
        &project,
        &format!(
            "---\r\nschema: rsia.workspace-marker/v1\r\nworkspace_id: {}\r\n---\r\n",
            id()
        ),
    );
    assert!(matches!(
        find_marker(&deep).expect("walk").expect_err("crlf"),
        MarkerError::Corrupt { .. }
    ));
}

#[test]
fn no_marker_up_to_the_root_is_none() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (_, deep) = deep_project(&temp);
    assert!(find_marker(&deep).is_none());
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
