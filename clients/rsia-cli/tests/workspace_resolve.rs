#![allow(dead_code, unused_imports)]
//! The resolution order and its gates (spec 40 §3-§5).

use std::path::{Path, PathBuf};

use rsia_cli::workspace::{
    Catalog, Profile, ResolutionError, ResolutionInput, WorkspaceMode, WorkspaceResolution,
    cwd_outside_hint, git_root, resolve,
};
use rsia_protocol::workspace_list::{WorkspaceEntry, WorkspaceListFile};
use rsia_protocol::{Timestamp, WorkspaceId};
use tempfile::TempDir;

const PROJ: &str = "workspace-a";
const OTHER: &str = "workspace-b";

fn id(text: &str) -> WorkspaceId {
    WorkspaceId::parse(text).expect("id")
}

type EntrySpec<'a> = (&'a str, &'a str, &'a Path);

struct Fixture {
    temp: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(temp.path().join("data/workspaces")).expect("workspaces");
        Self { temp }
    }

    fn root(&self) -> PathBuf {
        self.temp.path().join("data")
    }

    fn dir(&self, name: &str) -> PathBuf {
        let path = self.temp.path().join(name);
        std::fs::create_dir_all(&path).expect("dir");
        std::fs::canonicalize(path).expect("canonical")
    }

    fn write(&self, entries: &[EntrySpec<'_>]) {
        let workspaces = entries
            .iter()
            .map(|(workspace_id, name, path)| WorkspaceEntry {
                workspace_id: id(workspace_id),
                name: (*name).to_string(),
                path: path.display().to_string(),
                added_at: Timestamp::from_millis(0),
            })
            .collect();
        let file = WorkspaceListFile {
            version: 2,
            revision: 1,
            workspaces,
        };
        std::fs::write(
            self.root().join("workspaces/workspace_list.json"),
            serde_json::to_string_pretty(&file).expect("json"),
        )
        .expect("list");
    }
}

fn input<'a>(
    profile: &'a Profile,
    explicit: Option<&'a str>,
    env: Option<&'a str>,
    cwd: &'a Path,
) -> ResolutionInput<'a> {
    ResolutionInput {
        cwd,
        explicit,
        env,
        profile,
    }
}

fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).expect("canonical")
}

#[test]
fn an_unlisted_directory_resolves_to_a_path_workspace() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = dir.path().join("loose");
    std::fs::create_dir_all(&project).expect("loose");
    let catalog = Catalog::load(dir.path()).expect("catalog");
    let profile = Profile::default();

    let out = resolve(&input(&profile, None, None, &project), &catalog).expect("resolve");
    let canonical_project = canonical(&project);
    assert_eq!(
        out,
        WorkspaceResolution::FromPath {
            root: canonical_project.clone(),
            cwd: canonical_project
        }
    );
}

#[test]
fn an_implicit_git_subdirectory_sends_only_its_actual_cwd() {
    let fixture = Fixture::new();
    let repo = fixture.dir("repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let sub = fixture.dir("repo/sub");
    let out = resolve(
        &input(&Profile::default(), None, None, &sub),
        &Catalog::default(),
    )
    .unwrap();
    assert_eq!(out.session_target(&sub), (None, sub));
}

#[test]
fn a_follow_profile_from_another_root_targets_the_default_path() {
    let fixture = Fixture::new();
    let root = fixture.dir("default");
    let elsewhere = fixture.dir("elsewhere");
    let profile = Profile {
        default_workspace: Some(root.clone()),
        ..Profile::default()
    };
    let out = resolve(
        &input(&profile, None, None, &elsewhere),
        &Catalog::default(),
    )
    .unwrap();
    assert_eq!(out.session_target(&elsewhere), (None, root));
}

#[test]
fn a_follow_profile_preserves_a_git_subdirectory_cwd() {
    let fixture = Fixture::new();
    let root = fixture.dir("repo");
    std::fs::create_dir_all(root.join(".git")).unwrap();
    let sub = fixture.dir("repo/sub");
    let profile = Profile {
        default_workspace: Some(root.clone()),
        workspace_mode: WorkspaceMode::Fixed,
        ..Profile::default()
    };
    let out = resolve(&input(&profile, None, None, &sub), &Catalog::default()).unwrap();
    assert_eq!(out.session_target(&sub), (None, sub));
}

#[test]
fn git_subdirectory_resolves_to_the_repo_root_identity() {
    let dir = tempfile::tempdir().expect("tempdir");
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join(".git")).expect("git");
    std::fs::create_dir_all(repo.join("sub")).expect("sub");
    let catalog = Catalog::load(dir.path()).expect("catalog");
    let profile = Profile::default();

    let out = resolve(&input(&profile, None, None, &repo.join("sub")), &catalog).expect("resolve");
    let canonical_repo = canonical(&repo);
    assert_eq!(
        out,
        WorkspaceResolution::FromPath {
            root: canonical_repo,
            cwd: canonical(&repo.join("sub"))
        }
    );
}

#[test]
fn explicit_flag_wins_over_everything_else() {
    let fixture = Fixture::new();
    let first = fixture.dir("first");
    let second = fixture.dir("second");
    fixture.write(&[(PROJ, "proj", &first), (OTHER, "other", &second)]);
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();

    let out = resolve(
        &input(&profile, Some(OTHER), Some("proj"), second.as_path()),
        &catalog,
    )
    .expect("resolve");
    assert!(matches!(out, WorkspaceResolution::Explicit(found) if found == id(OTHER)));
}

#[test]
fn the_environment_is_second() {
    let fixture = Fixture::new();
    let root = fixture.dir("env");
    fixture.write(&[(PROJ, "env name", &root)]);
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();
    let elsewhere = fixture.dir("elsewhere");

    let out = resolve(
        &input(&profile, None, Some("env name"), &elsewhere),
        &catalog,
    )
    .expect("resolve");
    assert!(matches!(out, WorkspaceResolution::FromEnv(found) if found == id(PROJ)));
}

#[test]
fn a_corrupt_display_list_does_not_block_path_or_id_resolution() {
    let fixture = Fixture::new();
    let project = fixture.dir("proj");
    std::fs::write(
        fixture.root().join("workspaces/workspace_list.json"),
        "{not valid json",
    )
    .expect("corrupt");
    let catalog = Catalog::default();
    let profile = Profile::default();

    let by_cwd = resolve(&input(&profile, None, None, &project), &catalog).expect("cwd");
    assert_eq!(by_cwd.session_target(&project), (None, project.clone()));

    let by_path =
        resolve(&input(&profile, project.to_str(), None, &project), &catalog).expect("path");
    assert_eq!(
        by_path,
        WorkspaceResolution::Explicit(WorkspaceId::ephemeral(&project.to_string_lossy()))
    );

    let by_id = resolve(&input(&profile, Some(PROJ), None, &project), &catalog).expect("id");
    assert_eq!(by_id, WorkspaceResolution::Explicit(id(PROJ)));
}

#[test]
fn fixed_mode_refuses_another_workspace() {
    let fixture = Fixture::new();
    let first = fixture.dir("first");
    let second = fixture.dir("second");
    fixture.write(&[(PROJ, "first", &first), (OTHER, "other", &second)]);
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile {
        default_workspace_id: Some(id(PROJ)),
        workspace_mode: WorkspaceMode::Fixed,
        ..Profile::default()
    };

    let error = resolve(&input(&profile, Some(OTHER), None, &second), &catalog).expect_err("fixed");
    assert!(matches!(
        error,
        ResolutionError::Forbidden {
            reason: "workspace_fixed",
            ..
        }
    ));
    assert_eq!(error.exit_code(), 4);
}

#[test]
fn fixed_mode_accepts_its_default_path() {
    let fixture = Fixture::new();
    let root = fixture.dir("proj");
    let elsewhere = fixture.dir("elsewhere");
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile {
        default_workspace: Some(root.clone()),
        workspace_mode: WorkspaceMode::Fixed,
        ..Profile::default()
    };

    let error = resolve(&input(&profile, None, None, &elsewhere), &catalog)
        .expect_err("fixed cwd is rejected");
    assert!(matches!(
        error,
        rsia_cli::workspace::ResolutionError::Forbidden {
            reason: "workspace_fixed",
            ..
        }
    ));
}

#[test]
fn cwd_outside_every_root_is_a_hint() {
    let fixture = Fixture::new();
    let root = fixture.dir("proj");
    let outside = fixture.dir("outside");
    fixture.write(&[(PROJ, "proj", &root)]);
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let entry = catalog.get(id(PROJ)).expect("entry");

    assert!(
        cwd_outside_hint(entry, &outside)
            .expect("hint")
            .contains("outside workspace")
    );
    assert!(cwd_outside_hint(entry, &root).is_none());
}

#[test]
fn a_missing_cwd_is_an_invalid_path() {
    let fixture = Fixture::new();
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();
    let gone = fixture.temp.path().join("gone");

    let error = resolve(&input(&profile, None, None, &gone), &catalog).expect_err("missing cwd");
    assert!(matches!(
        error,
        ResolutionError::InvalidPath {
            reason: "not_found",
            ..
        }
    ));
    assert_eq!(error.exit_code(), 2);
}

#[test]
fn a_leftover_marker_is_ignored_and_kept() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = dir.path().join("loose");
    std::fs::create_dir_all(project.join(".rsia")).expect("project");
    std::fs::write(
        project.join(".rsia/WORKSPACE.md"),
        format!(
            "---\nschema: rsia.workspace-marker/v1\nworkspace_id: {}\n---\n",
            id(PROJ)
        ),
    )
    .expect("legacy marker");
    let project = canonical(&project);
    assert!(
        git_root(&project).is_none(),
        "the fixture must not be inside a git tree"
    );
    let catalog = Catalog::load(dir.path()).expect("catalog");
    let profile = Profile::default();

    let out = resolve(&input(&profile, None, None, &project), &catalog).expect("resolve");
    assert_eq!(
        out,
        WorkspaceResolution::FromPath {
            root: project.clone(),
            cwd: project.clone()
        }
    );
    assert!(
        project.join(".rsia/WORKSPACE.md").is_file(),
        "the marker file belongs to the user; rsia must not delete it"
    );
}

#[test]
fn a_renamed_directory_resolves_to_its_new_path_identity() {
    let fixture = Fixture::new();
    let old = fixture.dir("proj");
    fixture.write(&[(PROJ, "proj", &old)]);
    let renamed = fixture.temp.path().join("proj-renamed");
    std::fs::rename(&old, &renamed).expect("rename");
    let renamed = canonical(&renamed);
    assert!(
        git_root(&renamed).is_none(),
        "the fixture must not be inside a git tree"
    );
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();

    let out = resolve(&input(&profile, None, None, &renamed), &catalog).expect("resolve");
    assert_eq!(
        out,
        WorkspaceResolution::FromPath {
            root: renamed.clone(),
            cwd: renamed
        }
    );
}
