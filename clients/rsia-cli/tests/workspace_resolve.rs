//! The resolution order and its gates (spec 40 §3-§5).

use std::path::{Path, PathBuf};

use rsia_cli::workspace::{
    Catalog, Profile, ResolutionError, ResolutionInput, WorkspaceMode, WorkspaceResolution,
    cwd_outside_hint, resolve,
};
use rsia_protocol::workspace_list::{WorkspaceEntry, WorkspaceListFile, WorkspaceRootRecord};
use rsia_protocol::{RootMode, Timestamp, WorkspaceId};
use tempfile::TempDir;

const PROJ: &str = "workspace-a";
const OTHER: &str = "workspace-b";

fn id(text: &str) -> WorkspaceId {
    WorkspaceId::parse(text).expect("id")
}

type RootSpec<'a> = (&'a Path, bool);
type EntrySpec<'a> = (&'a str, &'a str, &'a [RootSpec<'a>], u64);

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
            .map(|(workspace_id, name, roots, generation)| WorkspaceEntry {
                workspace_id: id(workspace_id),
                name: (*name).to_string(),
                primary_root: roots
                    .iter()
                    .find(|(_, primary)| *primary)
                    .map_or_else(String::new, |(path, _)| path.display().to_string()),
                roots: roots
                    .iter()
                    .map(|(path, primary)| WorkspaceRootRecord {
                        path: path.display().to_string(),
                        mode: RootMode::Rw,
                        primary: *primary,
                    })
                    .collect(),
                default_agent_id: None,
                generation: *generation,
                created_at: Timestamp::from_millis(0),
            })
            .collect();
        let file = WorkspaceListFile {
            version: 1,
            revision: 1,
            workspaces,
            aliases: None,
        };
        std::fs::write(
            self.root().join("workspaces/workspace_list.json"),
            serde_json::to_string_pretty(&file).expect("json"),
        )
        .expect("list");
    }

    fn marker(&self, project: &Path, id: WorkspaceId) {
        let dir = project.join(".rsia");
        std::fs::create_dir_all(&dir).expect("marker dir");
        std::fs::write(
            dir.join("WORKSPACE.md"),
            format!("---\nschema: rsia.workspace-marker/v1\nworkspace_id: {id}\n---\n"),
        )
        .expect("marker");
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
fn an_unlisted_directory_resolves_to_an_ephemeral_workspace() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = dir.path().join("loose");
    std::fs::create_dir_all(&project).expect("loose");
    let catalog = Catalog::load(dir.path()).expect("catalog");
    let profile = Profile::default();

    let out = resolve(&input(&profile, None, None, &project), &catalog).expect("resolve");
    let WorkspaceResolution::Ephemeral(ephemeral) = out else {
        panic!("expected ephemeral, found {out:?}")
    };
    assert_eq!(
        ephemeral.id,
        WorkspaceId::ephemeral(&canonical(&project).to_string_lossy())
    );
    assert_eq!(ephemeral.cwd, canonical(&project));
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
    let WorkspaceResolution::Ephemeral(ephemeral) = out else {
        panic!("expected ephemeral, found {out:?}")
    };
    assert_eq!(ephemeral.primary_root, canonical(&repo));
    assert_eq!(ephemeral.cwd, canonical(&repo.join("sub")));
}

#[test]
fn explicit_flag_wins_over_everything_else() {
    let fixture = Fixture::new();
    let first = fixture.dir("first");
    let second = fixture.dir("second");
    fixture.write(&[
        (PROJ, "proj", &[(&first, true)], 1),
        (OTHER, "other", &[(&second, true)], 1),
    ]);
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();

    let out = resolve(
        &input(&profile, Some("other"), Some("proj"), second.as_path()),
        &catalog,
    )
    .expect("resolve");
    assert!(matches!(out, WorkspaceResolution::Explicit(found) if found == id(OTHER)));
}

#[test]
fn the_environment_is_second() {
    let fixture = Fixture::new();
    let root = fixture.dir("env");
    fixture.write(&[(PROJ, "env-name", &[(&root, true)], 1)]);
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();
    let elsewhere = fixture.dir("elsewhere");

    let out = resolve(
        &input(&profile, None, Some("env-name"), &elsewhere),
        &catalog,
    )
    .expect("resolve");
    assert!(matches!(out, WorkspaceResolution::FromEnv(found) if found == id(PROJ)));
}

#[test]
fn a_registered_root_resolves_without_a_marker() {
    let fixture = Fixture::new();
    let primary = fixture.dir("proj");
    std::fs::create_dir_all(primary.join("src")).expect("src");
    fixture.write(&[(PROJ, "proj", &[(&primary, true)], 1)]);
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();

    let out =
        resolve(&input(&profile, None, None, &primary.join("src")), &catalog).expect("resolve");
    assert_eq!(
        out,
        WorkspaceResolution::FromRegistryRoot {
            id: id(PROJ),
            matched: primary.clone()
        }
    );
    assert_eq!(out.id(), Some(id(PROJ)));
    assert_eq!(out.source_label(), "registry-root");
}

#[test]
fn the_longest_root_wins() {
    let fixture = Fixture::new();
    let work = fixture.dir("work");
    let proj = fixture.dir("work/proj");
    std::fs::create_dir_all(proj.join("src")).expect("src");
    fixture.write(&[
        (OTHER, "work", &[(&work, true)], 1),
        (PROJ, "proj", &[(&proj, true)], 1),
    ]);
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();

    let out = resolve(&input(&profile, None, None, &proj.join("src")), &catalog).expect("resolve");
    assert_eq!(out.id(), Some(id(PROJ)));
}

#[test]
fn a_symlinked_cwd_matches_its_real_root() {
    let fixture = Fixture::new();
    let primary = fixture.dir("proj");
    std::fs::create_dir_all(primary.join("src")).expect("src");
    fixture.write(&[(PROJ, "proj", &[(&primary, true)], 1)]);
    let link = fixture.temp.path().join("link");
    std::os::unix::fs::symlink(&primary, &link).expect("symlink");
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();

    let out = resolve(&input(&profile, None, None, &link.join("src")), &catalog).expect("resolve");
    assert_eq!(out.id(), Some(id(PROJ)));
}

#[test]
fn a_text_prefix_sibling_resolves_to_an_ephemeral_workspace() {
    let fixture = Fixture::new();
    let primary = fixture.dir("proj");
    let sibling = fixture.dir("proj2");
    fixture.write(&[(PROJ, "proj", &[(&primary, true)], 1)]);
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();

    let out = resolve(&input(&profile, None, None, &sibling), &catalog).expect("resolve");
    assert!(matches!(out, WorkspaceResolution::Ephemeral(_)));
}

#[test]
fn a_git_root_matches_a_listed_workspace() {
    let fixture = Fixture::new();
    let primary = fixture.dir("proj");
    std::fs::create_dir_all(primary.join("src")).expect("src");
    std::fs::create_dir(primary.join(".git")).expect("git");
    let alias = fixture.temp.path().join("alias");
    std::os::unix::fs::symlink(fixture.temp.path(), &alias).expect("symlink");
    let stored = alias.join("proj");
    fixture.write(&[(PROJ, "proj", &[(&stored, true)], 1)]);
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();

    let out =
        resolve(&input(&profile, None, None, &stored.join("src")), &catalog).expect("resolve");
    assert!(matches!(out, WorkspaceResolution::FromGitRoot { id: found, .. } if found == id(PROJ)));
}

#[test]
fn a_marker_selects_its_workspace() {
    let fixture = Fixture::new();
    let project = fixture.dir("proj");
    std::fs::create_dir_all(project.join("src")).expect("src");
    let alias = fixture.temp.path().join("alias");
    std::os::unix::fs::symlink(fixture.temp.path(), &alias).expect("symlink");
    let stored = alias.join("proj");
    fixture.write(&[(PROJ, "proj", &[(&stored, true)], 1)]);
    fixture.marker(&project, id(PROJ));
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();

    let out =
        resolve(&input(&profile, None, None, &stored.join("src")), &catalog).expect("resolve");
    assert!(matches!(out, WorkspaceResolution::FromMarker { id: found, .. } if found == id(PROJ)));
}

#[test]
fn an_unregistered_marker_id_is_an_error_with_an_add_hint() {
    let fixture = Fixture::new();
    let project = fixture.dir("proj");
    std::fs::create_dir_all(project.join("src")).expect("src");
    fixture.marker(&project, id(OTHER));
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();

    let error = resolve(&input(&profile, None, None, &project), &catalog).expect_err("marker");
    assert!(matches!(error, ResolutionError::MarkerUnregistered { .. }));
    assert!(error.to_string().contains("workspace add"));
    assert_eq!(error.exit_code(), 2);
}

#[test]
fn a_copied_marker_is_refused() {
    let fixture = Fixture::new();
    let registered = fixture.dir("registered");
    let project = fixture.dir("project");
    std::fs::create_dir_all(project.join("src")).expect("src");
    fixture.write(&[(PROJ, "proj", &[(&registered, true)], 1)]);
    fixture.marker(&project, id(PROJ));
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();

    let error = resolve(&input(&profile, None, None, &project), &catalog).expect_err("copied");
    assert!(
        matches!(&error, ResolutionError::MarkerMismatch { id: found, .. } if found == &id(PROJ))
    );
    assert!(error.to_string().contains("workspace add"));
}

#[test]
fn a_copied_marker_is_refused_when_only_an_auxiliary_root_is_missing() {
    let fixture = Fixture::new();
    let primary = fixture.dir("primary");
    let aux = fixture.dir("aux");
    let project = fixture.dir("project");
    fixture.write(&[(PROJ, "proj", &[(&primary, true), (&aux, false)], 1)]);
    std::fs::remove_dir_all(&aux).expect("remove aux");
    fixture.marker(&project, id(PROJ));
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();

    let error = resolve(&input(&profile, None, None, &project), &catalog).expect_err("copied");
    assert!(matches!(error, ResolutionError::MarkerMismatch { .. }));
}

#[test]
fn a_marker_on_a_renamed_root_is_reported_as_missing() {
    let fixture = Fixture::new();
    let old = fixture.dir("proj");
    let moved = fixture.dir("moved");
    fixture.write(&[(PROJ, "proj", &[(&old, true)], 1)]);
    fixture.marker(&moved, id(PROJ));
    std::fs::remove_dir_all(&old).expect("remove old root");
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();

    let out = resolve(&input(&profile, None, None, &moved), &catalog).expect("resolve");
    assert!(
        matches!(&out, WorkspaceResolution::RootMissing { id: found, .. } if found == &id(PROJ))
    );
}

#[test]
fn the_profile_default_is_the_last_resort() {
    let fixture = Fixture::new();
    let root = fixture.dir("proj");
    fixture.write(&[(PROJ, "proj", &[(&root, true)], 1)]);
    let elsewhere = fixture.dir("elsewhere");
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile {
        default_workspace_id: Some(id(PROJ)),
        ..Profile::default()
    };

    let out = resolve(&input(&profile, None, None, &elsewhere), &catalog).expect("resolve");
    assert_eq!(out, WorkspaceResolution::FromProfileDefault(id(PROJ)));
}

#[test]
fn no_match_and_no_default_is_ephemeral() {
    let fixture = Fixture::new();
    let root = fixture.dir("proj");
    let elsewhere = fixture.dir("elsewhere");
    fixture.write(&[(PROJ, "proj", &[(&root, true)], 1)]);
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();

    let out = resolve(&input(&profile, None, None, &elsewhere), &catalog).expect("resolve");
    let WorkspaceResolution::Ephemeral(ephemeral) = out else {
        panic!("expected ephemeral, found {out:?}")
    };
    assert_eq!(ephemeral.cwd, elsewhere);
}

#[test]
fn a_default_that_is_not_listed_is_ignored() {
    let fixture = Fixture::new();
    let root = fixture.dir("proj");
    let elsewhere = fixture.dir("elsewhere");
    fixture.write(&[(PROJ, "proj", &[(&root, true)], 1)]);
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile {
        default_workspace_id: Some(id(OTHER)),
        ..Profile::default()
    };

    let out = resolve(&input(&profile, None, None, &elsewhere), &catalog).expect("resolve");
    assert!(matches!(out, WorkspaceResolution::Ephemeral(_)));
}

#[test]
fn fixed_mode_refuses_another_workspace() {
    let fixture = Fixture::new();
    let first = fixture.dir("first");
    let second = fixture.dir("second");
    fixture.write(&[
        (PROJ, "first", &[(&first, true)], 1),
        (OTHER, "other", &[(&second, true)], 1),
    ]);
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile {
        default_workspace_id: Some(id(PROJ)),
        workspace_mode: WorkspaceMode::Fixed,
        ..Profile::default()
    };

    let error =
        resolve(&input(&profile, Some("other"), None, &second), &catalog).expect_err("fixed");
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
fn fixed_mode_accepts_its_default() {
    let fixture = Fixture::new();
    let root = fixture.dir("proj");
    let elsewhere = fixture.dir("elsewhere");
    fixture.write(&[(PROJ, "proj", &[(&root, true)], 1)]);
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile {
        default_workspace_id: Some(id(PROJ)),
        workspace_mode: WorkspaceMode::Fixed,
        ..Profile::default()
    };

    let out = resolve(&input(&profile, None, None, &elsewhere), &catalog).expect("resolve");
    assert_eq!(out.id(), Some(id(PROJ)));
}

#[test]
fn a_missing_root_is_reported_not_hidden() {
    let fixture = Fixture::new();
    let primary = fixture.dir("proj");
    let elsewhere = fixture.dir("elsewhere");
    fixture.write(&[(PROJ, "proj", &[(&primary, true)], 1)]);
    std::fs::remove_dir_all(&primary).expect("remove root");
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let profile = Profile::default();

    let out = resolve(
        &input(&profile, Some(&id(PROJ).to_string()), None, &elsewhere),
        &catalog,
    )
    .expect("resolve");
    assert!(
        matches!(&out, WorkspaceResolution::RootMissing { id: found, .. } if found == &id(PROJ))
    );
    let WorkspaceResolution::RootMissing { path, .. } = out else {
        unreachable!()
    };
    assert_eq!(path, primary);
}

#[test]
fn cwd_outside_every_root_is_a_hint() {
    let fixture = Fixture::new();
    let root = fixture.dir("proj");
    let outside = fixture.dir("outside");
    fixture.write(&[(PROJ, "proj", &[(&root, true)], 1)]);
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
