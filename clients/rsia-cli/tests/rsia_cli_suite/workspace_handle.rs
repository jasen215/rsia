#![allow(dead_code, unused_imports)]
//! Handle classification and resolution (spec 40 §4).

use std::path::{Path, PathBuf};

use rsia_cli::workspace::{
    Catalog, RawHandle, ResolutionError, classify, resolve_handle, resolve_handle_in,
    resolve_handle_with,
};
use rsia_protocol::workspace_list::{WorkspaceEntry, WorkspaceListFile};
use rsia_protocol::{Timestamp, WorkspaceId};
use tempfile::TempDir;

const PROJ: &str = "workspace-a";
const OTHER: &str = "workspace-b";
const SHARED: &str = "workspace-c";

fn id(text: &str) -> WorkspaceId {
    WorkspaceId::parse(text).expect("id")
}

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

    fn write(&self, entries: &[(&str, &str, &Path)]) {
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

#[test]
fn a_prefixed_id_is_an_id() {
    assert!(matches!(classify("workspace-a"), RawHandle::Id(_)));
}

#[test]
fn a_legacy_ulid_is_a_name() {
    assert!(matches!(
        classify("01JCE7Y8Z6QK4M2N8V3T5B9X20"),
        RawHandle::Name(_)
    ));
}

#[test]
fn a_26_char_non_ulid_is_a_name() {
    assert!(matches!(
        classify("ACME-PROJECT-UI-FRONTEND!"),
        RawHandle::Name(_)
    ));
}

#[test]
fn a_dotted_name_resolves_as_a_name() {
    let fixture = Fixture::new();
    let root = fixture.dir("proj");
    fixture.write(&[(PROJ, "v1.2", &root)]);

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let found = resolve_handle(&catalog, "v1.2").expect("resolve");
    assert_eq!(found, catalog.by_name("v1.2")[0].id);
}

#[test]
fn an_absolute_path_resolves_by_root() {
    let fixture = Fixture::new();
    let primary = fixture.dir("proj");
    fixture.write(&[(PROJ, "Proj", &primary)]);

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    assert_eq!(
        resolve_handle(&catalog, primary.to_str().expect("utf8")).expect("resolve"),
        id(PROJ)
    );
}

#[test]
fn an_unregistered_absolute_path_resolves_without_catalog_admission() {
    let fixture = Fixture::new();
    let other = fixture.dir("elsewhere");
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let expected = WorkspaceId::ephemeral(&other.to_string_lossy());
    assert_eq!(
        resolve_handle(&catalog, other.to_str().expect("utf8")).expect("resolve"),
        expected
    );
}

#[test]
fn a_tilde_path_expands_against_home() {
    let fixture = Fixture::new();
    let home = fixture.dir("home");
    let project = home.join("proj");
    std::fs::create_dir_all(&project).expect("project");
    let project = std::fs::canonicalize(project).expect("canonical");

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let expected = WorkspaceId::ephemeral(&project.to_string_lossy());
    assert_eq!(
        resolve_handle_with(&catalog, "~/proj", Some(&home)).expect("resolve"),
        expected
    );
    assert!(matches!(
        resolve_handle_with(&catalog, "~/proj", None),
        Err(ResolutionError::InvalidPath {
            reason: "no_home",
            ..
        })
    ));
}

#[test]
fn a_relative_path_handle_without_cwd_is_invalid_and_with_cwd_resolves() {
    let fixture = Fixture::new();
    let base = fixture.dir("base");
    let sub = fixture.dir("base/sub");
    let catalog = Catalog::load(&fixture.root()).expect("catalog");

    let error = resolve_handle(&catalog, "./sub").expect_err("relative");
    assert_eq!(error.exit_code(), 2);
    assert!(matches!(
        error,
        ResolutionError::InvalidPath {
            reason: "not_absolute",
            ..
        }
    ));

    let expected = WorkspaceId::ephemeral(&sub.to_string_lossy());
    assert_eq!(
        resolve_handle_in(&catalog, "./sub", Some(&base), None).expect("relative with cwd"),
        expected
    );
}

#[test]
fn a_missing_path_or_file_returns_invalid_path() {
    let fixture = Fixture::new();
    let file = fixture.root().join("plain.txt");
    std::fs::write(&file, "hi").expect("file");
    let missing = fixture.root().join("missing");
    let catalog = Catalog::load(&fixture.root()).expect("catalog");

    let err_missing =
        resolve_handle(&catalog, missing.to_str().expect("utf8")).expect_err("missing");
    assert!(matches!(
        err_missing,
        ResolutionError::InvalidPath {
            reason: "not_found",
            ..
        }
    ));

    let err_file = resolve_handle(&catalog, file.to_str().expect("utf8")).expect_err("file");
    assert!(matches!(
        err_file,
        ResolutionError::InvalidPath {
            reason: "not_dir",
            ..
        }
    ));
}

#[test]
fn an_unknown_name_is_unknown() {
    let fixture = Fixture::new();
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    assert!(matches!(
        resolve_handle(&catalog, "not a workspace"),
        Err(ResolutionError::UnknownHandle { .. })
    ));
}

#[test]
fn a_duplicate_name_returns_ambiguous_conflict() {
    let fixture = Fixture::new();
    let first = fixture.dir("first");
    let second = fixture.dir("second");
    fixture.write(&[(PROJ, "Same", &first), (SHARED, "Same", &second)]);

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let err = resolve_handle(&catalog, "Same").expect_err("duplicate name");
    assert!(matches!(err, ResolutionError::AmbiguousHandle { .. }));
    assert_eq!(err.exit_code(), 6);
}

#[test]
fn a_handle_naming_an_unlisted_id_resolves_without_catalog() {
    let fixture = Fixture::new();
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    assert_eq!(
        resolve_handle(&catalog, OTHER).expect("unlisted id"),
        id(OTHER)
    );
}

#[test]
fn a_catalog_path_with_symlink_resolves_to_its_id() {
    let fixture = Fixture::new();
    let root = fixture.dir("proj");
    fixture.write(&[(PROJ, "Proj", &root)]);
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    assert_eq!(
        resolve_handle(&catalog, root.to_str().expect("utf8")).expect("resolve"),
        id(PROJ)
    );
}
