//! Handle classification and resolution (spec 40 §4).

use std::path::{Path, PathBuf};

use rsia_cli::workspace::{
    Catalog, RawHandle, ResolutionError, classify, resolve_handle, resolve_handle_with,
};
use rsia_protocol::workspace_list::{WorkspaceEntry, WorkspaceListFile, WorkspaceRootRecord};
use rsia_protocol::{RootMode, Timestamp, WorkspaceId};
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

    fn write(&self, entries: &[(&str, &str, &[&Path])]) {
        let workspaces = entries
            .iter()
            .enumerate()
            .map(
                |(entry_index, (workspace_id, name, roots))| WorkspaceEntry {
                    trust: rsia_protocol::WorkspaceTrust::Untrusted,
                    workspace_id: id(workspace_id),
                    name: (*name).to_string(),
                    primary_root: roots[0].display().to_string(),
                    roots: roots
                        .iter()
                        .enumerate()
                        .map(|(index, path)| WorkspaceRootRecord {
                            path: path.display().to_string(),
                            mode: RootMode::Rw,
                            primary: index == 0,
                        })
                        .collect(),
                    default_agent_id: None,
                    generation: 1,
                    created_at: Timestamp::from_millis(entry_index as i64),
                },
            )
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
    fixture.write(&[(PROJ, "v1.2", &[&root])]);

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let found = resolve_handle(&catalog, "v1.2").expect("resolve");
    assert_eq!(found, catalog.by_name("v1.2")[0].id);
}

#[test]
fn a_path_looking_name_wins_over_the_path() {
    let fixture = Fixture::new();
    let root = fixture.dir("proj");
    fixture.write(&[(PROJ, "./proj", &[&root])]);

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    assert_eq!(
        resolve_handle(&catalog, "./proj").expect("name first"),
        id(PROJ)
    );
}

#[test]
fn an_absolute_path_resolves_by_root() {
    let fixture = Fixture::new();
    let primary = fixture.dir("proj");
    fixture.write(&[(PROJ, "Proj", &[&primary])]);

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    assert_eq!(
        resolve_handle(&catalog, primary.to_str().expect("utf8")).expect("resolve"),
        id(PROJ)
    );
}

#[test]
fn a_tilde_path_expands_against_home() {
    let fixture = Fixture::new();
    let home = fixture.dir("home");
    let project = home.join("proj");
    std::fs::create_dir_all(&project).expect("project");
    let project = std::fs::canonicalize(project).expect("canonical");
    fixture.write(&[(PROJ, "Proj", &[&project])]);

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    assert_eq!(
        resolve_handle_with(&catalog, "~/proj", Some(&home)).expect("resolve"),
        id(PROJ)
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
fn a_relative_path_handle_is_invalid() {
    let fixture = Fixture::new();
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let error = resolve_handle(&catalog, "./proj").expect_err("relative");
    assert_eq!(error.exit_code(), 2);
    assert!(matches!(
        error,
        ResolutionError::InvalidPath {
            reason: "not_absolute",
            ..
        }
    ));
}

#[test]
fn a_path_that_is_not_registered_is_unregistered() {
    let fixture = Fixture::new();
    let other = fixture.dir("elsewhere");
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let error = resolve_handle(&catalog, other.to_str().expect("utf8")).expect_err("unregistered");
    assert!(matches!(error, ResolutionError::UnregisteredPath { .. }));
    assert!(error.to_string().contains("workspace add"));
}

#[test]
fn an_unknown_name_is_unknown() {
    let fixture = Fixture::new();
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    assert!(matches!(
        resolve_handle(&catalog, "nobody"),
        Err(ResolutionError::UnknownHandle { .. })
    ));
}

#[test]
fn a_duplicate_name_resolves_to_the_newest_entry() {
    let fixture = Fixture::new();
    let first = fixture.dir("first");
    let second = fixture.dir("second");
    fixture.write(&[(PROJ, "Same", &[&first]), (SHARED, "Same", &[&second])]);

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    assert_eq!(
        resolve_handle(&catalog, "Same").expect("newest"),
        id(SHARED)
    );
}

#[test]
fn a_handle_naming_a_missing_id_is_unknown() {
    let fixture = Fixture::new();
    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    assert!(matches!(
        resolve_handle(&catalog, OTHER),
        Err(ResolutionError::UnknownHandle { .. })
    ));
}

#[test]
fn root_mode_is_not_part_of_the_handle() {
    // Guards the fixture: a `ro` root still resolves by path.
    let fixture = Fixture::new();
    let root = fixture.dir("ro");
    let file = WorkspaceListFile {
        version: 1,
        revision: 1,
        workspaces: vec![WorkspaceEntry {
            trust: rsia_protocol::WorkspaceTrust::Untrusted,
            workspace_id: id(PROJ),
            name: "Ro".into(),
            primary_root: root.display().to_string(),
            roots: vec![WorkspaceRootRecord {
                path: root.display().to_string(),
                mode: RootMode::Ro,
                primary: true,
            }],
            default_agent_id: None,
            generation: 1,
            created_at: Timestamp::from_millis(0),
        }],
        aliases: None,
    };
    std::fs::write(
        fixture.root().join("workspaces/workspace_list.json"),
        serde_json::to_string_pretty(&file).expect("json"),
    )
    .expect("list");

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    assert_eq!(
        catalog.get(id(PROJ)).expect("entry").roots[0].mode,
        RootMode::Ro
    );
    assert_eq!(
        resolve_handle(&catalog, root.to_str().expect("utf8")).expect("resolve"),
        id(PROJ)
    );
}
