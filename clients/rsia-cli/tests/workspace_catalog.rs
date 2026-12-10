//! The read-only registry catalog the CLI resolver uses (spec 40 §3).

use std::path::{Path, PathBuf};

use rsia_cli::workspace::{Catalog, CatalogError, Profile, WorkspaceMode};
use rsia_protocol::workspace_list::{WorkspaceEntry, WorkspaceListFile, WorkspaceRootRecord};
use rsia_protocol::{AgentId, RootMode, Timestamp, WorkspaceId};
use tempfile::TempDir;

const PROJ: &str = "workspace-a";
const OTHER: &str = "workspace-b";
const AGENT: &str = "agent-a";
const AGENT_B: &str = "agent-b";

fn id(text: &str) -> WorkspaceId {
    WorkspaceId::parse(text).expect("workspace id")
}

fn agent(text: &str) -> AgentId {
    AgentId::parse(text).expect("agent id")
}

type RootSpec<'a> = (&'a Path, RootMode, bool);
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
                trust: rsia_protocol::WorkspaceTrust::Untrusted,
                workspace_id: id(workspace_id),
                name: (*name).to_string(),
                primary_root: roots
                    .iter()
                    .find(|(_, _, primary)| *primary)
                    .map_or_else(String::new, |(path, _, _)| path.display().to_string()),
                roots: roots
                    .iter()
                    .map(|(path, mode, primary)| WorkspaceRootRecord {
                        path: path.display().to_string(),
                        mode: *mode,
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

    fn write_agent(&self, id: AgentId, name: &str, mode: &str, default: Option<WorkspaceId>) {
        let mut table = format!("[agents.{id}]\nname = \"{name}\"\nworkspace_mode = \"{mode}\"\n");
        if let Some(id) = default {
            table.push_str(&format!("default_workspace_id = \"{id}\"\n"));
        }
        self.append_config(&table);
    }

    fn append_config(&self, table: &str) {
        let path = self.root().join("config.toml");
        let mut existing = std::fs::read_to_string(&path).unwrap_or_default();
        if !existing.is_empty() {
            existing.push('\n');
        }
        existing.push_str(table);
        std::fs::write(path, existing).expect("config.toml");
    }

    fn write_default_agent(&self, id: &str) {
        self.append_config(&format!("[agent]\ndefault_agent = \"{id}\"\n"));
    }
}

#[test]
fn catalog_reads_the_list_file_in_order() {
    let fixture = Fixture::new();
    let first = fixture.dir("first");
    let second = fixture.dir("second");
    fixture.write(&[
        (PROJ, "b", &[(&first, RootMode::Rw, true)], 1),
        (OTHER, "a", &[(&second, RootMode::Rw, true)], 1),
    ]);

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    assert_eq!(
        catalog
            .entries()
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        ["b", "a"]
    );
}

#[test]
fn loads_roots_primary_root_and_generation() {
    let fixture = Fixture::new();
    let primary = fixture.dir("proj");
    let aux = fixture.dir("aux");
    fixture.write(&[(
        PROJ,
        "Proj",
        &[(&primary, RootMode::Rw, true), (&aux, RootMode::Ro, false)],
        3,
    )]);

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let entry = catalog.get(id(PROJ)).expect("entry");
    assert_eq!((entry.name.as_str(), entry.generation), ("Proj", 3));
    assert_eq!(entry.primary_root, primary);
    assert_eq!(entry.roots[0].path, primary);
    assert!(entry.roots[0].primary);
    assert_eq!(entry.roots[1].mode, RootMode::Ro);
}

#[test]
fn a_corrupt_document_is_an_error() {
    let fixture = Fixture::new();
    let path = fixture.root().join("workspaces/workspace_list.json");
    std::fs::write(&path, "{not json").expect("corrupt doc");

    let error = Catalog::load(&fixture.root()).expect_err("corrupt");
    assert!(matches!(error, CatalogError::InvalidDocument { .. }));
}

#[test]
fn an_invalid_document_is_an_error() {
    let fixture = Fixture::new();
    let path = fixture.root().join("workspaces/workspace_list.json");
    let text = format!(
        r#"{{"version":1,"revision":1,"workspaces":[{{"workspace_id":"{PROJ}","name":"x","\
           primary_root":"relative","roots":[],"generation":1,"created_at":0}}]}}"#
    );
    std::fs::write(&path, text).expect("invalid doc");

    let error = Catalog::load(&fixture.root()).expect_err("invalid");
    assert!(matches!(error, CatalogError::InvalidDocument { .. }));
}

#[test]
fn name_lookup_is_case_insensitive_and_nfc_insensitive() {
    let fixture = Fixture::new();
    let root = fixture.dir("proj");
    fixture.write(&[(PROJ, "Caf\u{e9}", &[(&root, RootMode::Rw, true)], 1)]);

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    assert_eq!(catalog.by_name("CAFE\u{301}").len(), 1);
    assert_eq!(catalog.by_name("nobody").len(), 0);
}

#[test]
fn the_longest_registered_root_wins() {
    let fixture = Fixture::new();
    let work = fixture.dir("work");
    let proj = fixture.dir("work/proj");
    fixture.write(&[
        (OTHER, "Work", &[(&work, RootMode::Rw, true)], 1),
        (PROJ, "Proj", &[(&proj, RootMode::Rw, true)], 1),
    ]);
    let deep = proj.join("src");

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    let (entry, matched) = catalog.longest_root_match(&deep).expect("match");
    assert_eq!(matched, proj);
    assert_eq!(entry.id, id(PROJ));
    assert!(catalog.longest_canonical_root_match(&deep).is_some());
}

#[test]
fn a_sibling_path_with_a_shared_text_prefix_does_not_match() {
    let fixture = Fixture::new();
    let proj = fixture.dir("work/proj");
    fixture.write(&[(PROJ, "Proj", &[(&proj, RootMode::Rw, true)], 1)]);
    let sibling = fixture.dir("work/proj2");

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    assert!(catalog.longest_root_match(&sibling).is_none());
}

#[test]
fn a_missing_list_file_is_an_empty_catalog() {
    let fixture = Fixture::new();
    let catalog = Catalog::load(&fixture.root().join("absent")).expect("catalog");
    assert!(catalog.entries().is_empty());
}

#[test]
fn root_lookup_ignores_the_workspace_id() {
    let fixture = Fixture::new();
    let root = fixture.dir("ro");
    fixture.write(&[(PROJ, "Ro", &[(&root, RootMode::Ro, true)], 1)]);

    let catalog = Catalog::load(&fixture.root()).expect("catalog");
    assert_eq!(
        catalog.get(id(PROJ)).expect("entry").roots[0].mode,
        RootMode::Ro
    );
    assert_eq!(catalog.by_root(&root).len(), 1);
}

#[test]
fn profile_uses_the_single_configured_agent() {
    let fixture = Fixture::new();
    fixture.write_agent(agent(AGENT), "A", "fixed", Some(id(PROJ)));

    let profile = Profile::load(&fixture.root(), None).expect("profile");
    assert_eq!(profile.workspace_mode, WorkspaceMode::Fixed);
    assert_eq!(profile.default_workspace_id, Some(id(PROJ)));
    assert_eq!(profile.agent_id, Some(agent(AGENT)));
}

#[test]
fn profile_rejects_two_agents_without_a_default() {
    let fixture = Fixture::new();
    fixture.write_agent(agent(AGENT), "A", "follow", Some(id(PROJ)));
    fixture.write_agent(agent(AGENT_B), "B", "fixed", None);

    let error = Profile::load(&fixture.root(), None).expect_err("ambiguous");
    assert!(error.to_string().contains("multiple agents configured"));
}

#[test]
fn several_agents_without_a_default_are_ambiguous() {
    let fixture = Fixture::new();
    fixture.write_agent(agent(AGENT), "A", "follow", None);
    fixture.write_agent(agent(AGENT_B), "B", "follow", None);

    assert!(matches!(
        Profile::load(&fixture.root(), None),
        Err(CatalogError::AmbiguousAgent { .. })
    ));
}

#[test]
fn profile_uses_the_configured_default_agent() {
    let fixture = Fixture::new();
    fixture.write_agent(agent(AGENT), "A", "follow", Some(id(PROJ)));
    fixture.write_agent(agent(AGENT_B), "B", "fixed", None);
    fixture.write_default_agent(AGENT_B);

    let profile = Profile::load(&fixture.root(), None).expect("profile");
    assert_eq!(profile.agent_id, Some(agent(AGENT_B)));
    assert_eq!(profile.workspace_mode, WorkspaceMode::Fixed);
}

#[test]
fn profile_rejects_a_dangling_default_agent() {
    let fixture = Fixture::new();
    fixture.write_agent(agent(AGENT), "A", "follow", Some(id(PROJ)));
    fixture.write_default_agent(AGENT_B);

    let error = Profile::load(&fixture.root(), None).expect_err("dangling default");
    assert!(error.to_string().contains("agent.default_agent"));
}

#[test]
fn profile_reads_an_explicit_agent() {
    let fixture = Fixture::new();
    fixture.write_agent(agent(AGENT), "A", "follow", Some(id(PROJ)));

    let profile = Profile::load(&fixture.root(), Some(agent(AGENT))).expect("profile");
    assert_eq!(profile.agent_id, Some(agent(AGENT)));
    assert!(matches!(
        Profile::load(&fixture.root(), Some(agent(AGENT_B))),
        Err(CatalogError::InvalidDocument { .. })
    ));
}

#[test]
fn profile_reads_the_config_table() {
    let fixture = Fixture::new();
    fixture.write_agent(agent(AGENT), "A", "fixed", Some(id(PROJ)));

    let profile = Profile::load(&fixture.root(), Some(agent(AGENT))).expect("profile");
    assert_eq!(profile.agent_id, Some(agent(AGENT)));
    assert_eq!(profile.workspace_mode, WorkspaceMode::Fixed);
    assert_eq!(profile.default_workspace_id, Some(id(PROJ)));
    assert!(!fixture.root().join("agents").exists());
}
