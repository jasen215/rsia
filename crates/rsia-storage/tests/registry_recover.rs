//! Rebuilding `workspace_list.json` from session logs (spec 227).

mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rsia_core::domain::WorkspaceRoot;
use rsia_protocol::{
    AgentId, Event, EventId, RootMode, SessionEvent, SessionHeader, SessionId, Timestamp,
    WorkspaceId, WorkspaceListFile, WorkspaceTrust,
};
use rsia_storage::JsonlEventStore;
use rsia_storage::import_session_rows;
use rsia_storage::registry::{Registry, RegistryService, builtin_preset_id};

fn service() -> (tempfile::TempDir, RegistryService) {
    let dir = support::temp_dir();
    let service = RegistryService::open(support::paths_in(dir.path())).expect("open registry");
    (dir, service)
}

fn fake_root(dir: &tempfile::TempDir, name: &str) -> PathBuf {
    // Absolute, non-existent, so recovery keeps it verbatim.
    dir.path().join("projects").join(name)
}

fn header(
    workspace: &WorkspaceId,
    cwd: Option<PathBuf>,
    generation: u64,
    created_at: i64,
) -> SessionHeader {
    SessionHeader {
        id: SessionId::new(),
        format_version: 2,
        created_at: Timestamp::from_millis(created_at),
        cwd: cwd.map(|path| path.to_string_lossy().into_owned()),
        parent_session_id: None,
        delegation_depth: 0,
        origin: "test".into(),
        agent_id: None,
        workspace_id: Some(workspace.clone()),
        workspace_generation: Some(generation),
        preset_id: None,
        preset_generation: None,
        security_profile: None,
    }
}

fn append(store: &JsonlEventStore, header: SessionHeader) {
    let id = header.id;
    let event = Event::new(
        EventId::new(),
        id,
        1,
        SessionEvent::Header(header),
        None,
        None,
        Timestamp::from_millis(1_000),
    )
    .expect("header event");
    store.append(event).expect("append header");
}

fn tree_bytes(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).expect("read dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.insert(path.clone(), std::fs::read(&path).expect("read file"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, &mut out);
    out
}

#[test]
fn a_missing_list_is_rebuilt_with_one_entry_per_bound_workspace() {
    let (dir, r) = service();
    let a = WorkspaceId::parse("workspace-a").unwrap();
    let b = WorkspaceId::parse("workspace-b").unwrap();
    append(r.store(), header(&a, Some(fake_root(&dir, "a")), 1, 10));
    append(r.store(), header(&b, Some(fake_root(&dir, "b")), 1, 20));
    // A legacy header and a non-session file are ignored.
    let mut legacy = header(&a, Some(fake_root(&dir, "a")), 1, 30);
    legacy.workspace_id = None;
    legacy.workspace_generation = None;
    append(r.store(), legacy);
    std::fs::write(r.paths().sessions.join("not-a-session"), b"ignored").expect("file");

    let report = r.reconcile().expect("reconcile");

    let items = r.list_workspaces(None, 10).expect("list").page.items;
    assert_eq!(
        items.iter().map(|w| w.id.clone()).collect::<Vec<_>>(),
        vec![a, b]
    );
    assert_eq!(report.workspaces_upserted, 2);
}

#[test]
fn the_most_common_cwd_becomes_the_primary_root() {
    let (dir, r) = service();
    let id = WorkspaceId::parse("proj").unwrap();
    let a = fake_root(&dir, "a");
    let b = fake_root(&dir, "b");
    for (cwd, at, generation) in [(&a, 1, 1), (&a, 2, 2), (&a, 3, 1), (&b, 2, 3)] {
        append(r.store(), header(&id, Some(cwd.clone()), generation, at));
    }

    r.reconcile().expect("reconcile");

    let items = r.list_workspaces(None, 10).expect("list").page.items;
    assert_eq!(
        items.len(),
        1,
        "one entry per workspace id, not per generation"
    );
    assert_eq!(items[0].primary_root, a);
    assert_eq!(items[0].name, "a");
    assert_eq!(
        items[0].generation, 1,
        "headers' generations do not set the entry's"
    );
}

#[test]
fn an_existing_empty_array_is_never_rebuilt() {
    let (dir, r) = service();
    let id = WorkspaceId::parse("proj").unwrap();
    append(r.store(), header(&id, Some(fake_root(&dir, "a")), 1, 1));
    let path = r.paths().workspace_list();
    std::fs::create_dir_all(path.parent().unwrap()).expect("dir");
    let text = r#"{"version":1,"revision":7,"workspaces":[]}"#;
    std::fs::write(&path, text).expect("write");

    r.reconcile().expect("reconcile");

    assert!(
        r.list_workspaces(None, 10)
            .expect("list")
            .page
            .items
            .is_empty()
    );
    assert_eq!(std::fs::read_to_string(&path).expect("read"), text);
}

#[test]
fn an_existing_entry_whose_root_is_gone_stays_listed_as_missing() {
    let (dir, r) = service();
    let missing = fake_root(&dir, "missing");
    let path = r.paths().workspace_list();
    std::fs::create_dir_all(path.parent().unwrap()).expect("dir");
    let text = format!(
        r#"{{"version":1,"revision":2,"workspaces":[{{"workspace_id":"proj","name":"proj","primary_root":"{}","roots":[{{"path":"{}","mode":"rw","primary":true}}],"generation":1,"created_at":1}}]}}"#,
        missing.to_string_lossy(),
        missing.to_string_lossy()
    );
    std::fs::write(&path, &text).expect("write");

    r.reconcile().expect("reconcile");

    let items = r.list_workspaces(None, 10).expect("list").page.items;
    assert_eq!(items.len(), 1);
    assert!(items[0].missing);
    assert_eq!(std::fs::read_to_string(&path).expect("read"), text);
}

#[test]
fn a_corrupt_list_is_an_error_and_is_not_overwritten() {
    let (_dir, r) = service();
    let path = r.paths().workspace_list();
    std::fs::create_dir_all(path.parent().unwrap()).expect("dir");
    std::fs::write(&path, b"{not json").expect("write");

    assert!(r.reconcile().is_err());
    assert_eq!(std::fs::read(&path).expect("read"), b"{not json".as_slice());
}

#[test]
fn ephemeral_sessions_never_create_list_entries() {
    let (dir, r) = service();
    let root = fake_root(&dir, "e");
    let ephemeral = WorkspaceId::ephemeral(&root.to_string_lossy());
    append(r.store(), header(&ephemeral, Some(root), 1, 1));

    r.reconcile().expect("reconcile");

    assert!(
        r.list_workspaces(None, 10)
            .expect("list")
            .page
            .items
            .is_empty()
    );
    let file = WorkspaceListFile::read(&r.paths().workspace_list()).expect("valid empty list");
    assert!(file.workspaces.is_empty());
}

#[test]
fn recovery_does_not_touch_session_logs() {
    let (dir, r) = service();
    let id = WorkspaceId::parse("proj").unwrap();
    append(r.store(), header(&id, Some(fake_root(&dir, "a")), 1, 1));
    let before = tree_bytes(&r.paths().sessions);

    r.reconcile().expect("reconcile");

    assert_eq!(tree_bytes(&r.paths().sessions), before);
}

#[test]
fn an_empty_data_root_writes_an_empty_list_and_is_not_rescanned() {
    let (dir, r) = service();
    r.reconcile().expect("first reconcile");
    let path = r.paths().workspace_list();
    let first = std::fs::read(&path).expect("list written");
    assert!(
        r.list_workspaces(None, 10)
            .expect("list")
            .page
            .items
            .is_empty()
    );

    let id = WorkspaceId::parse("proj").unwrap();
    append(r.store(), header(&id, Some(fake_root(&dir, "a")), 1, 1));
    r.reconcile().expect("second reconcile");

    assert!(
        r.list_workspaces(None, 10)
            .expect("list")
            .page
            .items
            .is_empty()
    );
    assert_eq!(std::fs::read(&path).expect("list"), first);
}

#[test]
fn the_fallback_generation_lets_the_import_bind_the_session() {
    let (dir, r) = service();
    let agent = support::seed_agent(
        &r,
        AgentId::parse("agent-a").unwrap(),
        support::agent_config("Scout"),
    );
    let id = WorkspaceId::parse("proj").unwrap();
    let mut bound = header(&id, Some(fake_root(&dir, "a")), 1, 1);
    bound.agent_id = Some(agent.id);
    bound.preset_id = Some(builtin_preset_id());
    bound.preset_generation = Some(1);
    append(r.store(), bound);

    let report = import_session_rows(r.store(), r.index(), &r).expect("import into a fresh index");

    assert_eq!(report.imported, 1);
    assert!(report.missing_workspace_generation.is_empty());
    assert!(r.resolve_workspace_generation(id.clone(), 1).is_ok());
    assert_eq!(r.get_workspace(id).expect("workspace").generation, 1);
}

#[test]
fn colliding_leaves_get_a_numeric_suffix_and_stay_valid() {
    let (dir, r) = service();
    let one = WorkspaceId::parse("one").unwrap();
    let two = WorkspaceId::parse("two").unwrap();
    append(
        r.store(),
        header(&one, Some(fake_root(&dir, "one/proj")), 1, 10),
    );
    append(
        r.store(),
        header(&two, Some(fake_root(&dir, "two/proj")), 1, 20),
    );

    r.reconcile().expect("reconcile");

    let items = r.list_workspaces(None, 10).expect("list").page.items;
    assert_eq!(
        items.iter().map(|w| w.name.as_str()).collect::<Vec<_>>(),
        vec!["proj", "proj-2"]
    );
    WorkspaceListFile::read(&r.paths().workspace_list()).expect("valid list");
}

#[test]
fn an_overlapping_root_group_is_dropped_whole() {
    let (dir, r) = service();
    let parent = WorkspaceId::parse("parent").unwrap();
    let child = WorkspaceId::parse("child").unwrap();
    let root = fake_root(&dir, "tree");
    let nested = root.join("nested");
    append(r.store(), header(&parent, Some(root), 1, 10));
    append(r.store(), header(&child, Some(nested), 1, 20));

    r.reconcile().expect("reconcile");

    let items = r.list_workspaces(None, 10).expect("list").page.items;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, parent);
    WorkspaceListFile::read(&r.paths().workspace_list()).expect("valid list");
}

#[test]
fn the_fallback_writes_generation_one_for_each_recovered_workspace() {
    let (dir, r) = service();
    let id = WorkspaceId::parse("proj").unwrap();
    append(r.store(), header(&id, Some(fake_root(&dir, "a")), 1, 1));

    r.reconcile().expect("reconcile");

    assert!(
        r.paths()
            .workspaces
            .join(id.as_str())
            .join("generations/1.json")
            .is_file(),
        "the import needs the generation definition, not just the entry"
    );
}

#[test]
fn a_group_without_a_usable_cwd_is_dropped() {
    let (_dir, r) = service();
    let id = WorkspaceId::parse("proj").unwrap();
    append(r.store(), header(&id, None, 1, 1));
    append(
        r.store(),
        header(&id, Some(PathBuf::from("relative/path")), 1, 2),
    );

    r.reconcile().expect("reconcile");

    assert!(
        r.list_workspaces(None, 10)
            .expect("list")
            .page
            .items
            .is_empty()
    );
    WorkspaceListFile::read(&r.paths().workspace_list()).expect("valid empty list");
}

#[test]
fn an_unreadable_header_is_skipped() {
    let (dir, r) = service();
    let id = WorkspaceId::parse("proj").unwrap();
    let good = fake_root(&dir, "good");
    append(r.store(), header(&id, Some(good.clone()), 1, 1));
    let broken = SessionId::new();
    let broken_dir = r.paths().sessions.join(broken.to_string());
    std::fs::create_dir_all(&broken_dir).expect("session dir");
    std::fs::write(broken_dir.join("events-000001.jsonl"), b"{not json\n").expect("torn header");

    r.reconcile().expect("reconcile");

    let items = r.list_workspaces(None, 10).expect("list").page.items;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].primary_root, good);
}

fn write_definition(
    paths: &rsia_storage::DataPaths,
    id: &WorkspaceId,
    generation: u64,
    roots_json: &str,
    created_at: i64,
) {
    let dir = paths.workspaces.join(id.as_str()).join("generations");
    std::fs::create_dir_all(&dir).expect("generations");
    std::fs::write(
        dir.join(format!("{generation}.json")),
        format!(
            r#"{{"schema":"rsia.workspace-generation/v1","workspace_id":"{id}","generation":{generation},"roots":{roots_json},"created_at":{created_at}}}"#
        ),
    )
    .expect("definition");
}

#[test]
fn a_definition_file_wins_over_the_session_headers() {
    let (dir, r) = service();
    let id = WorkspaceId::parse("proj").unwrap();
    let primary = fake_root(&dir, "def-primary");
    let aux = fake_root(&dir, "def-aux");
    let roots = format!(
        r#"[{{"path":"{}","mode":"rw","primary":true}},{{"path":"{}","mode":"ro","primary":false}}]"#,
        primary.to_string_lossy(),
        aux.to_string_lossy()
    );
    write_definition(r.paths(), &id, 2, &roots, 500);
    let generations = r.paths().workspaces.join(id.as_str()).join("generations");
    // The headers are unusable as a source; the definition still wins.
    append(
        r.store(),
        header(&id, Some(PathBuf::from("relative/path")), 9, 1),
    );
    append(r.store(), header(&id, None, 9, 2));

    r.reconcile().expect("reconcile");

    let entry = r.get_workspace(id.clone()).expect("workspace");
    assert_eq!(entry.generation, 2);
    assert_eq!(entry.primary_root, primary);
    assert_eq!(
        entry.roots,
        vec![
            WorkspaceRoot {
                path: primary,
                mode: RootMode::Rw,
                primary: true,
            },
            WorkspaceRoot {
                path: aux,
                mode: RootMode::Ro,
                primary: false,
            },
        ]
    );
    assert_eq!(entry.created_at, Timestamp::from_millis(500));
    assert_eq!(std::fs::read_dir(&generations).expect("dir").count(), 1);
}

#[test]
fn a_corrupt_definition_falls_back_to_the_headers() {
    let (dir, r) = service();
    let id = WorkspaceId::parse("proj").unwrap();
    let generations = r.paths().workspaces.join(id.as_str()).join("generations");
    std::fs::create_dir_all(&generations).expect("generations");
    std::fs::write(generations.join("1.json"), b"{not json").expect("corrupt");
    let cwd = fake_root(&dir, "fallback");
    append(r.store(), header(&id, Some(cwd.clone()), 1, 1));

    r.reconcile()
        .expect("recovery must not fail on a corrupt definition");

    let entry = r.get_workspace(id).expect("workspace");
    assert_eq!(entry.primary_root, cwd);
    assert_eq!(entry.generation, 2);
    assert!(generations.join("2.json").is_file());
}

#[test]
fn a_definition_without_exactly_one_primary_falls_back_to_the_headers() {
    let (dir, r) = service();
    let id = WorkspaceId::parse("proj").unwrap();
    let first = fake_root(&dir, "first");
    let second = fake_root(&dir, "second");
    let roots = format!(
        r#"[{{"path":"{}","mode":"rw","primary":true}},{{"path":"{}","mode":"rw","primary":true}}]"#,
        first.to_string_lossy(),
        second.to_string_lossy()
    );
    write_definition(r.paths(), &id, 1, &roots, 10);
    let cwd = fake_root(&dir, "header-root");
    append(r.store(), header(&id, Some(cwd.clone()), 1, 20));

    r.reconcile().expect("reconcile");

    let entry = r.get_workspace(id).expect("workspace");
    assert_eq!(entry.primary_root, cwd);
    assert_eq!(entry.generation, 2);
    assert!(
        r.paths()
            .workspaces
            .join(entry.id.as_str())
            .join("generations/2.json")
            .is_file()
    );
}

#[test]
fn ac1_a_recovered_entry_has_no_trust_basis_and_is_untrusted() {
    let (dir, r) = service();
    let workspace = WorkspaceId::parse("recovered").expect("id");
    let cwd = fake_root(&dir, "project");
    append(r.store(), header(&workspace, Some(cwd), 1, 1_000));
    r.reconcile().expect("recover the missing list");
    let file = WorkspaceListFile::read(&r.paths().workspace_list()).expect("list");
    assert_eq!(file.workspaces[0].trust, WorkspaceTrust::Untrusted);
}
