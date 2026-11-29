//! Reconcile rebuilds workspace rows and reports unbound sessions; it never
//! touches agent rows, which come from the published deployment
//! (spec 26 §3.1; spec 28.2 §3.3).

mod support;

use rsia_protocol::{AgentId, SessionId};
use rsia_storage::registry::{RegisterWorkspace, Registry, RegistryService};

fn service() -> (tempfile::TempDir, RegistryService) {
    let dir = support::temp_dir();
    let service = RegistryService::open(support::paths_in(dir.path())).expect("open registry");
    (dir, service)
}

fn register(service: &RegistryService) -> rsia_core::domain::Workspace {
    let project = support::temp_dir();
    service
        .register_workspace(RegisterWorkspace {
            path: project.path().to_path_buf(),
            to: None,
            id: None,
            name: None,
            mode: None,
            write_marker: false,
        })
        .expect("register")
}

#[test]
fn reconcile_leaves_the_projected_agent_rows_alone() {
    let (_dir, r) = service();
    let id = AgentId::parse("scout").unwrap();
    support::seed_agent(&r, id.clone(), support::agent_config("Scout"));
    // A file the retired reader would have imported is not read.
    let legacy = r.paths().root.join("agents").join("legacy");
    std::fs::create_dir_all(&legacy).expect("legacy dir");
    std::fs::write(legacy.join("AGENT.md"), "not front matter").expect("legacy document");

    let report = r.reconcile().expect("reconcile");

    assert_eq!(report.workspaces_upserted, 0);
    let agents = r.list_agents(None, 50).expect("list").items;
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0].id, id);
    assert_eq!(agents[0].name, "Scout");
}

#[test]
fn a_deleted_agent_row_is_not_restored_from_a_file() {
    let (_dir, r) = service();
    let id = AgentId::parse("scout").unwrap();
    support::seed_agent(&r, id.clone(), support::agent_config("Scout"));
    let legacy = r.paths().root.join("agents").join("scout");
    std::fs::create_dir_all(&legacy).expect("legacy dir");
    std::fs::write(legacy.join("AGENT.md"), "not front matter").expect("legacy document");
    r.with_connection(|conn| conn.execute("DELETE FROM agents", []))
        .expect("delete");

    r.reconcile().expect("reconcile");

    assert!(r.get_agent(id).is_err());
}

#[test]
fn a_session_directory_without_a_row_is_reported() {
    let (_dir, r) = service();
    let session = SessionId::new();
    std::fs::create_dir_all(r.paths().sessions.join(session.to_string())).expect("dir");
    let report = r.reconcile().expect("reconcile");
    assert_eq!(report.unbound_sessions, vec![session]);
}

#[test]
fn a_deleted_workspace_row_is_reprojected_from_the_file() {
    let (_dir, r) = service();
    let workspace = register(&r);
    r.with_connection(|conn| conn.execute("DELETE FROM workspaces", []))
        .expect("delete rows");
    let report = r.reconcile().expect("reconcile");
    assert_eq!(report.workspaces_upserted, 1);
    assert_eq!(
        r.get_workspace(workspace.id).expect("get").generation,
        workspace.generation
    );
    assert_eq!(
        r.list_workspaces(None, 10).expect("list").page.items.len(),
        1
    );
}

#[test]
fn a_reconcile_rebuilds_workspace_order_and_never_deletes_the_entry() {
    let (_dir, r) = service();
    let workspace = register(&r);
    r.with_connection(|conn| conn.execute("DELETE FROM workspace_order", []))
        .expect("delete order");
    r.reconcile().expect("reconcile");
    assert_eq!(
        r.list_workspaces(None, 10).expect("list").page.items[0].id,
        workspace.id
    );
}

#[test]
fn deleting_the_database_rebuilds_workspaces_from_the_file() {
    let (_dir, r) = service();
    let workspace = register(&r);
    let paths = r.paths().clone();
    drop(r);
    std::fs::remove_file(&paths.db).expect("delete database");
    let reopened = RegistryService::open(paths).expect("reopen");
    let items = reopened.list_workspaces(None, 10).expect("list").page.items;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, workspace.id);
}
