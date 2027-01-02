#![allow(dead_code, unused_imports)]
//! Missing or corrupt display lists must not affect generation identity.
use crate::support;
use rsia_protocol::{Timestamp, WorkspaceId};
use rsia_storage::registry::{Registry, RegistryService};

fn service() -> (tempfile::TempDir, RegistryService) {
    let dir = support::temp_dir();
    let service = RegistryService::open(support::paths_in(dir.path())).unwrap();
    (dir, service)
}

#[test]
fn a_missing_display_list_is_not_recreated() {
    let (_dir, r) = service();
    r.reconcile().unwrap();
    assert!(!r.paths().workspace_list().exists());
}

#[test]
fn corrupt_display_does_not_block_a_known_generation() {
    let (_dir, r) = service();
    let root = support::temp_dir();
    let root = std::fs::canonicalize(root.path()).unwrap();
    let id = WorkspaceId::parse("known").unwrap();
    let generation = r.paths().workspaces.join("known/generations/1.json");
    std::fs::create_dir_all(generation.parent().unwrap()).unwrap();
    std::fs::write(generation, serde_json::to_vec(&serde_json::json!({"schema":"rsia.workspace-generation/v1","workspace_id":"known","generation":1,"roots":[{"path":root,"mode":"rw","primary":true}],"created_at":Timestamp::from_millis(1)})).unwrap()).unwrap();
    std::fs::write(r.paths().workspace_list(), "{broken").unwrap();
    assert!(r.get_workspace(id).is_ok());
    assert!(r.list_workspaces(None, 10).is_err());
}
