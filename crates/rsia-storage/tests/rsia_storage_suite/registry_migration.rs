#![allow(dead_code, unused_imports)]
//! v1 display, trust and identity migration acceptance.
use crate::support;

use rsia_protocol::{Timestamp, WorkspaceId, WorkspaceListFile, WorkspaceTrust};
use rsia_storage::registry::{Registry, RegistryService};

fn old_list(root: &str) -> String {
    serde_json::json!({
        "version": 1,
        "revision": 3,
        "workspaces": [{
            "workspace_id": "kept",
            "name": "kept",
            "primary_root": root,
            "roots": [{"path": root, "mode": "rw", "primary": true}],
            "default_agent_id": null,
            "generation": 1,
            "trust": "trusted",
            "created_at": 7
        }]
    })
    .to_string()
}

fn write_old_list(path: &std::path::Path, text: String) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn v1_is_migrated_to_pure_display_without_losing_trust_or_identity() {
    let data = support::temp_dir();
    let project = support::temp_dir();
    let root = std::fs::canonicalize(project.path()).unwrap();
    let paths = support::paths_in(data.path());
    let service = RegistryService::open(paths.clone()).unwrap();
    let id = WorkspaceId::parse("kept").unwrap();
    std::fs::create_dir_all(paths.workspaces.join("kept/generations")).unwrap();
    std::fs::write(
        paths.workspaces.join("kept/generations/1.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema": "rsia.workspace-generation/v1",
            "workspace_id": "kept", "generation": 1,
            "roots": [{"path": root, "mode": "rw", "primary": true}],
            "created_at": 7
        }))
        .unwrap(),
    )
    .unwrap();
    write_old_list(&paths.workspace_list(), old_list(root.to_str().unwrap()));

    let workspace = service.get_workspace(id.clone()).unwrap();
    assert_eq!(workspace.id, id);
    assert_eq!(workspace.generation, 1);
    assert_eq!(workspace.created_at, Timestamp::from_millis(7));
    assert_eq!(workspace.trust, WorkspaceTrust::Trusted);

    let value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(paths.workspace_list()).unwrap()).unwrap();
    assert_eq!(value["version"], 2);
    assert_eq!(value["revision"], 4);
    let mut keys = value["workspaces"][0]
        .as_object()
        .unwrap()
        .keys()
        .collect::<Vec<_>>();
    keys.sort();
    assert_eq!(keys, ["added_at", "name", "path", "workspace_id"]);
    assert!(!value.to_string().contains("default_agent_id"));
    assert!(!value.to_string().contains("trust"));
    assert!(!value.to_string().contains("roots"));
    assert!(!value.to_string().contains("aliases"));
    assert!(service.resolve_workspace_generation(id, 1).is_ok());
}

#[test]
fn migration_does_not_turn_missing_trust_into_explicit_trusted() {
    let data = support::temp_dir();
    let project = support::temp_dir();
    let root = std::fs::canonicalize(project.path()).unwrap();
    let paths = support::paths_in(data.path());
    let service = RegistryService::open(paths.clone()).unwrap();
    let mut value: serde_json::Value =
        serde_json::from_str(&old_list(root.to_str().unwrap())).unwrap();
    value["workspaces"][0]
        .as_object_mut()
        .unwrap()
        .remove("trust");
    write_old_list(&paths.workspace_list(), value.to_string());
    assert_eq!(
        service
            .get_workspace(WorkspaceId::parse("kept").unwrap())
            .unwrap()
            .trust,
        WorkspaceTrust::Untrusted
    );
    assert!(
        service
            .get_workspace_trust(&WorkspaceId::parse("kept").unwrap())
            .unwrap()
            .is_none()
    );
}

#[test]
fn v2_rejects_permission_and_binding_fields() {
    let value = serde_json::json!({
        "version": 2, "revision": 1,
        "workspaces": [{
            "workspace_id": "kept", "name": "kept", "path": "/tmp/kept", "added_at": 7,
            "trust": "trusted", "default_agent_id": null, "roots": []
        }]
    });
    assert!(serde_json::from_value::<WorkspaceListFile>(value).is_err());
}

#[test]
fn migration_does_not_replace_v1_when_atomic_write_fails() {
    let data = support::temp_dir();
    let project = support::temp_dir();
    let root = std::fs::canonicalize(project.path()).unwrap();
    let paths = support::paths_in(data.path());
    let service = RegistryService::open(paths.clone()).unwrap();
    let old = old_list(root.to_str().unwrap());
    write_old_list(&paths.workspace_list(), old.clone());
    let parent = paths.workspace_list().parent().unwrap().to_path_buf();
    let backup = parent.with_extension("backup");
    std::fs::rename(&parent, &backup).unwrap();
    std::fs::write(&parent, b"not a directory").unwrap();
    let result = service.reconcile();
    std::fs::remove_file(&parent).unwrap();
    std::fs::rename(&backup, &parent).unwrap();
    assert!(result.is_err());
    assert_eq!(
        std::fs::read_to_string(paths.workspace_list()).unwrap(),
        old
    );
}

#[test]
fn second_reconciliation_does_not_overwrite_user_trust() {
    let data = support::temp_dir();
    let project = support::temp_dir();
    let root = std::fs::canonicalize(project.path()).unwrap();
    let paths = support::paths_in(data.path());
    let service = RegistryService::open(paths.clone()).unwrap();
    let id = WorkspaceId::parse("kept").unwrap();
    write_old_list(&paths.workspace_list(), old_list(root.to_str().unwrap()));
    service.reconcile().unwrap();
    service
        .set_workspace_trust(&id, WorkspaceTrust::Untrusted)
        .unwrap();
    service.reconcile().unwrap();
    assert_eq!(
        service.get_workspace_trust(&id).unwrap(),
        Some(WorkspaceTrust::Untrusted)
    );
    let file = WorkspaceListFile::read(&paths.workspace_list()).unwrap();
    assert_eq!(file.revision, 4);
}
