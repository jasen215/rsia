//! Immutable workspace generation definitions: file first, row second, and a
//! read that never falls back to the current `workspaces` row
//! (workspace-list design §3.4; plan Task 8).

mod support;

use rsia_core::domain::WorkspaceRoot;
use rsia_protocol::RootMode;
use rsia_storage::registry::{Registry, RegistryError, UpdateWorkspace};

use support::session::{fixture, generation_file};

fn root(path: std::path::PathBuf, mode: RootMode, primary: bool) -> WorkspaceRoot {
    WorkspaceRoot {
        path,
        mode,
        primary,
    }
}

#[test]
fn registering_writes_generation_one() {
    let f = fixture();
    let path = generation_file(&f, 1);
    assert!(path.exists());
    let resolved = f
        .service
        .resolve_workspace_generation(f.workspace, 1)
        .expect("resolve");
    let canonical_project = std::fs::canonicalize(f.project.path()).expect("project exists");
    assert_eq!(
        resolved.roots,
        vec![root(canonical_project, RootMode::Rw, true)]
    );
}

#[test]
fn a_root_mode_change_writes_a_new_generation_and_keeps_the_old_one() {
    let f = fixture();
    let updated = f
        .service
        .update_workspace(UpdateWorkspace {
            id: f.workspace.clone(),
            expected_generation: Some(1),
            name: None,
            roots: Some(vec![root(
                f.project.path().to_path_buf(),
                RootMode::Ro,
                true,
            )]),
            default_agent_id: None,
            trust: None,
        })
        .expect("update");
    assert_eq!(updated.generation, 2);
    assert_eq!(
        f.service
            .resolve_workspace_generation(f.workspace.clone(), 1)
            .expect("old")
            .roots[0]
            .mode,
        RootMode::Rw
    );
    assert_eq!(
        f.service
            .resolve_workspace_generation(f.workspace.clone(), 2)
            .expect("new")
            .roots[0]
            .mode,
        RootMode::Ro
    );
}

#[test]
fn a_generation_read_never_falls_back_to_the_workspace() {
    let f = fixture();
    std::fs::remove_file(generation_file(&f, 1)).expect("remove file");
    f.service
        .with_connection(|conn| {
            conn.execute(
                "DELETE FROM workspace_generations WHERE workspace_id = ?1",
                [f.workspace.to_string()],
            )
        })
        .expect("remove row");
    let error = f
        .service
        .resolve_workspace_generation(f.workspace, 1)
        .expect_err("missing");
    assert!(matches!(
        error,
        RegistryError::NotFound {
            what: "workspace_generation",
            ..
        }
    ));
}

#[test]
fn a_missing_file_is_not_resolved_from_the_projection_row() {
    let f = fixture();
    std::fs::remove_file(generation_file(&f, 1)).expect("remove file");
    let error = f
        .service
        .resolve_workspace_generation(f.workspace, 1)
        .expect_err("the definition file is authoritative");
    assert!(matches!(
        error,
        RegistryError::NotFound {
            what: "workspace_generation",
            ..
        }
    ));
}

#[test]
fn a_definition_whose_ids_disagree_with_its_path_is_rejected() {
    let f = fixture();
    let path = generation_file(&f, 1);
    let foreign = serde_json::json!({
        "schema": "rsia.workspace-generation/v1",
        "workspace_id": "workspace-b",
        "generation": 9,
        "roots": [],
        "created_at": 0,
    });
    std::fs::write(&path, serde_json::to_vec(&foreign).expect("json")).expect("write");
    let error = f
        .service
        .resolve_workspace_generation(f.workspace, 1)
        .expect_err("mismatch");
    assert!(matches!(
        error,
        RegistryError::Validation {
            field: "workspace_generation",
            ..
        }
    ));
}
