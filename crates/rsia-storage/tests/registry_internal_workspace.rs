//! Internal workspace registration (spec 26.1 §3 rules 1-3, §7 AC-1, AC-2,
//! AC-4, AC-5, AC-8).

mod support;

use std::path::{Path, PathBuf};

use rsia_core::EventStore;
use rsia_core::domain::{WorkspaceHandle, WorkspaceRoot};
use rsia_protocol::{AgentId, ClientId, RootMode, WorkspaceId};
use rsia_storage::registry::{
    CreateSession, RegisterWorkspace, Registry, RegistryError, RegistryService, UpdateWorkspace,
};

fn service() -> (tempfile::TempDir, RegistryService) {
    let dir = support::temp_dir();
    let service = RegistryService::open(support::paths_in(dir.path())).expect("open registry");
    (dir, service)
}

fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).expect("canonical path")
}

fn internal_path(service: &RegistryService, leaf: &str) -> PathBuf {
    service.paths().root.join("workspaces").join(leaf)
}

fn register(path: &Path, id: Option<&str>) -> RegisterWorkspace {
    RegisterWorkspace {
        path: path.to_path_buf(),
        to: None,
        id: id.map(str::to_owned),
        name: None,
        mode: None,
        trust: None,
    }
}

#[test]
fn an_internal_root_is_created_private_and_listed() {
    let (_dir, service) = service();
    let root = internal_path(&service, "article");
    assert!(!root.exists());

    let workspace = service
        .register_workspace(register(&root, Some("article")))
        .expect("register");
    let id = WorkspaceId::parse("article").expect("id");
    assert_eq!(workspace.id, id);
    assert_eq!(workspace.primary_root, canonical(&root));
    assert_eq!(workspace.roots.len(), 1);
    assert!(workspace.roots[0].primary);
    assert!(root.is_dir());
    assert!(root.join("generations").join("1.json").is_file());
    assert_eq!(
        service.get_workspace(id.clone()).expect("get").id,
        id.clone()
    );
    assert_eq!(
        service
            .list_workspaces(None, 10)
            .expect("list")
            .page
            .items
            .len(),
        1
    );
    assert_eq!(
        service
            .resolve_workspace(&WorkspaceHandle::Id(id.clone()))
            .expect("by id")
            .id,
        id
    );
    assert_eq!(
        service
            .resolve_workspace(&WorkspaceHandle::Path(canonical(&root)))
            .expect("by path")
            .id,
        id
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&root)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }
}

#[test]
fn other_data_root_paths_stay_reserved() {
    let (dir, service) = service();
    std::fs::create_dir_all(dir.path().join(".git")).expect("git dir");

    let state = service.paths().root.join("state").join("x");
    std::fs::create_dir_all(&state).expect("state dir");
    let error = service
        .register_workspace(register(&state, None))
        .expect_err("state is reserved");
    assert!(
        matches!(
            error,
            RegistryError::PathEscaped {
                reason: "reserved_root",
                ..
            }
        ),
        "{error:?}"
    );

    let workspaces = service.paths().root.join("workspaces");
    std::fs::create_dir_all(&workspaces).expect("workspaces dir");
    let error = service
        .register_workspace(register(&workspaces, None))
        .expect_err("workspaces itself is not an id");
    assert!(
        matches!(
            error,
            RegistryError::PathEscaped {
                reason: "reserved_root",
                ..
            }
        ),
        "{error:?}"
    );

    let nested = workspaces.join("article").join("sub");
    std::fs::create_dir_all(&nested).expect("nested dir");
    let error = service
        .register_workspace(register(&nested, None))
        .expect_err("a nested path is not the root");
    assert!(
        matches!(
            error,
            RegistryError::PathEscaped {
                reason: "reserved_root",
                ..
            }
        ),
        "{error:?}"
    );

    assert!(
        service
            .list_workspaces(None, 10)
            .expect("list")
            .page
            .items
            .is_empty()
    );
}

#[test]
fn an_existing_non_empty_internal_directory_is_not_taken_over() {
    let (_dir, service) = service();
    let root = internal_path(&service, "busy");
    std::fs::create_dir_all(&root).expect("dir");
    std::fs::write(root.join("keep.txt"), b"user file\n").expect("file");

    let error = service
        .register_workspace(register(&root, Some("busy")))
        .expect_err("non-empty directory");
    assert!(
        matches!(
            error,
            RegistryError::Conflict {
                reason: "workspace_dir_not_empty",
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(
        std::fs::read(root.join("keep.txt")).expect("file"),
        b"user file\n"
    );
    assert!(
        service
            .list_workspaces(None, 10)
            .expect("list")
            .page
            .items
            .is_empty()
    );
}

#[test]
fn an_id_that_disagrees_with_the_internal_path_is_refused() {
    let (_dir, service) = service();
    let root = internal_path(&service, "article");

    let error = service
        .register_workspace(register(&root, Some("other")))
        .expect_err("mismatched id");
    assert!(
        matches!(
            error,
            RegistryError::PathEscaped {
                reason: "reserved_root",
                ..
            }
        ),
        "{error:?}"
    );
    assert!(!root.exists());
}

#[test]
fn an_ephemeral_or_reserved_leaf_is_not_an_internal_root() {
    for leaf in ["e_0123456789abcdef", "main", "default", "Article"] {
        let (_dir, service) = service();
        let root = internal_path(&service, leaf);
        std::fs::create_dir_all(&root).expect("dir");

        let error = service
            .register_workspace(register(&root, None))
            .expect_err("reserved leaf");
        assert!(
            matches!(
                error,
                RegistryError::PathEscaped {
                    reason: "reserved_root",
                    ..
                }
            ),
            "{leaf}: {error:?}"
        );
        assert!(
            service
                .list_workspaces(None, 10)
                .expect("list")
                .page
                .items
                .is_empty(),
            "{leaf}"
        );
    }
}

#[test]
fn a_missing_invalid_leaf_under_workspaces_is_reserved() {
    let (_dir, service) = service();
    let root = internal_path(&service, "Article");
    assert!(!root.exists());

    let error = service
        .register_workspace(register(&root, None))
        .expect_err("invalid leaf");
    assert!(
        matches!(
            error,
            RegistryError::PathEscaped {
                reason: "reserved_root",
                ..
            }
        ),
        "{error:?}"
    );
    assert!(!root.exists());
}

#[cfg(unix)]
#[test]
fn a_symlinked_internal_root_is_refused() {
    use std::os::unix::fs::symlink;

    let (_dir, service) = service();
    let workspaces = service.paths().root.join("workspaces");
    std::fs::create_dir_all(&workspaces).expect("workspaces dir");
    let outside = tempfile::tempdir().expect("outside");
    let root = workspaces.join("article");
    symlink(outside.path(), &root).expect("symlink");

    let error = service
        .register_workspace(register(&root, Some("article")))
        .expect_err("symlinked root");
    assert!(
        matches!(
            error,
            RegistryError::PathEscaped {
                reason: "reserved_root",
                ..
            }
        ),
        "{error:?}"
    );
    assert!(
        std::fs::read_dir(outside.path())
            .expect("outside")
            .next()
            .is_none()
    );
}

#[test]
fn an_occupied_id_is_refused_without_touching_its_data() {
    let (_dir, service) = service();
    let external = support::temp_dir();
    let occupied = service
        .register_workspace(register(external.path(), Some("article")))
        .expect("external");
    assert_eq!(occupied.id, WorkspaceId::parse("article").expect("id"));

    let root = internal_path(&service, "article");
    // The workspace data directory already exists for the external workspace:
    // generations, skills, and content are keyed by id, not by root.
    let generation = root.join("generations").join("1.json");
    assert!(generation.is_file());

    let error = service
        .register_workspace(register(&root, Some("article")))
        .expect_err("id taken");
    assert!(
        matches!(
            error,
            RegistryError::Conflict {
                reason: "id_taken",
                ..
            }
        ),
        "{error:?}"
    );
    assert!(generation.is_file(), "the occupied id's data is untouched");
    assert!(!root.join("SOUL.md").exists());
}

#[test]
fn an_internal_workspace_accepts_no_auxiliary_root() {
    let (_dir, service) = service();
    let root = internal_path(&service, "article");
    let article = service
        .register_workspace(register(&root, Some("article")))
        .expect("internal");
    let outside = support::temp_dir();

    let error = service
        .register_workspace(RegisterWorkspace {
            path: outside.path().to_path_buf(),
            to: Some(article.id.clone()),
            id: None,
            name: None,
            mode: None,
            trust: None,
        })
        .expect_err("auxiliary root");
    assert!(
        matches!(
            error,
            RegistryError::Validation { field: "roots", ref detail }
                if detail == "internal_workspace_single_root"
        ),
        "{error:?}"
    );
}

#[test]
fn update_cannot_change_an_internal_root_or_promote_an_external_one() {
    let (_dir, service) = service();
    let root = internal_path(&service, "article");
    let article = service
        .register_workspace(register(&root, Some("article")))
        .expect("internal");
    let generation = article.generation;
    let outside = support::temp_dir();

    let error = service
        .update_workspace(UpdateWorkspace {
            id: article.id.clone(),
            expected_generation: None,
            name: None,
            roots: Some(vec![WorkspaceRoot {
                path: canonical(outside.path()),
                mode: RootMode::Rw,
                primary: true,
            }]),
            default_agent_id: None,
            trust: None,
        })
        .expect_err("internal roots are immutable");
    assert!(
        matches!(
            error,
            RegistryError::Validation { field: "roots", ref detail }
                if detail == "internal_workspace_single_root"
        ),
        "{error:?}"
    );
    assert_eq!(
        service
            .get_workspace(article.id.clone())
            .expect("get")
            .generation,
        generation
    );

    let project = support::temp_dir();
    let external = service
        .register_workspace(register(project.path(), Some("project")))
        .expect("external");
    let internal = internal_path(&service, "project");
    std::fs::create_dir_all(&internal).expect("internal dir");
    let error = service
        .update_workspace(UpdateWorkspace {
            id: external.id.clone(),
            expected_generation: None,
            name: None,
            roots: Some(vec![WorkspaceRoot {
                path: internal,
                mode: RootMode::Rw,
                primary: true,
            }]),
            default_agent_id: None,
            trust: None,
        })
        .expect_err("promotion");
    assert!(
        matches!(
            error,
            RegistryError::Validation { field: "roots", ref detail }
                if detail == "internal_workspace_single_root"
        ),
        "{error:?}"
    );
}

#[test]
fn removing_an_internal_workspace_keeps_the_directory_and_the_session() {
    let (_dir, service) = service();
    let agent = support::seed_agent(
        &service,
        AgentId::parse("agent-a").expect("agent id"),
        support::agent_config("Scout"),
    );
    let root = internal_path(&service, "article");
    let workspace = service
        .register_workspace(register(&root, Some("article")))
        .expect("workspace");
    std::fs::write(root.join("SOUL.md"), b"persona\n").expect("soul");
    let session = service
        .create_session(CreateSession {
            agent_id: agent.id.clone(),
            workspace_id: Some(workspace.id.clone()),
            cwd: None,
            workspace_generation: None,
            client_id: ClientId::new(),
            preset_id: None,
            preset_generation: None,
            idempotency_key: None,
            parent_session_id: None,
            delegation_depth: 0,
            origin: "registry".into(),

            security_profile: None,
        })
        .expect("session")
        .session_id;

    service
        .remove_workspace(workspace.id.clone())
        .expect("remove");

    assert!(matches!(
        service.get_workspace(workspace.id.clone()),
        Err(RegistryError::NotFound { .. })
    ));
    assert!(
        service
            .list_workspaces(None, 10)
            .expect("list")
            .page
            .items
            .is_empty()
    );
    assert_eq!(
        std::fs::read(root.join("SOUL.md")).expect("soul"),
        b"persona\n"
    );
    let row = service.get_session(session).expect("session row");
    assert_eq!(row.id, session);
    assert_eq!(row.workspace_id, workspace.id);
    assert!(service.store().read_from(session, 1, 10).is_ok());
}
