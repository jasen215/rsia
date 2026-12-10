//! Workspace list authority: identity from the canonical primary root,
//! overlap, naming, resolution, update, remove, and reorder
//! (workspace-list design §3.3, §4.3, §4.4; plan Tasks 6-8).

mod support;

use std::path::{Path, PathBuf};

use rsia_core::domain::{WorkspaceHandle, WorkspaceRoot};
use rsia_protocol::{RootMode, Timestamp, WorkspaceId, WorkspaceListFile, WorkspaceTrust};
use rsia_storage::registry::{
    RegisterWorkspace, Registry, RegistryError, RegistryService, ReorderWorkspaces, UpdateWorkspace,
};

fn service() -> (tempfile::TempDir, RegistryService) {
    let dir = support::temp_dir();
    let service = RegistryService::open(support::paths_in(dir.path())).expect("open registry");
    (dir, service)
}

fn tempdir() -> tempfile::TempDir {
    support::temp_dir()
}

fn canonical(path: &Path) -> String {
    std::fs::canonicalize(path)
        .expect("canonicalize")
        .to_string_lossy()
        .into_owned()
}

fn request(path: &Path) -> RegisterWorkspace {
    RegisterWorkspace {
        path: path.to_path_buf(),
        to: None,
        id: None,
        name: None,
        mode: None,
        trust: None,
    }
}

fn named(mut request: RegisterWorkspace, name: &str) -> RegisterWorkspace {
    request.name = Some(name.into());
    request
}

fn with_id(mut request: RegisterWorkspace, id: &str) -> RegisterWorkspace {
    request.id = Some(id.into());
    request
}

fn generation_file(service: &RegistryService, id: WorkspaceId, generation: u64) -> PathBuf {
    service
        .paths()
        .workspaces
        .join(id.to_string())
        .join("generations")
        .join(format!("{generation}.json"))
}

#[test]
fn add_derives_identity_from_the_canonical_primary_root() {
    let (_dir, r) = service();
    let project = tempdir();
    let first = r
        .register_workspace(request(project.path()))
        .expect("first");
    let again = r
        .register_workspace(request(project.path()))
        .expect("again");
    assert_eq!(first.id, again.id);
    assert!(!first.id.as_str().is_empty());
    assert_eq!(again.generation, 1);
    assert_eq!(
        r.list_workspaces(None, 10).expect("list").page.items.len(),
        1
    );
}

#[test]
fn add_in_a_git_subdirectory_uses_the_git_root() {
    let (_dir, r) = service();
    let repo = tempdir();
    std::fs::create_dir_all(repo.path().join(".git")).expect("git");
    std::fs::write(repo.path().join(".git/HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    std::fs::create_dir_all(repo.path().join("sub")).expect("sub");
    let workspace = r
        .register_workspace(request(&repo.path().join("sub")))
        .expect("register");
    assert_eq!(
        workspace.primary_root,
        PathBuf::from(canonical(repo.path()))
    );
    assert_eq!(workspace.roots.len(), 1);
}

#[test]
fn remove_only_drops_the_entry_and_keeps_generations() {
    let (_dir, r) = service();
    let project = tempdir();
    let workspace = r
        .register_workspace(request(project.path()))
        .expect("register");
    let removed = r.remove_workspace(workspace.id.clone()).expect("remove");
    assert_eq!(removed.workspace_id, workspace.id);
    assert!(r.get_workspace(workspace.id.clone()).is_err());
    assert!(generation_file(&r, workspace.id.clone(), 1).is_file());
    // The root is free again.
    let other = tempdir();
    std::fs::create_dir_all(other.path().join("nested")).expect("nested");
    assert!(
        r.register_workspace(request(&other.path().join("nested")))
            .is_ok()
    );
}

#[test]
fn reorder_requires_an_exact_set_and_current_revision() {
    let (_dir, r) = service();
    let first = tempdir();
    let second = tempdir();
    let a = r.register_workspace(request(first.path())).expect("a");
    let b = r.register_workspace(request(second.path())).expect("b");
    let page = r.list_workspaces(None, 10).expect("list");
    let err = r
        .reorder_workspaces(ReorderWorkspaces {
            workspace_ids: vec![a.id.clone(), a.id.clone()],
            expected_revision: page.revision,
        })
        .expect_err("duplicate");
    assert!(matches!(err, RegistryError::Validation { .. }));
    let err = r
        .reorder_workspaces(ReorderWorkspaces {
            workspace_ids: vec![b.id.clone(), a.id.clone()],
            expected_revision: page.revision + 1,
        })
        .expect_err("stale revision");
    assert!(matches!(err, RegistryError::VersionConflict { .. }));
    let reordered = r
        .reorder_workspaces(ReorderWorkspaces {
            workspace_ids: vec![b.id.clone(), a.id.clone()],
            expected_revision: page.revision,
        })
        .expect("reorder");
    assert_eq!(
        reordered
            .page
            .items
            .iter()
            .map(|workspace| workspace.id.clone())
            .collect::<Vec<_>>(),
        vec![b.id.clone(), a.id.clone()]
    );
    assert_eq!(reordered.revision, page.revision + 1);
}

#[test]
fn update_cannot_move_the_primary_root() {
    let (_dir, r) = service();
    let project = tempdir();
    let workspace = r
        .register_workspace(request(project.path()))
        .expect("register");
    let moved = tempdir();
    let err = r
        .update_workspace(UpdateWorkspace {
            id: workspace.id.clone(),
            expected_generation: None,
            name: None,
            roots: Some(vec![WorkspaceRoot {
                path: std::fs::canonicalize(moved.path()).expect("canonical"),
                mode: RootMode::Rw,
                primary: true,
            }]),
            default_agent_id: None,
            trust: None,
        })
        .expect_err("primary root change");
    assert!(matches!(
        err,
        RegistryError::Validation { field: "roots", .. }
    ));
}

#[test]
fn adding_an_overlapping_root_conflicts_only_with_listed_workspaces() {
    let (_dir, r) = service();
    let parent = tempdir();
    let listed = r
        .register_workspace(request(parent.path()))
        .expect("listed");
    assert!(
        r.register_workspace(request(&parent.path().join("child")))
            .is_err()
    );
    r.remove_workspace(listed.id).expect("remove");
    std::fs::create_dir(parent.path().join("child")).expect("child");
    assert!(
        r.register_workspace(request(&parent.path().join("child")))
            .is_ok()
    );
}

#[test]
fn registering_the_same_real_path_twice_returns_the_first_record() {
    let (_dir, r) = service();
    let project = tempdir();
    std::fs::create_dir(project.path().join("a")).expect("dir");
    let dotted = project.path().join("a").join("..");
    let first = r
        .register_workspace(request(project.path()))
        .expect("first");
    let second = r.register_workspace(request(&dotted)).expect("second");
    assert_eq!(first.id, second.id);
    assert_eq!(first.generation, second.generation);
    assert_eq!(first.name, second.name);
}

#[test]
fn a_root_inside_another_workspace_is_refused() {
    let (_dir, r) = service();
    let outer = tempdir();
    r.register_workspace(request(outer.path())).expect("outer");
    let inner = outer.path().join("inner");
    std::fs::create_dir(&inner).expect("dir");
    let error = r.register_workspace(request(&inner)).expect_err("overlap");
    assert!(matches!(error, RegistryError::Conflict { reason, .. } if reason == "root_overlap"));
}

#[test]
fn sibling_names_a_and_ab_can_coexist() {
    let (_dir, r) = service();
    let parent = tempdir();
    let a = parent.path().join("a");
    let ab = parent.path().join("ab");
    std::fs::create_dir(&a).expect("a");
    std::fs::create_dir(&ab).expect("ab");
    r.register_workspace(request(&a)).expect("a");
    r.register_workspace(request(&ab)).expect("ab");
}

#[test]
fn a_relative_root_is_path_escaped() {
    let (_dir, r) = service();
    let error = r
        .register_workspace(request(Path::new("relative/dir")))
        .expect_err("escaped");
    assert!(matches!(
        error,
        RegistryError::PathEscaped {
            reason: "not_absolute",
            ..
        }
    ));
}

#[test]
fn a_missing_root_is_state_not_an_error() {
    let (_dir, r) = service();
    let project = tempdir();
    let registered = r
        .register_workspace(request(project.path()))
        .expect("register");
    let path = project.path().to_path_buf();
    std::fs::remove_dir_all(&path).expect("remove");
    assert!(r.get_workspace(registered.id).expect("get").missing);
}

#[test]
fn workspace_names_differing_only_in_nfc_collide() {
    let (_dir, r) = service();
    let first = tempdir();
    let second = tempdir();
    r.register_workspace(named(request(first.path()), "Caf\u{e9}"))
        .expect("first");
    let error = r
        .register_workspace(named(request(second.path()), "CAFE\u{301}"))
        .expect_err("second");
    assert!(matches!(error, RegistryError::Conflict { reason, .. } if reason == "name_taken"));
}

#[test]
fn a_second_root_with_the_same_leaf_conflicts_on_the_derived_id() {
    let (_dir, r) = service();
    let first = tempdir();
    let second = tempdir();
    std::fs::create_dir(first.path().join("project")).expect("a");
    std::fs::create_dir(second.path().join("project")).expect("b");
    let first = r
        .register_workspace(request(&first.path().join("project")))
        .expect("first");
    let error = r
        .register_workspace(request(&second.path().join("project")))
        .expect_err("the derived id is already taken");
    assert!(matches!(error, RegistryError::Conflict { .. }));
    assert_eq!(first.name, "project");
}

#[test]
fn add_accepts_an_explicit_id() {
    let (_dir, r) = service();
    let project = tempdir();
    let workspace = r
        .register_workspace(with_id(request(project.path()), "my-project"))
        .expect("register");
    assert_eq!(workspace.id.as_str(), "my-project");
    assert_eq!(
        workspace.name,
        project.path().file_name().unwrap().to_string_lossy()
    );
}

#[test]
fn an_explicit_id_must_be_a_slug() {
    let (_dir, r) = service();
    let project = tempdir();
    let error = r
        .register_workspace(with_id(request(project.path()), "My Project"))
        .expect_err("invalid id");
    assert!(matches!(error, RegistryError::Domain(_)));
    assert_eq!(
        r.list_workspaces(None, 10).expect("list").page.items.len(),
        0
    );
}

#[test]
fn an_explicit_id_cannot_be_reserved() {
    let (_dir, r) = service();
    let project = tempdir();
    let error = r
        .register_workspace(with_id(request(project.path()), "main"))
        .expect_err("reserved id");
    assert!(matches!(error, RegistryError::Domain(_)));
}

#[test]
fn an_explicit_id_cannot_reuse_another_workspace() {
    let (_dir, r) = service();
    let first = tempdir();
    let second = tempdir();
    r.register_workspace(with_id(request(first.path()), "shared"))
        .expect("first");
    let before = std::fs::read(r.paths().workspace_list()).expect("list bytes");
    let error = r
        .register_workspace(with_id(request(second.path()), "shared"))
        .expect_err("id taken");
    assert!(matches!(
        error,
        RegistryError::Conflict { reason, .. } if reason == "id_taken"
    ));
    assert_eq!(
        std::fs::read(r.paths().workspace_list()).expect("list bytes"),
        before
    );
}

#[test]
fn the_same_root_with_a_different_id_conflicts() {
    let (_dir, r) = service();
    let project = tempdir();
    r.register_workspace(with_id(request(project.path()), "first"))
        .expect("first");
    let error = r
        .register_workspace(with_id(request(project.path()), "second"))
        .expect_err("root already listed under another id");
    assert!(matches!(
        error,
        RegistryError::Conflict { reason, .. } if reason == "id_taken"
    ));
}

#[test]
fn an_invalid_id_is_validated_before_an_existing_root_shortcut() {
    let (_dir, r) = service();
    let project = tempdir();
    r.register_workspace(with_id(request(project.path()), "first"))
        .expect("first");
    let error = r
        .register_workspace(with_id(request(project.path()), "Bad ID"))
        .expect_err("invalid id");
    assert!(matches!(error, RegistryError::Domain(_)));
}

#[test]
fn id_and_to_are_mutually_exclusive() {
    let (_dir, r) = service();
    let project = tempdir();
    let first = r
        .register_workspace(request(project.path()))
        .expect("first");
    let extra = tempdir();
    let error = r
        .register_workspace(RegisterWorkspace {
            path: extra.path().to_path_buf(),
            to: Some(first.id),
            id: Some("extra".into()),
            name: None,
            mode: None,
            trust: None,
        })
        .expect_err("exclusive");
    assert!(matches!(
        error,
        RegistryError::InvalidParams { field: "id", .. }
    ));
}

#[test]
fn updating_roots_bumps_generation_but_renaming_does_not() {
    let (_dir, r) = service();
    let project = tempdir();
    let extra = tempdir();
    let workspace = r
        .register_workspace(request(project.path()))
        .expect("register");
    assert_eq!(workspace.generation, 1);
    let renamed = r
        .update_workspace(UpdateWorkspace {
            id: workspace.id.clone(),
            expected_generation: Some(1),
            name: Some("Renamed".into()),
            roots: None,
            default_agent_id: None,
            trust: None,
        })
        .expect("rename");
    assert_eq!(renamed.generation, 1);
    assert_eq!(renamed.name, "Renamed");

    let mut roots = renamed.roots.clone();
    roots.push(WorkspaceRoot {
        path: std::fs::canonicalize(extra.path()).expect("canonical"),
        mode: RootMode::Ro,
        primary: false,
    });
    let updated = r
        .update_workspace(UpdateWorkspace {
            id: workspace.id.clone(),
            expected_generation: Some(1),
            name: None,
            roots: Some(roots),
            default_agent_id: None,
            trust: None,
        })
        .expect("roots");
    assert_eq!(updated.generation, 2);
    assert_eq!(updated.roots.len(), 2);

    let stale = r
        .update_workspace(UpdateWorkspace {
            id: workspace.id.clone(),
            expected_generation: Some(1),
            name: None,
            roots: None,
            default_agent_id: None,
            trust: None,
        })
        .expect_err("stale generation");
    assert!(matches!(
        stale,
        RegistryError::VersionConflict {
            expected: 1,
            actual: 2
        }
    ));
}

#[test]
fn add_to_attaches_an_auxiliary_root_and_bumps_generation() {
    let (_dir, r) = service();
    let project = tempdir();
    let extra = tempdir();
    let workspace = r
        .register_workspace(request(project.path()))
        .expect("register");
    let mut add = request(extra.path());
    add.to = Some(workspace.id.clone());
    let updated = r.register_workspace(add).expect("add root");
    assert_eq!(updated.id, workspace.id);
    assert_eq!(updated.primary_root, workspace.primary_root);
    assert_eq!(updated.generation, 2);
    assert_eq!(updated.roots.len(), 2);
    let resolved = r
        .resolve_workspace_generation(workspace.id.clone(), 2)
        .expect("generation 2");
    assert_eq!(resolved.roots.len(), 2);
}

#[test]
fn a_handle_resolves_by_id_name_and_path() {
    let (_dir, r) = service();
    let project = tempdir();
    let workspace = r
        .register_workspace(named(request(project.path()), "Named"))
        .expect("register");
    assert_eq!(
        r.resolve_workspace(&WorkspaceHandle::Id(workspace.id.clone()))
            .expect("id")
            .id,
        workspace.id
    );
    assert_eq!(
        r.resolve_workspace(&WorkspaceHandle::Name("named".into()))
            .expect("name")
            .id,
        workspace.id
    );
    assert_eq!(
        r.resolve_workspace(&WorkspaceHandle::Path(project.path().to_path_buf()))
            .expect("path")
            .id,
        workspace.id
    );
}

#[test]
fn a_duplicate_name_resolves_to_the_most_recent_workspace() {
    let (_dir, r) = service();
    let older = tempdir();
    let newer = tempdir();
    let older = r.register_workspace(request(older.path())).expect("older");
    let newer = r.register_workspace(request(newer.path())).expect("newer");
    let path = r.paths().workspace_list();
    let mut file = WorkspaceListFile::read(&path).expect("read list");
    for entry in &mut file.workspaces {
        entry.name = "Shared".into();
        entry.created_at = if entry.workspace_id == older.id {
            Timestamp::from_millis(1)
        } else {
            Timestamp::from_millis(2)
        };
    }
    std::fs::write(&path, serde_json::to_vec_pretty(&file).expect("encode")).expect("write");

    let resolved = r
        .resolve_workspace(&WorkspaceHandle::Name("shared".into()))
        .expect("name");
    assert_eq!(resolved.id, newer.id);
}

#[test]
fn the_list_pages_in_order_and_rejects_a_foreign_cursor() {
    let (_dir, r) = service();
    let mut ids = Vec::new();
    for _ in 0..3 {
        let project = tempdir();
        ids.push(
            r.register_workspace(request(project.path()))
                .expect("register")
                .id,
        );
    }
    let first = r.list_workspaces(None, 2).expect("page one");
    assert!(first.page.has_more);
    assert_eq!(
        first
            .page
            .items
            .iter()
            .map(|workspace| workspace.id.clone())
            .collect::<Vec<_>>(),
        vec![ids[0].clone(), ids[1].clone()]
    );
    let second = r
        .list_workspaces(first.page.next_cursor, 2)
        .expect("page two");
    assert!(!second.page.has_more);
    assert_eq!(second.page.items[0].id, ids[2]);

    let foreign = rsia_protocol::Cursor::new("agents|cursor");
    assert!(matches!(
        r.list_workspaces(Some(foreign), 2),
        Err(RegistryError::CursorInvalid { .. })
    ));
}

#[test]
fn remove_then_readd_reuses_the_same_id_and_generation() {
    let (_dir, r) = service();
    let project = tempdir();
    let first = r
        .register_workspace(request(project.path()))
        .expect("first");
    r.remove_workspace(first.id.clone()).expect("remove");
    let again = r
        .register_workspace(request(project.path()))
        .expect("again");
    assert_eq!(again.id, first.id);
    assert_eq!(again.generation, first.generation);
    assert!(generation_file(&r, first.id.clone(), first.generation).is_file());
}

#[test]
fn reorder_survives_a_reopen() {
    let (_dir, r) = service();
    let a = r.register_workspace(request(tempdir().path())).expect("a");
    let b = r.register_workspace(request(tempdir().path())).expect("b");
    let page = r.list_workspaces(None, 10).expect("list");
    r.reorder_workspaces(ReorderWorkspaces {
        workspace_ids: vec![b.id.clone(), a.id.clone()],
        expected_revision: page.revision,
    })
    .expect("reorder");
    let paths = r.paths().clone();
    drop(r);
    let reopened = RegistryService::open(paths).expect("reopen");
    let order: Vec<WorkspaceId> = reopened
        .list_workspaces(None, 10)
        .expect("list after reopen")
        .page
        .items
        .iter()
        .map(|workspace| workspace.id.clone())
        .collect();
    assert_eq!(order, vec![b.id.clone(), a.id.clone()]);
}

#[test]
fn a_moved_directory_gets_a_new_id_and_keeps_the_old_definition() {
    let (_dir, r) = service();
    let parent = tempdir();
    let old_path = parent.path().join("old");
    std::fs::create_dir_all(&old_path).expect("old dir");
    let old = r.register_workspace(request(&old_path)).expect("old");
    let new_path = parent.path().join("new");
    std::fs::rename(&old_path, &new_path).expect("rename");
    let new = r.register_workspace(request(&new_path)).expect("new");
    assert_ne!(new.id, old.id);
    assert!(generation_file(&r, old.id, old.generation).is_file());
}

#[test]
fn listed_membership_follows_registration_and_removal() {
    let (_dir, r) = service();
    let project = tempdir();
    let workspace = r
        .register_workspace(request(project.path()))
        .expect("workspace");
    assert!(r.is_workspace_listed(workspace.id.clone()).unwrap());

    r.remove_workspace(workspace.id.clone()).expect("remove");
    assert!(!r.is_workspace_listed(workspace.id.clone()).unwrap());
    assert!(
        !r.is_workspace_listed(WorkspaceId::ephemeral("/never/a/root"))
            .unwrap()
    );
}

#[test]
fn membership_is_read_only_when_the_list_file_is_absent() {
    let (_dir, r) = service();
    let project = tempdir();
    let workspace = r
        .register_workspace(request(project.path()))
        .expect("workspace");
    let path = r.paths().workspace_list();
    std::fs::remove_file(&path).expect("remove the list");

    assert!(!r.is_workspace_listed(workspace.id).unwrap());
    assert!(
        !path.exists(),
        "a membership check must not recreate the list"
    );
}

#[test]
fn membership_follows_an_alias_to_its_current_entry() {
    let (_dir, r) = service();
    let project = tempdir();
    let workspace = r
        .register_workspace(request(project.path()))
        .expect("workspace");
    let path = r.paths().workspace_list();
    let mut file = WorkspaceListFile::read(&path).expect("read list");
    file.aliases = Some(std::collections::BTreeMap::from([(
        "old-id".to_owned(),
        workspace.id.to_string(),
    )]));
    std::fs::write(&path, serde_json::to_vec_pretty(&file).expect("encode")).expect("write");

    assert!(
        r.is_workspace_listed(WorkspaceId::parse("old-id").unwrap())
            .unwrap()
    );
}

#[test]
fn ac1_trust_round_trips_and_update_changes_only_the_field() {
    let (_dir, r) = service();
    let project = tempdir();
    let workspace = r
        .register_workspace(RegisterWorkspace {
            trust: Some(WorkspaceTrust::Trusted),
            ..request(project.path())
        })
        .expect("register");
    assert_eq!(workspace.trust, WorkspaceTrust::Trusted);
    assert_eq!(
        r.get_workspace(workspace.id.clone()).expect("get").trust,
        WorkspaceTrust::Trusted
    );

    let updated = r
        .update_workspace(UpdateWorkspace {
            id: workspace.id.clone(),
            expected_generation: Some(workspace.generation),
            name: None,
            roots: None,
            default_agent_id: None,
            trust: Some(WorkspaceTrust::Untrusted),
        })
        .expect("update");
    assert_eq!(updated.trust, WorkspaceTrust::Untrusted);
    assert_eq!(
        updated.generation, workspace.generation,
        "trust keeps the generation"
    );

    let file = WorkspaceListFile::read(&r.paths().workspace_list()).expect("list");
    assert_eq!(file.workspaces[0].trust, WorkspaceTrust::Untrusted);
}

#[test]
fn ac1_add_without_trust_registers_untrusted() {
    let (_dir, r) = service();
    let project = tempdir();
    let workspace = r
        .register_workspace(request(project.path()))
        .expect("register");
    assert_eq!(workspace.trust, WorkspaceTrust::Untrusted);
}

#[test]
fn ac1_a_list_entry_without_trust_reads_untrusted() {
    let (_dir, r) = service();
    let project = tempdir();
    let root = canonical(project.path());
    let path = r.paths().workspace_list();
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(
        &path,
        format!(
            r#"{{"version":1,"revision":1,"workspaces":[{{"workspace_id":"kept","name":"kept","primary_root":"{root}","roots":[{{"path":"{root}","mode":"rw","primary":true}}],"generation":1,"created_at":0}}]}}"#
        ),
    )
    .expect("write");
    let workspace = r
        .get_workspace(WorkspaceId::parse("kept").expect("id"))
        .expect("get");
    assert_eq!(workspace.trust, WorkspaceTrust::Untrusted);
}
