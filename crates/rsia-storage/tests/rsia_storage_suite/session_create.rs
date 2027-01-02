#![allow(dead_code, unused_imports)]
//! The reshaped create path: `CreateSession` fields, the `SessionHandle`
//! return, and the preset-combination translation (plan Task 5).

use crate::support;

use std::path::Path;

use rsia_core::domain::{Workspace, WorkspaceRoot};
use rsia_protocol::{
    AgentId, ClientId, RootMode, SessionEvent, SessionHeader, SessionId, WorkspaceId,
};
use rsia_storage::registry::{
    CreateSession, EMPTY_SHA256, RegisterWorkspace, Registry, RegistryError, RegistryService,
    builtin_preset_id, minimal_preset_id,
};

use support::session::{bump_preset_generation, fixture, fixture_with_allowed};

#[test]
fn a_create_returns_a_handle_with_a_zero_last_seq() {
    let f = fixture();
    let handle = f.service.create_session(f.request()).expect("create");
    assert_eq!(
        handle.last_seq, 0,
        "the header's seq = 1 is not a visible event"
    );
    assert_eq!(handle.workspace_generation, f.workspace_generation);
    assert_eq!(handle.preset_id, builtin_preset_id());
    assert_eq!(handle.preset_generation, 1);
    assert_eq!(handle.preset_prompt_hash.as_str(), EMPTY_SHA256);
}

#[test]
fn a_generation_without_a_preset_is_rejected_before_writing() {
    let f = fixture();
    let mut request = f.request();
    request.preset_generation = Some(1);
    let error = f.service.create_session(request).expect_err("validation");
    assert!(matches!(
        error,
        RegistryError::Validation {
            field: "preset_generation",
            ..
        }
    ));
    assert_eq!(f.session_dirs().count(), 0);
}

#[test]
fn an_explicit_generation_pins_it() {
    let f = fixture();
    let mut request = f.request();
    request.preset_id = Some(minimal_preset_id());
    request.preset_generation = Some(1);
    let handle = f.service.create_session(request).expect("create");
    assert_eq!(handle.preset_id, minimal_preset_id());
    assert_eq!(handle.preset_generation, 1);
}

#[test]
fn an_omitted_generation_uses_the_current_active_one() {
    let f = fixture();
    bump_preset_generation(&f, minimal_preset_id(), 2);
    let mut request = f.request();
    request.preset_id = Some(minimal_preset_id());
    let handle = f.service.create_session(request).expect("create");
    assert_eq!(handle.preset_generation, 2);
}

#[test]
fn the_deployment_default_uses_the_current_generation() {
    let f = fixture();
    bump_preset_generation(&f, builtin_preset_id(), 2);
    let handle = f.service.create_session(f.request()).expect("create");
    assert_eq!(handle.preset_id, builtin_preset_id());
    assert_eq!(handle.preset_generation, 2);
}

#[test]
fn a_preset_outside_the_agents_allow_list_is_forbidden() {
    let f = fixture_with_allowed(vec![builtin_preset_id()]);
    let mut request = f.request();
    request.preset_id = Some(minimal_preset_id());
    request.preset_generation = Some(1);
    let error = f.service.create_session(request).expect_err("forbidden");
    assert!(matches!(
        error,
        RegistryError::Forbidden {
            reason: "preset_not_allowed",
            ..
        }
    ));
    assert_eq!(f.session_dirs().count(), 0);
}

fn agent_service() -> (tempfile::TempDir, RegistryService, AgentId) {
    let dir = support::temp_dir();
    let service = RegistryService::open(support::paths_in(dir.path())).expect("open registry");
    let agent = support::seed_agent(
        &service,
        AgentId::parse("agent-a").unwrap(),
        support::agent_config("Scout"),
    );
    (dir, service, agent.id)
}

fn canonical(path: &Path) -> String {
    std::fs::canonicalize(path)
        .expect("canonicalize")
        .to_string_lossy()
        .into_owned()
}

fn register(service: &RegistryService, path: &Path) -> Workspace {
    service
        .register_workspace(RegisterWorkspace {
            path: path.to_path_buf(),
            name: None,
        })
        .expect("register")
}

fn session_request(
    agent: AgentId,
    workspace_id: Option<WorkspaceId>,
    cwd: Option<String>,
) -> CreateSession {
    CreateSession {
        agent_id: agent,
        workspace_id,
        cwd,
        workspace_generation: None,
        client_id: ClientId::new(),
        preset_id: None,
        preset_generation: None,
        idempotency_key: None,
        parent_session_id: None,
        delegation_depth: 0,
        origin: "registry".into(),
        security_profile: None,
    }
}

fn read_header(service: &RegistryService, id: SessionId) -> SessionHeader {
    let page = service.store().replay_page(id, 1, 1).expect("replay");
    let entry = page.entries.into_iter().next().expect("header event");
    match entry.event.event {
        SessionEvent::Header(header) => header,
        other => panic!("expected a header, found {other:?}"),
    }
}

fn write_generation(
    service: &RegistryService,
    id: &WorkspaceId,
    generation: u64,
    roots: &[WorkspaceRoot],
) {
    let dir = service
        .paths()
        .workspaces
        .join(id.as_str())
        .join("generations");
    std::fs::create_dir_all(&dir).expect("generations");
    let file = serde_json::json!({
        "schema": "rsia.workspace-generation/v1",
        "workspace_id": id.to_string(),
        "generation": generation,
        "roots": roots,
        "created_at": 0,
    });
    std::fs::write(
        dir.join(format!("{generation}.json")),
        serde_json::to_vec(&file).expect("serialize generation"),
    )
    .expect("write generation");
}

fn generation_root(path: &Path) -> WorkspaceRoot {
    WorkspaceRoot {
        path: path.to_path_buf(),
        mode: RootMode::Rw,
        primary: true,
    }
}

fn write_alias(service: &RegistryService, from: &WorkspaceId, to: &WorkspaceId) {
    let source = service
        .paths()
        .workspaces
        .join(to.as_str())
        .join("generations/1.json");
    let target = service
        .paths()
        .workspaces
        .join(from.as_str())
        .join("generations/1.json");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(source).unwrap()).unwrap();
    value["workspace_id"] = serde_json::json!(from);
    std::fs::write(target, serde_json::to_vec(&value).unwrap()).unwrap();
}

#[test]
fn create_from_cwd_uses_the_ephemeral_workspace_and_writes_generation_one() {
    let (_dir, r, agent) = agent_service();
    let project = support::temp_dir();
    let cwd = canonical(project.path());
    let handle = r
        .create_session(session_request(agent, None, Some(cwd.clone())))
        .expect("create");
    let id = WorkspaceId::ephemeral(&cwd);
    assert_eq!(handle.workspace_id, id);
    assert_eq!(handle.workspace_generation, 1);
    assert!(
        r.paths()
            .workspaces
            .join(id.to_string())
            .join("generations/1.json")
            .is_file()
    );
    assert!(
        r.list_workspaces(None, 10)
            .expect("list")
            .page
            .items
            .is_empty()
    );
    let header = read_header(&r, handle.session_id);
    assert_eq!(header.cwd.as_deref(), Some(cwd.as_str()));
    assert_eq!(header.format_version, 2);
}

#[test]
fn create_rejects_a_cwd_outside_the_named_workspace() {
    let (_dir, r, agent) = agent_service();
    let project = support::temp_dir();
    let workspace = register(&r, project.path());
    let outside = support::temp_dir();
    let error = r
        .create_session(session_request(
            agent,
            Some(workspace.id),
            Some(canonical(outside.path())),
        ))
        .expect_err("outside");
    assert!(matches!(
        error,
        RegistryError::Validation { field: "cwd", .. }
    ));
}

#[test]
fn create_requires_a_workspace_or_a_cwd() {
    let (_dir, r, agent) = agent_service();
    let error = r
        .create_session(session_request(agent, None, None))
        .expect_err("missing");
    assert!(matches!(
        error,
        RegistryError::Validation {
            field: "workspace_id",
            ..
        }
    ));
}

#[test]
fn create_in_a_listed_subdirectory_keeps_cwd_separate_from_the_primary_root() {
    let (_dir, r, agent) = agent_service();
    let repo = support::temp_dir();
    std::fs::create_dir_all(repo.path().join(".git")).expect("git");
    std::fs::write(repo.path().join(".git/HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    std::fs::create_dir_all(repo.path().join("sub")).expect("sub");
    let workspace = register(&r, &repo.path().join("sub"));
    let sub = canonical(&repo.path().join("sub"));
    let handle = r
        .create_session(session_request(
            agent,
            Some(workspace.id),
            Some(sub.clone()),
        ))
        .expect("create");
    let header = read_header(&r, handle.session_id);
    assert_eq!(header.cwd.as_deref(), Some(sub.as_str()));
    assert_eq!(
        workspace.primary_root,
        std::path::PathBuf::from(canonical(repo.path()))
    );
}

#[test]
fn a_new_session_in_an_ephemeral_workspace_defaults_to_the_generation_root() {
    let (_dir, r, agent) = agent_service();
    let repo = support::temp_dir();
    std::fs::create_dir_all(repo.path().join(".git")).expect("git");
    std::fs::write(repo.path().join(".git/HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    std::fs::create_dir_all(repo.path().join("sub")).expect("sub");
    let sub = canonical(&repo.path().join("sub"));
    let first = r
        .create_session(session_request(agent.clone(), None, Some(sub.clone())))
        .expect("create from the subdirectory");
    assert!(first.workspace_id.is_ephemeral());
    assert!(
        r.list_workspaces(None, 10)
            .expect("list")
            .page
            .items
            .is_empty()
    );

    let handle = r
        .create_session(session_request(
            agent,
            Some(first.workspace_id.clone()),
            None,
        ))
        .expect("create by the ephemeral id");
    assert_eq!(handle.workspace_id, first.workspace_id);
    assert_eq!(handle.workspace_generation, 1);
    let header = read_header(&r, handle.session_id);
    assert_eq!(header.cwd.as_deref(), Some(canonical(repo.path()).as_str()));
    assert_ne!(header.cwd.as_deref(), Some(sub.as_str()));
}

#[test]
fn an_explicit_older_generation_supplies_the_default_cwd() {
    let (_dir, r, agent) = agent_service();
    let older = support::temp_dir();
    let newer = support::temp_dir();
    let older_root = canonical(older.path());
    let newer_root = canonical(newer.path());
    let id = WorkspaceId::ephemeral(&older_root);
    write_generation(&r, &id, 1, &[generation_root(Path::new(&older_root))]);
    write_generation(&r, &id, 2, &[generation_root(Path::new(&newer_root))]);
    let mut request = session_request(agent, Some(id.clone()), None);
    request.workspace_generation = Some(1);
    let handle = r.create_session(request).expect("create");
    assert_eq!(handle.workspace_id, id);
    assert_eq!(handle.workspace_generation, 1);
    let header = read_header(&r, handle.session_id);
    assert_eq!(header.cwd.as_deref(), Some(older_root.as_str()));
    assert_ne!(header.cwd.as_deref(), Some(newer_root.as_str()));
}

#[test]
fn an_unlisted_workspace_without_a_generation_does_not_create_a_session() {
    let (_dir, r, agent) = agent_service();
    let id = WorkspaceId::parse("unlisted-workspace").expect("workspace id");
    let error = r
        .create_session(session_request(agent, Some(id), None))
        .expect_err("missing generation");
    assert!(matches!(
        error,
        RegistryError::NotFound {
            what: "workspace_generation",
            ..
        }
    ));
    assert!(r.store().sessions_on_disk().expect("sessions").is_empty());
}

#[test]
fn a_generation_without_roots_reports_a_validation_error() {
    let (_dir, r, agent) = agent_service();
    let id = WorkspaceId::parse("rootless-workspace").expect("workspace id");
    write_generation(&r, &id, 1, &[]);
    let error = r
        .create_session(session_request(agent, Some(id), None))
        .expect_err("no roots");
    assert_eq!(
        error,
        RegistryError::Validation {
            field: "cwd",
            detail: "workspace_generation_has_no_roots".into(),
        }
    );
    assert!(r.store().sessions_on_disk().expect("sessions").is_empty());
}

#[test]
fn an_explicit_cwd_outside_an_unlisted_generation_is_still_rejected() {
    let (_dir, r, agent) = agent_service();
    let root = support::temp_dir();
    let outside = support::temp_dir();
    let id = WorkspaceId::parse("outside-workspace").expect("workspace id");
    write_generation(&r, &id, 1, &[generation_root(root.path())]);
    let error = r
        .create_session(session_request(
            agent,
            Some(id),
            Some(canonical(outside.path())),
        ))
        .expect_err("outside");
    assert_eq!(
        error,
        RegistryError::Validation {
            field: "cwd",
            detail: "cwd_outside_workspace".into(),
        }
    );
    assert!(r.store().sessions_on_disk().expect("sessions").is_empty());
}

#[test]
fn an_explicit_cwd_inside_an_unlisted_generation_is_kept() {
    let (_dir, r, agent) = agent_service();
    let root = support::temp_dir();
    std::fs::create_dir_all(root.path().join("sub")).expect("sub");
    let root_text = canonical(root.path());
    let sub_text = canonical(&root.path().join("sub"));
    let id = WorkspaceId::parse("inside-workspace").expect("workspace id");
    write_generation(&r, &id, 1, &[generation_root(Path::new(&root_text))]);
    let handle = r
        .create_session(session_request(agent, Some(id), Some(sub_text.clone())))
        .expect("create");
    assert_eq!(handle.workspace_generation, 1);
    let header = read_header(&r, handle.session_id);
    assert_eq!(header.cwd.as_deref(), Some(sub_text.as_str()));
}

#[test]
fn an_explicit_generation_without_a_definition_does_not_create_a_session() {
    let (_dir, r, agent) = agent_service();
    let id = WorkspaceId::parse("missing-generation-workspace").expect("workspace id");
    let mut request = session_request(agent, Some(id), None);
    request.workspace_generation = Some(7);
    let error = r.create_session(request).expect_err("missing definition");
    assert!(matches!(
        error,
        RegistryError::NotFound {
            what: "workspace_generation",
            ..
        }
    ));
    assert!(r.store().sessions_on_disk().expect("sessions").is_empty());
}

#[test]
fn a_missing_generation_root_is_recorded_without_a_create_time_check() {
    let (_dir, r, agent) = agent_service();
    let base = support::temp_dir();
    let missing = base.path().join("not-created-yet");
    let id = WorkspaceId::parse("missing-root-workspace").expect("workspace id");
    write_generation(&r, &id, 1, &[generation_root(&missing)]);
    let handle = r
        .create_session(session_request(agent, Some(id), None))
        .expect("create");
    let header = read_header(&r, handle.session_id);
    assert_eq!(
        header.cwd.as_deref(),
        Some(missing.to_string_lossy().as_ref())
    );
}

#[test]
fn an_unlisted_alias_resolves_to_the_current_workspace_and_generation() {
    let (_dir, r, agent) = agent_service();
    let root = support::temp_dir();
    let root_text = canonical(root.path());
    let old = WorkspaceId::parse("old-workspace").expect("old id");
    let new = WorkspaceId::parse("new-workspace").expect("new id");
    write_generation(&r, &new, 1, &[generation_root(Path::new(&root_text))]);
    write_alias(&r, &old, &new);
    let handle = r
        .create_session(session_request(agent, Some(old.clone()), None))
        .expect("create");
    assert_eq!(handle.workspace_id, old);
    assert_eq!(handle.workspace_generation, 1);
    let header = read_header(&r, handle.session_id);
    assert_eq!(header.cwd.as_deref(), Some(root_text.as_str()));
}

#[test]
fn a_leftover_marker_does_not_claim_the_workspace() {
    let (_dir, r, agent) = agent_service();
    let registered = support::temp_dir();
    let workspace = register(&r, registered.path());
    let loose = support::temp_dir();
    std::fs::create_dir_all(loose.path().join(".rsia")).expect("marker dir");
    std::fs::write(
        loose.path().join(".rsia").join("WORKSPACE.md"),
        format!(
            "---\nschema: rsia.workspace-marker/v1\nworkspace_id: {}\n---\n",
            workspace.id
        ),
    )
    .expect("legacy marker");
    let cwd = canonical(loose.path());
    assert!(
        rsia_core::git::checkout_root(std::path::Path::new(&cwd)).is_none(),
        "the fixture must not be inside a git tree"
    );

    let handle = r
        .create_session(session_request(agent, None, Some(cwd.clone())))
        .expect("create");
    assert_eq!(handle.workspace_id, WorkspaceId::ephemeral(&cwd));
    assert_ne!(handle.workspace_id, workspace.id);
    assert!(loose.path().join(".rsia").join("WORKSPACE.md").is_file());
}

#[test]
fn a_renamed_root_is_ephemeral_not_the_registered_workspace() {
    let (_dir, r, agent) = agent_service();
    let project = support::temp_dir();
    let workspace = register(&r, project.path());
    let moved = support::temp_dir();
    let destination = moved.path().join("moved-project");
    std::fs::rename(project.path(), &destination).expect("rename");
    let cwd = canonical(&destination);

    let handle = r
        .create_session(session_request(agent, None, Some(cwd.clone())))
        .expect("create");
    assert_eq!(handle.workspace_id, WorkspaceId::ephemeral(&cwd));
    assert_ne!(handle.workspace_id, workspace.id);
}

#[test]
fn a_security_profile_request_is_stored_and_echoed() {
    let f = fixture();
    let mut request = f.request();
    request.security_profile = Some("read-only".into());
    let handle = f.service.create_session(request).expect("create");
    assert_eq!(handle.security_profile.as_deref(), Some("read-only"));
    let row = f.service.get_session(handle.session_id).expect("row");
    assert_eq!(row.security_profile.as_deref(), Some("read-only"));
    assert_eq!(
        read_header(&f.service, handle.session_id)
            .security_profile
            .as_deref(),
        Some("read-only")
    );
    let summary = f
        .service
        .list_sessions(f.agent.clone(), true, None, 50)
        .expect("list");
    let listed = summary
        .items
        .iter()
        .find(|item| item.session_id == handle.session_id)
        .expect("the created session is listed");
    assert_eq!(listed.security_profile.as_deref(), Some("read-only"));
}

#[test]
fn display_list_corruption_does_not_block_explicit_session_creation() {
    for list in [
        None,
        Some(br#"{"version":2,"revision":0,"workspaces":[]}"#.as_slice()),
        Some(b"{broken display list".as_slice()),
    ] {
        let f = fixture();
        let path = f.service.paths().workspace_list();
        if let Some(bytes) = list {
            std::fs::write(&path, bytes).unwrap();
        } else {
            std::fs::remove_file(&path).unwrap();
        }
        let handle = f
            .service
            .create_session(f.request())
            .expect("explicit create");
        assert_eq!(handle.workspace_id, f.workspace);
        assert_eq!(handle.workspace_generation, f.workspace_generation);
        assert_eq!(std::fs::read(&path).ok().as_deref(), list);
    }
}

#[test]
fn display_list_corruption_does_not_block_implicit_session_creation() {
    for list in [
        None,
        Some(br#"{"version":2,"revision":0,"workspaces":[]}"#.as_slice()),
        Some(b"{broken display list".as_slice()),
    ] {
        let f = fixture();
        let path = f.service.paths().workspace_list();
        if let Some(bytes) = list {
            std::fs::write(&path, bytes).unwrap();
        } else {
            std::fs::remove_file(&path).unwrap();
        }
        let project = support::temp_dir();
        let cwd = canonical(project.path());
        let handle = f
            .service
            .create_session(session_request(f.agent.clone(), None, Some(cwd.clone())))
            .expect("path create");
        assert_eq!(handle.workspace_id, WorkspaceId::ephemeral(&cwd));
        assert_eq!(handle.workspace_generation, 1);
        assert_eq!(read_header(&f.service, handle.session_id).cwd, Some(cwd));
        assert_eq!(std::fs::read(&path).ok().as_deref(), list);
    }
}

#[test]
fn implicit_git_subdirectories_reuse_identity_generation_and_actual_cwd() {
    let (_dir, r, agent) = agent_service();
    let repo = support::temp_dir();
    std::fs::create_dir_all(repo.path().join(".git")).unwrap();
    std::fs::write(repo.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let sub = repo.path().join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let root = canonical(repo.path());
    let sub = canonical(&sub);
    for _ in 0..2 {
        let handle = r
            .create_session(session_request(agent.clone(), None, Some(sub.clone())))
            .expect("create");
        assert_eq!(handle.workspace_id, WorkspaceId::ephemeral(&root));
        assert_eq!(handle.workspace_generation, 1);
        assert_eq!(read_header(&r, handle.session_id).cwd, Some(sub.clone()));
    }
}

#[test]
fn an_explicit_unknown_generation_never_falls_back_to_generation_one() {
    let (_dir, r, agent) = agent_service();
    let root = support::temp_dir();
    let id = WorkspaceId::parse("known-workspace").unwrap();
    write_generation(&r, &id, 1, &[generation_root(root.path())]);
    let mut request = session_request(agent, Some(id), None);
    request.workspace_generation = Some(7);
    assert!(matches!(
        r.create_session(request),
        Err(RegistryError::NotFound {
            what: "workspace_generation",
            ..
        })
    ));
    assert!(r.store().sessions_on_disk().unwrap().is_empty());
}

#[test]
fn an_explicit_unknown_id_does_not_create_a_path_identity() {
    let (_dir, r, agent) = agent_service();
    let root = support::temp_dir();
    let id = WorkspaceId::parse("unknown-workspace").unwrap();
    let cwd = canonical(root.path());
    assert!(matches!(
        r.create_session(session_request(agent, Some(id), Some(cwd.clone()))),
        Err(RegistryError::NotFound {
            what: "workspace_generation",
            ..
        })
    ));
    assert!(
        !r.paths()
            .workspaces
            .join(WorkspaceId::ephemeral(&cwd).as_str())
            .exists()
    );
    assert!(r.store().sessions_on_disk().unwrap().is_empty());
}

#[test]
fn duplicate_primary_root_definitions_remain_ambiguous() {
    let (_dir, r, agent) = agent_service();
    let root = support::temp_dir();
    let first = WorkspaceId::parse("first-workspace").unwrap();
    let second = WorkspaceId::parse("second-workspace").unwrap();
    let cwd = canonical(root.path());
    write_generation(&r, &first, 1, &[generation_root(Path::new(&cwd))]);
    write_generation(&r, &second, 1, &[generation_root(Path::new(&cwd))]);
    assert!(matches!(
        r.create_session(session_request(agent, None, Some(cwd))),
        Err(RegistryError::Conflict {
            reason: "ambiguous_workspace_identity",
            ..
        })
    ));
    assert!(r.store().sessions_on_disk().unwrap().is_empty());
}

#[test]
fn implicit_cwd_validation_is_preserved() {
    let (_dir, r, agent) = agent_service();
    let root = support::temp_dir();
    let canonical_root = canonical(root.path());
    let parent = root
        .path()
        .join("../")
        .join(root.path().file_name().unwrap());
    let cases = [
        (root.path().join("missing"), "not found"),
        (parent, "cwd_not_canonical"),
        (
            root.path().strip_prefix("/").unwrap().to_path_buf(),
            "cwd_not_absolute",
        ),
    ];
    for (cwd, expected) in cases {
        let error = r
            .create_session(session_request(
                agent.clone(),
                None,
                Some(cwd.to_string_lossy().into_owned()),
            ))
            .expect_err("invalid cwd");
        let actual = match error {
            RegistryError::NotFound { what: "path", .. } => "not found".to_owned(),
            RegistryError::Validation { detail, .. } => detail,
            other => panic!("unexpected error: {other:?}"),
        };
        assert_eq!(actual, expected);
    }
    let file = root.path().join("file");
    std::fs::write(&file, "data").unwrap();
    assert!(matches!(
        r.create_session(session_request(agent, None, Some(canonical(&file)))),
        Err(RegistryError::Validation { field: "cwd", detail }) if detail == "cwd_not_dir"
    ));
    assert!(
        !r.paths()
            .workspaces
            .join(WorkspaceId::ephemeral(&canonical_root).as_str())
            .exists()
    );
}
