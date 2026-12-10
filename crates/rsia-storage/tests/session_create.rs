//! The reshaped create path: `CreateSession` fields, the `SessionHandle`
//! return, and the preset-combination translation (plan Task 5).

mod support;

use std::path::Path;

use rsia_core::domain::Workspace;
use rsia_protocol::{AgentId, ClientId, SessionEvent, SessionHeader, SessionId, WorkspaceId};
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
            to: None,
            id: None,
            name: None,
            mode: None,
            trust: None,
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
