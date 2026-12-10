//! 87.2 child-session creation (spec 87.2 §3.3, §6).

mod support;

use std::sync::Arc;

use rsia_core::EventStore;
use rsia_core::domain::SessionStatus;
use rsia_protocol::{AgentId, ClientId, RootMode, SessionId};
use rsia_storage::JsonlEventStore;
use rsia_storage::paths::{Overrides, Platform, PlatformEnv, resolve_with};
use rsia_storage::registry::{
    CreateSession, CreateSubagentSession, RegisterWorkspace, Registry, RegistryError,
    RegistryService,
};

struct Fixture {
    _temp: tempfile::TempDir,
    registry: Arc<RegistryService>,
    parent: SessionId,
}

fn fixture() -> Fixture {
    let temp = tempfile::tempdir().expect("temp root");
    let root = temp.path().join("data");
    let paths = resolve_with(
        &Overrides {
            root: Some(root),
            socket: None,
        },
        &PlatformEnv {
            platform: Platform::Unix,
            home: None,
            local_app_data: None,
            rsia_home: None,
        },
    )
    .expect("paths");
    let registry = Arc::new(RegistryService::open(paths).expect("registry"));
    let agent = support::seed_agent(
        &registry,
        AgentId::parse("agent-a").unwrap(),
        support::agent_config("Scout"),
    );
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).expect("project dir");
    let workspace = registry
        .register_workspace(RegisterWorkspace {
            path: project,
            to: None,
            id: None,
            name: None,
            mode: Some(RootMode::Rw),
            trust: None,
        })
        .expect("workspace");
    let parent = registry
        .create_session(CreateSession {
            agent_id: agent.id,
            workspace_id: Some(workspace.id),
            cwd: None,
            workspace_generation: Some(workspace.generation),
            client_id: ClientId::new(),
            preset_id: None,
            preset_generation: None,
            idempotency_key: None,
            parent_session_id: None,
            delegation_depth: 0,
            origin: "registry".into(),

            security_profile: None,
        })
        .expect("parent");
    Fixture {
        _temp: temp,
        registry,
        parent: parent.session_id,
    }
}

fn child_request(registry: &RegistryService, parent: SessionId) -> CreateSubagentSession {
    let parent_row = registry.get_session(parent).expect("parent row");
    CreateSubagentSession {
        parent_session_id: parent,
        agent_id: parent_row.agent_id,
        workspace_id: parent_row.workspace_id,
        workspace_generation: parent_row.workspace_generation,
        cwd: None,
        client_id: ClientId::new(),
        preset_id: parent_row.preset_id,
    }
}

#[test]
fn a_child_writes_parentage_in_the_header_and_the_row() {
    let f = fixture();
    let request = child_request(&f.registry, f.parent);
    let client_id = request.client_id;
    let child = f.registry.create_subagent_session(request).expect("child");

    let row = f.registry.get_session(child.session_id).unwrap();
    let parent_row = f.registry.get_session(f.parent).unwrap();
    assert_eq!(row.parent_session_id, Some(f.parent));
    assert_eq!(row.status, SessionStatus::Active);
    assert_eq!(row.agent_id, parent_row.agent_id);
    assert_eq!(row.workspace_id, parent_row.workspace_id);
    assert_eq!(row.workspace_generation, parent_row.workspace_generation);
    assert_eq!(row.client_id, client_id);

    let store = JsonlEventStore::open(f.registry.paths().sessions.as_path());
    let events = store.read_from(child.session_id, 0, 16).unwrap();
    let header = match &events[0].event {
        rsia_protocol::SessionEvent::Header(header) => header,
        other => panic!("first event is {other:?}"),
    };
    assert_eq!(header.parent_session_id, Some(f.parent));
    assert_eq!(header.delegation_depth, 1);
    assert_eq!(header.origin, "subagent");
}

#[test]
fn a_child_archives_without_deleting_its_events() {
    let f = fixture();
    let request = child_request(&f.registry, f.parent);
    let child = f.registry.create_subagent_session(request).expect("child");
    f.registry
        .archive_session(child.session_id)
        .expect("archive");
    let row = f.registry.get_session(child.session_id).unwrap();
    assert_eq!(row.status, SessionStatus::Archived);
    let log = f
        .registry
        .paths()
        .sessions
        .join(child.session_id.to_string());
    assert!(log.exists(), "the event log is retained");
}

#[test]
fn an_unknown_parent_is_rejected() {
    let f = fixture();
    let mut request = child_request(&f.registry, f.parent);
    request.parent_session_id = SessionId::new();
    let error = f
        .registry
        .create_subagent_session(request)
        .expect_err("unknown parent");
    assert!(matches!(
        error,
        RegistryError::NotFound {
            what: "session",
            ..
        }
    ));
}

#[test]
fn an_archived_parent_is_rejected() {
    let f = fixture();
    f.registry
        .archive_session(f.parent)
        .expect("archive parent");
    let request = child_request(&f.registry, f.parent);
    let error = f
        .registry
        .create_subagent_session(request)
        .expect_err("archived parent");
    assert!(matches!(
        error,
        RegistryError::Conflict {
            reason: "parent_archived",
            ..
        }
    ));
}

#[test]
fn active_child_sessions_returns_only_subagent_sessions() {
    let f = fixture();
    let request = child_request(&f.registry, f.parent);
    let child = f.registry.create_subagent_session(request).expect("child");
    assert_eq!(
        f.registry.active_child_sessions().unwrap(),
        vec![child.session_id]
    );
}
