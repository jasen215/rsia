//! Seed a bound session whose `sessions` row is missing, for the startup import.
//!
//! The header is produced by the real `create_session`, then only the row is
//! deleted, so the log is exactly what the daemon meets after a lost `rsia.db`.

use rsia_core::domain::WorkspaceMode;
use rsia_protocol::{AgentId, ClientId, SessionId};
use rsia_storage::DataPaths;
use rsia_storage::registry::{CreateSession, RegisterWorkspace, Registry, RegistryService};

pub fn seed_bound_session_without_row(paths: &DataPaths) -> SessionId {
    let service = RegistryService::open(paths.clone()).expect("open registry");
    let agent = AgentId::parse("agent-a").unwrap();
    let mut config = rsia_testkit::agent_config(agent.clone(), "Scout");
    config.workspace_mode = WorkspaceMode::Fixed;
    rsia_testkit::seed_agent(&service, agent.clone(), config).expect("agent");
    let project = tempfile::Builder::new()
        .prefix("rsia-project-")
        .tempdir_in("/tmp")
        .expect("project root");
    let workspace = service
        .register_workspace(RegisterWorkspace {
            path: project.path().to_path_buf(),
            to: None,
            id: None,
            name: None,
            mode: None,
            trust: Some(rsia_protocol::WorkspaceTrust::Trusted),
        })
        .expect("workspace");
    let created = service
        .create_session(CreateSession {
            agent_id: agent,
            workspace_id: Some(workspace.id),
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
        .expect("create session");
    service
        .with_connection(|conn| {
            conn.execute(
                "DELETE FROM sessions WHERE id = ?1",
                [created.session_id.to_string()],
            )
        })
        .expect("drop the row");
    created.session_id
}
