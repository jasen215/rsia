//! A child turn starts with the subagent role, a reserved budget, a round
//! limit, and an allow-listed tool set (spec 87.2 §3.3, §3.6).
//!
//! The fixture builds a real data root, index, registry, and store, and creates
//! the child through the registry's internal child-session path, so the test
//! exercises the same rows a daemon would read.

#![cfg(unix)]

pub mod support;

use std::sync::Arc;

use rsia_core::config::SecurityProfile;
use rsia_core::context::render_system;
use rsia_core::context::turn_context::{RuntimeFacts, SUBAGENT_PROTOCOL};
use rsia_core::domain::WorkspaceMode;
use rsia_daemon::turn_context::{
    TurnContextClock, TurnContextError, TurnContextService, TurnStartOptions,
};
use rsia_extension::ToolId;
use rsia_protocol::{
    AgentId, Budget, ClientId, PromptRole, RootMode, SessionId, Timestamp, TurnId, WorkspaceTrust,
};
use rsia_runtime::MAX_TOOL_ROUNDS_CEILING;
use rsia_storage::registry::{
    CreateSession, CreateSubagentSession, RegisterWorkspace, Registry, RegistryService,
    UpdateWorkspace,
};
use rsia_storage::{SqliteIndex, SqliteTurnContextStore};
use support::{paths, temp_root};
use tempfile::TempDir;

/// A fixed clock: the same instant and the same runtime facts on every call.
#[derive(Debug, Clone, Copy)]
struct FixedClock;

impl TurnContextClock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(1_760_000_000_000)
    }

    fn runtime(&self) -> Result<RuntimeFacts, rsia_core::context::turn_context::TurnContextError> {
        Ok(RuntimeFacts {
            date: "2026-11-01".to_string(),
            timezone: "UTC".to_string(),
            platform: "macos/aarch64".to_string(),
            version: "0.1.0".to_string(),
            roots: Vec::new(),
        })
    }
}

/// A data root with one agent, one workspace, one parent session, and one
/// provider.
struct Fixture {
    _root: TempDir,
    _project: TempDir,
    registry: Arc<RegistryService>,
    service: TurnContextService,
    session: SessionId,
}

impl Fixture {
    fn new() -> Self {
        let root = temp_root();
        let paths = paths(&root);
        std::fs::create_dir_all(&paths.root).expect("data root");
        std::fs::write(paths.root.join("config.toml"), CONFIG).expect("config.toml");

        let index = Arc::new(SqliteIndex::open(&paths.db).expect("index"));
        let registry = Arc::new(RegistryService::open(paths.clone()).expect("registry"));

        let agent = AgentId::parse("agent-a").unwrap();
        let mut config = rsia_testkit::agent_config(agent.clone(), "Scout");
        config.workspace_mode = WorkspaceMode::Follow;
        rsia_testkit::seed_agent(registry.as_ref(), agent.clone(), config).expect("agent");

        let project = tempfile::Builder::new()
            .prefix("rsia-subagent-context-project-")
            .tempdir_in("/tmp")
            .expect("project root");
        let workspace = registry
            .register_workspace(RegisterWorkspace {
                path: project.path().to_path_buf(),
                to: None,
                id: None,
                name: None,
                mode: Some(RootMode::Rw),
                trust: Some(rsia_protocol::WorkspaceTrust::Trusted),
            })
            .expect("workspace");

        let created = registry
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
            .expect("session");

        let store = Arc::new(SqliteTurnContextStore::new(
            paths.clone(),
            Arc::clone(&index),
        ));
        let service = TurnContextService::with_clock(
            paths.clone(),
            Arc::clone(&index),
            registry.clone(),
            store,
            Arc::new(FixedClock),
        );

        Self {
            _root: root,
            _project: project,
            registry,
            service,
            session: created.session_id,
        }
    }

    /// Create the child session that a delegation would create.
    fn child(&self) -> SessionId {
        let parent = self.registry.get_session(self.session).expect("parent row");
        self.registry
            .create_subagent_session(CreateSubagentSession {
                parent_session_id: self.session,
                agent_id: parent.agent_id,
                workspace_id: parent.workspace_id,
                workspace_generation: parent.workspace_generation,
                cwd: None,
                client_id: ClientId::new(),
                preset_id: parent.preset_id,
            })
            .expect("child session")
            .session_id
    }
}

/// The deployment document: one provider and its default model pair.
const CONFIG: &str = r#"
[model]
default_provider = "test"
default_model = "test-model"

[context]
agent_instructions = 4000

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"
max_security_profile = "danger-full-access"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192
"#;

#[test]
fn a_subagent_context_carries_the_protocol_and_only_child_tools() {
    let fixture = Fixture::new();
    let child = fixture.child();
    let start = fixture
        .service
        .start_with_options(
            child,
            TurnId::new(),
            TurnStartOptions {
                role: PromptRole::Subagent,
                budget_limits: Some(Budget {
                    tokens_in: 1_000,
                    tokens_out: 1_000,
                    wall_time_ms: 60_000,
                    ..Budget::default()
                }),
                max_tool_rounds: Some(4),
                allowed_tool_ids: Some(vec![
                    ToolId::new("fs.read").unwrap(),
                    ToolId::new("task.complete").unwrap(),
                ]),
                model_limits: None,
                ..TurnStartOptions::default()
            },
        )
        .expect("child context");
    let text = render_system(&start.build.built.segments);
    assert!(text.contains(SUBAGENT_PROTOCOL));
    let ids: Vec<&str> = start
        .build
        .frozen
        .tools
        .iter()
        .map(|t| t.id.as_str())
        .collect();
    assert_eq!(ids, ["fs.read", "task.complete"]);
    assert_eq!(start.build.context.budget_limits().wall_time_ms, 60_000);
    assert_eq!(start.build.context.budget_limits().tokens_in, 1_000);
    assert_eq!(start.build.context.budget_limits().tokens_out, 1_000);
    assert_eq!(start.max_tool_rounds, 4);
    assert_eq!(start.build.prompt_role(), PromptRole::Subagent);
}

#[test]
fn a_parent_start_is_unchanged() {
    let fixture = Fixture::new();
    let parent = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("parent");
    assert_eq!(parent.build.prompt_role(), PromptRole::Parent);
    assert!(
        parent
            .build
            .frozen
            .tools
            .iter()
            .any(|t| t.id.as_str() == "task.delegate")
    );
    assert!(
        parent
            .build
            .frozen
            .tools
            .iter()
            .all(|t| t.id.as_str() != "task.complete")
    );
}

#[test]
fn an_override_above_the_round_ceiling_is_a_config_error() {
    let fixture = Fixture::new();
    let error = fixture
        .service
        .start_with_options(
            fixture.session,
            TurnId::new(),
            TurnStartOptions {
                max_tool_rounds: Some(MAX_TOOL_ROUNDS_CEILING + 1),
                ..TurnStartOptions::default()
            },
        )
        .expect_err("the ceiling rejects the override");
    match error {
        TurnContextError::Config(error) => {
            assert_eq!(error.field.as_deref(), Some("max_tool_rounds"));
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn ac3_a_child_inherits_the_parent_frozen_profile() {
    let fixture = Fixture::new();
    let child = fixture.child();
    let start = fixture
        .service
        .start_with_options(
            child,
            TurnId::new(),
            TurnStartOptions {
                role: PromptRole::Subagent,
                inherited_security_profile: Some(SecurityProfile::DangerFullAccess),
                ..TurnStartOptions::default()
            },
        )
        .expect("child start");
    assert_eq!(
        start.build.context.permission_preset(),
        "danger-full-access"
    );
}

#[test]
fn ac3_a_subagent_without_an_inherited_profile_does_not_widen() {
    let fixture = Fixture::new();
    let child = fixture.child();
    let start = fixture
        .service
        .start_with_options(
            child,
            TurnId::new(),
            TurnStartOptions {
                role: PromptRole::Subagent,
                inherited_security_profile: None,
                ..TurnStartOptions::default()
            },
        )
        .expect("child start");
    assert_eq!(start.build.context.permission_preset(), "workspace-write");
}

#[test]
fn ac3_a_subagent_falls_back_to_the_parent_session_request() {
    let fixture = Fixture::new();
    fixture
        .registry
        .with_connection(|conn| {
            conn.execute(
                "UPDATE sessions SET security_profile = 'read-only' WHERE id = ?1",
                rusqlite::params![fixture.session.to_string()],
            )
        })
        .expect("parent request");
    let child = fixture.child();
    let start = fixture
        .service
        .start_with_options(
            child,
            TurnId::new(),
            TurnStartOptions {
                role: PromptRole::Subagent,
                inherited_security_profile: None,
                ..TurnStartOptions::default()
            },
        )
        .expect("child start");
    assert_eq!(start.build.context.permission_preset(), "read-only");
    assert_eq!(
        start.build.context.sandbox_mode(),
        rsia_protocol::SandboxMode::ReadOnly
    );
}

#[test]
fn ac2_an_untrusted_child_inherits_the_profile_like_a_trusted_child() {
    let fixture = Fixture::new();
    let workspace = fixture
        .registry
        .get_session(fixture.session)
        .expect("parent row")
        .workspace_id;
    fixture
        .registry
        .update_workspace(UpdateWorkspace {
            id: workspace,
            expected_generation: None,
            name: None,
            roots: None,
            default_agent_id: None,
            trust: Some(WorkspaceTrust::Untrusted),
        })
        .expect("untrust");
    let child = fixture.child();
    let start = fixture
        .service
        .start_with_options(
            child,
            TurnId::new(),
            TurnStartOptions {
                role: PromptRole::Subagent,
                inherited_security_profile: Some(SecurityProfile::DangerFullAccess),
                ..TurnStartOptions::default()
            },
        )
        .expect("child start");
    assert_eq!(
        start.build.context.permission_preset(),
        "danger-full-access"
    );
}
