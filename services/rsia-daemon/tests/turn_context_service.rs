//! Turn start reads the session binding, the pinned workspace generation, and
//! the layered configuration, then freezes and persists one context (spec 37
//! rules 1, 5, 17).
//!
//! The fixture builds a real data root, index, registry, and store, so every
//! assertion runs against the same files a daemon would read. A fixed clock
//! pins `created_at` and the runtime snapshot.

#![cfg(unix)]

pub mod support;

use std::sync::Arc;

use rsia_core::context::SkillRoots;
use rsia_core::context::turn_context::TurnContextError as CoreTurnContextError;
use rsia_core::context::turn_context::{RuntimeFacts, StaleField, TurnContextStore};
use rsia_core::domain::{WorkspaceMode, WorkspaceRoot};
use rsia_core::sandbox::{
    NetworkEgress, Platform, PlatformInfo, SandboxConfig, SandboxPaths, SandboxService,
    SandboxTable,
};
use rsia_daemon::turn_context::{
    SystemClock, TurnContextClock, TurnContextError, TurnContextService, TurnStartOptions,
};
use rsia_daemon::{DaemonLog, SkillCache};
use rsia_extension::ProxyEndpoint;
use rsia_extension::SegmentKind;
use rsia_protocol::{
    AgentId, ApprovalPolicy, CandidateRef, ClientId, ErrorCode, PromptMode, RootMode, SandboxMode,
    SessionId, Timestamp, TurnId, WorkspaceId, WorkspaceTrust,
};
use rsia_storage::registry::{
    CreateSession, PresetFileSandboxSource, RegisterWorkspace, Registry, RegistryService,
    UpdateWorkspace, builtin_preset_id,
};
use rsia_storage::{DataPaths, SqliteIndex, SqliteTurnContextStore};
use support::method_fixture::{NO_MODEL_CONFIG, pinned_to};
use support::{paths, temp_root};
use tempfile::TempDir;

/// Writes `<dir>/SKILL.md`; the skill name is the directory name.
fn write_skill(dir: &std::path::Path, body: &str) {
    let name = dir.file_name().unwrap().to_string_lossy();
    std::fs::create_dir_all(dir).expect("skill directory");
    std::fs::write(
        dir.join("SKILL.md"),
        format!("---\nname: {name}\ndescription: \"d\"\n---\n{body}"),
    )
    .expect("SKILL.md");
}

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

/// A data root with one agent, one workspace, one session, and one provider.
struct Fixture {
    _root: TempDir,
    _project: TempDir,
    project_root: std::path::PathBuf,
    paths: DataPaths,
    registry: Arc<RegistryService>,
    store: Arc<SqliteTurnContextStore>,
    sandbox: Arc<SandboxService>,
    service: TurnContextService,
    agent: AgentId,
    session: SessionId,
    workspace: WorkspaceId,
    workspace_generation: u64,
    log: Arc<DaemonLog>,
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
            .prefix("rsia-turn-project-")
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
        // The registry canonicalizes the root, and the frozen runtime facts use
        // that resolved path.
        let project_root = workspace.roots[0].path.clone();

        let created = registry
            .create_session(CreateSession {
                agent_id: agent.clone(),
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
            .expect("session");

        let store = Arc::new(SqliteTurnContextStore::new(
            paths.clone(),
            Arc::clone(&index),
        ));
        let log = Arc::new(DaemonLog::open(&paths.logs).expect("the daemon log opens"));
        let data_root = paths.root.join("sandbox");
        std::fs::create_dir_all(&data_root).expect("the sandbox data root");
        let sandbox = Arc::new(SandboxService::for_test(
            SandboxConfig::default(),
            SandboxPaths {
                data_root: data_root.clone(),
                socket: data_root.join("run/rsia.sock"),
            },
            PlatformInfo {
                platform: Platform::Linux,
                kernel: None,
                os: "linux".into(),
                container: None,
            },
        ));
        let service = TurnContextService::with_clock(
            paths.clone(),
            Arc::clone(&index),
            registry.clone(),
            store.clone(),
            Arc::new(FixedClock),
        )
        .with_log(Arc::clone(&log))
        .with_sandbox(Arc::clone(&sandbox));

        Self {
            _root: root,
            _project: project,
            project_root,
            paths,
            registry,
            store,
            sandbox,
            service,
            agent: agent.clone(),
            session: created.session_id,
            workspace: workspace.id.clone(),
            workspace_generation: created.workspace_generation,
            log,
        }
    }

    /// `workspaces/<id>/MEMORY.md` for this fixture's workspace.
    fn memory_path(&self) -> std::path::PathBuf {
        self.paths.workspace_memory(self.workspace.clone())
    }

    /// Write this workspace's memory file, creating its directory.
    fn seed_memory(&self, text: &str) {
        let path = self.memory_path();
        std::fs::create_dir_all(path.parent().unwrap()).expect("workspace directory");
        std::fs::write(path, text).expect("memory file");
    }

    /// Write the data root's `USER.md`.
    fn seed_user(&self, text: &str) {
        std::fs::write(self.paths.root.join("USER.md"), text).expect("USER.md");
    }

    /// One more Agent for the memory-isolation case.
    fn add_agent(&self) -> AgentId {
        let agent = AgentId::parse("agent-b").unwrap();
        let file = self.paths.root.join("config.toml");
        let text = std::fs::read_to_string(&file).expect("config.toml");
        std::fs::write(
            &file,
            format!("{text}\n[agents.agent-b]\nname = \"Second\"\nworkspace_mode = \"follow\"\n"),
        )
        .expect("append the second agent");
        rsia_testkit::seed_agent(
            self.registry.as_ref(),
            agent.clone(),
            rsia_testkit::agent_config(agent.clone(), "Second"),
        )
        .expect("agent");
        agent
    }

    /// One more session for `agent` on this fixture's workspace.
    fn create_session_for(&self, agent: AgentId) -> SessionId {
        self.registry
            .create_session(CreateSession {
                agent_id: agent,
                workspace_id: Some(self.workspace.clone()),
                cwd: None,
                workspace_generation: Some(self.workspace_generation),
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
            .session_id
    }

    /// Poll the daemon log until `needle` appears or two seconds pass.
    fn wait_for_log(&self, needle: &str) -> String {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let text = std::fs::read_to_string(self.log.path()).unwrap_or_default();
            if text.contains(needle) || std::time::Instant::now() > deadline {
                return text;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// Create one more session on this fixture's workspace.
    fn create_session(&self, cwd: Option<String>) -> SessionId {
        self.registry
            .create_session(CreateSession {
                agent_id: self.agent.clone(),
                workspace_id: Some(self.workspace.clone()),
                cwd,
                workspace_generation: Some(self.workspace_generation),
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
            .session_id
    }

    /// Raise this fixture's agent ceiling to `danger-full-access`.
    fn allow_danger(&self) {
        let path = self.paths.root.join("config.toml");
        let text = std::fs::read_to_string(&path).expect("config.toml");
        std::fs::write(
            &path,
            text.replace(
                "[agents.agent-a]\nname = \"Scout\"\nworkspace_mode = \"follow\"",
                "[agents.agent-a]\nname = \"Scout\"\nworkspace_mode = \"follow\"\n\
                 max_security_profile = \"danger-full-access\"",
            ),
        )
        .expect("raise the ceiling");
    }

    /// Set this fixture's workspace trust.
    fn set_trust(&self, trust: WorkspaceTrust) {
        self.registry
            .update_workspace(UpdateWorkspace {
                id: self.workspace.clone(),
                expected_generation: None,
                name: None,
                roots: None,
                default_agent_id: None,
                trust: Some(trust),
            })
            .expect("workspace trust");
    }

    /// One session whose row requests `profile`.
    fn create_profile_session(&self, profile: &str) -> SessionId {
        self.registry
            .create_session(CreateSession {
                agent_id: self.agent.clone(),
                workspace_id: Some(self.workspace.clone()),
                cwd: None,
                workspace_generation: Some(self.workspace_generation),
                client_id: ClientId::new(),
                preset_id: None,
                preset_generation: None,
                idempotency_key: None,
                parent_session_id: None,
                delegation_depth: 0,
                origin: "registry".into(),
                security_profile: Some(profile.into()),
            })
            .expect("session")
            .session_id
    }

    /// Write `<presets>/<builtin>/preset.toml` with a proxy egress policy and
    /// one allow entry per host.
    fn seed_preset_sandbox(&self, hosts: &[&str]) {
        let dir = self.paths.presets.join(builtin_preset_id().to_string());
        std::fs::create_dir_all(&dir).expect("preset directory");
        let allow = hosts
            .iter()
            .map(|host| format!("{host:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        std::fs::write(
            dir.join("preset.toml"),
            format!(
                "[sandbox]\n\n[sandbox.network]\negress = \"proxy\"\n\n\
                 [sandbox.network.policy]\nallow = [{allow}]\n"
            ),
        )
        .expect("preset.toml");
    }

    /// Install the file-backed snapshot source the daemon installs at startup.
    fn install_sandbox_source(&self) {
        self.registry
            .install_sandbox_source(Arc::new(PresetFileSandboxSource::new(
                self.paths.presets.clone(),
                SandboxTable::default(),
            )));
    }

    /// The snapshot a session was created with.
    fn session_sandbox(&self, session: SessionId) -> SandboxConfig {
        self.registry
            .session_sandbox(session)
            .expect("the snapshot row reads")
            .expect("the session captured a snapshot")
    }

    /// Run one probe under `config` so its facts are available to a turn.
    async fn probe_sandbox(&self, config: &SandboxConfig) {
        let roots = vec![WorkspaceRoot {
            path: self.project_root.clone(),
            mode: RootMode::Rw,
            primary: true,
        }];
        // Only a proxy policy needs an endpoint; passing one to a direct
        // policy would describe a session it never had.
        let proxy = (config.network_egress == NetworkEgress::Proxy).then(|| {
            rsia_core::sandbox::ProxySession {
                endpoint: ProxyEndpoint::new("127.0.0.1".parse().unwrap(), 41_000),
                bridge_socket: None,
            }
        });
        self.sandbox
            .for_config(config)
            .prepare_with_proxy(&roots, SandboxMode::WorkspaceWrite, proxy)
            .await
            .expect("the snapshot config probes");
    }

    /// Store a snapshot string that no longer parses in the session row.
    fn corrupt_session_sandbox(&self, session: SessionId) {
        let index = SqliteIndex::open(&self.paths.db).expect("a second index handle");
        index.with_connection(|conn| {
            conn.execute(
                "UPDATE sessions SET sandbox_json = 'not json' WHERE id = ?1",
                rusqlite::params![session.to_string()],
            )
            .expect("the snapshot row is writable");
        });
    }

    /// Rewrite the session header's `cwd` after creation.
    ///
    /// `session.create` rejects an outside `cwd` itself, so a daemon only sees
    /// this state when the header came from somewhere else (a log imported
    /// from another machine or written by an older build). Rewriting the
    /// header reproduces that state without weakening the create path.
    fn rewrite_session_cwd(&self, session: SessionId, cwd: &std::path::Path) {
        let path = self
            .paths
            .sessions
            .join(session.to_string())
            .join("events-000001.jsonl");
        let text = std::fs::read_to_string(&path).expect("session log");
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        let mut first: serde_json::Value =
            serde_json::from_str(&lines[0]).expect("the first line is one event");
        first["event"]["header"]["cwd"] = serde_json::Value::String(cwd.display().to_string());
        lines[0] = serde_json::to_string(&first).expect("serialize the header event");
        std::fs::write(&path, format!("{}\n", lines.join("\n"))).expect("rewrite the log");
    }

    /// Set the Agent's tool-round limit in its `[agents.<id>]` table.
    fn set_agent_max_tool_rounds(&self, value: u32) {
        let file = self.paths.root.join("config.toml");
        let text = std::fs::read_to_string(&file).expect("config.toml");
        let header = format!("[agents.{}]\n", self.agent);
        let replaced = text.replacen(&header, &format!("{header}max_tool_rounds = {value}\n"), 1);
        assert_ne!(replaced, text, "config.toml carries the agent table");
        std::fs::write(&file, replaced).expect("rewrite config.toml");
    }

    /// Re-open the store on a fresh index handle, as a restarted daemon does.
    fn reopen(&self) -> Reopened {
        let index = Arc::new(SqliteIndex::open(&self.paths.db).expect("reopened index"));
        Reopened {
            store: SqliteTurnContextStore::new(self.paths.clone(), index),
        }
    }

    /// Advance the live workspace generation, leaving the session binding as
    /// it was pinned. Toggling a root mode is the smallest change
    /// `update_workspace` accepts.
    fn bump_workspace_generation(&self) {
        let current = self
            .registry
            .get_workspace(self.workspace.clone())
            .expect("workspace");
        let roots = current
            .roots
            .into_iter()
            .map(|mut root| {
                root.mode = match root.mode {
                    RootMode::Rw => RootMode::Ro,
                    RootMode::Ro => RootMode::Rw,
                };
                root
            })
            .collect();
        self.registry
            .update_workspace(UpdateWorkspace {
                id: self.workspace.clone(),
                expected_generation: Some(current.generation),
                name: None,
                roots: Some(roots),
                default_agent_id: None,
                trust: None,
            })
            .expect("bump workspace generation");
    }
}

struct Reopened {
    store: SqliteTurnContextStore,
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

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192
"#;

/// Two providers; the agent binds none, so only the default or an override
/// selects the route.
const CONFIG_TWO_PROVIDERS: &str = r#"
[model]
default_provider = "p"
default_model = "pm"

[context]
agent_instructions = 4000

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"

[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://p.example.test/v1"
[[providers.models]]
model = "pm"
context_window = 200000
max_output_tokens = 8192

[[providers]]
provider_id = "q"
kind = "openai_compatible"
base_url = "https://q.example.test/v1"
[[providers.models]]
model = "qm"
context_window = 200000
max_output_tokens = 8192
"#;

#[tokio::test]
async fn a_bound_agent_freezes_its_own_provider_in_a_multi_provider_deployment() {
    let fixture = Fixture::new();
    std::fs::write(
        fixture.paths.root.join("config.toml"),
        format!(
            "{CONFIG_TWO_PROVIDERS}\n[agents.agent-a.model]\nprovider_id = \"q\"\nmodel = \"qm\"\n"
        ),
    )
    .expect("config.toml");

    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    assert_eq!(started.build.context.provider(), "q");
    assert_eq!(started.build.context.model(), "qm");
}

#[tokio::test]
async fn a_routed_agent_freezes_its_candidate_order_and_starts_with_the_first() {
    let fixture = Fixture::new();
    std::fs::write(
        fixture.paths.root.join("config.toml"),
        format!(
            "{CONFIG_TWO_PROVIDERS}\n[agents.agent-a.route]\nmax_attempts = 3\n\
             [[agents.agent-a.route.candidates]]\nprovider_id = \"q\"\nmodel = \"qm\"\n\
             [[agents.agent-a.route.candidates]]\nprovider_id = \"p\"\nmodel = \"pm\"\n"
        ),
    )
    .expect("config.toml");

    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let plan = started.build.context.route().expect("the route is frozen");
    assert_eq!(
        plan.order(),
        vec![
            CandidateRef {
                provider_id: "q".into(),
                model: "qm".into(),
            },
            CandidateRef {
                provider_id: "p".into(),
                model: "pm".into(),
            },
        ],
        "the frozen order is the configured order"
    );
    assert_eq!(started.build.context.provider(), "q");
    assert_eq!(started.build.context.model(), "qm");
}

#[tokio::test]
async fn a_subagent_provider_override_keeps_the_parent_route() {
    let fixture = Fixture::new();
    std::fs::write(fixture.paths.root.join("config.toml"), CONFIG_TWO_PROVIDERS)
        .expect("config.toml");

    let started = fixture
        .service
        .start_with_options(
            fixture.session,
            TurnId::new(),
            TurnStartOptions {
                provider_override: Some(("q".into(), "qm".into())),
                ..TurnStartOptions::default()
            },
        )
        .expect("start");
    assert_eq!(started.build.context.provider(), "q");
    assert_eq!(started.build.context.model(), "qm");
}

#[tokio::test]
async fn a_provider_override_naming_an_absent_provider_reports_provider_config_not_found() {
    let fixture = Fixture::new();
    std::fs::write(fixture.paths.root.join("config.toml"), CONFIG_TWO_PROVIDERS)
        .expect("config.toml");

    // An override skips config-load resolution (it arrives from a captured
    // subagent snapshot), so the runtime lookup still rejects an absent
    // provider.
    let error = fixture
        .service
        .start_with_options(
            fixture.session,
            TurnId::new(),
            TurnStartOptions {
                provider_override: Some(("missing".into(), "m1".into())),
                ..TurnStartOptions::default()
            },
        )
        .expect_err("an override naming an absent provider cannot start");
    assert!(
        matches!(
            error,
            TurnContextError::Core(CoreTurnContextError::ProviderConfigNotFound)
        ),
        "unexpected error: {error:?}"
    );
}

#[tokio::test]
async fn a_pinned_missing_provider_is_rejected_at_config_load() {
    let fixture = Fixture::new();
    std::fs::write(
        fixture.paths.root.join("config.toml"),
        pinned_to("missing", "m1"),
    )
    .expect("config.toml");

    let error = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect_err("a pin naming an absent provider cannot start");
    // The reference must resolve before a turn starts, so the absent provider
    // is a configuration failure rather than a runtime provider lookup.
    match error {
        TurnContextError::Config(error) => {
            assert_eq!(error.field(), Some("agent"));
            assert!(
                error
                    .message
                    .contains("provider \"missing\" does not exist"),
                "{}",
                error.message
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn turn_start_without_any_provider_fails_with_not_found() {
    let fixture = Fixture::new();
    std::fs::write(fixture.paths.root.join("config.toml"), NO_MODEL_CONFIG).expect("config.toml");

    let error = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect_err("a deployment without a provider has no model pair");
    assert!(
        matches!(
            error,
            TurnContextError::NotFound {
                what: "deployment_model"
            }
        ),
        "unexpected error: {error:?}"
    );
}

#[tokio::test]
async fn start_pins_the_binding_and_reports_conflict_for_a_second_turn() {
    let fixture = Fixture::new();
    let first = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("first start");
    assert_eq!(first.build.context.session_id(), fixture.session);
    assert_eq!(
        first.build.context.workspace_generation(),
        fixture.workspace_generation
    );
    assert_eq!(first.build.context.prompt_mode(), PromptMode::Composed);
    assert_eq!(
        first.build.context.context_budget().agent_instructions,
        4_000
    );
    assert_eq!(
        first.build.frozen.runtime.roots,
        vec![format!("{} (rw, primary)", fixture.project_root.display())]
    );
    assert!(matches!(
        fixture.service.start(fixture.session, TurnId::new()),
        Err(TurnContextError::Conflict { .. })
    ));
    drop(first);
    assert!(
        fixture
            .service
            .start(fixture.session, TurnId::new())
            .is_ok()
    );
}

#[tokio::test]
async fn a_default_turn_start_freezes_unlimited_rounds_and_a_two_hour_wall_clock() {
    let fixture = Fixture::new();
    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("the turn starts");
    assert_eq!(started.max_tool_rounds, 0);
    assert_eq!(
        started.build.context.budget_limits().wall_time_ms,
        7_200_000
    );
}

#[test]
fn a_round_limit_above_the_ceiling_fails_publication() {
    let fixture = Fixture::new();
    fixture.set_agent_max_tool_rounds(10_001);
    let snapshot = rsia_core::config::load_publication(
        &fixture.paths.root,
        &std::collections::BTreeMap::new(),
        None,
    )
    .expect("the document loads");
    let error = rsia_daemon::publication::validate_publication(&snapshot)
        .expect_err("the ceiling rejects the config");
    assert_eq!(
        error.field.as_deref(),
        Some("agents.agent-a.max_tool_rounds")
    );
}

#[tokio::test]
async fn turn_context_id_is_persisted_and_restorable_after_reopen() {
    let fixture = Fixture::new();
    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let id = started.build.context.id();
    let reopened = fixture.reopen();
    let stored = reopened
        .store
        .latest(fixture.session)
        .expect("latest")
        .expect("a stored row");
    assert_eq!(stored.context.id(), id);
    assert_eq!(
        stored.context.prompt_inputs_hash(),
        started.build.context.prompt_inputs_hash()
    );
}

#[tokio::test]
async fn a_live_workspace_bump_does_not_make_the_pinned_generation_stale() {
    let fixture = Fixture::new();
    let first = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("first start");
    let frozen = Arc::clone(&first.build.context);
    let before = frozen.prompt_inputs_hash().clone();
    // The gate allows one open turn per session, so the first turn ends
    // before the next one starts; its context value is kept alive separately.
    drop(first);
    fixture.bump_workspace_generation();
    let next = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("second start");
    // The turn reads only the pinned generation, so a live list projection
    // change is not a stale fact for this session.
    assert!(!next.stale.contains(&StaleField::Workspace));
    assert_eq!(frozen.prompt_inputs_hash(), &before);
}

#[tokio::test]
async fn a_session_runs_from_its_pinned_cwd_after_the_workspace_leaves_the_list() {
    let fixture = Fixture::new();
    let sub = fixture.project_root.join("sub");
    std::fs::create_dir_all(&sub).expect("subdir");
    write_skill(
        &fixture
            .paths
            .workspace_skills(fixture.workspace.clone())
            .join("central"),
        "central body",
    );
    write_skill(&fixture.paths.skills.join("g"), "global body");
    let session = fixture.create_session(Some(sub.display().to_string()));
    fixture
        .registry
        .remove_workspace(fixture.workspace.clone())
        .expect("remove workspace from the list");
    let started = fixture
        .service
        .start(session, TurnId::new())
        .expect("start after removal");
    assert_eq!(
        std::path::Path::new(started.build.context.cwd()),
        sub.as_path()
    );
    assert_eq!(
        started.build.context.workspace_generation(),
        fixture.workspace_generation
    );

    // An unlisted workspace reads as untrusted (spec 240.3 §3.5). Trust gates
    // workspace-origin sources only, so the central and project skills are
    // skipped while the global source stays. The workspace-write profile keeps
    // the skill tool visible, so the catalog renders the global entry alone.
    let names: Vec<&str> = started
        .build
        .frozen
        .skills
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert!(names.contains(&"g"), "{names:?}");
    assert!(!names.contains(&"central"), "{names:?}");
    let candidates = started.build.render_candidates().expect("candidates");
    let catalog = candidates
        .segments
        .iter()
        .find(|segment| segment.kind == SegmentKind::SkillCatalog)
        .expect("the skill tool stays visible");
    assert!(catalog.content.contains("g:"), "{}", catalog.content);
    assert!(!catalog.content.contains("central"), "{}", catalog.content);
}

#[tokio::test]
async fn a_session_created_without_a_cwd_uses_the_primary_root() {
    let fixture = Fixture::new();
    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    assert_eq!(
        std::path::Path::new(started.build.context.cwd()),
        fixture.project_root.as_path()
    );
}

#[tokio::test]
async fn a_missing_cwd_reports_session_cwd_missing() {
    let fixture = Fixture::new();
    let sub = fixture.project_root.join("sub");
    std::fs::create_dir_all(&sub).expect("subdir");
    let session = fixture.create_session(Some(sub.display().to_string()));
    std::fs::remove_dir_all(&sub).expect("remove subdir");
    let error = fixture
        .service
        .start(session, TurnId::new())
        .expect_err("missing cwd");
    let object = error.to_error_object();
    assert_eq!(object.code_enum(), ErrorCode::NotFound_);
    assert_eq!(
        object.data.as_ref().expect("data")["details"]["reason"],
        "session_cwd_missing"
    );
}

#[tokio::test]
async fn a_cwd_outside_the_workspace_root_reports_cwd_outside_workspace() {
    let fixture = Fixture::new();
    let outside = tempfile::tempdir().expect("outside");
    let session = fixture.create_session(None);
    fixture.rewrite_session_cwd(session, outside.path());
    let error = fixture
        .service
        .start(session, TurnId::new())
        .expect_err("cwd outside");
    let object = error.to_error_object();
    assert_eq!(object.code_enum(), ErrorCode::Validation_);
    assert_eq!(
        object.data.as_ref().expect("data")["details"]["reason"],
        "cwd_outside_workspace"
    );
}

#[tokio::test]
async fn orphan_cleanup_runs_at_startup_and_marks_a_row_without_turn_start() {
    let fixture = Fixture::new();
    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let id = started.build.context.id();
    let marked = fixture.store.mark_orphans().expect("mark orphans");
    assert_eq!(marked, 1);
    assert_eq!(started.build.context.id(), id);
    // An orphan row is hidden from `latest`, so it cannot shadow the next turn.
    assert!(
        fixture
            .store
            .latest(fixture.session)
            .expect("latest")
            .is_none()
    );
}

#[test]
fn the_system_clock_captures_runtime_facts() {
    let facts = SystemClock.runtime().expect("runtime facts");
    assert_eq!(facts.date.len(), 10);
    assert!(facts.roots.is_empty());
}

#[tokio::test]
async fn a_started_turn_freezes_the_fifteen_parent_builtins_in_sorted_order() {
    let fixture = Fixture::new();
    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let ids: Vec<&str> = started
        .build
        .frozen
        .tools
        .iter()
        .map(|tool| tool.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "cron.create",
            "cron.delete",
            "cron.get",
            "cron.list",
            "cron.update",
            "fs.edit",
            "fs.list",
            "fs.read",
            "fs.write",
            "git.fetch",
            "git.push",
            "memory.write",
            "shell.exec",
            "skill.manage",
            "ssh.exec",
            "task.delegate",
            "todo.write"
        ]
    );
}

#[tokio::test]
async fn a_missing_generation_reports_workspace_definition_missing() {
    let fixture = Fixture::new();
    let path = fixture
        .paths
        .workspaces
        .join(fixture.workspace.clone().to_string())
        .join("generations")
        .join(format!("{}.json", fixture.workspace_generation));
    std::fs::remove_file(path).expect("remove generation definition");
    let error = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect_err("the definition file is authoritative");
    let object = error.to_error_object();
    assert_eq!(object.code_enum(), ErrorCode::NotFound_);
    assert_eq!(
        object.data.as_ref().expect("data")["details"]["reason"],
        "workspace_definition_missing"
    );
}

/// A scanner that records each root it is asked to scan.
struct CountingScan {
    calls: std::sync::Mutex<Vec<std::path::PathBuf>>,
}

impl rsia_daemon::SkillScan for CountingScan {
    fn scan_root(
        &self,
        root: &std::path::Path,
        scope: rsia_extension::snapshot::SkillScope,
        source: rsia_extension::snapshot::SkillSource,
    ) -> rsia_extension::snapshot::SkillSnapshot {
        self.calls.lock().expect("calls").push(root.to_path_buf());
        rsia_core::context::scan_skill_root(
            root,
            scope,
            source,
            &rsia_core::context::SkillLimits::default(),
        )
    }
}

#[tokio::test]
async fn a_turn_freezes_the_snapshot_from_the_shared_cache() {
    let fixture = Fixture::new();
    let scan = Arc::new(CountingScan {
        calls: std::sync::Mutex::new(Vec::new()),
    });
    let cache = Arc::new(SkillCache::with_scanner(scan.clone()));
    let service = fixture.service.with_skill_cache(Arc::clone(&cache));

    let started = service
        .start(fixture.session, TurnId::new())
        .expect("start");
    // One scan per requested partition: the central root, the global root, and
    // the primary root's `.agents/skills`.
    assert_eq!(scan.calls.lock().expect("calls").len(), 3);
    let roots = SkillRoots {
        global: Some(fixture.paths.skills.clone()),
        workspace: Some(
            fixture
                .paths
                .workspaces
                .join(fixture.workspace.clone().to_string())
                .join("skills"),
        ),
        project_root: Some(fixture.project_root.join(".agents").join("skills")),
        include_global: true,
    };
    assert_eq!(
        &started.build.frozen.skills,
        cache.snapshot(&roots).as_ref()
    );
    drop(started);

    // The second turn takes the cached entry instead of scanning again; before
    // the turn consumed the cache it rescanned both roots here.
    let second = service
        .start(fixture.session, TurnId::new())
        .expect("second start");
    assert_eq!(
        scan.calls.lock().expect("calls").len(),
        3,
        "an unchanged partition is not rescanned"
    );
    drop(second);
    assert!(
        cache.known_workspaces().iter().any(|workspace| {
            workspace.id == fixture.workspace
                && workspace.primary_root == fixture.project_root
                && workspace.listed
        }),
        "the turn records the workspace primary root for skills.list"
    );
}

#[test]
fn a_stored_memory_file_reaches_the_turn_build() {
    let fixture = Fixture::new();
    fixture.seed_memory("alpha\nbeta\n");

    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    assert_eq!(started.build.memory.entries, ["alpha", "beta"]);
    let snapshot = started.build.render_candidates().unwrap().snapshot;
    assert!(snapshot.contains("# Workspace memory"), "{snapshot}");
    assert!(snapshot.contains("alpha"), "{snapshot}");
}

#[test]
fn a_listed_workspace_scans_its_project_skills() {
    let fixture = Fixture::new();
    let skills = fixture.project_root.join(".agents").join("skills");
    write_skill(&skills.join("proj"), "project body");
    let before = std::fs::read(skills.join("proj").join("SKILL.md")).expect("seeded SKILL.md");

    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let candidates = started.build.render_candidates().expect("candidates");
    let catalog = candidates
        .segments
        .iter()
        .find(|segment| segment.kind == SegmentKind::SkillCatalog)
        .expect("a skill catalog");
    assert!(
        catalog.content.contains("- proj: d"),
        "the project root skill reaches the catalog: {}",
        catalog.content
    );
    let entry = started
        .build
        .frozen
        .skills
        .entries
        .iter()
        .find(|entry| entry.name == "proj")
        .expect("the project root entry");
    assert_eq!(
        entry.source,
        rsia_extension::snapshot::SkillSource::ProjectRoot
    );
    // AC-7: rsia never creates, modifies, or deletes anything under the
    // project's own skill directory.
    assert_eq!(
        std::fs::read(skills.join("proj").join("SKILL.md")).expect("the same SKILL.md"),
        before
    );
    assert_eq!(
        std::fs::read_dir(&skills)
            .expect("the project skill root")
            .count(),
        1
    );
}

#[test]
fn an_ephemeral_workspace_scans_the_global_root_only() {
    let fixture = Fixture::new();
    write_skill(&fixture.paths.skills.join("g"), "global body");
    let project = tempfile::Builder::new()
        .prefix("rsia-ephemeral-skills-")
        .tempdir_in("/tmp")
        .expect("unlisted project root");
    let cwd = std::fs::canonicalize(project.path()).expect("canonical cwd");
    write_skill(
        &cwd.join(".agents").join("skills").join("local"),
        "local body",
    );
    let created = fixture
        .registry
        .create_session(CreateSession {
            agent_id: fixture.agent.clone(),
            workspace_id: None,
            cwd: Some(cwd.to_string_lossy().into_owned()),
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
        .expect("ephemeral session");
    assert!(created.workspace_id.is_ephemeral());

    let started = fixture
        .service
        .start(created.session_id, TurnId::new())
        .expect("the ephemeral turn starts");
    assert!(
        started
            .build
            .frozen
            .skills
            .entries
            .iter()
            .any(|entry| entry.name == "g")
    );
    assert!(
        !started
            .build
            .frozen
            .skills
            .entries
            .iter()
            .any(|entry| entry.name == "local"),
        "{:?}",
        started.build.frozen.skills.entries
    );
    // Trust gates workspace-origin sources only, so the project source is
    // skipped. The workspace-write profile keeps the skill tool visible, so
    // the catalog renders the global entry alone.
    let candidates = started.build.render_candidates().expect("candidates");
    let catalog = candidates
        .segments
        .iter()
        .find(|segment| segment.kind == SegmentKind::SkillCatalog)
        .expect("the skill tool stays visible");
    assert!(catalog.content.contains("g:"), "{}", catalog.content);
    assert!(!catalog.content.contains("local"), "{}", catalog.content);
}

#[test]
fn an_internal_workspace_scans_its_central_and_global_roots() {
    let fixture = Fixture::new();
    // An internal workspace's root is `R/workspaces/<id>`; its `.agents` does
    // not exist, so the third source scans empty without a branch (spec 34.3
    // §3.1 rule 6).
    let internal_root = fixture.paths.workspaces.join("internal-agent");
    let workspace = fixture
        .registry
        .register_workspace(RegisterWorkspace {
            path: internal_root.clone(),
            to: None,
            id: None,
            name: None,
            mode: Some(RootMode::Rw),
            trust: Some(rsia_protocol::WorkspaceTrust::Trusted),
        })
        .expect("internal workspace");
    write_skill(
        &fixture
            .paths
            .workspace_skills(workspace.id.clone())
            .join("central"),
        "central body",
    );
    write_skill(&fixture.paths.skills.join("g"), "global body");
    let created = fixture
        .registry
        .create_session(CreateSession {
            agent_id: fixture.agent.clone(),
            workspace_id: Some(workspace.id.clone()),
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
        .expect("internal session");

    let started = fixture
        .service
        .start(created.session_id, TurnId::new())
        .expect("the internal turn starts");
    let candidates = started.build.render_candidates().expect("candidates");
    let catalog = candidates
        .segments
        .iter()
        .find(|segment| segment.kind == SegmentKind::SkillCatalog)
        .expect("a skill catalog");
    assert!(
        catalog.content.contains("- central: d"),
        "{}",
        catalog.content
    );
    assert!(catalog.content.contains("- g: d"), "{}", catalog.content);
    assert!(
        !internal_root.join(".agents").join("skills").exists(),
        "the turn never creates the third source inside the data root"
    );
}

#[test]
fn the_data_root_user_md_is_read_at_turn_start() {
    let fixture = Fixture::new();
    fixture.seed_user("Prefers Chinese.\n");

    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let candidates = started.build.render_candidates().expect("candidates");
    let segment = candidates
        .segments
        .iter()
        .find(|segment| segment.kind == SegmentKind::UserMemory)
        .expect("a UserMemory segment");
    assert_eq!(segment.source, "user_memory");
    assert!(segment.content.contains("Prefers Chinese."), "{segment:?}");
    assert!(
        candidates.snapshot.contains("# User memory"),
        "{}",
        candidates.snapshot
    );
}

#[test]
fn an_unreadable_user_md_warns_and_still_starts() {
    let fixture = Fixture::new();
    let path = fixture.paths.root.join("USER.md");
    std::fs::write(&path, b"\xff\xfe").unwrap();

    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("an unreadable profile never fails the turn");
    let candidates = started.build.render_candidates().expect("candidates");
    assert!(
        !candidates
            .segments
            .iter()
            .any(|segment| segment.kind == SegmentKind::UserMemory),
        "no profile segment"
    );
    let log = fixture.wait_for_log("user_md_unreadable");
    assert!(log.contains("user_md_unreadable"), "{log}");
    assert!(log.contains(&path.display().to_string()), "{log}");
}

#[test]
fn a_non_utf8_memory_file_warns_and_still_starts() {
    let fixture = Fixture::new();
    let path = fixture.memory_path();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"\xff\xfe").unwrap();

    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("a corrupt memory file never fails the turn");
    assert!(started.build.memory.is_empty());
    let log = fixture.wait_for_log("workspace_memory_unreadable");
    assert!(log.contains("workspace_memory_unreadable"), "{log}");
    assert!(log.contains(&path.display().to_string()), "{log}");
}

#[test]
fn two_agents_in_one_workspace_share_memory() {
    let fixture = Fixture::new();
    fixture.seed_memory("alpha\n");
    let other = fixture.add_agent();
    let other_session = fixture.create_session_for(other);

    let first = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("the first turn starts");
    let second = fixture
        .service
        .start(other_session, TurnId::new())
        .expect("the second turn starts");
    assert_eq!(
        first.build.context.memory_scope(),
        second.build.context.memory_scope()
    );
    assert_eq!(first.build.context.memory_scope(), Some(&fixture.workspace));
    assert_eq!(first.build.memory, second.build.memory);
    assert_eq!(second.build.memory.entries, ["alpha"]);
}

#[test]
fn an_ephemeral_workspace_gets_no_memory_segment_and_refuses_the_write() {
    let fixture = Fixture::new();
    let project = tempfile::Builder::new()
        .prefix("rsia-ephemeral-")
        .tempdir_in("/tmp")
        .expect("unlisted project root");
    let cwd = std::fs::canonicalize(project.path()).expect("canonical cwd");
    let created = fixture
        .registry
        .create_session(CreateSession {
            agent_id: fixture.agent.clone(),
            workspace_id: None,
            cwd: Some(cwd.to_string_lossy().into_owned()),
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
        .expect("ephemeral session");
    assert!(created.workspace_id.is_ephemeral());

    let started = fixture
        .service
        .start(created.session_id, TurnId::new())
        .expect("the ephemeral turn starts");
    assert_eq!(started.build.context.memory_scope(), None);
    assert!(started.build.memory.is_empty());
    let snapshot = started.build.render_candidates().unwrap().snapshot;
    assert!(!snapshot.contains("# Workspace memory"), "{snapshot}");

    let store = Arc::new(rsia_daemon::MemoryStore::new(
        fixture.paths.workspaces.clone(),
    ));
    let tool = rsia_daemon::MemoryTool::new(
        store,
        started.build.context.memory_scope().cloned(),
        1_800,
        Arc::clone(&fixture.log),
    );
    let limits = rsia_extension::Limits::new(1_000, 32_768);
    let cancel = rsia_extension::CancelToken::new();
    let ctx = rsia_extension::CallCtx::new(
        Some(TurnId::new()),
        Some(rsia_protocol::ToolCallId::new()),
        &limits,
        &cancel,
    );
    let call = rsia_extension::ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        rsia_extension::ToolId::new("memory.write").expect("the memory tool id"),
        serde_json::json!({"action": "add", "content": "alpha"}),
    );
    let result = tool
        .execute(call, &ctx)
        .expect("a rejection is a tool result");
    assert!(result.is_error, "{}", result.output);
    let parsed: serde_json::Value =
        serde_json::from_str(&result.output).expect("the result is JSON");
    assert_eq!(parsed["reason"], serde_json::json!("forbidden"));
    assert!(
        fixture
            .paths
            .workspace_dir(created.workspace_id.clone())
            .join("generations")
            .exists(),
        "the ephemeral generation data is untouched"
    );
    assert!(
        !fixture
            .paths
            .workspace_memory(created.workspace_id)
            .exists()
    );
}

#[test]
fn a_manual_edit_takes_effect_on_the_next_turn() {
    let fixture = Fixture::new();
    fixture.seed_memory("alpha\n");
    let first = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    assert_eq!(first.build.memory.entries, ["alpha"]);
    drop(first);

    fixture.seed_memory("beta\n");
    let second = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    assert_eq!(second.build.memory.entries, ["beta"]);
}

#[tokio::test]
async fn a_turn_reads_its_session_sandbox_snapshot_instead_of_the_default() {
    let fixture = Fixture::new();
    // The fixture's first session was created before a source was installed,
    // so its row carries no snapshot and it must keep the process default.
    let default_session = fixture.session;

    fixture.seed_preset_sandbox(&["api.example", "cdn.example"]);
    fixture.install_sandbox_source();
    let snapshot_session = fixture.create_session(None);

    let snapshot = fixture.session_sandbox(snapshot_session);
    let policy = snapshot
        .policy
        .as_ref()
        .expect("the snapshot asks for a proxy");
    assert_eq!(policy.allow.len(), 2, "two allow entries were captured");
    fixture.probe_sandbox(&snapshot).await;
    // Probe the process default too: otherwise the no-snapshot assertion below
    // passes only because no probe ever ran, and cross-config leakage (the
    // default service serving the snapshot's probe) would go unnoticed.
    fixture.probe_sandbox(&SandboxConfig::default()).await;

    let started = fixture
        .service
        .start(snapshot_session, TurnId::new())
        .expect("the snapshot session starts");
    let facts = started
        .build
        .sandbox_facts
        .expect("the probed config reports facts");
    assert_eq!(facts.proxy_hosts, Some(2));

    let default_started = fixture
        .service
        .start(default_session, TurnId::new())
        .expect("the default session starts");
    let default_facts = default_started
        .build
        .sandbox_facts
        .expect("the process default is probed too");
    assert_eq!(
        default_facts.proxy_hosts, None,
        "a session without a snapshot reports the default egress, not the snapshot's proxy"
    );
}

#[tokio::test]
async fn a_corrupt_sandbox_snapshot_fails_the_turn_closed() {
    let fixture = Fixture::new();
    fixture.corrupt_session_sandbox(fixture.session);
    let error = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect_err("a corrupt snapshot fails closed");
    assert_eq!(
        error.to_error_object().code,
        ErrorCode::InternalError.number(),
        "a corrupt row must not fall back to the global policy"
    );
}

fn assert_profile(
    start: &rsia_daemon::turn_context::TurnStart,
    profile: &str,
    sandbox: SandboxMode,
    approval: ApprovalPolicy,
) {
    assert_eq!(start.build.context.permission_preset(), profile);
    assert_eq!(start.build.context.sandbox_mode(), sandbox);
    assert_eq!(start.build.context.approval_policy(), approval);
}

#[test]
fn ac3_a_read_only_request_freezes_read_only() {
    let fixture = Fixture::new();
    let session = fixture.create_profile_session("read-only");
    let start = fixture
        .service
        .start(session, TurnId::new())
        .expect("start");
    assert_profile(
        &start,
        "read-only",
        SandboxMode::ReadOnly,
        ApprovalPolicy::Ask,
    );
}

#[test]
fn ac3_a_local_danger_request_freezes_danger() {
    let fixture = Fixture::new();
    fixture.allow_danger();
    let session = fixture.create_profile_session("danger-full-access");
    let start = fixture
        .service
        .start(session, TurnId::new())
        .expect("start");
    assert_profile(
        &start,
        "danger-full-access",
        SandboxMode::DangerFullAccess,
        ApprovalPolicy::Never,
    );
}

#[test]
fn ac3_a_cron_turn_clamps_danger_to_workspace_write() {
    let fixture = Fixture::new();
    fixture.allow_danger();
    let session = fixture.create_profile_session("danger-full-access");
    let start = fixture
        .service
        .start_with_options(
            session,
            TurnId::new(),
            TurnStartOptions {
                cron_origin: true,
                ..TurnStartOptions::default()
            },
        )
        .expect("start");
    assert_profile(
        &start,
        "workspace-write",
        SandboxMode::WorkspaceWrite,
        ApprovalPolicy::Ask,
    );
}

#[test]
fn ac3_a_group_turn_clamps_danger_to_workspace_write() {
    let fixture = Fixture::new();
    fixture.allow_danger();
    let session = fixture.create_profile_session("danger-full-access");
    let start = fixture
        .service
        .start_with_options(
            session,
            TurnId::new(),
            TurnStartOptions {
                group_origin: true,
                ..TurnStartOptions::default()
            },
        )
        .expect("start");
    assert_profile(
        &start,
        "workspace-write",
        SandboxMode::WorkspaceWrite,
        ApprovalPolicy::Ask,
    );
}

#[test]
fn ac3_a_narrowed_ceiling_clamps_the_session_request() {
    let fixture = Fixture::new(); // ceiling defaults to workspace-write
    let session = fixture.create_profile_session("danger-full-access");
    let start = fixture
        .service
        .start(session, TurnId::new())
        .expect("start");
    assert_profile(
        &start,
        "workspace-write",
        SandboxMode::WorkspaceWrite,
        ApprovalPolicy::Ask,
    );
}

#[test]
fn ac5_a_corrupt_profile_name_fails_the_turn_closed() {
    let fixture = Fixture::new();
    let session = fixture.create_profile_session("read-only");
    fixture.registry.with_connection(|conn| {
        conn.execute_batch("PRAGMA ignore_check_constraints = ON;")
            .unwrap();
        conn.execute(
            "UPDATE sessions SET security_profile = 'root' WHERE id = ?1",
            rusqlite::params![session.to_string()],
        )
        .unwrap();
    });
    let error = fixture
        .service
        .start(session, TurnId::new())
        .expect_err("a damaged row is not a default");
    assert!(matches!(error, TurnContextError::Storage(_)), "{error:?}");
}

#[test]
fn ac5_the_latest_posture_reports_the_frozen_values() {
    let fixture = Fixture::new();
    let start = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let posture = fixture
        .service
        .latest_posture(fixture.session)
        .expect("read")
        .expect("a frozen turn");
    assert_eq!(posture.profile, "workspace-write");
    assert_eq!(posture.sandbox, SandboxMode::WorkspaceWrite);
    assert_eq!(posture.approval, rsia_protocol::ApprovalPolicy::Ask);
    assert_eq!(posture.trust, WorkspaceTrust::Trusted);
    assert_eq!(start.build.context.sandbox_mode(), posture.sandbox);
}

#[test]
fn ac2_an_untrusted_workspace_keeps_the_requested_danger_profile() {
    let fixture = Fixture::new();
    fixture.allow_danger();
    let session = fixture.create_profile_session("danger-full-access");
    fixture.set_trust(WorkspaceTrust::Untrusted);
    let start = fixture
        .service
        .start(session, TurnId::new())
        .expect("start");
    assert_eq!(
        start.build.context.permission_preset(),
        "danger-full-access",
        "trust does not participate in execution authorization"
    );
    assert_eq!(
        start.build.context.sandbox_mode(),
        SandboxMode::DangerFullAccess
    );
}

#[test]
fn ac2_an_untrusted_turn_keeps_its_workspace_write_tools() {
    let fixture = Fixture::new();
    fixture.set_trust(WorkspaceTrust::Untrusted);
    let start = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    assert_eq!(start.build.context.permission_preset(), "workspace-write");
    let ids: Vec<&str> = start
        .build
        .frozen
        .tools
        .iter()
        .map(|spec| spec.id.as_str())
        .collect();
    assert!(ids.contains(&"fs.write"), "{ids:?}");
    assert!(ids.contains(&"shell.exec"), "{ids:?}");
}

#[test]
fn ac2_trust_does_not_change_the_frozen_execution_posture() {
    let fixture = Fixture::new();
    let capture = |start: &rsia_daemon::turn_context::TurnStart| {
        (
            start.build.context.permission_preset().to_owned(),
            start.build.context.sandbox_mode(),
            start.build.context.approval_policy(),
            start.group_scope.clone(),
            start
                .build
                .frozen
                .tools
                .iter()
                .map(|spec| spec.id.clone())
                .collect::<Vec<_>>(),
        )
    };
    let trusted = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("trusted start");
    assert_eq!(
        trusted.build.context.workspace_trust(),
        WorkspaceTrust::Trusted
    );
    let trusted_posture = capture(&trusted);
    drop(trusted);

    fixture.set_trust(WorkspaceTrust::Untrusted);
    let untrusted = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("untrusted start");
    assert_eq!(
        untrusted.build.context.workspace_trust(),
        WorkspaceTrust::Untrusted
    );
    assert_eq!(
        capture(&untrusted),
        trusted_posture,
        "the same session profile, roots, deny rules, and approvals freeze the same posture"
    );
}

#[test]
fn ac3_an_ephemeral_workspace_turn_is_untrusted() {
    let fixture = Fixture::new();
    let project = tempfile::Builder::new()
        .prefix("rsia-ephemeral-trust-")
        .tempdir_in("/tmp")
        .expect("project");
    let cwd = std::fs::canonicalize(project.path()).expect("canonical");
    let created = fixture
        .registry
        .create_session(CreateSession {
            agent_id: fixture.agent.clone(),
            workspace_id: None,
            cwd: Some(cwd.to_string_lossy().into_owned()),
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
    let start = fixture
        .service
        .start(created.session_id, TurnId::new())
        .expect("start");
    assert_eq!(start.build.context.permission_preset(), "workspace-write");
    assert_eq!(
        start.build.context.workspace_trust(),
        WorkspaceTrust::Untrusted
    );
}

#[test]
fn ac5_a_trust_change_after_start_changes_only_the_next_turn() {
    let fixture = Fixture::new();
    let first = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("first");
    assert_eq!(first.build.context.permission_preset(), "workspace-write");
    assert_eq!(
        first.build.context.workspace_trust(),
        WorkspaceTrust::Trusted
    );
    fixture.set_trust(WorkspaceTrust::Untrusted);
    assert_eq!(
        first.build.context.workspace_trust(),
        WorkspaceTrust::Trusted,
        "the started turn keeps its frozen trust"
    );
    assert_eq!(
        first.build.context.permission_preset(),
        "workspace-write",
        "the started turn stays frozen"
    );
    drop(first);
    let second = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("second");
    assert_eq!(second.build.context.permission_preset(), "workspace-write");
    assert_eq!(
        second.build.context.workspace_trust(),
        WorkspaceTrust::Untrusted
    );
}

#[test]
fn ac4_an_untrusted_turn_keeps_user_context_but_drops_checkout_context() {
    let fixture = Fixture::new();
    std::fs::write(fixture.paths.root.join("AGENTS.md"), "user rules").expect("user AGENTS");
    std::fs::write(fixture.project_root.join("AGENTS.md"), "checkout rules").expect("chain AGENTS");
    write_skill(&fixture.paths.skills.join("global-skill"), "global");
    write_skill(
        &fixture.project_root.join(".agents/skills/project-skill"),
        "project",
    );
    fixture.seed_memory("checkout memory\n");
    fixture.set_trust(WorkspaceTrust::Untrusted);

    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    assert!(
        started
            .build
            .frozen
            .instructions
            .files
            .iter()
            .any(|file| file.content == "user rules")
    );
    assert!(
        !started
            .build
            .frozen
            .instructions
            .files
            .iter()
            .any(|file| file.scope == rsia_extension::snapshot::InstructionScope::Chain),
        "{:?}",
        started.build.frozen.instructions.files
    );
    assert!(
        started
            .build
            .frozen
            .skills
            .entries
            .iter()
            .any(|entry| entry.name == "global-skill")
    );
    assert!(
        !started
            .build
            .frozen
            .skills
            .entries
            .iter()
            .any(|entry| entry.name == "project-skill")
    );
    assert!(started.build.memory.is_empty());
    assert_eq!(started.build.context.memory_scope(), None);
}

#[test]
fn ac4_a_trusted_turn_keeps_checkout_context() {
    let fixture = Fixture::new();
    std::fs::write(fixture.paths.root.join("AGENTS.md"), "user rules").expect("user AGENTS");
    std::fs::write(fixture.project_root.join("AGENTS.md"), "checkout rules").expect("chain AGENTS");
    write_skill(&fixture.paths.skills.join("global-skill"), "global");
    write_skill(
        &fixture.project_root.join(".agents/skills/project-skill"),
        "project",
    );
    fixture.seed_memory("checkout memory\n");

    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    assert!(
        started
            .build
            .frozen
            .instructions
            .files
            .iter()
            .any(|file| file.scope == rsia_extension::snapshot::InstructionScope::Chain),
        "{:?}",
        started.build.frozen.instructions.files
    );
    assert!(
        started
            .build
            .frozen
            .skills
            .entries
            .iter()
            .any(|entry| entry.name == "project-skill")
    );
    assert!(!started.build.memory.is_empty());
    assert_eq!(
        started.build.context.memory_scope(),
        Some(&fixture.workspace)
    );
}

#[test]
fn ac5_the_latest_posture_reports_untrusted_for_an_untrusted_workspace() {
    let fixture = Fixture::new();
    fixture.set_trust(WorkspaceTrust::Untrusted);
    fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let posture = fixture
        .service
        .latest_posture(fixture.session)
        .expect("read")
        .expect("posture");
    assert_eq!(posture.trust, WorkspaceTrust::Untrusted);
    assert_eq!(posture.profile, "workspace-write");
}
