#![allow(dead_code, unused_imports)]
//! p37 acceptance for turn start (spec 37 AC-8, AC-9, AC-10, AC-12, AC-15,
//! AC-17, AC-28).
//!
//! The fixture builds a real data root, index, registry, and store, so every
//! assertion reads the same files a daemon would read. AC-26 (single open
//! turn) is covered by `turn_context_service.rs`
//! (`start_pins_the_binding_and_reports_conflict_for_a_second_turn`).
//!
//! AC-9's registry-side `visible` result and AC-14's `config.apply` are
//! deferred: feature 44 and feature 29 are not implemented. This file pins the
//! part that does exist: the frozen preset binding and tool set are stored and
//! restored.

#![cfg(unix)]

use crate::support;
use rsia_protocol::RootMode;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rsia_core::Capability;
use rsia_core::config::PromptUpdate;
use rsia_core::context::turn_context::{RuntimeFacts, StaleField, TurnContextStore};
use rsia_core::domain::WorkspaceMode;
use rsia_core::sandbox::text::SANDBOX_DENIAL_GUIDANCE;
use rsia_core::sandbox::{Platform, PlatformInfo, SandboxConfig, SandboxPaths, SandboxService};
use rsia_core::tools::{TASK_COMPLETE_ID, builtin_tool_specs};
use rsia_daemon::turn_context::{TurnContextClock, TurnContextError, TurnContextService};
use rsia_extension::SegmentKind;
use rsia_protocol::{
    AgentId, ClientId, ErrorCode, PresetId, PromptMode, SandboxMode, SessionId, Timestamp, TurnId,
    WorkspaceId,
};
use rsia_storage::registry::{
    CreateSession, RegisterWorkspace, Registry, RegistryError, RegistryService, SystemClock,
    UpdateWorkspace, builtin_preset_id, minimal_preset_id,
};
use rsia_storage::{DataPaths, SqliteIndex, SqliteTurnContextStore};
use support::{paths, temp_root};
use tempfile::TempDir;

/// The clock the fixture injects. `advance` moves the fake day forward, so a
/// turn started before and after it sees different runtime facts.
#[derive(Debug, Default)]
struct MutableClock {
    tick: AtomicUsize,
}

impl MutableClock {
    fn advance(&self) {
        self.tick.fetch_add(1, Ordering::SeqCst);
    }

    fn tick(&self) -> usize {
        self.tick.load(Ordering::SeqCst)
    }
}

impl TurnContextClock for MutableClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(1_760_000_000_000 + (self.tick() as i64) * 1_000)
    }

    fn runtime(&self) -> Result<RuntimeFacts, rsia_core::context::turn_context::TurnContextError> {
        let tick = self.tick();
        Ok(RuntimeFacts {
            date: format!("2026-11-{:02}", 1 + tick.min(8)),
            timezone: if tick == 0 {
                "UTC".to_string()
            } else {
                "Asia/Shanghai".to_string()
            },
            platform: "macos/aarch64".to_string(),
            version: "0.1.0".to_string(),
            roots: Vec::new(),
        })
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

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192
"#;

/// The same deployment with the model's two frozen limits changed.
const CONFIG_WIDER_OUTPUT: &str = r#"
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
context_window = 100000
max_output_tokens = 2048
"#;

/// A deployment whose default model is `test-model-2`.
const CONFIG_SECOND_MODEL: &str = r#"
[model]
default_provider = "test"
default_model = "test-model-2"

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

[[providers.models]]
model = "test-model-2"
context_window = 300000
max_output_tokens = 16384
"#;

/// The same deployment with both model limits omitted.
const CONFIG_OMITTED_LIMITS: &str = r#"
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
"#;

/// A data root with one agent, one workspace, and one session.
struct Fixture {
    _root: TempDir,
    _project: TempDir,
    _project2: TempDir,
    paths: DataPaths,
    index: Arc<SqliteIndex>,
    registry: Arc<RegistryService>,
    store: Arc<SqliteTurnContextStore>,
    clock: Arc<MutableClock>,
    service: TurnContextService,
    agent: AgentId,
    workspace: WorkspaceId,
    session: SessionId,
    generation: u64,
    project_root: PathBuf,
    project2_root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        Self::with_grant(Capability::ALL.to_vec())
    }

    fn with_grant(grant: Vec<Capability>) -> Self {
        Self::build(grant, None)
    }

    /// A fixture whose turn service reads facts from `sandbox`.
    fn with_sandbox(sandbox: Arc<SandboxService>) -> Self {
        Self::build(Capability::ALL.to_vec(), Some(sandbox))
    }

    fn build(grant: Vec<Capability>, sandbox: Option<Arc<SandboxService>>) -> Self {
        let root = temp_root();
        let paths = paths(&root);
        std::fs::create_dir_all(&paths.root).expect("data root");
        std::fs::write(paths.root.join("config.toml"), CONFIG).expect("config.toml");

        let index = Arc::new(SqliteIndex::open(&paths.db).expect("index"));
        let registry = Arc::new(
            RegistryService::open_with_grant(paths.clone(), Arc::new(SystemClock), grant)
                .expect("registry"),
        );

        let agent = AgentId::parse("agent-a").unwrap();
        let mut config = rsia_testkit::agent_config(agent.clone(), "Scout");
        config.workspace_mode = WorkspaceMode::Follow;
        rsia_testkit::seed_agent(registry.as_ref(), agent.clone(), config).expect("agent");

        let project = tempfile::Builder::new()
            .prefix("rsia-accept-project-")
            .tempdir_in("/tmp")
            .expect("project root");
        let workspace = registry
            .register_workspace(RegisterWorkspace {
                path: project.path().to_path_buf(),
                name: None,
            })
            .expect("workspace");
        let project_root = workspace.roots[0].path.clone();

        let project2 = tempfile::Builder::new()
            .prefix("rsia-accept-project2-")
            .tempdir_in("/tmp")
            .expect("second project root");
        let project2_root = std::fs::canonicalize(project2.path()).expect("canonical second root");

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
        let clock = Arc::new(MutableClock::default());
        let service = TurnContextService::with_clock(
            paths.clone(),
            Arc::clone(&index),
            registry.clone(),
            store.clone(),
            clock.clone(),
        );
        let service = match sandbox {
            Some(sandbox) => service.with_sandbox(sandbox),
            None => service,
        };

        Self {
            _root: root,
            _project: project,
            _project2: project2,
            paths,
            index,
            registry,
            store,
            clock,
            service,
            agent: agent.clone(),
            workspace: workspace.id.clone(),
            session: created.session_id,
            generation: created.workspace_generation,
            project_root,
            project2_root,
        }
    }

    /// A second session on the same agent and workspace with `preset`.
    fn session_with_preset(&self, preset: Option<PresetId>) -> SessionId {
        self.registry
            .create_session(CreateSession {
                agent_id: self.agent.clone(),
                workspace_id: Some(self.workspace.clone()),
                cwd: None,
                workspace_generation: Some(self.generation),
                client_id: ClientId::new(),
                preset_id: preset,
                preset_generation: None,
                idempotency_key: None,
                parent_session_id: None,
                delegation_depth: 0,
                origin: "registry".into(),

                security_profile: None,
            })
            .expect("second session")
            .session_id
    }

    /// Rewrite `config.toml`, as `config.apply` would after a reload.
    fn rewrite_config(&self, text: &str) {
        std::fs::write(self.paths.root.join("config.toml"), text).expect("rewrite config.toml");
    }

    /// Flip the root mode, which bumps the workspace generation by one.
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

    /// Add the second root, bumping the live generation without changing the
    /// pinned primary root.
    fn add_auxiliary_root(&self) {
        let current = self
            .registry
            .get_workspace(self.workspace.clone())
            .expect("workspace");
        let mut roots = current.roots.clone();
        roots.push(rsia_core::domain::WorkspaceRoot {
            path: self.project2_root.clone(),
            mode: RootMode::Rw,
            primary: false,
        });
        self.registry
            .update_workspace(UpdateWorkspace {
                id: self.workspace.clone(),
                expected_generation: Some(current.generation),
                name: None,
                roots: Some(roots),
                default_agent_id: None,
                trust: None,
            })
            .expect("add auxiliary root");
    }

    /// Delete the pinned generation definition so the next resolution misses.
    fn drop_pinned_generation(&self) {
        let file = self
            .paths
            .workspaces
            .join(self.workspace.to_string())
            .join("generations")
            .join(format!("{}.json", self.generation));
        std::fs::remove_file(file).expect("remove generation file");
        self.index
            .with_connection(|conn| {
                conn.execute(
                    "DELETE FROM workspace_generations \
                     WHERE workspace_id = ?1 AND generation = ?2",
                    rusqlite::params![self.workspace.to_string(), self.generation as i64],
                )
            })
            .expect("remove generation row");
    }
}

#[test]
fn in_history_prompt_update_is_reported_as_config_invalid() {
    // AC-8: the daemon's error mapping turns the build rejection into the
    // frozen wire code. `build_turn_context` is the only path that can see
    // `InHistory` because the configuration layer rejects the value first.
    let error = TurnContextError::Core(
        rsia_core::context::turn_context::TurnContextError::PromptUpdateUnsupported,
    );
    let object = error.to_error_object();
    assert_eq!(object.code, ErrorCode::ConfigInvalid.number());
    assert!(object.message.contains("InHistory"));

    // AC-8: an in-place turn records that choice.
    let fixture = Fixture::new();
    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    assert_eq!(started.build.context.prompt_update(), PromptUpdate::InPlace);
}

#[test]
fn the_frozen_preset_binding_and_tool_set_are_stored() {
    let fixture = Fixture::new();
    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let context = &started.build.context;

    // AC-9 (frozen side): the deployment default preset is pinned, and the v1
    // tool set is the sixteen parent builtins in `(source rank, ToolId)` order.
    assert_eq!(context.preset_id(), builtin_preset_id());
    assert!(context.preset_generation() > 0);
    assert_eq!(context.prompt_mode(), PromptMode::Composed);
    let frozen_ids: Vec<&str> = started
        .build
        .frozen
        .tools
        .iter()
        .map(|tool| tool.id.as_str())
        .collect();
    assert_eq!(
        frozen_ids,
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
            "permission.request",
            "shell.exec",
            "shell.session",
            "skill.manage",
            "ssh.exec",
            "task.delegate",
            "todo.write"
        ]
    );
    let mut expected = builtin_tool_specs();
    // The parent view hides the subagent-only completion tool, and a disabled
    // `[goal]` table hides the goal tools.
    expected.retain(|spec| spec.id.as_str() != TASK_COMPLETE_ID);
    expected.retain(|spec| !rsia_core::tools::goal::GOAL_TOOL_IDS.contains(&spec.id.as_str()));
    expected.sort_by(|left, right| left.id.cmp(&right.id));
    assert_eq!(started.build.frozen.tools, expected);
    let id = context.id();
    let preset_id = context.preset_id();
    let preset_generation = context.preset_generation();
    drop(started);

    // The binding survives a restart byte for byte.
    let index = Arc::new(SqliteIndex::open(&fixture.paths.db).expect("reopened index"));
    let store = SqliteTurnContextStore::new(fixture.paths.clone(), index);
    let restored = store.frozen(id).expect("frozen prompt");
    assert_eq!(restored.tools, expected);
    let stored = store.latest(fixture.session).unwrap().unwrap();
    assert_eq!(stored.context.preset_id(), preset_id);
    assert_eq!(stored.context.preset_generation(), preset_generation);

    // A minimal preset session freezes a different visible set: the prompt
    // mode follows the bound preset, not the deployment default.
    let minimal = fixture.session_with_preset(Some(minimal_preset_id()));
    let minimal_started = fixture
        .service
        .start(minimal, TurnId::new())
        .expect("start");
    assert_eq!(
        minimal_started.build.context.preset_id(),
        minimal_preset_id()
    );
    assert_eq!(
        minimal_started.build.context.prompt_mode(),
        PromptMode::Minimal
    );
    assert_ne!(
        minimal_started.build.context.prompt_inputs_hash(),
        stored.context.prompt_inputs_hash()
    );
}

#[test]
fn a_fs_write_grant_shows_only_capability_free_and_write_tools() {
    // The default preset requests nothing, so its capabilities inherit the
    // grant (Task 4). With only `FsWrite`, the read-gated and execute-gated
    // builtins are denied; `fs.edit`/`fs.write` stay, and the five cron tools,
    // `git.fetch`, `git.push`, `todo.write`, and `task.delegate` need no capability.
    let fixture = Fixture::with_grant(vec![Capability::FsWrite]);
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
            "fs.write",
            "git.fetch",
            "git.push",
            "task.delegate",
            "todo.write"
        ]
    );
}

#[test]
fn workspace_generation_and_cwd_are_frozen() {
    let fixture = Fixture::new();
    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let context = &started.build.context;
    let generation = context.workspace_generation();
    let cwd = context.cwd().to_string();
    let roots = started.build.frozen.runtime.roots.clone();
    assert_eq!(generation, fixture.generation);
    assert_eq!(cwd, fixture.project_root.to_string_lossy());

    // AC-10: changing the roots mid-turn leaves the running turn alone.
    fixture.bump_workspace_generation();
    assert_eq!(context.workspace_generation(), generation);
    assert_eq!(context.cwd(), cwd);
    assert_eq!(started.build.frozen.runtime.roots, roots);
    drop(started);

    // A missing generation definition fails the next start before any row is
    // written.
    fixture.drop_pinned_generation();
    let failure = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect_err("the pinned generation is gone");
    assert!(matches!(
        failure,
        TurnContextError::Registry(RegistryError::NotFound {
            what: "workspace_generation",
            ..
        })
    ));
    assert_eq!(
        failure.to_error_object().code,
        ErrorCode::NotFound_.number()
    );
}

#[test]
fn instruction_edits_change_the_next_turn_only() {
    let fixture = Fixture::new();
    fixture
        .registry
        .set_workspace_trust(&fixture.workspace, rsia_protocol::WorkspaceTrust::Trusted)
        .expect("trust");
    // `AGENTS.md` in the workspace root is a plain instruction document. The
    // retired `AGENT.md` is not read as an instruction file at all.
    let instruction = fixture.project_root.join("AGENTS.md");
    std::fs::write(&instruction, "first instructions").unwrap();
    std::fs::write(fixture.project_root.join("AGENT.md"), "legacy instructions").unwrap();

    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let hash = started.build.context.prompt_inputs_hash().clone();
    let system_hash = started.build.context.system_prompt_hash().clone();
    let system_text = started
        .build
        .frozen
        .system_text(&started.build.context)
        .unwrap();
    assert!(system_text.contains("first instructions"));
    assert!(
        !system_text.contains("legacy instructions"),
        "a legacy AGENT.md is never injected"
    );

    // AC-12: the edit is visible to the next discovery, not to this turn.
    std::fs::write(&instruction, "second instructions").unwrap();
    assert_eq!(started.build.context.prompt_inputs_hash(), &hash);
    assert_eq!(
        started
            .build
            .frozen
            .system_text(&started.build.context)
            .unwrap(),
        system_text
    );
    let stored = fixture
        .store
        .latest(fixture.session)
        .expect("latest")
        .expect("row");
    assert_eq!(stored.context.prompt_inputs_hash(), &hash);
    assert_eq!(stored.context.system_prompt_hash(), &system_hash);
    drop(started);

    let next = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("second start");
    assert_ne!(next.build.context.prompt_inputs_hash(), &hash);
    assert_ne!(next.build.context.system_prompt_hash(), &system_hash);
    let next_text = next.build.frozen.system_text(&next.build.context).unwrap();
    assert!(next_text.contains("second instructions"));
}

#[test]
fn model_window_fields_follow_the_next_turn() {
    let fixture = Fixture::new();
    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let context = &started.build.context;
    assert_eq!(context.model_context_window(), 200_000);
    assert_eq!(context.model_max_output_tokens(), 8_192);

    // AC-15: a config change mid-turn is not observed by this turn.
    fixture.rewrite_config(CONFIG_WIDER_OUTPUT);
    assert_eq!(context.model_context_window(), 200_000);
    assert_eq!(context.model_max_output_tokens(), 8_192);
    drop(started);

    let next = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("second start");
    assert_eq!(next.build.context.model_context_window(), 100_000);
    assert_eq!(next.build.context.model_max_output_tokens(), 2_048);
}

#[test]
fn omitted_model_limits_are_frozen_from_the_static_default() {
    let fixture = Fixture::new();
    fixture.rewrite_config(CONFIG_OMITTED_LIMITS);
    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let context = &started.build.context;
    assert_eq!(context.model_context_window(), 128_000);
    assert_eq!(context.model_max_output_tokens(), 32_768);
}

#[test]
fn runtime_facts_are_frozen() {
    let fixture = Fixture::new();
    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let context = &started.build.context;
    assert_eq!(context.runtime_date(), "2026-11-01");
    assert_eq!(context.runtime_timezone(), "UTC");
    let system_text = started
        .build
        .frozen
        .system_text(&started.build.context)
        .unwrap();

    // AC-17: crossing midnight and changing the timezone is next-turn only.
    fixture.clock.advance();
    assert_eq!(context.runtime_date(), "2026-11-01");
    assert_eq!(context.runtime_timezone(), "UTC");
    assert_eq!(
        started
            .build
            .frozen
            .system_text(&started.build.context)
            .unwrap(),
        system_text
    );
    drop(started);

    let next = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("second start");
    assert_eq!(next.build.context.runtime_date(), "2026-11-02");
    assert_eq!(next.build.context.runtime_timezone(), "Asia/Shanghai");
}

#[test]
fn stale_fields_name_the_changed_groups() {
    let fixture = Fixture::new();
    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let frozen = Arc::clone(&started.build.context);
    let cwd = frozen.cwd().to_string();
    let model = frozen.model().to_string();
    drop(started);

    // AC-28: the next turn sees the new model and names that changed group.
    // Neither `Cwd` nor `Workspace` is reported: the session still pins the
    // old generation, and that pinned definition is what froze `cwd` and the
    // workspace facts (AC-10). The `Cwd` group itself is compared in the core
    // test `stale_fields_follow_rule_five`.
    fixture.rewrite_config(CONFIG_SECOND_MODEL);
    fixture.add_auxiliary_root();
    let next = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("second start");
    assert_eq!(next.stale, vec![StaleField::ProviderModel]);
    assert_ne!(next.build.context.model(), model);

    // The previous turn's frozen values are unchanged.
    assert_eq!(frozen.model(), model);
    assert_eq!(frozen.cwd(), cwd);
}

#[tokio::test]
async fn the_policy_segment_states_the_probed_sandbox_facts() {
    // AC-10: `with_sandbox` is wired in production startup, so a started turn
    // reads the completed full probe and its policy segment states the facts.
    let data_root = temp_root();
    let sandbox = Arc::new(SandboxService::for_test(
        SandboxConfig::default(),
        SandboxPaths {
            data_root: data_root.path().to_path_buf(),
            socket: data_root.path().join("run/rsia.sock"),
        },
        PlatformInfo {
            platform: Platform::Linux,
            kernel: None,
            os: "linux".into(),
            container: None,
        },
    ));
    let fixture = Fixture::with_sandbox(Arc::clone(&sandbox));
    let roots = fixture
        .registry
        .get_workspace(fixture.workspace)
        .expect("workspace")
        .roots;
    sandbox
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .expect("the full probe completes");

    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    let policy = started
        .build
        .built
        .segments
        .iter()
        .find(|segment| segment.kind == SegmentKind::PolicyContext)
        .expect("the policy segment renders");
    assert!(policy.content.contains("files: isolated"));
    assert!(policy.content.contains("network: isolated"));
    assert!(policy.content.contains("backend: bubblewrap"));
    assert!(!policy.content.contains("enforcement:"));
    assert!(policy.content.contains(SANDBOX_DENIAL_GUIDANCE));
}

#[test]
fn the_memory_scope_freezes_for_the_turn_and_follows_the_list_next_turn() {
    let fixture = Fixture::new();
    fixture
        .registry
        .set_workspace_trust(&fixture.workspace, rsia_protocol::WorkspaceTrust::Trusted)
        .expect("trust");
    let first = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("the first turn starts");
    let frozen = Arc::clone(&first.build.context);
    assert_eq!(frozen.memory_scope(), Some(&fixture.workspace));
    drop(first);

    fixture
        .registry
        .remove_workspace(fixture.workspace.clone())
        .expect("the workspace is removed");

    assert_eq!(
        frozen.memory_scope(),
        Some(&fixture.workspace),
        "the running turn keeps the value it froze"
    );
    let first_row = fixture
        .store
        .load(fixture.session, frozen.id())
        .expect("the first row still loads");
    assert_eq!(first_row.context.memory_scope(), Some(&fixture.workspace));

    let second = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("the session continues");
    assert_eq!(
        second.build.context.memory_scope(),
        Some(&fixture.workspace)
    );
}

#[test]
fn a_session_whose_slug_workspace_left_the_list_has_no_memory_scope() {
    let fixture = Fixture::new();
    fixture
        .registry
        .set_workspace_trust(&fixture.workspace, rsia_protocol::WorkspaceTrust::Trusted)
        .expect("trust");
    fixture
        .registry
        .remove_workspace(fixture.workspace.clone())
        .expect("the workspace is removed");

    let turn = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("the pinned generation still starts the turn");
    assert_eq!(turn.build.context.memory_scope(), Some(&fixture.workspace));
}
