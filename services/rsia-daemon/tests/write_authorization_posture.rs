//! `security.status` posture reports the workspace write authorization (AC8).
//!
//! Every test dispatches `security.status { session_id }` through the real
//! router and asserts the `result["posture"]` wire nesting, so the handler
//! wiring and the serde shape are part of the contract under test.

#![cfg(unix)]

mod support;

#[allow(unused_imports)]
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use rsia_core::turn::Clock;
use rsia_protocol::{Timestamp, TurnId};
use rsia_storage::registry::Registry;
use serde_json::{Value, json};
use support::method_fixture::Fixture;

/// An injectable wall clock in Unix milliseconds.
struct FixedClock {
    now: AtomicI64,
}

impl FixedClock {
    fn new(millis: i64) -> Self {
        Self {
            now: AtomicI64::new(millis),
        }
    }

    fn advance(&self, millis: i64) {
        self.now.fetch_add(millis, Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.now.load(Ordering::SeqCst))
    }
}

/// The instant every clock reports until a test advances it.
const NOW_MS: i64 = 1_793_232_000_000;

/// The scope every evaluated authorization reports, granted or not.
const SCOPE: &str = "workspace-write";

fn auth_clock(clock: &Arc<FixedClock>) -> Arc<dyn Clock> {
    Arc::clone(clock) as Arc<dyn Clock>
}

/// Start the fixture's turn so a posture row exists.
fn start_turn(fixture: &Fixture) {
    fixture
        .runtime
        .context
        .start(fixture.session, TurnId::new())
        .expect("start");
}

/// Dispatch `security.status { session_id }` and return the posture object.
async fn posture(fixture: &Fixture) -> Value {
    let router = rsia_daemon::Router::from_catalog(fixture.shared(true));
    let value = router
        .dispatch(
            "security.status",
            json!({"session_id": fixture.session.to_string()}),
            &fixture.conn(),
        )
        .await
        .expect("status");
    assert!(
        value["posture"].is_object(),
        "the session posture is present: {value}"
    );
    value["posture"].clone()
}

#[tokio::test]
async fn ac8_the_posture_reports_an_active_workspace_authorization() {
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let fixture = Fixture::new_with_write_authorizations(vec![], auth_clock(&clock));
    start_turn(&fixture);
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the workspace reads");
    fixture
        .runtime
        .write_authorizations
        .grant_workspace(&workspace, Some(600), "local_operator")
        .expect("the workspace grant is stored");

    let posture = posture(&fixture).await;
    assert_eq!(posture["workspace_write"], "authorized");
    assert_eq!(posture["workspace_write_scope"], SCOPE);
    // The wire carries Unix seconds; the store keeps whole seconds.
    assert_eq!(
        posture["workspace_write_expires_at"],
        json!(NOW_MS / 1000 + 600)
    );
    assert!(posture.get("workspace_write_reason").is_none());
}

#[tokio::test]
async fn ac8_the_posture_distinguishes_absent_expired_and_revoked() {
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let fixture = Fixture::new_with_write_authorizations(vec![], auth_clock(&clock));
    start_turn(&fixture);
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the workspace reads");

    let absent = posture(&fixture).await;
    assert_eq!(absent["workspace_write"], "not_configured");
    assert_eq!(absent["workspace_write_scope"], SCOPE);
    assert_eq!(
        absent["workspace_write_reason"],
        "no workspace write authorization is configured"
    );
    assert!(absent.get("workspace_write_expires_at").is_none());

    fixture
        .runtime
        .write_authorizations
        .grant_workspace(&workspace, Some(1), "local_operator")
        .expect("the workspace grant is stored");
    clock.advance(2_000);
    let expired = posture(&fixture).await;
    assert_eq!(expired["workspace_write"], "expired");
    assert_eq!(expired["workspace_write_scope"], SCOPE);
    assert_eq!(
        expired["workspace_write_reason"],
        "the workspace write authorization expired"
    );
    assert!(expired.get("workspace_write_expires_at").is_none());

    fixture
        .runtime
        .write_authorizations
        .grant_workspace(&workspace, Some(600), "local_operator")
        .expect("the workspace grant is stored");
    fixture
        .runtime
        .write_authorizations
        .revoke_workspace(&workspace)
        .expect("the workspace grant is revoked");
    let revoked = posture(&fixture).await;
    assert_eq!(revoked["workspace_write"], "revoked");
    assert_eq!(revoked["workspace_write_scope"], SCOPE);
    assert_eq!(
        revoked["workspace_write_reason"],
        "the workspace write authorization was revoked"
    );
    assert!(revoked.get("workspace_write_expires_at").is_none());
}

#[tokio::test]
async fn ac8_a_session_authorization_reports_the_session_lifetime_without_an_expiry() {
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let fixture = Fixture::new_with_write_authorizations(vec![], auth_clock(&clock));
    start_turn(&fixture);
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the workspace reads");
    fixture
        .runtime
        .write_authorizations
        .grant_session(fixture.session, &workspace)
        .expect("the session grant is stored");

    let posture = posture(&fixture).await;
    assert_eq!(posture["workspace_write"], "authorized");
    assert_eq!(posture["workspace_write_scope"], SCOPE);
    assert!(posture.get("workspace_write_expires_at").is_none());
    assert!(posture.get("workspace_write_reason").is_none());
}

#[tokio::test]
async fn ac8_an_unavailable_store_reports_unavailable() {
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let fixture = Fixture::new_with_unavailable_write_authorizations(vec![], auth_clock(&clock));
    start_turn(&fixture);

    let posture = posture(&fixture).await;
    assert_eq!(posture["workspace_write"], "unavailable");
    assert_eq!(posture["workspace_write_scope"], SCOPE);
    assert!(posture.get("workspace_write_expires_at").is_none());
    assert_eq!(
        posture["workspace_write_reason"],
        "authorization store unavailable"
    );
    let reason = posture["workspace_write_reason"]
        .as_str()
        .expect("the fixed reason");
    assert!(
        !reason.contains('/'),
        "the reason never echoes a path: {reason}"
    );
}

mod turn_posture {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, Ordering};

    use rsia_core::config::{EffectiveCapabilities, PromptUpdate, ReasoningFormat};
    use rsia_core::context::budget::{BuiltContext, ContextBudget};
    use rsia_core::context::model_limits::{
        CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimits,
    };
    use rsia_core::context::prefix::PrefixTracker;
    use rsia_core::context::turn_context::payload::FrozenPrompt;
    use rsia_core::context::turn_context::{
        ProviderConfigDigest, RuntimeFacts, TurnBuild, TurnContext, TurnContextInput,
        build_turn_context,
    };
    use rsia_core::domain::{ResolvedWorkspace, SessionBinding, WorkspaceRoot};
    use rsia_core::sandbox::{
        Platform as SandboxPlatform, PlatformInfo, SandboxConfig, SandboxPaths, SandboxService,
    };
    use rsia_core::tools::fs::WriteLocks;
    use rsia_core::tools::policy::{
        ApprovalNotice, ApprovalRoute, ApprovalRouter, ApprovalSender, RouteError,
    };
    use rsia_core::tools::shell::{ExecutionBackend, PolicyPathSet, WorkspaceBoundExecution};
    use rsia_core::turn::Clock;
    use rsia_extension::{
        Capability, InstructionSnapshot, MemorySnapshot, SkillSnapshot, ToolSpec,
    };
    use rsia_protocol::{
        AgentId, ApprovalDecidedPayload, ApprovalPolicy, ApprovalRequestedPayload, BlobRef, Budget,
        ConversationKey, PresetId, PromptMode, PromptRole, SandboxMode, Timestamp, TurnContextId,
        TurnId, WorkspaceTrust,
    };
    use rsia_storage::registry::Registry;

    use super::support::method_fixture::Fixture;
    use rsia_daemon::sandbox_proxy::SandboxProxyRegistry;
    use rsia_daemon::turn::workspace_bound_posture;
    use rsia_daemon::{
        ApprovalHub, GoalStore, McpHost, MemoryStore, PermissionService, TodoWriteStore,
        ToolingDeps, TurnTooling, WorkspaceLeases, build_turn_tooling,
    };

    const POSTURE_NOW_MS: i64 = 1_793_232_000_000;

    struct FixedClock(AtomicI64);

    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_millis(self.0.load(Ordering::SeqCst))
        }
    }

    struct QuietApprovalSender;

    impl ApprovalSender for QuietApprovalSender {
        fn send_requested(
            &self,
            _notice: ApprovalNotice,
            _route: &ApprovalRoute,
            _payload: &ApprovalRequestedPayload,
        ) -> Result<(), RouteError> {
            Ok(())
        }

        fn send_decided(
            &self,
            _notice: ApprovalNotice,
            _route: &ApprovalRoute,
            _payload: &ApprovalDecidedPayload,
        ) {
        }
    }

    struct Harness {
        _temp: tempfile::TempDir,
        fixture: Fixture,
        _clock: Arc<FixedClock>,
        _workspace_root: PathBuf,
        data_root: PathBuf,
        home: PathBuf,
        context: Arc<TurnContext>,
        frozen: Arc<FrozenPrompt>,
        generation: ResolvedWorkspace,
        binding: SessionBinding,
        sandbox: Arc<SandboxService>,
        sandbox_proxy: Arc<SandboxProxyRegistry>,
        approvals: Arc<ApprovalHub>,
        todo: Arc<TodoWriteStore>,
        goal: Arc<GoalStore>,
        leases: Arc<WorkspaceLeases>,
        write_locks: Arc<WriteLocks>,
        permissions: Arc<PermissionService>,
        memory: Arc<MemoryStore>,
        mcp: Arc<McpHost>,
        mcp_specs: Vec<ToolSpec>,
        capabilities: Vec<Capability>,
        deployment: rsia_core::config::DeploymentConfig,
    }

    impl Harness {
        fn new(local_operator: bool, preset: &str, unavailable_store: bool) -> Self {
            let clock = Arc::new(FixedClock(AtomicI64::new(POSTURE_NOW_MS)));
            let fixture = if unavailable_store {
                Fixture::new_with_unavailable_write_authorizations(
                    vec![],
                    Arc::clone(&clock) as Arc<dyn Clock>,
                )
            } else {
                Fixture::new_with_write_authorizations(vec![], Arc::clone(&clock) as Arc<dyn Clock>)
            };
            let workspace = fixture
                .registry
                .get_workspace(fixture.workspace.clone())
                .expect("the workspace reads");
            let workspace_root = workspace
                .roots
                .iter()
                .find(|root| root.primary)
                .expect("a primary workspace root")
                .path
                .clone();
            let temp = tempfile::tempdir().expect("a temp root");
            let data_root = temp.path().join("data");
            let home = temp.path().join("home");
            std::fs::create_dir_all(&data_root).expect("data root");
            std::fs::create_dir_all(&home).expect("home root");

            let digest =
                BlobRef::parse("0000000000000000000000000000000000000000000000000000000000000000")
                    .expect("a zero digest");
            let input = TurnContextInput {
                id: TurnContextId::new(),
                session_id: fixture.session,
                turn_id: TurnId::new(),
                session: SessionBinding {
                    agent_id: AgentId::parse("agent-a").expect("agent id"),
                    workspace_id: fixture.workspace.clone(),
                    workspace_generation: workspace.generation,
                    preset_id: PresetId::new(),
                    preset_generation: 1,
                    preset_prompt_hash: digest.clone(),
                    security_profile: Some(preset.to_owned()),
                },
                cwd: workspace_root.display().to_string(),
                provider: "openai".into(),
                model: "gpt-test".into(),
                reasoning_effort: None,
                model_limits: ModelLimits::from_config(128_000, 4_096),
                effective_capabilities: EffectiveCapabilities::default(),
                model_calibration: Arc::new(ModelCalibrationCell::detached(
                    ModelCalibration::default(),
                )),
                catalog_status: CatalogStatus::NotConfigured,
                prefix_tracker: Arc::new(PrefixTracker::detached()),
                prefix_route: "test|model".into(),
                wire_format: ReasoningFormat::OpenRouter,
                sandbox_mode: SandboxMode::WorkspaceWrite,
                workspace_trust: WorkspaceTrust::Untrusted,
                local_operator,
                sandbox_facts: None,
                approval_policy: ApprovalPolicy::Ask,
                permission_preset: preset.to_owned(),
                config_generation: 1,
                prompt_update: PromptUpdate::InPlace,
                prompt_mode: PromptMode::Composed,
                prompt_role: PromptRole::Parent,
                tools: {
                    let host = Arc::new(rsia_extension::RegistrationHost::new(0));
                    let registry = rsia_core::tools::ToolRegistry::new(host);
                    let _reg = registry
                        .register_provider(
                            "builtin",
                            Arc::new(rsia_core::tools::BuiltinToolProvider::new(
                                rsia_core::tools::builtin_tool_specs(),
                            )),
                        )
                        .expect("builtin");
                    registry
                        .visible(&rsia_core::tools::ToolView {
                            preset_id: Some(PresetId::new()),
                            preset_generation: 1,
                            capabilities: vec![Capability::CodeExecute],
                            max_count: 0,
                            max_tool_tokens: 0,
                            role: PromptRole::Parent,
                            allowed_tool_ids: None,
                            excluded_tool_ids: rsia_daemon::goal::hidden_tool_ids(false)
                                .into_iter()
                                .collect(),
                            excluded_tool_prefixes: Vec::new(),
                        })
                        .specs
                },
                provider_config_digest: ProviderConfigDigest {
                    compat: digest.clone(),
                    reasoning: digest.clone(),
                    timeouts: digest.clone(),
                    retry: digest,
                },
                instructions: Arc::new(InstructionSnapshot::default()),
                skills: Arc::new(SkillSnapshot::default()),
                memory: Arc::new(MemorySnapshot::default()),
                user: None,
                memory_scope: None,
                group_backlog: Vec::new(),
                group_paths: None,
                group_scope: None,
                runtime: RuntimeFacts::capture().expect("runtime facts"),
                context_budget: ContextBudget::default(),
                budget_limits: Budget::default(),
                plan_mode: false,
                route: None,
                created_at: Timestamp::from_millis(0),
            };
            let built = build_turn_context(input).expect("turn context builds");
            let context = Arc::clone(&built.context);
            let frozen = Arc::clone(&built.frozen);
            let generation = ResolvedWorkspace {
                workspace_id: fixture.workspace.clone(),
                generation: workspace.generation,
                roots: vec![WorkspaceRoot {
                    path: workspace_root.clone(),
                    mode: rsia_protocol::RootMode::Rw,
                    primary: true,
                }],
            };
            let binding = SessionBinding {
                agent_id: context.agent_id(),
                workspace_id: context.workspace_id(),
                workspace_generation: context.workspace_generation(),
                preset_id: context.preset_id(),
                preset_generation: context.preset_generation(),
                preset_prompt_hash: context.preset_prompt_hash().clone(),
                security_profile: Some(preset.to_owned()),
            };
            let sandbox_data = temp.path().join("sandbox");
            std::fs::create_dir_all(&sandbox_data).expect("sandbox data root");
            let sandbox = Arc::new(SandboxService::for_test(
                SandboxConfig::default(),
                SandboxPaths {
                    data_root: sandbox_data.clone(),
                    socket: sandbox_data.join("run/rsia.sock"),
                },
                PlatformInfo {
                    platform: SandboxPlatform::Linux,
                    kernel: None,
                    os: "linux".into(),
                    container: None,
                },
            ));
            let approvals = Arc::new(ApprovalHub::new(
                Arc::new(ApprovalRouter::new()),
                Arc::new(QuietApprovalSender),
            ));
            let todo = Arc::new(TodoWriteStore::new(
                Arc::clone(&fixture.store) as Arc<dyn rsia_core::EventStore>,
                Arc::clone(&fixture.writer),
            ));
            let goal = Arc::new(GoalStore::new(
                Arc::clone(&fixture.store) as Arc<dyn rsia_core::EventStore>,
                Arc::clone(&fixture.writer),
                Arc::clone(&fixture.runtime.clock),
                None,
            ));
            let leases = Arc::new(WorkspaceLeases::new(
                Arc::clone(&fixture.index),
                Arc::clone(&fixture.runtime.clock),
            ));
            let memory = Arc::new(MemoryStore::new(data_root.join("workspaces")));
            let mcp = McpHost::inactive(Arc::clone(&fixture.runtime.log));
            let permissions = Arc::new(PermissionService::for_test(
                data_root.clone(),
                data_root.join("workspaces"),
            ));

            let deployment = rsia_core::config::load_deployment(&data_root).expect("deployment");

            Self {
                _temp: temp,
                fixture,
                _clock: clock,
                _workspace_root: workspace_root,
                data_root,
                home,
                context,
                frozen,
                generation,
                binding,
                sandbox,
                sandbox_proxy: Arc::new(SandboxProxyRegistry::new(Arc::new(
                    rsia_core::sandbox::NoopAudit,
                ))),
                approvals,
                todo,
                goal,
                leases,
                write_locks: Arc::new(WriteLocks::new()),
                permissions,
                memory,
                mcp,
                mcp_specs: Vec::new(),
                capabilities: vec![Capability::CodeExecute],
                deployment,
            }
        }

        fn build_posture(&self) -> Option<WorkspaceBoundExecution> {
            workspace_bound_posture(
                &self.context,
                &self.fixture.runtime.write_authorizations,
                PolicyPathSet::from_environment(&self.data_root, &self.home),
            )
        }

        async fn build_tooling(&self) -> TurnTooling {
            let deps = ToolingDeps {
                index: &self.fixture.index,
                writer: &self.fixture.writer,
                todo_store: &self.todo,
                goal_store: &self.goal,
                goal_turn: rsia_core::tools::goal::GoalToolFacts::default(),
                memory: &self.memory,
                sandbox: &self.sandbox,
                sandbox_proxy: &self.sandbox_proxy,
                deployment: &self.deployment,
                leases: &self.leases,
                lease_holder: self.context.session_id(),
                approval_root: self.context.session_id(),
                host_processes: None,
                approval_anchor: None,
                parent_tool_policy_hash: self.context.tool_policy_hash().clone(),
                write_locks: &self.write_locks,
                allowed_tool_ids: None,
                approvals: &self.approvals,
                meter: Arc::clone(&self.fixture.runtime.meter) as Arc<dyn rsia_core::turn::Meter>,
                clock: Arc::clone(&self.fixture.runtime.clock),
                log: &self.fixture.runtime.log,
                capabilities: &self.capabilities,
                task: None,
                mcp: &self.mcp,
                cron: None,
                mcp_specs: &self.mcp_specs,
                add_dirs: &[],
                permissions: &self.permissions,
                approval_denied: None,
                approval_timeout_ms: 60_000,
                group_scope: None,
                group_audit: None,
                approval_key: None::<&ConversationKey>,
                client_env: None,
                cron_origin: false,
                excluded_tool_ids: &[],
                excluded_tool_prefixes: &[],
                write_authorizations: &self.fixture.runtime.write_authorizations,
            };
            let build = TurnBuild {
                context: Arc::clone(&self.context),
                frozen: Arc::clone(&self.frozen),
                built: BuiltContext {
                    segments: Vec::new(),
                    segment_tokens: Vec::new(),
                    tokens_estimated: 0,
                    effective_total: 128_000,
                    tool_table_tokens: 0,
                    truncated: Vec::new(),
                    truncated_total: 0,
                    deduped: Vec::new(),
                    skill_skipped: Vec::new(),
                    content_hash: String::new(),
                    system_hash: String::new(),
                    snapshot_hash: None,
                    outbound_history: Vec::new(),
                    model_limit_diagnostics: None,
                },
                model_calibration: Arc::new(ModelCalibrationCell::detached(
                    ModelCalibration::default(),
                )),
                catalog_status: CatalogStatus::NotConfigured,
                prefix_tracker: Arc::new(PrefixTracker::detached()),
                prefix_route: "test|model".into(),
                wire_format: ReasoningFormat::OpenRouter,
                active_todos: Arc::new(std::sync::Mutex::new(Vec::new())),
                goal: rsia_core::config::GoalConfig::default(),
                goal_round: Arc::new(std::sync::Mutex::new(None)),
                memory: Arc::new(MemorySnapshot::default()),
                memory_over_slice: false,
                user: None,
                group_backlog: Vec::new(),
                sandbox_facts: None,
            };
            build_turn_tooling(&build, &self.binding, &self.generation, deps)
                .await
                .expect("turn tooling builds")
        }

        fn grant_workspace(&self) -> String {
            let workspace = self
                .fixture
                .registry
                .get_workspace(self.fixture.workspace.clone())
                .expect("workspace reads");
            let outcome = self
                .fixture
                .runtime
                .write_authorizations
                .grant_workspace(&workspace, Some(600), "local_operator")
                .expect("workspace grant stores");
            outcome
                .authorization_id
                .expect("durable grant carries an id")
        }

        fn revoke_workspace(&self) {
            let workspace = self
                .fixture
                .registry
                .get_workspace(self.fixture.workspace.clone())
                .expect("workspace reads");
            self.fixture
                .runtime
                .write_authorizations
                .revoke_workspace(&workspace)
                .expect("workspace grant revokes");
        }
    }

    #[tokio::test]
    async fn an_authorized_local_workspace_write_turn_builds_the_posture() {
        let harness = Harness::new(true, "workspace-write", false);
        let grant_id = harness.grant_workspace();

        let posture = harness
            .build_posture()
            .expect("authorized local workspace-write turn builds a posture");
        assert_eq!(posture.authorization_id.as_deref(), Some(grant_id.as_str()));
        assert_eq!(
            posture.workspace_generation,
            harness.context.workspace_generation()
        );
        assert_eq!(
            posture.protected,
            PolicyPathSet::from_environment(&harness.data_root, &harness.home)
        );

        let tooling = harness.build_tooling().await;
        assert_eq!(tooling.policy.execution, ExecutionBackend::Process);
        assert_eq!(tooling.workspace_bound(), Some(&posture));
    }

    #[tokio::test]
    async fn without_an_authorization_the_local_turn_stays_on_the_host_backend() {
        let harness = Harness::new(true, "workspace-write", false);

        assert!(harness.build_posture().is_none());
        let tooling = harness.build_tooling().await;
        assert_eq!(tooling.policy.execution, ExecutionBackend::Host);
        assert!(tooling.workspace_bound().is_none());
    }

    #[tokio::test]
    async fn revoking_the_authorization_restores_the_host_backend_next_turn() {
        let harness = Harness::new(true, "workspace-write", false);
        harness.grant_workspace();

        let turn_a = harness.build_tooling().await;
        assert_eq!(turn_a.policy.execution, ExecutionBackend::Process);
        assert!(turn_a.workspace_bound().is_some());

        harness.revoke_workspace();

        assert!(harness.build_posture().is_none());
        let turn_b = harness.build_tooling().await;
        assert_eq!(turn_b.policy.execution, ExecutionBackend::Host);
        assert!(turn_b.workspace_bound().is_none());
    }

    #[tokio::test]
    async fn an_unavailable_store_is_not_a_posture() {
        let harness = Harness::new(true, "workspace-write", true);

        assert!(harness.build_posture().is_none());
        let tooling = harness.build_tooling().await;
        assert_eq!(tooling.policy.execution, ExecutionBackend::Host);
        assert!(tooling.workspace_bound().is_none());
    }

    #[tokio::test]
    async fn a_cron_or_non_local_turn_never_builds_the_posture() {
        let non_local = Harness::new(false, "workspace-write", false);
        non_local.grant_workspace();
        assert!(non_local.build_posture().is_none());
        let tooling = non_local.build_tooling().await;
        assert_eq!(tooling.policy.execution, ExecutionBackend::Process);
        assert!(tooling.workspace_bound().is_none());

        let read_only = Harness::new(true, "read-only", false);
        read_only.grant_workspace();
        assert!(read_only.build_posture().is_none());
        let tooling = read_only.build_tooling().await;
        assert_eq!(tooling.policy.execution, ExecutionBackend::Host);
        assert!(tooling.workspace_bound().is_none());
    }
}
