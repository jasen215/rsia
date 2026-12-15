//! End-to-end acceptance for the workspace-bounded shell posture (spec 276).
//!
//! Every turn-level test runs through the real daemon handler stack
//! (`turn.start`, `approval.respond`, `WriteAuthorizationService`,
//! `DaemonSandboxAudit`, and `SandboxService`) under `files_only_sandbox()`
//! so an uncontained interpreter only passes without approval when the
//! workspace-bounded posture is active.

#![cfg(unix)]

#[allow(dead_code)]
mod support;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use rsia_core::EventStore;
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
    HostTools, NoopAudit, PlatformFacts, SandboxPaths, SandboxService, detect_platform,
};
use rsia_core::tools::fs::WriteLocks;
use rsia_core::tools::policy::{
    ApprovalNotice, ApprovalRoute, ApprovalRouter, ApprovalSender, RouteError, ToolGateOutcome,
    ToolInvocation,
};
use rsia_core::tools::{BuiltinToolProvider, ToolRegistry, ToolView, builtin_tool_specs};
use rsia_core::turn::Clock;
use rsia_daemon::sandbox_proxy::SandboxProxyRegistry;
use rsia_daemon::{
    ApprovalHub, ConnectionContext, GoalStore, Handler, McpHost, MemoryStore, PermissionService,
    RequestMeta, TodoWriteStore, ToolingDeps, TurnTooling, WorkspaceLeases, build_turn_tooling,
};
use rsia_extension::{
    Capability, InstructionSnapshot, MemorySnapshot, SkillSnapshot, ToolCall, ToolId, ToolSpec,
};
use rsia_protocol::{
    AgentId, ApprovalDecidedPayload, ApprovalId, ApprovalPolicy, ApprovalRequestedPayload, BlobRef,
    Budget, ContentBlock, ConversationKey, MessageRole, Notification, PresetId, PromptMode,
    PromptRole, RootMode, SandboxMode, SessionEvent, Timestamp, ToolCallId, TurnContextId, TurnId,
    WorkspaceTrust,
};
use rsia_storage::registry::Registry;
use rsia_testkit::ScriptedTurn;
use serde_json::{Value, json};
use support::method_fixture::{Fixture, files_only_sandbox, user_message};
use tokio::time::timeout;

const NOW_MS: i64 = 1_793_232_000_000;

struct FixedClock(AtomicI64);

impl FixedClock {
    fn new(millis: i64) -> Self {
        Self(AtomicI64::new(millis))
    }

    fn as_clock(self: &Arc<Self>) -> Arc<dyn Clock> {
        Arc::clone(self) as Arc<dyn Clock>
    }
}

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

fn text_turn() -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec!["done".into()],
        delay: None,
    }
}

fn tool_call(name: &str, args: Value) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new(name).expect("a non-empty tool id"),
        args,
    )
}

/// Resolve a `python3` binary that runs inside Seatbelt/Bubblewrap.
///
/// On macOS `/usr/bin/python3` is an `xcrun` stub that reads
/// `/private/var/db/xcode_select_link` (not granted by Seatbelt); prefer a
/// standalone interpreter on `PATH` or `/opt/homebrew/bin/python3`.
fn sandbox_python3() -> String {
    let mut candidates = vec![PathBuf::from("/usr/bin/python3")];
    if let Some(path) = std::env::var_os("PATH") {
        candidates.extend(std::env::split_paths(&path).map(|dir| dir.join("python3")));
    }
    candidates.push(PathBuf::from("/opt/homebrew/bin/python3"));
    for candidate in candidates {
        let Ok(output) = std::process::Command::new(&candidate)
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
        else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let executable = String::from_utf8_lossy(&output.stdout);
        if !executable.contains("/Xcode.app/") && !executable.contains("/CommandLineTools/") {
            return candidate.display().to_string();
        }
    }
    "/usr/bin/python3".to_owned()
}

fn tool_turn(call: ToolCall) -> Vec<ScriptedTurn> {
    vec![ScriptedTurn::ToolCalls(vec![call]), text_turn()]
}

fn workspace_root(fixture: &Fixture) -> PathBuf {
    fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace resolves")
        .roots[0]
        .path
        .clone()
}

fn grant_workspace(fixture: &Fixture) {
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the workspace resolves");
    fixture
        .runtime
        .write_authorizations
        .grant_workspace(&workspace, Some(600), "local_operator")
        .expect("the workspace grant stores");
}

fn log_lines(fixture: &Fixture) -> Vec<String> {
    fixture.runtime.log.flush();
    std::fs::read_to_string(fixture.runtime.log.path())
        .expect("the daemon log")
        .lines()
        .map(str::to_owned)
        .collect()
}

async fn accepting_conn(fixture: &Fixture) -> ConnectionContext {
    accepting_conn_for(fixture, fixture.session).await
}

async fn accepting_conn_for(
    fixture: &Fixture,
    session: rsia_protocol::SessionId,
) -> ConnectionContext {
    let conn = fixture.conn_for(session).with_local_operator();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the connection accepts approvals");
    conn
}

async fn next_method(fixture: &mut Fixture, method: &str) -> Notification {
    timeout(Duration::from_secs(20), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            if notice.method == method {
                return notice;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {method} notification within 20s"))
}

async fn drain_until(fixture: &mut Fixture, method: &str) -> Vec<Notification> {
    let mut seen = Vec::new();
    timeout(Duration::from_secs(20), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            let done = notice.method == method;
            seen.push(notice);
            if done {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {method} notification within 20s"));
    seen
}

fn local_meta() -> RequestMeta {
    RequestMeta {
        local_operator: true,
        ..RequestMeta::default()
    }
}

async fn respond_body(
    fixture: &Fixture,
    conn: &ConnectionContext,
    approval_id: ApprovalId,
    extra: Value,
) {
    let mut params = json!({ "approval_id": approval_id, "decision": "allow" });
    if let Value::Object(fields) = extra {
        for (key, value) in fields {
            params[&key] = value;
        }
    }
    fixture
        .approval_respond_handler()
        .handle(params, &RequestMeta::default(), conn)
        .await
        .expect("approval response succeeds");
}

/// Check whether `/usr/bin/sandbox-exec` can apply a Seatbelt profile on this
/// host.
///
/// Local macOS hosts pass and exercise the real Seatbelt boundary. Some
/// virtualized macOS CI runners reject `sandbox_apply` with `Operation not
/// permitted` (exit 71) on the deprecated `sandbox-exec` shim, so real-sandbox
/// tests skip only when the host cannot apply even a minimal profile.
fn seatbelt_available() -> bool {
    if !cfg!(target_os = "macos") {
        return true;
    }
    std::process::Command::new("/usr/bin/sandbox-exec")
        .args(["-p", "(version 1)(allow default)", "true"])
        .output()
        .is_ok_and(|output| output.status.success())
}

#[tokio::test]
async fn an_authorized_python_write_and_delete_needs_no_approval() {
    if !seatbelt_available() {
        return;
    }
    let target_name = "p276-probe.txt";
    let script =
        format!("open({target_name:?}, 'w').write('ok'); import os; os.remove({target_name:?})");
    let python = sandbox_python3();
    let call = tool_call("shell_exec", json!({ "argv": [python, "-c", script] }));
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let mut fixture = Fixture::new_with_write_authorizations_and_real_sandbox(
        tool_turn(call),
        files_only_sandbox(),
        clock.as_clock(),
    );
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    grant_workspace(&fixture);
    let target = workspace_root(&fixture).join(target_name);
    let conn = accepting_conn(&fixture).await;

    let (params, _) = user_message("create and delete the probe");
    fixture
        .handler()
        .handle(params, &local_meta(), &conn)
        .await
        .expect("the turn starts");
    let notices = drain_until(&mut fixture, "turn.finished").await;
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested"),
        "workspace-bounded python create+delete must not prompt: {notices:?}"
    );
    assert!(
        !target.exists(),
        "the python script created and deleted the file"
    );
    let events = fixture
        .store
        .read_from(fixture.session, 0, 100)
        .expect("session events read");
    let tool_output = events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::Message(message) if message.role == MessageRole::Tool => {
                message.content.iter().find_map(|block| match block {
                    ContentBlock::Text { text } => Some(text.as_str()),
                    _ => None,
                })
            }
            _ => None,
        })
        .expect("shell_exec tool result message is recorded");
    let payload: Value = serde_json::from_str(tool_output).expect("shell_exec output is JSON");
    assert_eq!(
        payload["exit_code"],
        json!(0),
        "shell_exec must exit 0 inside Seatbelt: {payload}"
    );

    let lines = log_lines(&fixture);
    let log = lines.join("\n");
    assert!(!log.contains("approval.audit event=request"), "{log}");
    let executed = lines
        .iter()
        .find(|line| line.contains("shell.audit kind=Executed"))
        .unwrap_or_else(|| panic!("an executed audit line; log:\n{log}"));
    assert!(executed.contains("level=contained"), "{executed}");
    assert!(executed.contains("backend=process"), "{executed}");
    assert!(
        executed.contains("isolation=workspace_bounded"),
        "{executed}"
    );
    assert!(
        executed.contains("authorization=workspace_write"),
        "{executed}"
    );
    assert!(executed.contains("approval=contained"), "{executed}");
    let fp = executed
        .split_whitespace()
        .find_map(|field| field.strip_prefix("roots_fingerprint="))
        .expect("roots_fingerprint field is present");
    assert_ne!(fp, "-", "roots_fingerprint is populated: {executed}");
    assert_eq!(
        fp.len(),
        64,
        "roots_fingerprint is a SHA-256 hex digest: {executed}"
    );
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the workspace resolves");
    assert!(
        executed.contains(&format!("generation={}", workspace.generation)),
        "generation matches the turn's workspace generation ({}): {executed}",
        workspace.generation
    );
}

#[tokio::test]
async fn a_protected_delete_still_prompts() {
    let call = tool_call("shell_exec", json!({ "argv": ["rm", ".git/HEAD"] }));
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let mut fixture = Fixture::new_with_write_authorizations_and_sandbox(
        tool_turn(call),
        files_only_sandbox(),
        clock.as_clock(),
    );
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    grant_workspace(&fixture);
    let cwd = workspace_root(&fixture);
    let init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&cwd)
        .status()
        .expect("git init runs");
    assert!(init.success(), "git init succeeds");
    let conn = accepting_conn(&fixture).await;

    let (params, _) = user_message("remove git head");
    fixture
        .handler()
        .handle(params, &local_meta(), &conn)
        .await
        .expect("the turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond_body(&fixture, &conn, approval_id, json!({"decision": "deny"})).await;
    let _ = next_method(&mut fixture, "turn.finished").await;
}

#[tokio::test]
async fn an_external_write_still_prompts_and_mounts_only_the_grant() {
    let outside_dir = tempfile::Builder::new()
        .prefix("rsia-p276-ext-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let outside = std::fs::canonicalize(outside_dir.path()).expect("canonical");
    let target = outside.join("created.txt");
    let script = format!("open({:?}, 'w').write('ok')", target.display().to_string());
    let call = tool_call(
        "shell_exec",
        json!({
            "argv": ["python3", "-c", script],
            "escalate": {"root": outside.display().to_string(), "access": "write"}
        }),
    );
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let mut fixture = Fixture::new_with_write_authorizations_and_sandbox(
        tool_turn(call),
        rsia_core::sandbox::SandboxConfig::default(),
        clock.as_clock(),
    );
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    grant_workspace(&fixture);
    let conn = accepting_conn(&fixture).await;

    let (params, _) = user_message("write outside");
    fixture
        .handler()
        .handle(params, &local_meta(), &conn)
        .await
        .expect("the turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond_body(&fixture, &conn, approval_id, json!({"grant": "once"})).await;
    let _ = next_method(&mut fixture, "turn.finished").await;

    let lines = log_lines(&fixture);
    let log = lines.join("\n");
    let decided = lines
        .iter()
        .find(|line| line.contains("approval.audit event=decided"))
        .unwrap_or_else(|| panic!("a decided line; log:\n{log}"));
    assert!(
        decided.contains(&format!("one_shot={}:rw", outside.display())),
        "the allow-once mounts only the declared external write root: {decided}"
    );
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("shell.audit kind=Executed"))
            .count(),
        1,
        "exactly one execution after approval, no daemon rerun: {log}"
    );
}

#[tokio::test]
async fn revoking_the_authorization_invalidates_the_posture_next_turn() {
    let target_name = "p276-revoke.txt";
    let script = format!("open({target_name:?}, 'w').write('ok')");
    let call = tool_call("shell_exec", json!({ "argv": ["python3", "-c", script] }));
    let mut turns = tool_turn(call.clone());
    turns.extend(tool_turn(call));
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let mut fixture = Fixture::new_with_write_authorizations_and_sandbox(
        turns,
        files_only_sandbox(),
        clock.as_clock(),
    );
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    grant_workspace(&fixture);
    let conn = accepting_conn(&fixture).await;

    // Turn 1: posture active, no approval prompt.
    let (params, _) = user_message("turn one");
    fixture
        .handler()
        .handle(params, &local_meta(), &conn)
        .await
        .expect("turn 1 starts");
    let notices = drain_until(&mut fixture, "turn.finished").await;
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested"),
        "turn 1 runs under the posture without prompting"
    );

    // Revoke the workspace authorization.
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the workspace resolves");
    fixture
        .runtime
        .write_authorizations
        .revoke_workspace(&workspace)
        .expect("the grant revokes");

    // Turn 2: posture is gone; the interpreter write prompts again on Host.
    let (params, _) = user_message("turn two");
    fixture
        .handler()
        .handle(params, &local_meta(), &conn)
        .await
        .expect("turn 2 starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond_body(&fixture, &conn, approval_id, json!({"grant": "once"})).await;
    let _ = next_method(&mut fixture, "turn.finished").await;

    let lines = log_lines(&fixture);
    let last_executed = lines
        .iter()
        .rfind(|line| line.contains("shell.audit kind=Executed"))
        .expect("turn 2 attempted execution");
    assert!(last_executed.contains("backend=host"), "{last_executed}");
    assert!(
        !last_executed.contains("isolation=workspace_bounded"),
        "{last_executed}"
    );
    assert!(last_executed.contains("authorization=-"), "{last_executed}");
}

#[tokio::test]
async fn a_generation_change_invalidates_the_posture() {
    let target_name = "p276-gen.txt";
    let script = format!("open({target_name:?}, 'w').write('ok')");
    let call = tool_call("shell_exec", json!({ "argv": ["python3", "-c", script] }));
    let mut turns = tool_turn(call.clone());
    turns.extend(tool_turn(call));
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let mut fixture = Fixture::new_with_write_authorizations_and_sandbox(
        turns,
        files_only_sandbox(),
        clock.as_clock(),
    );
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    grant_workspace(&fixture);
    let conn = accepting_conn(&fixture).await;

    // Turn 1: posture active, no prompt.
    let (params, _) = user_message("turn one");
    fixture
        .handler()
        .handle(params, &local_meta(), &conn)
        .await
        .expect("turn 1 starts");
    let notices = drain_until(&mut fixture, "turn.finished").await;
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested"),
        "turn 1 runs under the posture"
    );

    // Bump the workspace generation in the registry so the grant (pinned to the
    // old generation) no longer matches a new session bound to the bumped
    // generation.
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the workspace resolves");
    let old_gen = workspace.generation;
    let extra_dir = tempfile::Builder::new()
        .prefix("rsia-p276-ro-")
        .tempdir_in("/tmp")
        .expect("extra ro dir");
    let extra_root = WorkspaceRoot {
        path: std::fs::canonicalize(extra_dir.path()).expect("canonical extra ro dir"),
        mode: RootMode::Ro,
        primary: false,
    };
    let mut bumped_roots = workspace.roots;
    bumped_roots.push(extra_root);
    fixture
        .registry
        .update_workspace(rsia_storage::registry::UpdateWorkspace {
            id: fixture.workspace.clone(),
            expected_generation: Some(old_gen),
            name: Some("bumped-workspace".to_owned()),
            roots: Some(bumped_roots),
            default_agent_id: None,
            trust: None,
        })
        .expect("workspace generation bumps");
    let bumped = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("bumped workspace resolves");
    assert_ne!(bumped.generation, old_gen, "workspace generation changed");
    let bumped_session = fixture
        .registry
        .create_session(rsia_storage::registry::CreateSession {
            agent_id: fixture.agent.clone(),
            workspace_id: Some(fixture.workspace.clone()),
            cwd: None,
            workspace_generation: None,
            client_id: rsia_protocol::ClientId::new(),
            preset_id: None,
            preset_generation: None,
            idempotency_key: None,
            parent_session_id: None,
            delegation_depth: 0,
            origin: "registry".into(),
            security_profile: None,
        })
        .expect("bumped session")
        .session_id;
    let conn2 = accepting_conn_for(&fixture, bumped_session).await;

    // Turn 2 on the bumped session: grant generation no longer matches; turn
    // prompts as unauthorized.
    let (params, _) = user_message("turn two");
    fixture
        .handler()
        .handle(params, &local_meta(), &conn2)
        .await
        .expect("turn 2 starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond_body(&fixture, &conn2, approval_id, json!({"decision": "deny"})).await;
    let _ = next_method(&mut fixture, "turn.finished").await;
}

/// Helper that builds a real `TurnTooling` with an active workspace grant on
/// `role` and `cron_origin`, then runs `shell_exec` on `python3 -c ...` so we
/// verify both `workspace_bound()` and the resulting `shell.audit` line.
struct BoundaryHarness {
    _temp: tempfile::TempDir,
    _data_root: PathBuf,
    _home: PathBuf,
    context: Arc<TurnContext>,
    frozen: Arc<FrozenPrompt>,
    generation: ResolvedWorkspace,
    binding: SessionBinding,
    sandbox: Arc<SandboxService>,
    sandbox_proxy: Arc<SandboxProxyRegistry>,
    approvals: Arc<ApprovalHub>,
    meter: Arc<dyn rsia_core::turn::Meter>,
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
    fixture: Fixture,
}

impl BoundaryHarness {
    fn new(role: PromptRole, local_operator: bool) -> Self {
        let temp = tempfile::tempdir().expect("temp root");
        let workspace_dir = temp.path().join("workspace");
        let data_root = temp.path().join("data");
        let home = temp.path().join("home");
        std::fs::create_dir_all(&workspace_dir).expect("workspace");
        std::fs::create_dir_all(&data_root).expect("data root");
        std::fs::create_dir_all(&home).expect("home root");

        let clock = Arc::new(FixedClock::new(NOW_MS));
        let fixture = Fixture::new_with_write_authorizations_and_sandbox(
            vec![],
            files_only_sandbox(),
            clock.as_clock(),
        );
        grant_workspace(&fixture);

        let digest =
            BlobRef::parse("0000000000000000000000000000000000000000000000000000000000000000")
                .expect("a zero digest");
        let tools = {
            let host = Arc::new(rsia_extension::RegistrationHost::new(0));
            let registry = ToolRegistry::new(host);
            let _reg = registry
                .register_provider(
                    "builtin",
                    Arc::new(BuiltinToolProvider::new(builtin_tool_specs())),
                )
                .expect("builtin");
            registry
                .visible(&ToolView {
                    preset_id: Some(PresetId::new()),
                    preset_generation: 1,
                    capabilities: vec![Capability::CodeExecute],
                    max_count: 0,
                    max_tool_tokens: 0,
                    role,
                    allowed_tool_ids: None,
                    excluded_tool_ids: rsia_daemon::goal::hidden_tool_ids(false)
                        .into_iter()
                        .collect(),
                    excluded_tool_prefixes: Vec::new(),
                })
                .specs
        };
        let input = TurnContextInput {
            id: TurnContextId::new(),
            session_id: fixture.session,
            turn_id: TurnId::new(),
            session: SessionBinding {
                agent_id: AgentId::parse("agent-a").expect("agent id"),
                workspace_id: fixture.workspace.clone(),
                workspace_generation: 1,
                preset_id: PresetId::new(),
                preset_generation: 1,
                preset_prompt_hash: digest.clone(),
                security_profile: Some("workspace-write".to_owned()),
            },
            cwd: workspace_dir.display().to_string(),
            provider: "openai".into(),
            model: "gpt-test".into(),
            reasoning_effort: None,
            model_limits: ModelLimits::from_config(128_000, 4_096),
            effective_capabilities: EffectiveCapabilities::default(),
            model_calibration: Arc::new(
                ModelCalibrationCell::detached(ModelCalibration::default()),
            ),
            catalog_status: CatalogStatus::NotConfigured,
            prefix_tracker: Arc::new(PrefixTracker::detached()),
            prefix_route: "test|model".into(),
            wire_format: ReasoningFormat::OpenRouter,
            sandbox_mode: SandboxMode::WorkspaceWrite,
            workspace_trust: WorkspaceTrust::Untrusted,
            local_operator,
            sandbox_facts: None,
            approval_policy: ApprovalPolicy::Ask,
            permission_preset: "workspace-write".to_owned(),
            config_generation: 1,
            prompt_update: PromptUpdate::InPlace,
            prompt_mode: PromptMode::Composed,
            prompt_role: role,
            tools,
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
            generation: 1,
            roots: vec![WorkspaceRoot {
                path: workspace_dir,
                mode: RootMode::Rw,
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
            security_profile: Some("workspace-write".to_owned()),
        };
        let sandbox_data = temp.path().join("sandbox");
        std::fs::create_dir_all(&sandbox_data).expect("sandbox data root");
        let sandbox = Arc::new(SandboxService::new(
            files_only_sandbox(),
            SandboxPaths {
                data_root: sandbox_data.clone(),
                socket: sandbox_data.join("run/rsia.sock"),
            },
            detect_platform(&PlatformFacts::system()),
            Arc::new(NoopAudit),
            HostTools::default(),
        ));
        let approvals = Arc::new(ApprovalHub::new(
            Arc::new(ApprovalRouter::new()),
            Arc::new(QuietApprovalSender),
        ));
        let store: Arc<dyn rsia_core::EventStore> =
            Arc::clone(&fixture.store) as Arc<dyn rsia_core::EventStore>;
        let todo = Arc::new(TodoWriteStore::new(
            Arc::clone(&store),
            Arc::clone(&fixture.writer),
        ));
        let goal = Arc::new(GoalStore::new(
            store,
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
        let meter: Arc<dyn rsia_core::turn::Meter> =
            Arc::clone(&fixture.runtime.meter) as Arc<dyn rsia_core::turn::Meter>;
        Self {
            _temp: temp,
            _data_root: data_root,
            _home: home,
            context,
            frozen,
            generation,
            binding,
            sandbox,
            sandbox_proxy: Arc::new(SandboxProxyRegistry::new(Arc::new(
                rsia_core::sandbox::NoopAudit,
            ))),
            approvals,
            meter,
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
            fixture,
        }
    }

    async fn build_tooling(&self, cron_origin: bool) -> TurnTooling {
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
            meter: Arc::clone(&self.meter),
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
            cron_origin,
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
            model_calibration: Arc::new(
                ModelCalibrationCell::detached(ModelCalibration::default()),
            ),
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

    async fn invoke_shell(&self, tooling: &TurnTooling) {
        let id = tooling.resolve("shell_exec").expect("shell_exec resolves");
        let python = sandbox_python3();
        let call = ToolCall::new(
            ToolCallId::new(),
            id.clone(),
            json!({"argv": [python, "-c", "print(1)"]}),
        );
        tooling.validate(&call).expect("shell_exec args validate");
        let notice = ApprovalNotice {
            session_id: self.context.session_id(),
            seq: 1,
            created_at: Timestamp::from_millis(0),
        };
        let invocation = ToolInvocation {
            call,
            spec: tooling.spec_for(&id),
            policy: &tooling.policy,
            turn_limits: tooling.turn_limits(),
            request_limits: None,
            ctx: &self.context,
            notice,
        };
        let outcome = tooling
            .invoke(&invocation, &rsia_core::turn::AbortCell::new())
            .await;
        assert!(
            matches!(
                outcome,
                ToolGateOutcome::Executed(ref result) if !result.is_error
            ),
            "shell_exec invocation must succeed: {outcome:?}"
        );
        let log = log_lines(&self.fixture).join("\n");
        let executed = log
            .lines()
            .find(|line| line.contains("shell.audit kind=Executed"))
            .unwrap_or_else(|| panic!("an executed audit line must be emitted; log:\n{log}"));
        assert!(executed.contains("authorization=-"), "{executed}");
    }
}

#[tokio::test]
async fn a_cron_turn_cannot_create_the_bounded_posture() {
    if !seatbelt_available() {
        return;
    }
    // A cron-origin turn on an authorized workspace is non-local and carries
    // `cron_origin = true`; it never creates the workspace-bounded posture.
    let harness = BoundaryHarness::new(PromptRole::Parent, false);
    let tooling = harness.build_tooling(true).await;
    assert!(
        tooling.workspace_bound().is_none(),
        "a cron turn must never create the bounded posture"
    );
    harness.invoke_shell(&tooling).await;
    let log = log_lines(&harness.fixture).join("\n");
    assert!(!log.contains("isolation=workspace_bounded"), "{log}");
    assert!(!log.contains("authorization=workspace_write"), "{log}");
    assert!(!log.contains("approval=contained"), "{log}");
}

#[tokio::test]
async fn a_subagent_turn_never_carries_the_bounded_posture() {
    if !seatbelt_available() {
        return;
    }
    // A subagent spawned from an authorized session never carries the bounded
    // posture, so its shell calls keep existing approval semantics.
    let harness = BoundaryHarness::new(PromptRole::Subagent, false);
    let tooling = harness.build_tooling(false).await;
    assert!(
        tooling.workspace_bound().is_none(),
        "a subagent turn must never carry the bounded posture"
    );
    harness.invoke_shell(&tooling).await;
    let log = log_lines(&harness.fixture).join("\n");
    assert!(!log.contains("isolation=workspace_bounded"), "{log}");
    assert!(!log.contains("authorization=workspace_write"), "{log}");
    assert!(!log.contains("approval=contained"), "{log}");
}

#[tokio::test]
async fn a_protected_write_prompts_and_the_approved_target_runs() {
    let call = tool_call(
        "shell_exec",
        json!({ "argv": ["cp", "notes.txt", "AGENTS.md"] }),
    );
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let mut fixture = Fixture::new_with_write_authorizations_and_sandbox(
        tool_turn(call),
        files_only_sandbox(),
        clock.as_clock(),
    );
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    grant_workspace(&fixture);
    let cwd = workspace_root(&fixture);
    std::fs::write(cwd.join("notes.txt"), "updated\n").expect("write notes.txt");
    let agents = cwd.join("AGENTS.md");
    std::fs::write(&agents, "initial\n").expect("write AGENTS.md");
    let conn = accepting_conn(&fixture).await;

    let (params, _) = user_message("update AGENTS.md");
    fixture
        .handler()
        .handle(params, &local_meta(), &conn)
        .await
        .expect("the turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond_body(&fixture, &conn, approval_id, json!({"decision": "allow"})).await;
    let _ = next_method(&mut fixture, "turn.finished").await;

    let lines = log_lines(&fixture);
    let log = lines.join("\n");
    assert!(
        log.contains("approval.audit event=request") && log.contains("shell.path.protected"),
        "protected write must prompt with shell.path.protected: {log}"
    );
    let executed = lines
        .iter()
        .find(|line| line.contains("shell.audit kind=Executed"))
        .unwrap_or_else(|| panic!("an executed audit line; log:\n{log}"));
    assert!(executed.contains("backend=process"), "{executed}");
    assert!(
        executed.contains("isolation=workspace_bounded"),
        "{executed}"
    );
    assert!(executed.contains("shell.path.protected"), "{executed}");
    assert_eq!(
        std::fs::read_to_string(&agents).expect("read AGENTS.md"),
        "initial\n",
        "SelfTestPassSandbox does not mutate host files"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_unapproved_protected_target_stays_kernel_denied_on_linux() {
    let python = sandbox_python3();
    let second_script = format!("open({:?}, 'w').write('pwned')", ".git/objects/x");
    let call1 = tool_call("shell_exec", json!({ "argv": ["rm", ".git/HEAD"] }));
    let call2 = tool_call(
        "shell_exec",
        json!({ "argv": [python, "-c", second_script] }),
    );
    let turns = vec![ScriptedTurn::ToolCalls(vec![call1, call2]), text_turn()];
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let mut fixture = Fixture::new_with_write_authorizations_and_real_sandbox(
        turns,
        files_only_sandbox(),
        clock.as_clock(),
    );
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    grant_workspace(&fixture);
    let cwd = workspace_root(&fixture);
    let init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&cwd)
        .status()
        .expect("git init runs");
    assert!(init.success(), "git init succeeds");
    let object_file = cwd.join(".git/objects/x");
    std::fs::create_dir_all(cwd.join(".git/objects")).expect("objects dir");
    std::fs::write(&object_file, "keep\n").expect("seed object");
    let conn = accepting_conn(&fixture).await;

    let (params, _) = user_message("remove git head then try object");
    fixture
        .handler()
        .handle(params, &local_meta(), &conn)
        .await
        .expect("the turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond_body(&fixture, &conn, approval_id, json!({"decision": "allow"})).await;
    let notices = drain_until(&mut fixture, "turn.finished").await;

    assert_eq!(
        notices
            .iter()
            .filter(|notice| notice.method == "approval.decided")
            .count(),
        1,
        "the second opaque call must not trigger a second prompt: {notices:?}"
    );
    // The approval must be evaluated under the workspace-bounded posture,
    // and the approved target reopened only for the first call.
    let lines = log_lines(&fixture);
    let log = lines.join("\n");
    assert!(
        log.contains("shell.audit kind=Executed") && log.contains("isolation=workspace_bounded"),
        "the bounded posture must be active; log:\n{log}"
    );
    // `rm .git/HEAD` is an unlink on the `.git` directory: the approved
    // reopen makes the HEAD file writable but the directory stays read-only
    // (new-file denial requires it), so the kernel refuses the unlink. The
    // file must still exist and the approved target's content is unchanged.
    assert!(
        cwd.join(".git/HEAD").exists(),
        "the approved rm .git/HEAD must stay kernel-denied (unlink is a directory operation); log:\n{log}\nnotices:\n{notices:?}"
    );
    assert_eq!(
        std::fs::read_to_string(&object_file).expect("read object"),
        "keep\n",
        "an unapproved protected target stays kernel-denied on Linux; log:\n{log}"
    );
}

#[tokio::test]
async fn a_generic_approval_does_not_open_the_protected_boundary() {
    let outside_dir = tempfile::Builder::new()
        .prefix("rsia-p278-generic-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let outside = std::fs::canonicalize(outside_dir.path()).expect("canonical");
    let agents_name = "AGENTS.md";
    let script = format!("open({agents_name:?}, 'w').write('pwned')");
    let python = sandbox_python3();
    let call = tool_call(
        "shell_exec",
        json!({
            "argv": [python, "-c", script],
            "escalate": {"root": outside.display().to_string(), "access": "write"}
        }),
    );
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let mut fixture = Fixture::new_with_write_authorizations_and_sandbox(
        tool_turn(call),
        rsia_core::sandbox::SandboxConfig::default(),
        clock.as_clock(),
    );
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    grant_workspace(&fixture);
    let agents = workspace_root(&fixture).join(agents_name);
    std::fs::write(&agents, "policy-v1\n").expect("write AGENTS.md");
    let conn = accepting_conn(&fixture).await;

    let (params, _) = user_message("generic approval attempt");
    fixture
        .handler()
        .handle(params, &local_meta(), &conn)
        .await
        .expect("the turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond_body(&fixture, &conn, approval_id, json!({"grant": "once"})).await;
    let _ = next_method(&mut fixture, "turn.finished").await;

    let lines = log_lines(&fixture);
    let executed = lines
        .iter()
        .find(|line| line.contains("shell.audit kind=Executed"))
        .unwrap_or_else(|| panic!("an executed audit line; log:\n{}", lines.join("\n")));
    assert!(executed.contains("backend=process"), "{executed}");
    assert!(
        executed.contains("isolation=workspace_bounded"),
        "{executed}"
    );

    #[cfg(target_os = "linux")]
    {
        assert_eq!(
            std::fs::read_to_string(&agents).expect("read AGENTS.md"),
            "policy-v1\n",
            "a generic approval without protected targets must not open the protected boundary"
        );
    }
}
