//! Builders shared by the tool policy tests (spec 45).
//!
//! The turn-context input mirrors the minimal fixture in
//! `turn_context_build.rs`, so a policy test always runs against a real frozen
//! `TurnContext` rather than a hand-rolled stand-in.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};

use rsia_core::config::PromptUpdate;
use rsia_core::context::budget::ContextBudget;
use rsia_core::context::model_limits::{
    CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimits,
};
use rsia_core::context::turn_context::{
    ProviderConfigDigest, RuntimeFacts, TurnContext, TurnContextInput, build_turn_context,
};
use rsia_core::domain::SessionBinding;
use rsia_core::tools::policy::{
    ApprovalBroker, ApprovalGrant, ApprovalHistoryFacts, ApprovalKey, ApprovalNotice,
    ApprovalRequest, ApprovalRoute, ApprovalRouter, ApprovalSender, DispatchBudget, Responder,
    RouteError, ToolPolicy,
};
use rsia_extension::{
    Capability, InstructionFile, InstructionScope, InstructionSnapshot, SkillEntry, SkillScope,
    SkillSnapshot, SkillSource, ToolId, ToolSource, ToolSpec,
};
use rsia_protocol::{
    AgentId, ApprovalDecidedPayload, ApprovalDecision, ApprovalId, ApprovalKind, ApprovalPolicy,
    ApprovalRequestedPayload, BlobRef, Budget, PresetId, PromptMode, PromptRole, SandboxMode,
    SessionId, Timestamp, ToolCallId, TurnContextId, TurnId, WorkspaceId,
};

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const OTHER_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn blob(hex: &str) -> BlobRef {
    BlobRef::parse(hex).unwrap()
}

fn input() -> TurnContextInput {
    let agent_id = AgentId::parse("agent-a").unwrap();
    let workspace_id = WorkspaceId::parse("workspace-a").unwrap();
    let preset_id = PresetId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAX").unwrap();
    TurnContextInput {
        id: TurnContextId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAY").unwrap(),
        session_id: SessionId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAZ").unwrap(),
        turn_id: TurnId::parse("01ARZ3NDEKTSV4RRFFQ69G5FB0").unwrap(),
        session: SessionBinding {
            agent_id,
            workspace_id,
            workspace_generation: 3,
            preset_id,
            preset_generation: 2,
            preset_prompt_hash: blob(OTHER_SHA256),
            security_profile: None,
        },
        cwd: "/work".to_string(),
        provider: "openai".to_string(),
        model: "gpt-test".to_string(),
        reasoning_effort: None,
        model_limits: ModelLimits::from_config(128_000, 4_096),
        effective_capabilities: rsia_core::config::EffectiveCapabilities::default(),
        model_calibration: Arc::new(ModelCalibrationCell::detached(ModelCalibration::default())),
        catalog_status: CatalogStatus::NotConfigured,
        prefix_tracker: std::sync::Arc::new(rsia_core::context::prefix::PrefixTracker::detached()),
        prefix_route: "test|model".into(),
        wire_format: rsia_core::config::ReasoningFormat::OpenRouter,
        sandbox_mode: SandboxMode::WorkspaceWrite,
        workspace_trust: rsia_protocol::WorkspaceTrust::Trusted,
        local_operator: true,
        sandbox_facts: None,
        approval_policy: ApprovalPolicy::Ask,
        permission_preset: "standard".to_string(),
        config_generation: 7,
        prompt_update: PromptUpdate::InPlace,
        prompt_mode: PromptMode::Composed,
        prompt_role: PromptRole::Parent,
        tools: vec![ToolSpec::new(
            ToolId::new("skill.manage").unwrap(),
            "skill_manage",
            "Load a skill body by name.",
            serde_json::json!({"type": "object"}),
            ToolSource::Builtin,
        )],
        provider_config_digest: ProviderConfigDigest {
            compat: blob(EMPTY_SHA256),
            reasoning: blob(EMPTY_SHA256),
            timeouts: blob(EMPTY_SHA256),
            retry: blob(EMPTY_SHA256),
        },
        instructions: Arc::new(InstructionSnapshot {
            files: vec![InstructionFile {
                path: "/abs/workspaces/a/SOUL.md".into(),
                logical_path: "workspaces/a/SOUL.md".into(),
                content: "instructions".into(),
                scope: InstructionScope::Workspace,
            }],
            skipped: vec![],
        }),
        skills: Arc::new(SkillSnapshot {
            entries: vec![SkillEntry {
                name: "lint".into(),
                description: "Run the linter".into(),
                scope: SkillScope::Global,
                source: SkillSource::Global,
                body: "skill body".into(),
                canonical_dir: None,
            }],
            skipped: vec![],
            include_global: true,
        }),
        memory: Arc::new(rsia_extension::MemorySnapshot::default()),
        user: None,
        memory_scope: None,
        group_backlog: Vec::new(),
        group_paths: None,
        group_scope: None,
        runtime: RuntimeFacts {
            date: "2026-11-01".into(),
            timezone: "Asia/Shanghai".into(),
            platform: "macos/aarch64".into(),
            version: "0.1.0".into(),
            roots: vec![],
        },
        context_budget: ContextBudget::default(),
        budget_limits: Budget::default(),
        plan_mode: false,
        route: None,
        created_at: Timestamp::from_millis(0),
    }
}

/// A frozen turn context for policy tests.
pub fn turn_context() -> Arc<TurnContext> {
    build_turn_context(input()).unwrap().context
}

/// A frozen turn context of a turn the local operator did not start.
pub fn context_without_local_operator() -> Arc<TurnContext> {
    let mut input = input();
    input.local_operator = false;
    build_turn_context(input).unwrap().context
}

/// A frozen turn context bound to `session`, keeping every other input fixed.
pub fn context_with_session(session: SessionId) -> Arc<TurnContext> {
    let mut input = input();
    input.session_id = session;
    build_turn_context(input).unwrap().context
}

/// A frozen turn context with a different workspace generation.
pub fn context_with_generation(generation: u64) -> Arc<TurnContext> {
    let mut input = input();
    input.session.workspace_generation = generation;
    build_turn_context(input).unwrap().context
}

/// A `ToolSpec` with an unlimited output ceiling, so limit tests isolate the
/// timeout dimension.
pub fn spec(id: &str, timeout_ms: u64, capabilities: Vec<Capability>) -> ToolSpec {
    let mut spec = ToolSpec::new(
        ToolId::new(id).unwrap(),
        id,
        "test tool",
        serde_json::json!({"type": "object"}),
        ToolSource::Builtin,
    );
    spec.timeout_ms = timeout_ms;
    spec.max_output_bytes = 0;
    spec.capabilities = capabilities;
    spec
}

/// A `ToolPolicy` granting exactly `capabilities`, for capability checks.
pub fn policy_with_caps(capabilities: Vec<Capability>) -> ToolPolicy {
    let ctx = turn_context();
    let mut policy = policy_at(
        ctx.session_id(),
        ctx.tool_policy_hash().clone(),
        ApprovalPolicy::Ask,
    );
    policy.capabilities = capabilities;
    policy
}

/// A `ToolPolicy` with the given approval policy and always-ask set, granting
/// `[FsRead]` and a 60s timeout (spec 45 rule 11).
pub fn policy(approval_policy: ApprovalPolicy, always_ask: Vec<String>) -> ToolPolicy {
    let ctx = turn_context();
    let mut policy = policy_at(
        ctx.session_id(),
        ctx.tool_policy_hash().clone(),
        approval_policy,
    );
    policy.always_ask = rsia_core::tools::policy::normalize_always_ask(always_ask);
    policy
}

/// A `ToolPolicy` granting `[FsRead]` under `approval_policy`, scoped to
/// `root` and `hash`.
pub fn policy_at(root: SessionId, hash: BlobRef, approval_policy: ApprovalPolicy) -> ToolPolicy {
    ToolPolicy::new(
        PresetId::new(),
        1,
        vec![Capability::FsRead],
        approval_policy,
        vec![],
        ApprovalRoute::Connection,
        60_000,
        root,
        None,
        hash,
        None,
        rsia_core::tools::shell::ExecutionBackend::Process,
    )
}

/// One queued synchronous answer for [`RecordingSender`].
enum QueuedAnswer {
    /// A plain allow or deny with the remember flag.
    Plain(ApprovalDecision, bool),
    /// An answer carrying a full grant.
    Grant(ApprovalDecision, ApprovalGrant),
    /// A deny carrying a free-text reason.
    DenyWithReason(String),
}

/// A recording approval sender that captures every routed payload and can
/// answer requests synchronously.
///
/// `requests` and `decided` hold `(route, payload)` pairs in delivery order.
/// `fail_with` makes the next `send_requested` return the given error.
/// `answer_next` queues answers consumed inside `send_requested`, so a gate
/// invocation completes without advancing the clock; `answer_last` answers the
/// most recent recorded request (a late response) and is a no-op when none is
/// pending.
#[derive(Default)]
pub struct RecordingSender {
    pub requests: Mutex<Vec<(ApprovalRoute, ApprovalRequestedPayload)>>,
    pub decided: Mutex<Vec<(ApprovalRoute, ApprovalDecidedPayload)>>,
    fail: Mutex<Option<RouteError>>,
    broker: Mutex<Option<Weak<ApprovalBroker>>>,
    responder: Mutex<Option<Responder>>,
    answers: Mutex<VecDeque<QueuedAnswer>>,
}

impl RecordingSender {
    /// An empty sender.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes subsequent `send_requested` calls fail with `error`.
    pub fn fail_with(&self, error: RouteError) {
        *self.fail.lock().unwrap() = Some(error);
    }

    /// Wires the sender to `broker` so queued answers can resolve requests.
    pub fn wire(&self, broker: Weak<ApprovalBroker>, responder: Responder) {
        *self.broker.lock().unwrap() = Some(broker);
        *self.responder.lock().unwrap() = Some(responder);
    }

    /// Queues an answer consumed synchronously by the next `send_requested`.
    pub fn answer_next(&self, decision: ApprovalDecision, remember: bool) {
        self.answers
            .lock()
            .unwrap()
            .push_back(QueuedAnswer::Plain(decision, remember));
    }

    /// Queues a full grant consumed synchronously by the next request.
    pub fn answer_next_grant(&self, decision: ApprovalDecision, grant: ApprovalGrant) {
        self.answers
            .lock()
            .unwrap()
            .push_back(QueuedAnswer::Grant(decision, grant));
    }

    /// Queues a deny carrying a free-text reason consumed by the next request.
    pub fn answer_next_deny_with_reason(&self, reason: &str) {
        self.answers
            .lock()
            .unwrap()
            .push_back(QueuedAnswer::DenyWithReason(reason.to_owned()));
    }

    /// Answers the most recently recorded request; a no-op when none exists or
    /// the entry is already gone (a late response).
    pub fn answer_last(&self, decision: ApprovalDecision, remember: bool) {
        let approval_id = self
            .requests
            .lock()
            .unwrap()
            .last()
            .map(|(_, payload)| payload.approval_id);
        self.answer(approval_id, decision, remember);
    }

    /// Resolves `approval_id` through the wired broker when possible.
    fn with_broker(
        &self,
        approval_id: Option<ApprovalId>,
        apply: impl FnOnce(&ApprovalBroker, Responder, ApprovalId),
    ) {
        let broker = self.broker.lock().unwrap().as_ref().and_then(Weak::upgrade);
        let responder = self.responder.lock().unwrap().clone();
        if let (Some(id), Some(broker), Some(responder)) = (approval_id, broker, responder) {
            apply(&broker, responder, id);
        }
    }

    /// Resolves `approval_id` through the wired broker when possible.
    fn answer(&self, approval_id: Option<ApprovalId>, decision: ApprovalDecision, remember: bool) {
        self.with_broker(approval_id, |broker, responder, id| {
            let _ = broker.respond(responder, id, decision, remember);
        });
    }

    /// Resolves `approval_id` through the wired broker with a full grant.
    fn answer_grant(
        &self,
        approval_id: Option<ApprovalId>,
        decision: ApprovalDecision,
        grant: ApprovalGrant,
    ) {
        self.with_broker(approval_id, |broker, responder, id| {
            let _ = broker.respond_grant(responder, id, decision, grant);
        });
    }

    /// Resolves `approval_id` through the wired broker as a reasoned deny.
    fn answer_deny_with_reason(&self, approval_id: Option<ApprovalId>, reason: String) {
        self.with_broker(approval_id, |broker, responder, id| {
            let _ = broker.respond_deny_with_reason(responder, id, Some(reason));
        });
    }
}

impl ApprovalSender for RecordingSender {
    fn send_requested(
        &self,
        _notice: ApprovalNotice,
        route: &ApprovalRoute,
        payload: &ApprovalRequestedPayload,
    ) -> Result<(), RouteError> {
        if let Some(error) = *self.fail.lock().unwrap() {
            return Err(error);
        }
        self.requests
            .lock()
            .unwrap()
            .push((route.clone(), payload.clone()));
        if let Some(answer) = self.answers.lock().unwrap().pop_front() {
            match answer {
                QueuedAnswer::Plain(decision, remember) => {
                    self.answer(Some(payload.approval_id), decision, remember);
                }
                QueuedAnswer::Grant(decision, grant) => {
                    self.answer_grant(Some(payload.approval_id), decision, grant);
                }
                QueuedAnswer::DenyWithReason(reason) => {
                    self.answer_deny_with_reason(Some(payload.approval_id), reason);
                }
            }
        }
        Ok(())
    }

    fn send_decided(
        &self,
        _notice: ApprovalNotice,
        route: &ApprovalRoute,
        payload: &ApprovalDecidedPayload,
    ) {
        self.decided
            .lock()
            .unwrap()
            .push((route.clone(), payload.clone()));
    }
}

/// A gate fixture whose dispatch charges `budget` before every tool call.
pub fn gate_deps_with_budget(budget: Box<dyn DispatchBudget>) -> super::gate_fixtures::FakeDeps {
    super::gate_fixtures::fake_deps().with_budget(budget)
}

/// A broker, its recording sender, and a fresh `(session, agent)` pair.
pub fn fixture() -> (ApprovalBroker, Arc<RecordingSender>, SessionId, AgentId) {
    let router = Arc::new(ApprovalRouter::new());
    let sender = Arc::new(RecordingSender::new());
    let broker = ApprovalBroker::new(router, sender.clone());
    let session = SessionId::new();
    let agent = AgentId::parse("agent-a").unwrap();
    (broker, sender, session, agent)
}

/// A ready-to-register approval request for `(session, agent)`.
pub fn pending_request(session: SessionId, agent: AgentId) -> ApprovalRequest {
    ApprovalRequest {
        approval_id: ApprovalId::new(),
        approval: None,
        history: ApprovalHistoryFacts::new(session),
        session_id: session,
        root_session: session,
        agent_id: agent,
        turn_id: TurnId::new(),
        kind: ApprovalKind::Tool,
        tool_id: Some(ToolId::new("fs.write").unwrap()),
        tool_call_id: Some(ToolCallId::new()),
        summary: "write /work/a.txt".to_string(),
        approval_timeout_ms: 60_000,
        turn_deadline: None,
        notice: ApprovalNotice {
            session_id: session,
            seq: 1,
            created_at: Timestamp::from_millis(1),
        },
        route: ApprovalRoute::Connection,
        meta: rsia_core::tools::policy::ApprovalRequestMeta::default(),
        display: None,
        cwd: PathBuf::from("/ws"),
        session_key: None,
        execution: None,
    }
}

/// Registers a pending request carrying `key`, ends its turn, and leaves it
/// for a followup answer.
pub fn register_followup(
    broker: &ApprovalBroker,
    session: SessionId,
    agent: AgentId,
    key: ApprovalKey,
    turn_id: TurnId,
) -> ApprovalId {
    let mut request = pending_request(session, agent);
    request.history.key = Some(key);
    request.turn_id = turn_id;
    let approval_id = request.approval_id;
    broker.register(request).expect("a pending approval");
    broker.end_turn(turn_id);
    approval_id
}

/// A ready-to-register approval request for `child`, owned by `root`.
pub fn pending_child_request(child: SessionId, root: SessionId, agent: AgentId) -> ApprovalRequest {
    ApprovalRequest {
        root_session: root,
        ..pending_request(child, agent)
    }
}

/// A ready-to-register network approval request for `host`.
pub fn network_request(
    session: SessionId,
    root: SessionId,
    agent: AgentId,
    host: &str,
) -> ApprovalRequest {
    ApprovalRequest {
        approval_id: ApprovalId::new(),
        approval: None,
        history: ApprovalHistoryFacts {
            session_id: session,
            key: None,
            rule_ids: Vec::new(),
            host: Some(host.to_owned()),
            port: None,
            targets: Vec::new(),
        },
        session_id: session,
        root_session: root,
        agent_id: agent,
        turn_id: TurnId::new(),
        kind: ApprovalKind::Network,
        tool_id: None,
        tool_call_id: None,
        summary: "a sandboxed network request needs approval".to_owned(),
        approval_timeout_ms: 60_000,
        turn_deadline: None,
        notice: ApprovalNotice {
            session_id: root,
            seq: 1,
            created_at: Timestamp::from_millis(1),
        },
        route: ApprovalRoute::Connection,
        meta: rsia_core::tools::policy::ApprovalRequestMeta {
            rememberable: false,
            rule_resolvable: false,
            suggestions: Vec::new(),
            session_rememberable: true,
        },
        display: Some(rsia_protocol::ApprovalDisplayView {
            action: rsia_protocol::ApprovalAction::Network,
            target: host.to_owned(),
        }),
        cwd: PathBuf::new(),
        session_key: None,
        execution: None,
    }
}

/// A broker with a registered approver, its recording sender, a manual clock,
/// and a fresh `(session, agent)` pair.
pub fn wait_fixture() -> (
    ApprovalBroker,
    Arc<RecordingSender>,
    super::policy_clock::ManualClock,
    SessionId,
    AgentId,
) {
    let (broker, sender, session, agent) = fixture();
    broker.router().register_approver(session, 1);
    (
        broker,
        sender,
        super::policy_clock::ManualClock::new(),
        session,
        agent,
    )
}
