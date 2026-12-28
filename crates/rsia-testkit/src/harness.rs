//! An in-process Turn harness for `rsia-runtime` (spec 44.2 §3.9).
//!
//! Nothing here starts a daemon, opens SQLite, or binds a socket. The event
//! sink, session store, clock, meter, notifier, log, and compaction are all
//! in-memory fakes; the provider is the testkit's `ScriptedProvider`.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rsia_core::StorageError;
use rsia_core::context::compaction::CompactionError;
use rsia_core::context::model_limits::{
    CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimits,
};
use rsia_core::context::turn_context::{
    ProviderConfigDigest, RuntimeFacts, TurnBuild, TurnContextInput, build_turn_context,
};
use rsia_core::domain::SessionBinding;
use rsia_core::turn::{
    AbortCell, Clock, SessionMeter, SessionUsage, TurnMeter, TurnOutcome, UlidIdSource,
};
use rsia_extension::{
    Capability, InstructionSnapshot, Limits, SeamFuture, SkillSnapshot, ToolCall, ToolError,
    ToolId, ToolResult, ToolSource, ToolSpec,
};
use rsia_protocol::{
    ApprovalPolicy, BlobRef, Budget, Event, EventId, MessageId, SessionEvent, SessionHeader,
    SessionId, SessionMessage, Timestamp, ToolCallId, TurnContextId, TurnEndReason, TurnId,
};
use rsia_runtime::log_scope::LogScope;
use rsia_runtime::{
    AppendedEvent, CompactionOutcome, CompactionRequest, MAX_INPUT_INJECTIONS_PER_TURN,
    TurnCompaction, TurnEventSink, TurnInput, TurnInputs, TurnLog, TurnNoticeSink, TurnPorts,
    TurnSessionStore, TurnToolExecutor,
};

use crate::scripted::{ScriptedProvider, ScriptedTurn};

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn blob() -> BlobRef {
    BlobRef::parse(EMPTY_SHA256).expect("the empty digest is a valid blob ref")
}

/// A deterministic clock that always advances by one millisecond.
#[derive(Debug, Default)]
pub struct FixedClock {
    next: AtomicU64,
}

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(
            i64::try_from(self.next.fetch_add(1, Ordering::Relaxed)).unwrap_or(i64::MAX),
        )
    }
}

/// A Session meter that keeps no state.
#[derive(Debug, Default)]
struct ZeroSessionMeter;

impl SessionMeter for ZeroSessionMeter {
    fn observe_turn_end(
        &self,
        _session: SessionId,
        _turn: TurnId,
        _usage: &rsia_protocol::TurnUsage,
    ) -> bool {
        true
    }

    fn usage(&self, _session: SessionId) -> SessionUsage {
        SessionUsage::default()
    }
}

/// Records events in memory and assigns contiguous sequences.
#[derive(Debug, Default)]
pub struct InMemoryEventSink {
    events: Arc<Mutex<Vec<Event>>>,
    session_id: Mutex<Option<SessionId>>,
    turn_context_id: Mutex<Option<TurnContextId>>,
    next_seq: Mutex<u64>,
    clock: FixedClock,
}

impl InMemoryEventSink {
    /// A sink bound to `session_id` but not yet to a turn context.
    #[must_use]
    pub fn seeded(session_id: SessionId) -> Self {
        Self {
            session_id: Mutex::new(Some(session_id)),
            next_seq: Mutex::new(1),
            ..Self::default()
        }
    }

    /// A shared handle on the recorded events.
    #[must_use]
    pub fn events(&self) -> Arc<Mutex<Vec<Event>>> {
        Arc::clone(&self.events)
    }
}

impl TurnEventSink for InMemoryEventSink {
    fn start(&self, session_id: SessionId, turn_context_id: TurnContextId, next_seq: u64) {
        *self.session_id.lock().expect("the sink mutex is usable") = Some(session_id);
        *self
            .turn_context_id
            .lock()
            .expect("the sink mutex is usable") = Some(turn_context_id);
        *self.next_seq.lock().expect("the sink mutex is usable") = next_seq;
    }

    fn resync(&self, next_seq: u64) {
        *self.next_seq.lock().expect("the sink mutex is usable") = next_seq;
    }

    fn append(&self, event: SessionEvent) -> Result<AppendedEvent, StorageError> {
        let mut next = self.next_seq.lock().expect("the sink mutex is usable");
        let seq = *next;
        *next = next.saturating_add(1);
        let session_id = self
            .session_id
            .lock()
            .expect("the sink mutex is usable")
            .expect("the sink was started");
        let turn_context_id = *self
            .turn_context_id
            .lock()
            .expect("the sink mutex is usable");
        let created_at = self.clock.now();
        let event_id = EventId::new();
        self.events
            .lock()
            .expect("the sink mutex is usable")
            .push(Event {
                id: event_id,
                session_id,
                seq,
                event,
                causation_id: None,
                correlation_id: None,
                turn_context_id,
                created_at,
            });
        Ok(AppendedEvent {
            seq,
            created_at,
            event_id,
        })
    }
}

/// Reads the same in-memory log and records the session row.
#[derive(Debug, Default)]
pub struct InMemorySessionStore {
    events: Arc<Mutex<Vec<Event>>>,
    row: Mutex<Option<(SessionId, u64)>>,
}

impl InMemorySessionStore {
    /// The last recorded `turn.end` row, when any.
    #[must_use]
    pub fn row(&self) -> Option<(SessionId, u64)> {
        *self.row.lock().expect("the store mutex is usable")
    }
}

impl TurnSessionStore for InMemorySessionStore {
    fn read_from(
        &self,
        session: SessionId,
        from: u64,
        limit: usize,
    ) -> Result<Vec<Event>, StorageError> {
        let events = self.events.lock().expect("the store mutex is usable");
        Ok(events
            .iter()
            .filter(|event| event.session_id == session && event.seq >= from)
            .take(limit)
            .cloned()
            .collect())
    }

    fn record_turn_end(
        &self,
        session: SessionId,
        _turn: TurnId,
        seq: u64,
        _created_at: Timestamp,
    ) -> Result<(), StorageError> {
        *self.row.lock().expect("the store mutex is usable") = Some((session, seq));
        Ok(())
    }
}

/// Reads through an `InMemorySessionStore` and captures the first log scope.
struct ScopeProbeStore<'a> {
    inner: &'a InMemorySessionStore,
    probe: Arc<Mutex<Option<LogScope>>>,
}

impl TurnSessionStore for ScopeProbeStore<'_> {
    fn read_from(
        &self,
        session: SessionId,
        from: u64,
        limit: usize,
    ) -> Result<Vec<Event>, StorageError> {
        let mut slot = self.probe.lock().expect("the scope probe mutex is usable");
        if slot.is_none() {
            *slot = Some(rsia_runtime::log_scope::current());
        }
        drop(slot);
        self.inner.read_from(session, from, limit)
    }

    fn record_turn_end(
        &self,
        session: SessionId,
        turn: TurnId,
        seq: u64,
        created_at: Timestamp,
    ) -> Result<(), StorageError> {
        self.inner.record_turn_end(session, turn, seq, created_at)
    }
}

/// Records diagnostics in memory.
#[derive(Debug, Default)]
pub struct TestLog {
    lines: Mutex<Vec<String>>,
}

impl TestLog {
    /// Every line written so far.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().expect("the log mutex is usable").clone()
    }
}

impl TurnLog for TestLog {
    fn line(&self, text: &str) {
        self.lines
            .lock()
            .expect("the log mutex is usable")
            .push(text.to_owned());
    }
}

/// Discards notices but keeps them observable.
#[derive(Debug, Default)]
pub struct RecordingNotices {
    completed: Mutex<usize>,
    finished: Mutex<usize>,
}

impl RecordingNotices {
    /// How many `message_completed` notices were sent.
    #[must_use]
    pub fn completed(&self) -> usize {
        *self.completed.lock().expect("the notice mutex is usable")
    }

    /// How many `turn_finished` notices were sent.
    #[must_use]
    pub fn finished(&self) -> usize {
        *self.finished.lock().expect("the notice mutex is usable")
    }
}

impl TurnNoticeSink for RecordingNotices {
    fn delta(
        &self,
        _session: SessionId,
        _turn: TurnId,
        _message: MessageId,
        _revision: u32,
        _offset: u64,
        _text: &str,
        _created_at: Timestamp,
    ) {
    }

    fn message_completed(
        &self,
        _session: SessionId,
        _turn: TurnId,
        _message: MessageId,
        _seq: u64,
        _created_at: Timestamp,
        _usage: &rsia_protocol::TurnUsage,
        _finish_reason: Option<rsia_protocol::FinishReasonView>,
        _context_tokens: Option<u64>,
    ) {
        *self.completed.lock().expect("the notice mutex is usable") += 1;
    }

    fn tool_call(
        &self,
        _session: SessionId,
        _turn: TurnId,
        _call: ToolCallId,
        _tool_id: &str,
        _args: &str,
        _seq: u64,
        _created_at: Timestamp,
    ) {
    }

    fn tool_result(
        &self,
        _session: SessionId,
        _turn: TurnId,
        _call: ToolCallId,
        _is_error: bool,
        _seq: u64,
        _created_at: Timestamp,
    ) {
    }

    fn session_warning(
        &self,
        _session: SessionId,
        _seq: u64,
        _created_at: Timestamp,
        _dimension: rsia_core::turn::SessionBudgetDimension,
        _used: u64,
        _limit: u64,
    ) {
    }

    fn turn_finished(
        &self,
        _session: SessionId,
        _turn: TurnId,
        _seq: u64,
        _created_at: Timestamp,
        _reason: TurnEndReason,
        _usage: Option<&rsia_protocol::TurnUsage>,
        _output_message_id: Option<MessageId>,
        _finish_reason: Option<rsia_protocol::FinishReasonView>,
        _error_code: Option<rsia_protocol::ErrorCode>,
    ) {
        *self.finished.lock().expect("the notice mutex is usable") += 1;
    }
}

/// A no-compaction port.
#[derive(Debug, Default)]
pub struct NoCompaction;

impl TurnCompaction for NoCompaction {
    fn threshold(&self, _effective_total: u64) -> Result<Option<u64>, CompactionError> {
        Ok(None)
    }

    fn claim_overflow(&self, _turn: TurnId) -> bool {
        false
    }

    fn finish_turn(&self, _turn: TurnId) {}

    fn compact<'a>(
        &'a self,
        _request: CompactionRequest<'a>,
        _sink: &'a dyn TurnEventSink,
    ) -> SeamFuture<'a, Result<CompactionOutcome, CompactionError>> {
        Box::pin(async { Ok(CompactionOutcome::Skipped(CompactionError::NoGain)) })
    }
}

/// One no-I/O echo tool.
pub struct EchoToolExecutor {
    spec: ToolSpec,
    policy: rsia_core::tools::policy::ToolPolicy,
    deny: bool,
    session_id: SessionId,
    turn_id: TurnId,
}

impl EchoToolExecutor {
    /// Build an echo executor over one frozen spec.
    #[must_use]
    pub fn new(spec: ToolSpec, deny: bool, session_id: SessionId, turn_id: TurnId) -> Self {
        let policy = rsia_core::tools::policy::ToolPolicy::new(
            rsia_protocol::PresetId::new(),
            0,
            vec![Capability::FsRead],
            ApprovalPolicy::Never,
            Vec::new(),
            rsia_core::tools::policy::ApprovalRoute::Unavailable,
            1_000,
            session_id,
            None,
            BlobRef::parse(&"0".repeat(64)).expect("a 64-digit hex blob ref is valid"),
            None,
            rsia_core::tools::shell::ExecutionBackend::Process,
        );
        Self {
            spec,
            policy,
            deny,
            session_id,
            turn_id,
        }
    }

    /// The echo outcome over one call; `invoke` and `invoke_admitted` share it.
    fn echo(
        &self,
        invocation: &rsia_core::tools::policy::ToolInvocation<'_>,
    ) -> rsia_core::tools::policy::ToolGateOutcome {
        let result = if self.deny {
            ToolResult::new(
                invocation.call.id,
                "{\"error\":{\"code\":\"approval_denied\"}}".to_owned(),
                true,
            )
        } else {
            ToolResult::new(invocation.call.id, invocation.call.args.to_string(), false)
        };
        rsia_core::tools::policy::ToolGateOutcome::Executed(result)
    }
}

impl TurnToolExecutor for EchoToolExecutor {
    fn session_id(&self) -> SessionId {
        self.session_id
    }

    fn turn_id(&self) -> TurnId {
        self.turn_id
    }

    fn resolve(&self, name: &str) -> Result<ToolId, ToolError> {
        if name == self.spec.name {
            Ok(self.spec.id.clone())
        } else {
            Err(ToolError::ToolNotFound)
        }
    }

    fn validate(&self, _call: &ToolCall) -> Result<(), ToolError> {
        Ok(())
    }

    fn spec_for(&self, _id: &ToolId) -> &ToolSpec {
        &self.spec
    }

    fn policy(&self) -> &rsia_core::tools::policy::ToolPolicy {
        &self.policy
    }

    fn turn_limits(&self) -> Limits {
        Limits::new(u64::MAX, 0)
    }

    fn invoke<'a>(
        &'a self,
        invocation: &'a rsia_core::tools::policy::ToolInvocation<'a>,
        _abort: &'a AbortCell,
    ) -> SeamFuture<'a, rsia_core::tools::policy::ToolGateOutcome> {
        Box::pin(async move { self.echo(invocation) })
    }

    fn invoke_admitted<'a>(
        &'a self,
        invocation: &'a rsia_core::tools::policy::ToolInvocation<'a>,
        _pre: &'a rsia_core::tools::policy::PreApproval,
        _abort: &'a AbortCell,
    ) -> SeamFuture<'a, rsia_core::tools::policy::ToolGateOutcome> {
        Box::pin(async move { self.echo(invocation) })
    }
}

/// The static queue one harness turn injects at its boundaries.
///
/// `remaining` starts at [`MAX_INPUT_INJECTIONS_PER_TURN`]; the harness has no
/// session-level folding, so only the per-turn cap applies.
struct StaticInputs {
    /// `(pending messages, remaining injections for this turn)`.
    state: Mutex<(VecDeque<SessionMessage>, u32)>,
}

impl StaticInputs {
    fn new(messages: Vec<SessionMessage>) -> Self {
        Self {
            state: Mutex::new((messages.into(), MAX_INPUT_INJECTIONS_PER_TURN)),
        }
    }
}

impl TurnInputs for StaticInputs {
    fn take_pending(&self) -> Vec<SessionMessage> {
        let mut state = self.state.lock().expect("the static input mutex is usable");
        let (pending, remaining) = &mut *state;
        let take = usize::try_from(*remaining)
            .unwrap_or(usize::MAX)
            .min(pending.len());
        let messages: Vec<_> = pending.drain(..take).collect();
        *remaining = remaining.saturating_sub(u32::try_from(messages.len()).unwrap_or(u32::MAX));
        messages
    }

    fn restore(&self, messages: Vec<SessionMessage>) {
        let mut state = self.state.lock().expect("the static input mutex is usable");
        let (pending, remaining) = &mut *state;
        let restored = u32::try_from(messages.len()).unwrap_or(u32::MAX);
        *remaining = remaining
            .saturating_add(restored)
            .min(MAX_INPUT_INJECTIONS_PER_TURN);
        for message in messages.into_iter().rev() {
            pending.push_front(message);
        }
    }
}

/// One scripted Turn run without a host.
pub struct HarnessTurn {
    turns: Vec<ScriptedTurn>,
    deny: bool,
    cancelled: bool,
    tool: ToolSpec,
    steered: Vec<SessionMessage>,
    max_tool_rounds: u32,
    scope_probe: Option<Arc<Mutex<Option<LogScope>>>>,
}

impl HarnessTurn {
    /// A text-only script.
    #[must_use]
    pub fn text(chunks: &[&str]) -> Self {
        Self::new(vec![ScriptedTurn::Text {
            chunks: chunks.iter().map(|chunk| (*chunk).to_owned()).collect(),
            delay: None,
        }])
    }

    /// A script with one tool round followed by final text.
    #[must_use]
    pub fn tool_round(args: serde_json::Value, deny: bool) -> Self {
        Self {
            deny,
            ..Self::new(vec![
                ScriptedTurn::ToolCalls(vec![ToolCall::new(
                    ToolCallId::new(),
                    ToolId::new("echo").expect("the echo id is valid"),
                    args,
                )]),
                ScriptedTurn::Text {
                    chunks: vec!["done".to_owned()],
                    delay: None,
                },
            ])
        }
    }

    /// A Turn cancelled before its first model call.
    #[must_use]
    pub fn cancelled() -> Self {
        Self {
            cancelled: true,
            ..Self::text(&["never streamed"])
        }
    }

    /// A script that replays `turns` in order.
    #[must_use]
    pub fn from_script(turns: Vec<ScriptedTurn>) -> Self {
        Self::new(turns)
    }

    /// Queue the messages the two injection boundaries may append.
    #[must_use]
    pub fn with_steered(mut self, messages: Vec<SessionMessage>) -> Self {
        self.steered = messages;
        self
    }

    /// Bound the tool batches this turn may execute; zero means no limit.
    #[must_use]
    pub fn with_max_tool_rounds(mut self, max: u32) -> Self {
        self.max_tool_rounds = max;
        self
    }

    /// Capture the log scope seen by the first session-store read.
    #[must_use]
    pub fn with_scope_probe(mut self, probe: Arc<Mutex<Option<LogScope>>>) -> Self {
        self.scope_probe = Some(probe);
        self
    }

    fn new(turns: Vec<ScriptedTurn>) -> Self {
        Self {
            turns,
            deny: false,
            cancelled: false,
            steered: Vec::new(),
            max_tool_rounds: 0,
            scope_probe: None,
            tool: ToolSpec::new(
                ToolId::new("echo").expect("the echo id is valid"),
                "echo",
                "Echo the arguments.",
                serde_json::json!({"type": "object"}),
                ToolSource::Builtin,
            ),
        }
    }

    /// Run the script and return the recorded events plus the outcome.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # #[cfg(feature = "harness")]
    /// # {
    /// let runtime = tokio::runtime::Builder::new_current_thread()
    ///     .enable_all()
    ///     .build()
    ///     .expect("the doctest runtime builds");
    /// let (_events, outcome) = runtime.block_on(
    ///     rsia_testkit::harness::HarnessTurn::text(&["hello"]).run(),
    /// );
    /// assert_eq!(outcome.reason, rsia_protocol::TurnEndReason::Completed);
    /// # }
    /// ```
    ///
    /// # Panics
    ///
    /// Panics when the harness-neutral TurnBuild cannot be assembled or the
    /// Turn returns a precondition or storage error. The harness owns every
    /// input, so such an error is a harness bug, not a test result.
    pub async fn run(self) -> (Vec<Event>, TurnOutcome) {
        let build = harness_build(&self.tool);
        let session_id = build.context.session_id();
        let turn_id = build.context.turn_id();
        let turn_context_id = build.context.id();
        let input_message_id = MessageId::new();
        let sink = Arc::new(InMemoryEventSink::seeded(session_id));
        let store = InMemorySessionStore {
            events: sink.events(),
            row: Mutex::new(None),
        };
        let probe_store = self.scope_probe.as_ref().map(|probe| ScopeProbeStore {
            inner: &store,
            probe: Arc::clone(probe),
        });
        let session: &dyn TurnSessionStore = match probe_store.as_ref() {
            Some(probe) => probe,
            None => &store,
        };
        let log = TestLog::default();
        let notices = RecordingNotices::default();
        let meter = TurnMeter::new();
        let session_meter = ZeroSessionMeter;
        let clock = FixedClock::default();
        let ids = UlidIdSource;
        let compaction = NoCompaction;
        let abort = AbortCell::new();
        if self.cancelled {
            abort.raise(rsia_core::turn::AbortCause::UserCancel);
        }
        // Header and user message carry no turn context.
        sink.append(SessionEvent::Header(SessionHeader {
            id: session_id,
            format_version: 1,
            created_at: Timestamp::from_millis(0),
            cwd: None,
            parent_session_id: None,
            delegation_depth: 0,
            origin: "harness".to_owned(),
            agent_id: None,
            workspace_id: None,
            workspace_generation: None,
            preset_id: None,
            preset_generation: None,
            security_profile: None,
        }))
        .expect("the in-memory sink accepts the session header");
        sink.append(SessionEvent::Message(
            rsia_protocol::SessionMessage::new(
                input_message_id,
                rsia_protocol::MessageRole::User,
                vec![rsia_protocol::ContentBlock::Text {
                    text: "hello".to_owned(),
                }],
                rsia_protocol::MessageSource {
                    producer: "user".to_owned(),
                    form: None,
                },
                None,
                false,
                Timestamp::from_millis(0),
            )
            .expect("the harness user message is valid"),
        ))
        .expect("the in-memory sink accepts the user message");
        // The runtime requires the log tail to open this turn.
        sink.start(session_id, turn_context_id, 3);
        sink.append(SessionEvent::TurnStart {
            turn_id,
            input_message_id,
        })
        .expect("the in-memory sink accepts the turn start");
        let provider = ScriptedProvider::new(self.turns);
        let tooling = EchoToolExecutor::new(self.tool, self.deny, session_id, turn_id);
        let inputs = StaticInputs::new(self.steered);
        let input = TurnInput {
            build: &build,
            input_message_id,
            abort: &abort,
            session_budget: Budget::default(),
            max_tool_rounds: self.max_tool_rounds,
            retry: rsia_core::config::RetryPolicy::default(),
        };
        let ports = TurnPorts {
            provider: &provider,
            tooling: Some(&tooling),
            events: sink.as_ref(),
            notices: &notices,
            session,
            meter: &meter,
            session_meter: &session_meter,
            clock: &clock,
            ids: &ids,
            log: &log,
            compaction: &compaction,
            blobs: &EmptyBlobReader,
            inputs: &inputs,
        };
        let outcome = rsia_runtime::run_turn(input, &ports)
            .await
            .expect("the harness Turn closes with an outcome");
        let events = sink
            .events()
            .lock()
            .expect("the sink mutex is usable")
            .clone();
        (events, outcome)
    }
}

fn harness_build(tool: &ToolSpec) -> TurnBuild {
    build_turn_context(TurnContextInput {
        id: TurnContextId::new(),
        session_id: SessionId::new(),
        turn_id: TurnId::new(),
        session: SessionBinding {
            // Fixed ids replaced the removed `new()` constructors for the
            // `harness` feature.
            agent_id: rsia_protocol::AgentId::parse("agent-a").unwrap(),
            workspace_id: rsia_protocol::WorkspaceId::parse("workspace-a").unwrap(),
            workspace_generation: 1,
            preset_id: rsia_protocol::PresetId::new(),
            preset_generation: 1,
            preset_prompt_hash: blob(),
            security_profile: None,
        },
        cwd: "/work".to_owned(),
        provider: "test".to_owned(),
        model: "scripted".to_owned(),
        reasoning_effort: None,
        model_limits: ModelLimits::from_config(128_000, 4_096),
        effective_capabilities: rsia_core::config::EffectiveCapabilities::default(),
        model_calibration: Arc::new(ModelCalibrationCell::detached(ModelCalibration::default())),
        catalog_status: CatalogStatus::NotConfigured,
        prefix_tracker: std::sync::Arc::new(rsia_core::context::prefix::PrefixTracker::detached()),
        prefix_route: "test|scripted".into(),
        wire_format: rsia_core::config::ReasoningFormat::OpenRouter,
        sandbox_mode: rsia_protocol::SandboxMode::WorkspaceWrite,
        workspace_trust: rsia_protocol::WorkspaceTrust::Trusted,
        local_operator: true,
        sandbox_facts: None,
        approval_policy: ApprovalPolicy::Never,
        permission_preset: "standard".to_owned(),
        config_generation: 1,
        prompt_update: rsia_core::config::PromptUpdate::InPlace,
        prompt_mode: rsia_protocol::PromptMode::Composed,
        prompt_role: rsia_protocol::PromptRole::Parent,
        tools: vec![tool.clone()],
        provider_config_digest: ProviderConfigDigest {
            compat: blob(),
            reasoning: blob(),
            timeouts: blob(),
            retry: blob(),
        },
        instructions: Arc::new(InstructionSnapshot {
            files: Vec::new(),
            skipped: Vec::new(),
        }),
        skills: Arc::new(SkillSnapshot {
            entries: Vec::new(),
            skipped: Vec::new(),
            include_global: false,
        }),
        memory: Arc::new(rsia_extension::MemorySnapshot::default()),
        user: None,
        memory_scope: None,
        group_backlog: Vec::new(),
        group_paths: None,
        group_scope: None,
        runtime: RuntimeFacts {
            date: "2026-11-04".to_owned(),
            timezone: "UTC".to_owned(),
            platform: "test".to_owned(),
            version: "0.1.0".to_owned(),
            roots: Vec::new(),
        },
        context_budget: rsia_core::context::budget::ContextBudget::default(),
        budget_limits: Budget::default(),
        plan_mode: false,
        route: None,
        created_at: Timestamp::from_millis(0),
    })
    .expect("the harness builds a frozen TurnContext")
}

struct EmptyBlobReader;

impl rsia_runtime::BlobReader for EmptyBlobReader {
    fn read(&self, _blob: &rsia_protocol::BlobRef) -> Option<Vec<u8>> {
        None
    }
}
