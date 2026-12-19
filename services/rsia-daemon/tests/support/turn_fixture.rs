//! A real turn: a temp event log, index, session row, and frozen context.
//!
//! `TurnFixture` builds the exact inputs `run_turn` consumes, so a test asserts
//! on the files a daemon writes rather than on a mock. The fixture owns the
//! clock, the identifier source, the usage meter, and the notifier, and each
//! `run` builds a fresh `TurnPorts` over them.
//!
//! Successive turns share the same event log and index through
//! [`advance`](TurnFixture::advance), which is what the snapshot tests need.
//! `build_turn_context` always renders runtime and policy facts, so
//! `SnapshotDecision::AppendClear` is unreachable through the v1 public turn
//! input: the candidate snapshot is never empty. To exercise the clear-marker
//! path end to end, [`advance_without_snapshot`](TurnFixture::advance_without_snapshot)
//! flips the two frozen include flags through the context's own serialized
//! form, which is the only test-visible way to reach an empty candidate.

use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rsia_core::config::{PromptUpdate, RetryPolicy};
use rsia_core::context::blob_of;
use rsia_core::context::budget::ContextBudget;
use rsia_core::context::compaction::{CompactionPolicy, SummarizerKind};
use rsia_core::context::compaction::{Trigger, TriggerPoint, latest_summary};
use rsia_core::context::model_limits::{
    CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimits,
};
use rsia_core::context::turn_context::history_entries;
use rsia_core::context::turn_context::{
    ProviderConfigDigest, RuntimeFacts, TurnBuild, TurnContext, TurnContextInput,
    build_turn_context,
};
use rsia_core::domain::SessionBinding;
use rsia_core::surface::project;
use rsia_core::tools::{TASK_COMPLETE_ID, builtin_tool_specs};
use rsia_core::turn::{AbortCell, Clock, IdSource, TurnMeter, TurnOutcome};
use rsia_core::{EventStore, StorageError};
use rsia_daemon::DaemonLog;
use rsia_daemon::SessionEventWriter;
use rsia_daemon::WriteAuthorizationService;
use rsia_daemon::attachment::AttachmentBlobReader;
use rsia_daemon::attachment::{AttachmentService, BlobAttachmentService};
use rsia_daemon::turn::{
    CompactionDeps, CompactionOutcome, CompactionService, DaemonCompaction, DaemonEventSink,
    DaemonLogSink, DaemonNoticeSink, DaemonProvider, DaemonSessionStore, DeltaNotice,
    MessageCompletedNotice, ProviderSessionInvalidator, SessionMeterService, SessionWarningNotice,
    SessionWarningTracker, ToolCallNotice, ToolResultNotice, TurnError, TurnInput, TurnJournal,
    TurnNotifier, TurnPorts, run_turn,
};
use rsia_extension::SnapshotInput;
use rsia_extension::{
    CallCtx, CancelToken, Completion, CompletionRequest, CredentialHandle, DeltaSink, FinishReason,
    InstructionFile, InstructionScope, InstructionSnapshot, Provider, ProviderId, SeamFuture,
    SkillSnapshot, Usage,
};
use rsia_protocol::{
    AgentId, ApprovalPolicy, Budget, ContentBlock, ContextForm, Event, MessageId, MessageRole,
    MessageSource, PresetId, PromptMode, PromptRole, SandboxMode, SessionEvent, SessionId,
    SessionMessage, Timestamp, TurnContextId, TurnId, WorkspaceId,
};
use rsia_runtime::{TurnCompaction, TurnEventSink, TurnInputs, TurnToolExecutor};
use rsia_storage::paths::{Overrides, Platform, PlatformEnv, resolve_with};
use rsia_storage::registry::RegistryService;
use rsia_storage::registry::builtin_preset_id;
use rsia_storage::{DataPaths, EventIndex, JsonlEventStore, SqliteIndex};
use rsia_testkit::{ScriptedProvider, ScriptedTurn, TempDataDir};
use rusqlite::params;
use serde_json::Value;

/// The instant every fixture clock reads.
pub const CLOCK_MILLIS: i64 = 1_760_000_000_000;

/// A provider usage with the given token counts.
#[must_use]
pub fn provider_usage(input_tokens: u64, output_tokens: u64) -> Usage {
    let mut usage = Usage::default();
    usage.input_tokens = input_tokens;
    usage.output_tokens = output_tokens;
    usage
}

/// How many events one precondition read asks for.
const READ_PAGE: usize = 4096;

/// A clock frozen at [`CLOCK_MILLIS`].
#[derive(Debug, Clone, Copy)]
pub struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(CLOCK_MILLIS)
    }
}

/// A clock that advances by a fixed step on every read.
///
/// `step_ms` is added after each `now()` returns, so two consecutive reads
/// differ by exactly `step_ms` and the first read returns `start_ms`.
pub struct AdvancingClock {
    millis: AtomicI64,
    step_ms: i64,
}

impl AdvancingClock {
    /// A clock starting at `start_ms` and advancing `step_ms` per `now()`.
    #[must_use]
    pub fn new(start_ms: i64, step_ms: i64) -> Self {
        Self {
            millis: AtomicI64::new(start_ms),
            step_ms,
        }
    }
}

impl Clock for AdvancingClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.millis.fetch_add(self.step_ms, Ordering::AcqRel))
    }
}

/// A fresh ULID for every message, in call order.
#[derive(Debug, Default)]
pub struct UlidIds;

impl IdSource for UlidIds {
    fn message_id(&self) -> MessageId {
        MessageId::new()
    }
}

/// One notice a `run_turn` sent, in call order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordedNotice {
    /// One coalesced delta frame.
    Delta(DeltaNotice),
    /// The assistant message became durable.
    MessageCompleted(MessageCompletedNotice),
    /// A Session budget threshold warning.
    SessionWarning(SessionWarningNotice),
    /// One dispatched tool call.
    ToolCall(ToolCallNotice),
    /// One durable tool result.
    ToolResult(ToolResultNotice),
}

impl RecordedNotice {
    /// The catalog method the notice models.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            RecordedNotice::Delta(_) => "message.delta",
            RecordedNotice::MessageCompleted(_) => "message.completed",
            RecordedNotice::SessionWarning(_) => "session.warning",
            RecordedNotice::ToolCall(_) => "tool.call",
            RecordedNotice::ToolResult(_) => "tool.result",
        }
    }

    /// The committed sequence the notice carries, if any.
    #[must_use]
    pub fn seq(&self) -> Option<u64> {
        match self {
            RecordedNotice::Delta(_) => None,
            RecordedNotice::MessageCompleted(notice) => Some(notice.seq),
            RecordedNotice::SessionWarning(notice) => Some(notice.seq),
            RecordedNotice::ToolCall(notice) => Some(notice.seq),
            RecordedNotice::ToolResult(notice) => Some(notice.seq),
        }
    }
}

/// A provider-session invalidator that keeps every session it was called with.
#[derive(Debug, Default)]
pub struct RecordingInvalidator {
    sessions: Mutex<Vec<SessionId>>,
}

impl RecordingInvalidator {
    /// Every invalidated session id, in call order.
    #[must_use]
    pub fn sessions(&self) -> Vec<SessionId> {
        lock(&self.sessions).clone()
    }
}

impl ProviderSessionInvalidator for RecordingInvalidator {
    fn invalidate(&self, session: SessionId) {
        lock(&self.sessions).push(session);
    }
}

/// A notifier that keeps every notice for assertions.
#[derive(Debug, Default)]
pub struct RecordingNotifier {
    notices: Mutex<Vec<RecordedNotice>>,
}

impl RecordingNotifier {
    /// Every notice, in call order.
    #[must_use]
    pub fn notices(&self) -> Vec<RecordedNotice> {
        lock(&self.notices).clone()
    }

    /// Every delta notice, in call order.
    #[must_use]
    pub fn deltas(&self) -> Vec<DeltaNotice> {
        self.notices()
            .into_iter()
            .filter_map(|notice| match notice {
                RecordedNotice::Delta(delta) => Some(delta),
                _ => None,
            })
            .collect()
    }

    /// Every `message.completed` notice, in call order.
    #[must_use]
    pub fn completed(&self) -> Vec<MessageCompletedNotice> {
        self.notices()
            .into_iter()
            .filter_map(|notice| match notice {
                RecordedNotice::MessageCompleted(completed) => Some(completed),
                _ => None,
            })
            .collect()
    }

    /// Every `tool.call` notice, in call order.
    #[must_use]
    pub fn tool_calls(&self) -> Vec<ToolCallNotice> {
        self.notices()
            .into_iter()
            .filter_map(|notice| match notice {
                RecordedNotice::ToolCall(call) => Some(call),
                _ => None,
            })
            .collect()
    }

    /// Every `tool.result` notice, in call order.
    #[must_use]
    pub fn tool_results(&self) -> Vec<ToolResultNotice> {
        self.notices()
            .into_iter()
            .filter_map(|notice| match notice {
                RecordedNotice::ToolResult(result) => Some(result),
                _ => None,
            })
            .collect()
    }

    /// Every `session.warning` notice, in call order.
    #[must_use]
    pub fn warnings(&self) -> Vec<SessionWarningNotice> {
        self.notices()
            .into_iter()
            .filter_map(|notice| match notice {
                RecordedNotice::SessionWarning(warning) => Some(warning),
                _ => None,
            })
            .collect()
    }
}

impl TurnNotifier for RecordingNotifier {
    fn delta(&self, notice: &DeltaNotice) {
        lock(&self.notices).push(RecordedNotice::Delta(notice.clone()));
    }

    fn message_completed(&self, notice: &MessageCompletedNotice) {
        lock(&self.notices).push(RecordedNotice::MessageCompleted(notice.clone()));
    }

    fn session_warning(&self, notice: &SessionWarningNotice) {
        lock(&self.notices).push(RecordedNotice::SessionWarning(notice.clone()));
    }

    fn tool_call(&self, notice: &ToolCallNotice) {
        lock(&self.notices).push(RecordedNotice::ToolCall(notice.clone()));
    }

    fn tool_result(&self, notice: &ToolResultNotice) {
        lock(&self.notices).push(RecordedNotice::ToolResult(notice.clone()));
    }
}

/// A notifier modelling a closed client connection: every notice is dropped.
#[derive(Debug, Clone, Copy, Default)]
pub struct DiscardingNotifier;

impl TurnNotifier for DiscardingNotifier {
    fn delta(&self, _notice: &DeltaNotice) {}

    fn message_completed(&self, _notice: &MessageCompletedNotice) {}

    fn session_warning(&self, _notice: &SessionWarningNotice) {}

    fn tool_call(&self, _notice: &ToolCallNotice) {}

    fn tool_result(&self, _notice: &ToolResultNotice) {}
}

/// Which operation a [`FailingStore`] rejects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    /// Reject every read, modelling an unreadable event log.
    Read,
    /// Reject the `context.built` append.
    ContextBuilt,
    /// Reject the snapshot `Message` append.
    SnapshotMessage,
    /// Reject the assistant `Message` append.
    AssistantMessage,
    /// Reject a `role=Tool` `Message` append.
    ToolMessage,
    /// Reject the assistant `Message` and the following `turn.end`.
    AssistantMessageAndEnd,
    /// Reject the `Compaction` event append.
    Compaction,
    /// Reject every `Custom` event append.
    Custom,
    /// Reject the `provider.retry` append.
    ProviderRetry,
    /// Reject every `Approval` event append.
    Approval,
}

/// An event store that delegates one direction and rejects the other.
///
/// An append failure models a full disk at a chosen stage; a read failure
/// models an unreadable log. Both are exercised without a real filesystem
/// failure.
pub struct FailingStore {
    inner: Arc<dyn EventStore>,
    fail_on: FailOn,
}

impl FailingStore {
    /// Wraps `inner`, rejecting the append `fail_on` names or every read.
    #[must_use]
    pub fn new(inner: Arc<dyn EventStore>, fail_on: FailOn) -> Self {
        Self { inner, fail_on }
    }

    fn fails(&self, event: &Event) -> bool {
        match (self.fail_on, &event.event) {
            (FailOn::Read, _) => false,
            (FailOn::ContextBuilt, SessionEvent::ContextBuilt { .. }) => true,
            (FailOn::SnapshotMessage, SessionEvent::Message(message)) => {
                message.source.form == Some(ContextForm::Snapshot)
            }
            (
                FailOn::AssistantMessage | FailOn::AssistantMessageAndEnd,
                SessionEvent::Message(message),
            ) => message.role == MessageRole::Assistant,
            (FailOn::ToolMessage, SessionEvent::Message(message)) => {
                message.role == MessageRole::Tool
            }
            (FailOn::AssistantMessageAndEnd, SessionEvent::TurnEnd { .. }) => true,
            (FailOn::Compaction, SessionEvent::Compaction { .. }) => true,
            (FailOn::Custom, SessionEvent::Custom { .. }) => true,
            (FailOn::ProviderRetry, SessionEvent::Custom { kind, .. }) => {
                kind == rsia_protocol::PROVIDER_RETRY_KIND
            }
            (FailOn::Approval, SessionEvent::Approval { .. }) => true,
            _ => false,
        }
    }
}

impl EventStore for FailingStore {
    fn append(&self, event: Event) -> Result<u64, StorageError> {
        if self.fails(&event) {
            return Err(StorageError::StorageFull {
                path: PathBuf::from("/tmp/rsia-turn-failing-store"),
            });
        }
        self.inner.append(event)
    }

    fn read_from(
        &self,
        session: SessionId,
        seq: u64,
        limit: usize,
    ) -> Result<Vec<Event>, StorageError> {
        if self.fail_on == FailOn::Read {
            return Err(StorageError::PermissionDenied {
                path: PathBuf::from("/tmp/rsia-turn-failing-store"),
            });
        }
        self.inner.read_from(session, seq, limit)
    }
}

/// An event store that counts every successful append.
///
/// The counter is read by [`AppendObserver`] so a test can prove a notice was
/// sent only after the append it names returned.
pub struct CountingStore {
    inner: Arc<dyn EventStore>,
    appends: AtomicU64,
}

impl CountingStore {
    /// Wraps `inner`, counting successful appends.
    #[must_use]
    pub fn new(inner: Arc<dyn EventStore>) -> Self {
        Self {
            inner,
            appends: AtomicU64::new(0),
        }
    }

    /// How many appends have returned successfully so far.
    #[must_use]
    pub fn appends(&self) -> u64 {
        self.appends.load(Ordering::Acquire)
    }
}

impl EventStore for CountingStore {
    fn append(&self, event: Event) -> Result<u64, StorageError> {
        let seq = self.inner.append(event)?;
        self.appends.fetch_add(1, Ordering::AcqRel);
        Ok(seq)
    }

    fn read_from(
        &self,
        session: SessionId,
        seq: u64,
        limit: usize,
    ) -> Result<Vec<Event>, StorageError> {
        self.inner.read_from(session, seq, limit)
    }
}

/// Records the append count observed by both notification paths.
///
/// Live control frames arrive through [`rsia_daemon::EventAnnouncer`], and
/// live-only enhancements through [`TurnNotifier`]. One shared list keeps their
/// relative order observable.
pub struct AppendObserver {
    store: Arc<CountingStore>,
    seen: Mutex<Vec<(&'static str, u64)>>,
}

impl AppendObserver {
    /// An observer reading `store`'s counter.
    #[must_use]
    pub fn new(store: Arc<CountingStore>) -> Self {
        Self {
            store,
            seen: Mutex::new(Vec::new()),
        }
    }

    /// The append count observed when each notice was sent, in call order.
    #[must_use]
    pub fn seen(&self) -> Vec<(&'static str, u64)> {
        lock(&self.seen).clone()
    }

    fn record(&self, kind: &'static str) {
        let count = self.store.appends();
        lock(&self.seen).push((kind, count));
    }
}

impl TurnNotifier for AppendObserver {
    fn delta(&self, _notice: &DeltaNotice) {
        self.record("message.delta");
    }

    fn message_completed(&self, _notice: &MessageCompletedNotice) {
        self.record("message.completed");
    }

    fn session_warning(&self, _notice: &SessionWarningNotice) {
        self.record("session.warning");
    }

    fn tool_call(&self, _notice: &ToolCallNotice) {
        self.record("tool.call");
    }

    fn tool_result(&self, _notice: &ToolResultNotice) {
        self.record("tool.result");
    }
}

impl rsia_daemon::EventAnnouncer for AppendObserver {
    fn announce(&self, event: &Event) {
        self.record(event.event.kind().as_str());
    }
}

/// A provider that streams one body and finishes with a chosen reason.
///
/// The streamed body and the completion body are separate, so a test can make
/// them disagree (the stream-mismatch diagnostic) and choose a `FinishReason`
/// the scripted provider cannot produce.
pub struct StubProvider {
    streamed: String,
    completion: String,
    finish_reason: FinishReason,
    /// Token counts reported with the completion.
    usage: Usage,
    /// Reasoning pushed before anything else, when the test needs it.
    reasoning: Option<String>,
    /// Returned after the pushed chunks, when the test models a failure.
    error: Option<rsia_extension::ProviderError>,
    calls: AtomicU64,
    /// The most recent request, so a test can assert on what the model saw.
    last_request: Mutex<Option<CompletionRequest>>,
}

impl StubProvider {
    /// A provider streaming `streamed` and completing with `completion`.
    #[must_use]
    pub fn new(streamed: &str, completion: &str, finish_reason: FinishReason) -> Self {
        Self {
            streamed: streamed.to_owned(),
            completion: completion.to_owned(),
            finish_reason,
            usage: Usage::default(),
            reasoning: None,
            error: None,
            calls: AtomicU64::new(0),
            last_request: Mutex::new(None),
        }
    }

    /// Reports `usage` with the completion instead of the default.
    #[must_use]
    pub fn with_usage(mut self, usage: Usage) -> Self {
        self.usage = usage;
        self
    }

    /// A provider that pushes `reasoning`, then fails without visible text.
    #[must_use]
    pub fn reasoning_error(reasoning: &str, error: rsia_extension::ProviderError) -> Self {
        Self {
            streamed: String::new(),
            completion: String::new(),
            finish_reason: FinishReason::Stop,
            usage: Usage::default(),
            reasoning: Some(reasoning.to_owned()),
            error: Some(error),
            calls: AtomicU64::new(0),
            last_request: Mutex::new(None),
        }
    }

    /// The most recent request, when one call has been served.
    #[must_use]
    pub fn last_request(&self) -> Option<CompletionRequest> {
        self.last_request
            .lock()
            .expect("the request mutex is usable")
            .clone()
    }

    /// How many calls this provider served.
    #[must_use]
    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::Acquire)
    }
}

impl Provider for StubProvider {
    fn id(&self) -> ProviderId {
        ProviderId::new("stub").expect("static provider id is non-empty")
    }

    fn complete<'a>(
        &'a self,
        req: CompletionRequest,
        sink: &'a dyn DeltaSink,
        _ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, rsia_extension::ProviderError>> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        *self
            .last_request
            .lock()
            .expect("the request mutex is usable") = Some(req.clone());
        Box::pin(async move {
            if let Some(reasoning) = &self.reasoning {
                sink.reasoning(reasoning)
                    .expect("the turn sink is open for this provider");
            }
            if let Some(error) = &self.error {
                return Err(error.clone());
            }
            sink.text(&self.streamed)
                .expect("the turn sink is open for this provider");
            let id = req
                .message_id
                .expect("the kernel always sets the message id");
            let message = SessionMessage::new(
                id,
                MessageRole::Assistant,
                vec![ContentBlock::Text {
                    text: self.completion.clone(),
                }],
                MessageSource {
                    producer: "stub".into(),
                    form: None,
                },
                None,
                false,
                Timestamp::from_millis(CLOCK_MILLIS),
            )
            .expect("the stub completion message is valid");
            Ok(Completion::new(message, self.usage, self.finish_reason))
        })
    }
}

/// One turn's inputs plus the real stores it writes to.
pub struct TurnFixture {
    /// The data root held for the fixture's lifetime.
    pub temp: Arc<TempDataDir>,
    /// The session every event belongs to.
    pub session_id: SessionId,
    /// The read index holding the `sessions` row.
    pub index: Arc<SqliteIndex>,
    /// The authoritative session log.
    pub store: Arc<dyn EventStore>,
    /// The process-wide append path; the one writer of `store`.
    pub writer: Arc<SessionEventWriter>,
    /// The scripted provider.
    pub provider: Arc<ScriptedProvider>,
    /// A provider that replaces the scripted one, when a test needs it.
    provider_override: Option<Arc<dyn Provider>>,
    /// The notification port.
    pub notifier: Arc<dyn TurnNotifier>,
    /// Per-turn usage accumulation.
    pub meter: Arc<TurnMeter>,
    /// Session-level usage across turns.
    pub session_meter: Arc<SessionMeterService>,
    /// In-memory `session.warning` dedupe state.
    pub session_warnings: Arc<SessionWarningTracker>,
    /// The Agent's Session-level limits; zero means no limit.
    pub session_budget: Budget,
    /// The most tool batches this turn may execute; zero means no limit.
    pub max_tool_rounds: u32,
    /// The policy the runtime receives; provider overrides may use their own.
    retry: RetryPolicy,
    tooling: Option<Arc<dyn TurnToolExecutor>>,
    compaction_port: Option<Arc<dyn TurnCompaction>>,
    /// The turn's time source.
    pub clock: Arc<dyn Clock>,
    /// The identifier source.
    pub ids: Arc<UlidIds>,
    /// The frozen context of the turn about to run.
    pub build: TurnBuild,
    /// The turn's abort cell: the loop's single cause-and-token source.
    pub abort: AbortCell,
    /// The turn's cancellation token, driven by `abort`.
    pub cancel: CancelToken,
    /// The `turn.start` input message of the turn about to run.
    pub input_message_id: MessageId,
    /// The process log `run_turn` writes diagnostics to.
    pub log: Arc<DaemonLog>,
    /// The last input, so `advance` can rebuild the next turn.
    input: TurnContextInput,
    /// The credential handed to the provider; `None` for the scripted provider.
    credential: Option<CredentialHandle>,
    /// The compaction service the tests drive directly until Task 9 wires the
    /// pre-call trigger.
    pub compaction: Arc<CompactionService>,
    /// The policy `compaction` was built with, so a helper can rebuild it.
    compaction_policy: CompactionPolicy,
    /// The provider-session invalidator `compaction` calls.
    invalidator: Arc<RecordingInvalidator>,
    /// The data root, so a test can seed or inspect blobs.
    pub paths: DataPaths,
    /// The context's blob reader over the same attachment service.
    blob_reader: Arc<AttachmentBlobReader>,
    /// The queued user input a turn boundary may inject.
    inputs: Arc<dyn TurnInputs>,
    /// The process workspace write authorization store the turn evaluates.
    pub write_authorizations: Arc<WriteAuthorizationService>,
}

enum ContextSeed {
    Messages(Vec<SessionMessage>),
    MaterializeKernelSnapshot,
}

impl TurnFixture {
    /// A fixture with the default frozen inputs.
    pub fn new(turns: Vec<ScriptedTurn>, history_text: &str) -> Self {
        Self::new_with_input(default_input(), turns, history_text)
    }

    /// A fixture with caller-chosen frozen inputs.
    pub fn new_with_input(
        input: TurnContextInput,
        turns: Vec<ScriptedTurn>,
        history_text: &str,
    ) -> Self {
        Self::new_with_context(
            input,
            turns,
            vec![ContentBlock::Text {
                text: history_text.to_owned(),
            }],
            Vec::new(),
        )
    }

    /// Start a turn with current-input blocks and context seeded before turn.start.
    pub fn new_with_context(
        input: TurnContextInput,
        turns: Vec<ScriptedTurn>,
        content: Vec<ContentBlock>,
        context_messages: Vec<SessionMessage>,
    ) -> Self {
        Self::new_with_seed(
            input,
            turns,
            content,
            ContextSeed::Messages(context_messages),
        )
    }

    /// Materialize the kernel snapshot before the current User is seeded.
    #[must_use]
    pub fn new_with_materialized_snapshot(
        input: TurnContextInput,
        turns: Vec<ScriptedTurn>,
        content: Vec<ContentBlock>,
    ) -> Self {
        Self::new_with_seed(
            input,
            turns,
            content,
            ContextSeed::MaterializeKernelSnapshot,
        )
    }

    fn new_with_seed(
        input: TurnContextInput,
        turns: Vec<ScriptedTurn>,
        content: Vec<ContentBlock>,
        context_seed: ContextSeed,
    ) -> Self {
        let temp = Arc::new(TempDataDir::new("rsia-turn-"));
        let sessions = temp.root().join("sessions");
        let index = Arc::new(
            SqliteIndex::open(temp.root().join("rsia.db")).expect("the fixture index opens"),
        );
        // Attach the index so `session_messages` and `message_fts` are
        // queryable; the `FailOn` wrapper, when used, stays outside the store.
        let store: Arc<dyn EventStore> = Arc::new(
            JsonlEventStore::open(sessions).with_index(Arc::clone(&index) as Arc<dyn EventIndex>),
        );
        index
            .with_connection(|conn| {
                conn.execute(
                    "INSERT INTO sessions \
                     (id, status, last_seq, created_at, last_active_at) \
                     VALUES (?1, 'active', 0, ?2, ?2)",
                    params![input.session_id.to_string(), CLOCK_MILLIS],
                )
            })
            .expect("the fixture inserts the sessions row");
        let log = Arc::new(
            DaemonLog::open(&temp.root().join("logs")).expect("the fixture daemon log opens"),
        );
        let compaction_policy = CompactionPolicy::default();
        let invalidator = Arc::new(RecordingInvalidator::default());
        let compaction = Arc::new(CompactionService::new(
            compaction_policy.clone(),
            Arc::clone(&invalidator) as Arc<dyn ProviderSessionInvalidator>,
        ));

        let paths = resolve_with(
            &Overrides {
                root: Some(temp.root().to_path_buf()),
                socket: None,
            },
            &PlatformEnv {
                platform: Platform::Unix,
                home: None,
                local_app_data: None,
                rsia_home: None,
            },
        )
        .expect("the fixture data paths resolve");
        let attachments: Arc<dyn AttachmentService> =
            Arc::new(BlobAttachmentService::new(paths.clone()));
        let blob_reader = Arc::new(AttachmentBlobReader::new(attachments));
        let build = build_turn_context(input.clone()).expect("the fixture context builds");
        let session_id = input.session_id;
        let abort = AbortCell::new();
        let clock: Arc<dyn Clock> = Arc::new(FixedClock);
        let registry =
            Arc::new(RegistryService::open(paths.clone()).expect("the fixture registry opens"));
        let write_authorizations = Arc::new(WriteAuthorizationService::open(
            &paths,
            registry,
            Arc::clone(&clock),
        ));
        let writer = Arc::new(SessionEventWriter::new(
            Arc::clone(&store),
            Arc::clone(&clock),
        ));
        let session_meter = Arc::new(SessionMeterService::new(
            Arc::clone(&index),
            Arc::clone(&clock),
            Arc::clone(&log),
        ));
        let mut fixture = Self {
            temp: Arc::clone(&temp),
            session_id,
            index,
            store,
            writer,
            provider: Arc::new(ScriptedProvider::new(turns)),
            provider_override: None,
            notifier: Arc::new(DiscardingNotifier),
            meter: Arc::new(TurnMeter::new()),
            session_meter,
            session_warnings: Arc::new(SessionWarningTracker::new()),
            session_budget: Budget::default(),
            max_tool_rounds: 0,
            clock,
            ids: Arc::new(UlidIds),
            build,
            cancel: abort.token(),
            abort,
            input_message_id: MessageId::new(),
            log,
            input,
            credential: None,
            compaction,
            compaction_policy,
            invalidator,
            paths,
            blob_reader,
            retry: RetryPolicy::default(),
            tooling: None,
            compaction_port: None,
            inputs: Arc::new(rsia_runtime::NoTurnInputs),
            write_authorizations,
        };
        let context_messages = match context_seed {
            ContextSeed::Messages(messages) => messages,
            ContextSeed::MaterializeKernelSnapshot => {
                let rendered = fixture
                    .build
                    .render_candidates()
                    .expect("the initial snapshot renders");
                let snapshot = rsia_runtime::request::snapshot_message(
                    fixture.ids.message_id(),
                    &rendered.snapshot,
                    fixture.clock.now(),
                )
                .expect("the snapshot message is valid");
                let mut journal = TurnJournal::load_after(
                    fixture.writer.as_ref(),
                    fixture.session_id,
                    Some(fixture.build.context.id()),
                )
                .expect("the fixture locates the log tail");
                journal
                    .append(SessionEvent::Message(snapshot))
                    .expect("the fixture seeds the snapshot before current input");
                Vec::new()
            }
        };
        fixture.seed_turn(content, context_messages);
        fixture
    }

    /// Replace the compaction service with one using `policy`.
    #[must_use]
    pub fn with_compaction_policy(mut self, policy: CompactionPolicy) -> Self {
        self.compaction_policy = policy.clone();
        self.compaction = Arc::new(CompactionService::new(
            policy,
            Arc::clone(&self.invalidator) as Arc<dyn ProviderSessionInvalidator>,
        ));
        self
    }

    /// Use `inputs` as the turn boundary's queued-input port.
    #[must_use]
    pub fn with_inputs(mut self, inputs: Arc<dyn TurnInputs>) -> Self {
        self.inputs = inputs;
        self
    }

    /// Rebuild the frozen context from the current input.
    fn rebuild_context(mut self) -> Self {
        self.build = build_turn_context(self.input.clone()).expect("the rebuilt context is valid");
        self
    }

    /// Rebuild the frozen context with a different turn-level output budget.
    /// A zero value disables the turn-level cap; the model's own cap still
    /// applies.
    #[must_use]
    pub fn with_turn_budget(mut self, tokens_out: u64) -> Self {
        self.input.budget_limits.tokens_out = tokens_out;
        self.rebuild_context()
    }

    /// Rebuild the frozen context with a different model output cap while
    /// keeping the fixture's context window.
    #[must_use]
    pub fn with_model_output_cap(mut self, max_output_tokens: u32) -> Self {
        self.input.model_limits =
            ModelLimits::from_config(self.input.model_limits.context_window, max_output_tokens);
        self.rebuild_context()
    }

    /// Compact with the deterministic rule summarizer and a low trigger.
    ///
    /// The keep floors are relaxed so a short fixture history can fold; the
    /// production defaults would keep every short session untouched.
    #[must_use]
    pub fn with_compaction_rule_only(self) -> Self {
        self.with_compaction_policy(rule_policy())
    }

    /// Record the sessions the compaction service invalidates.
    #[must_use]
    pub fn with_invalidator(mut self, invalidator: Arc<RecordingInvalidator>) -> Self {
        self.invalidator = invalidator;
        self.compaction = Arc::new(CompactionService::new(
            self.compaction_policy.clone(),
            Arc::clone(&self.invalidator) as Arc<dyn ProviderSessionInvalidator>,
        ));
        self
    }

    /// Every session id the compaction service invalidated, in call order.
    #[must_use]
    pub fn recorded_invalidations(&self) -> Vec<SessionId> {
        self.invalidator.sessions()
    }

    /// Clear the per-turn round and overflow state for the open turn.
    pub fn finish_turn(&self) {
        self.compaction.finish_turn(self.build.context.turn_id());
    }

    /// Append one message to the session log after the turn's `turn.start`.
    ///
    /// The message is ordinary history: it is not the turn's input message, so
    /// a test can build a log longer than one exchange before compacting.
    pub fn append_message(&self, role: MessageRole, text: &str) -> MessageId {
        let mut journal = TurnJournal::load_after(self.writer.as_ref(), self.session_id, None)
            .expect("the fixture locates the log tail");
        let id = MessageId::new();
        let message = SessionMessage::new(
            id,
            role,
            vec![ContentBlock::Text {
                text: text.to_owned(),
            }],
            MessageSource {
                producer: "fixture".into(),
                form: None,
            },
            None,
            false,
            self.clock.now(),
        )
        .expect("the fixture history message is valid");
        journal
            .append(SessionEvent::Message(message))
            .expect("the fixture appends the history message");
        id
    }

    /// Append one message with caller-chosen content blocks.
    pub fn append_content_message(
        &self,
        role: MessageRole,
        content: Vec<ContentBlock>,
    ) -> MessageId {
        let mut journal = TurnJournal::load_after(self.writer.as_ref(), self.session_id, None)
            .expect("the fixture locates the log tail");
        let id = MessageId::new();
        let message = SessionMessage::new(
            id,
            role,
            content,
            MessageSource {
                producer: "fixture".into(),
                form: None,
            },
            None,
            false,
            self.clock.now(),
        )
        .expect("the fixture message is valid");
        journal
            .append(SessionEvent::Message(message))
            .expect("the fixture appends the message");
        id
    }

    /// Append one message with no content blocks.
    ///
    /// `project` omits an empty Assistant or System message from the surface
    /// while `select_boundary` still puts it in `shadowed_event_ids`; this is
    /// the shape a compaction boundary must survive.
    pub fn append_empty_message(&self, role: MessageRole) -> MessageId {
        let mut journal = TurnJournal::load_after(self.writer.as_ref(), self.session_id, None)
            .expect("the fixture locates the log tail");
        let id = MessageId::new();
        let message = SessionMessage::new(
            id,
            role,
            Vec::new(),
            MessageSource {
                producer: "fixture".into(),
                form: None,
            },
            None,
            false,
            self.clock.now(),
        )
        .expect("the empty fixture message is valid");
        journal
            .append(SessionEvent::Message(message))
            .expect("the fixture appends the empty message");
        id
    }

    /// Replace the frozen context's `compaction_summary` budget.
    ///
    /// `build_turn_context` rejects a configured budget below the policy
    /// default, so the only test-visible way to reach a dropped summary segment
    /// is the same serialized round trip `without_snapshot_channel` uses.
    #[must_use]
    pub fn with_compaction_summary_budget(self, tokens: usize) -> Self {
        let mut value =
            serde_json::to_value(self.build.context.as_ref()).expect("the turn context serializes");
        let Value::Object(fields) = &mut value else {
            unreachable!("a turn context serializes as an object");
        };
        let Some(Value::Object(budget)) = fields.get_mut("context_budget") else {
            panic!("the turn context carries a context_budget object");
        };
        budget.insert("compaction_summary".into(), Value::from(tokens));
        self.replace_budget(value)
    }

    /// Replace the frozen context's configured `total`.
    ///
    /// A configured total above what the model window leaves is clamped by the
    /// p35 build, so this hook produces a `config_total` larger than the
    /// `effective_total` the compaction threshold must use.
    #[must_use]
    pub fn with_context_budget_total(self, tokens: usize) -> Self {
        let mut value =
            serde_json::to_value(self.build.context.as_ref()).expect("the turn context serializes");
        let Value::Object(fields) = &mut value else {
            unreachable!("a turn context serializes as an object");
        };
        let Some(Value::Object(budget)) = fields.get_mut("context_budget") else {
            panic!("the turn context carries a context_budget object");
        };
        budget.insert("total".into(), Value::from(tokens));
        self.replace_budget(value)
    }

    fn replace_budget(mut self, value: Value) -> Self {
        let context: TurnContext =
            serde_json::from_value(value).expect("the edited turn context deserializes");
        let active_todos = Arc::clone(&self.build.active_todos);
        let goal_round = Arc::clone(&self.build.goal_round);
        self.build = TurnBuild {
            context: Arc::new(context),
            frozen: self.build.frozen,
            built: self.build.built,
            model_calibration: self.build.model_calibration,
            catalog_status: self.build.catalog_status,
            prefix_tracker: self.build.prefix_tracker,
            prefix_route: self.build.prefix_route,
            wire_format: self.build.wire_format,
            active_todos,
            goal: self.build.goal,
            goal_round,
            memory: self.build.memory,
            memory_over_slice: self.build.memory_over_slice,
            user: self.build.user,
            group_backlog: self.build.group_backlog,
            sandbox_facts: self.build.sandbox_facts,
        };
        self
    }

    /// The estimated tokens and p35 effective total of the current log.
    #[must_use]
    pub fn tokens_estimate(&self) -> (u64, u64) {
        self.tokens_estimate_for(self.store.as_ref())
    }

    /// The estimated tokens and p35 effective total over `store`'s log.
    #[must_use]
    pub fn tokens_estimate_for(&self, store: &dyn EventStore) -> (u64, u64) {
        let mut events = Vec::new();
        let mut from = 0;
        loop {
            let page = store
                .read_from(self.session_id, from, READ_PAGE)
                .expect("the fixture reads its own log");
            let Some(last) = page.last() else {
                break;
            };
            from = last.seq.saturating_add(1);
            events.extend(page);
        }
        let surface = project(&events).expect("the fixture log projects");
        let history = history_entries(&events, &surface).expect("the fixture history resolves");
        let candidates = self
            .build
            .render_candidates_with_summary(latest_summary(&events))
            .expect("the fixture candidates render");
        let built = self
            .build
            .build_model_call(
                candidates,
                &history,
                SnapshotInput::Inline,
                self.build.context.model_max_output_tokens(),
                self.build.built.truncated_total,
            )
            .expect("the fixture call fits the budget");
        (built.tokens_estimated as u64, built.effective_total as u64)
    }

    /// The next free `seq` in the authoritative log.
    fn authoritative_next_seq(&self) -> u64 {
        let mut from = 0;
        let mut next = 1;
        loop {
            let page = self
                .store
                .read_from(self.session_id, from, READ_PAGE)
                .expect("the fixture reads its own log");
            let Some(last) = page.last() else {
                return next;
            };
            next = last.seq.saturating_add(1);
            from = next;
        }
    }

    /// Compact the fixture's own log once at the turn boundary.
    pub async fn compact(
        &self,
        trigger: Trigger,
    ) -> Result<CompactionOutcome, rsia_core::context::compaction::CompactionError> {
        self.compact_with(Arc::clone(&self.store), trigger).await
    }

    /// Compact `store`'s log once at the turn boundary.
    pub async fn compact_with(
        &self,
        store: Arc<dyn EventStore>,
        trigger: Trigger,
    ) -> Result<CompactionOutcome, rsia_core::context::compaction::CompactionError> {
        // Locate the tail on the authoritative log, then open the journal on
        // `store` without reading it: a test store may append an event on every
        // read, and that append must land between selection and commit, not
        // before the first selection.
        let (tokens_before, effective_total) = self.tokens_estimate();
        let next_seq = self.authoritative_next_seq();
        // Production has exactly one writer per process. Reuse the fixture's
        // writer when the log is the fixture's own; only a wrapper store needs a
        // local writer, because the shared one is bound to the inner log.
        let writer = if Arc::ptr_eq(&store, &self.store) {
            Arc::clone(&self.writer)
        } else {
            Arc::new(SessionEventWriter::new(
                Arc::clone(&store),
                Arc::clone(&self.clock),
            ))
        };
        let scrubber = rsia_provider::secret::SecretScrubber::new();
        let provider = DaemonProvider::new(
            self.provider_override
                .as_deref()
                .unwrap_or(self.provider.as_ref()),
            self.credential.clone(),
        );
        let events = DaemonSessionStore::new(store.as_ref(), &self.index, &self.log);
        let sink = DaemonEventSink::new(writer.as_ref());
        sink.start(self.session_id, self.build.context.id(), next_seq);
        let log = DaemonLogSink::new(&self.log, &scrubber);
        let deps = CompactionDeps {
            events: &events,
            sink: &sink,
            session_budget: None,
            meter: self.meter.as_ref(),
            provider: &provider,
            abort: &self.abort,
            clock: self.clock.as_ref(),
            ids: self.ids.as_ref(),
            log: &log,
            blobs: self.blob_reader.as_ref(),
        };
        let goal = rsia_core::context::goal::derive_goal(&self.events());
        self.compaction
            .compact(
                &deps,
                &self.build,
                trigger,
                TriggerPoint::TurnBoundary,
                tokens_before,
                effective_total,
                self.build.context.model_max_output_tokens(),
                goal.as_ref(),
            )
            .await
    }

    /// Replace the notification port.
    #[must_use]
    pub fn with_notifier(mut self, notifier: Arc<dyn TurnNotifier>) -> Self {
        self.notifier = notifier;
        self
    }

    /// Replace the event log.
    ///
    /// The caller must seed `store` with at least the user `Message` and the
    /// `turn.start` this fixture already appended to its own log; this hook is
    /// for a store wrapper, not for a blank log.
    #[must_use]
    pub fn with_store(mut self, store: Arc<dyn EventStore>) -> Self {
        self.writer = Arc::new(SessionEventWriter::new(
            Arc::clone(&store),
            Arc::clone(&self.clock),
        ));
        self.store = store;
        self
    }

    /// Rebuild the writer with an announcer over the current log and clock.
    #[must_use]
    pub fn with_writer_announcer(
        mut self,
        announcer: Arc<dyn rsia_daemon::EventAnnouncer>,
    ) -> Self {
        self.writer = Arc::new(SessionEventWriter::with_announcer(
            Arc::clone(&self.store),
            Arc::clone(&self.clock),
            Some(announcer),
        ));
        self
    }

    /// Replace the provider.
    #[must_use]
    pub fn with_provider(mut self, provider: Arc<dyn Provider>) -> Self {
        self.provider_override = Some(provider);
        self
    }

    /// Override only the Turn runtime's transient retry policy.
    #[must_use]
    pub fn with_retry(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// Replace the compaction port used by this fixture's runtime.
    #[must_use]
    pub fn with_compaction_port(mut self, port: Arc<dyn TurnCompaction>) -> Self {
        self.compaction_port = Some(port);
        self
    }

    /// Supply a test-only runtime tool executor; default fixtures have no tools.
    #[must_use]
    pub fn with_tool_executor(mut self, tooling: Arc<dyn TurnToolExecutor>) -> Self {
        self.tooling = Some(tooling);
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.writer = Arc::new(SessionEventWriter::new(
            Arc::clone(&self.store),
            Arc::clone(&clock),
        ));
        self.clock = clock;
        self
    }

    /// Set the Agent's Session-level limits for every turn of this fixture.
    #[must_use]
    pub fn with_session_budget(mut self, budget: Budget) -> Self {
        self.session_budget = budget;
        self
    }

    /// A store over this fixture's log that rejects the given append.
    #[must_use]
    pub fn failing(&self, fail_on: FailOn) -> Arc<dyn EventStore> {
        Arc::new(FailingStore::new(Arc::clone(&self.store), fail_on))
    }

    /// Every event in the session log, in order.
    #[must_use]
    pub fn events(&self) -> Vec<Event> {
        let mut events = Vec::new();
        let mut from = 0;
        loop {
            let page = self
                .store
                .read_from(self.session_id, from, READ_PAGE)
                .expect("the fixture reads its own log");
            if page.is_empty() {
                break;
            }
            from = page
                .last()
                .map_or(from, |event| event.seq.saturating_add(1));
            events.extend(page);
        }
        events
    }

    /// How many durable `turn.end` events the log holds.
    ///
    /// `turn.finished` is announced from the append path, so tests observe the
    /// durable event instead of a notifier callback (spec 60.8 §3.1).
    pub fn turn_ends(&self) -> usize {
        self.events()
            .iter()
            .filter(|event| event.event.kind() == rsia_protocol::EventKind::TurnEnd)
            .count()
    }

    /// Run the turn whose `turn.start` names `input_message_id`.
    pub async fn run(&self, input_message_id: MessageId) -> Result<TurnOutcome, TurnError> {
        let scrubber = rsia_provider::secret::SecretScrubber::new();
        let provider = DaemonProvider::new(
            self.provider_override
                .as_deref()
                .unwrap_or(self.provider.as_ref()),
            self.credential.clone(),
        );
        let events = DaemonEventSink::new(self.writer.as_ref());
        let session = DaemonSessionStore::new(self.store.as_ref(), &self.index, &self.log);
        let notices = DaemonNoticeSink::new(
            self.notifier.as_ref(),
            &scrubber,
            self.session_warnings.as_ref(),
        );
        let log = DaemonLogSink::new(&self.log, &scrubber);
        let compaction = DaemonCompaction::new(
            self.compaction.as_ref(),
            &session,
            self.meter.as_ref(),
            &provider,
            &self.abort,
            self.clock.as_ref(),
            self.ids.as_ref(),
            &log,
            self.blob_reader.as_ref(),
        );
        let input = TurnInput {
            build: &self.build,
            input_message_id,
            abort: &self.abort,
            session_budget: self.session_budget,
            max_tool_rounds: self.max_tool_rounds,
            retry: self.retry.clone(),
        };
        let compaction_port = self.compaction_port.as_deref().unwrap_or(&compaction);
        let ports = TurnPorts {
            provider: &provider,
            tooling: self.tooling.as_deref(),
            events: &events,
            notices: &notices,
            session: &session,
            meter: self.meter.as_ref(),
            session_meter: self.session_meter.as_ref(),
            clock: self.clock.as_ref(),
            ids: self.ids.as_ref(),
            log: &log,
            compaction: compaction_port,
            blobs: self.blob_reader.as_ref(),
            inputs: self.inputs.as_ref(),
        };
        run_turn(input, &ports).await
    }

    /// Run the open turn with a provider reporting `usage`.
    pub async fn run_with_usage(&mut self, usage: Usage) -> Result<TurnOutcome, TurnError> {
        let stub = StubProvider::new("text", "text", FinishReason::Stop).with_usage(usage);
        self.run_with_stub(stub).await
    }

    /// Run the open turn with `stub`, restoring the scripted provider after.
    /// Replace the provider every following `run` reaches.
    pub fn set_provider(&mut self, provider: Arc<dyn Provider>) {
        self.provider_override = Some(provider);
    }

    pub async fn run_with_stub(&mut self, stub: StubProvider) -> Result<TurnOutcome, TurnError> {
        let previous = self.provider_override.replace(Arc::new(stub));
        let id = self.input_message_id;
        let result = self.run(id).await;
        self.provider_override = previous;
        result
    }

    /// Start the next turn on the same log and index, with new runtime roots
    /// and instruction text.
    ///
    /// Returns the new `turn.start` input message id.
    pub fn advance(&mut self, roots: Vec<String>, instructions: &str) -> MessageId {
        self.advance_inner(roots, instructions, true)
    }

    /// Start the next turn with an empty snapshot channel.
    ///
    /// `SnapshotDecision::AppendClear` cannot be reached through the v1 public
    /// turn input because `build_turn_context` always renders the runtime and
    /// policy facts. See the module documentation: this flips the two frozen
    /// include flags through [`TurnContext`]'s serialized form.
    pub fn advance_without_snapshot(&mut self, instructions: &str) -> MessageId {
        self.advance_inner(Vec::new(), instructions, false)
    }

    fn advance_inner(
        &mut self,
        roots: Vec<String>,
        instructions: &str,
        snapshot_present: bool,
    ) -> MessageId {
        let mut input = self.input.clone();
        input.id = TurnContextId::new();
        input.turn_id = TurnId::new();
        input.runtime.roots = roots;
        input.instructions = Arc::new(InstructionSnapshot {
            files: if instructions.is_empty() {
                Vec::new()
            } else {
                vec![InstructionFile {
                    path: "/home/workspaces/x/SOUL.md".into(),
                    logical_path: "workspaces/x/SOUL.md".into(),
                    content: instructions.to_owned(),
                    scope: InstructionScope::Workspace,
                }]
            },
            skipped: Vec::new(),
        });
        let build = build_turn_context(input.clone()).expect("the next fixture context builds");
        self.build = if snapshot_present {
            build
        } else {
            without_snapshot_channel(build)
        };
        self.input = input;
        self.seed_turn(
            vec![ContentBlock::Text {
                text: instructions.to_owned(),
            }],
            Vec::new(),
        );
        self.input_message_id
    }

    /// Seed the input and caller-selected context before the turn opens.
    fn seed_turn(&mut self, content: Vec<ContentBlock>, context_messages: Vec<SessionMessage>) {
        self.input_message_id = MessageId::new();
        let mut journal = TurnJournal::load_after(
            self.writer.as_ref(),
            self.session_id,
            Some(self.build.context.id()),
        )
        .expect("the fixture locates the log tail");
        let message = SessionMessage::new(
            self.input_message_id,
            MessageRole::User,
            content,
            MessageSource {
                producer: "cli".into(),
                form: None,
            },
            None,
            false,
            self.clock.now(),
        )
        .expect("the fixture user message is valid");
        journal
            .append(SessionEvent::Message(message))
            .expect("the fixture appends the user message");
        for message in context_messages {
            journal
                .append(SessionEvent::Message(message))
                .expect("the fixture appends context before turn.start");
        }
        journal
            .append(SessionEvent::TurnStart {
                turn_id: self.build.context.turn_id(),
                input_message_id: self.input_message_id,
            })
            .expect("the fixture appends turn.start");
    }
}

/// A frozen context whose snapshot channel renders empty.
///
/// `build_turn_context` hard-codes both include flags to `true`, and the
/// snapshot channel would otherwise always carry the runtime and policy facts.
/// A serialization round trip is the only public way to reach the empty
/// candidate the clear-marker rule describes.
fn without_snapshot_channel(build: TurnBuild) -> TurnBuild {
    let mut value =
        serde_json::to_value(build.context.as_ref()).expect("the turn context serializes");
    let Value::Object(fields) = &mut value else {
        unreachable!("a turn context serializes as an object");
    };
    fields.insert("include_runtime_context".into(), Value::Bool(false));
    fields.insert("include_policy_context".into(), Value::Bool(false));
    let context: TurnContext =
        serde_json::from_value(value).expect("the edited turn context deserializes");
    TurnBuild {
        context: Arc::new(context),
        frozen: build.frozen,
        built: build.built,
        model_calibration: build.model_calibration,
        catalog_status: build.catalog_status,
        prefix_tracker: build.prefix_tracker,
        prefix_route: build.prefix_route,
        wire_format: build.wire_format,
        active_todos: build.active_todos,
        goal: build.goal,
        goal_round: build.goal_round,
        memory: build.memory,
        memory_over_slice: build.memory_over_slice,
        user: build.user,
        group_backlog: build.group_backlog,
        sandbox_facts: build.sandbox_facts,
    }
}

/// The rule-only policy the compaction tests use.
///
/// `target_ratio` is zero so `select_boundary` takes its largest profitable
/// fallback instead of the first candidate above a target; the keep floors are
/// one message and no tokens so a short fixture can fold.
pub fn rule_policy_with_trigger(trigger_ratio: f32) -> CompactionPolicy {
    CompactionPolicy {
        summarizer: SummarizerKind::Rule,
        trigger_ratio,
        target_ratio: 0.0,
        keep_recent_tokens: 0,
        min_keep_messages: 1,
        min_savings_tokens: 0,
        ..CompactionPolicy::default()
    }
}

/// [`rule_policy_with_trigger`] at the low trigger the compaction tests use.
fn rule_policy() -> CompactionPolicy {
    rule_policy_with_trigger(0.10)
}

/// A deployment with no providers, MCP servers, or channels, so the derived
/// allowlist is empty (spec 167).
#[must_use]
pub fn empty_deployment() -> rsia_core::config::DeploymentConfig {
    rsia_core::config::DeploymentConfig {
        schema: rsia_core::config::DEPLOYMENT_SCHEMA.to_owned(),
        model: None,
        context_budget: None,
        sandbox: None,
        ssh: None,
        git: None,
        mcp: None,
        permissions: None,
        channels: None,
        providers: Vec::new(),
        agents: std::collections::BTreeMap::new(),
        model_aliases: std::collections::BTreeMap::new(),
        agent: None,
        tui: None,
        cron: None,
        goal: None,
        power: None,
    }
}

/// The default frozen inputs: one tool, a short budget, one runtime root.
#[must_use]
pub fn default_input() -> TurnContextInput {
    let preset_id: PresetId = builtin_preset_id();
    // The default fixture session is a parent, so it sees the parent tool set
    // rather than the raw builtin catalog (which also holds `task.complete`).
    let mut tools = builtin_tool_specs();
    tools.retain(|spec| spec.id.as_str() != TASK_COMPLETE_ID);
    // The parent memory tool is opt-in for hand-built tables: a harness must
    // grant `MemoryWrite` and keep the spec to exercise it.
    tools.retain(|spec| spec.id.as_str() != rsia_core::memory::MEMORY_WRITE_ID);
    // The default `[goal]` table is disabled, and turn start hides the goal
    // tools in that case, so this hand-built table must mirror it.
    tools.retain(|spec| !rsia_core::tools::goal::GOAL_TOOL_IDS.contains(&spec.id.as_str()));
    TurnContextInput {
        id: TurnContextId::new(),
        session_id: SessionId::new(),
        turn_id: TurnId::new(),
        session: SessionBinding {
            agent_id: AgentId::parse("agent-a").unwrap(),
            workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
            workspace_generation: 0,
            preset_id,
            preset_generation: 0,
            preset_prompt_hash: blob_of(b"preset"),
            security_profile: None,
        },
        cwd: "/work".into(),
        provider: "scripted".into(),
        model: "scripted-model".into(),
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
        permission_preset: "standard".into(),
        config_generation: 1,
        prompt_update: PromptUpdate::InPlace,
        prompt_mode: PromptMode::Composed,
        prompt_role: PromptRole::Parent,
        tools,
        provider_config_digest: ProviderConfigDigest {
            compat: blob_of(b"compat"),
            reasoning: blob_of(b"reasoning"),
            timeouts: blob_of(b"timeouts"),
            retry: blob_of(b"retry"),
        },
        instructions: Arc::new(InstructionSnapshot::default()),
        skills: Arc::new(SkillSnapshot::default()),
        memory: Arc::new(rsia_extension::MemorySnapshot::default()),
        user: None,
        memory_scope: Some(WorkspaceId::parse("workspace-a").unwrap()),
        group_backlog: Vec::new(),
        group_paths: None,
        group_scope: None,
        runtime: RuntimeFacts {
            date: "2026-11-01".into(),
            timezone: "UTC".into(),
            platform: "linux/x86_64".into(),
            version: "0.1.0".into(),
            roots: vec!["/work (rw, primary)".into()],
        },
        context_budget: ContextBudget::default(),
        budget_limits: Budget {
            tokens_out: 4_096,
            wall_time_ms: 60_000,
            ..Budget::default()
        },
        plan_mode: false,
        route: None,
        created_at: Timestamp::from_millis(CLOCK_MILLIS),
    }
}

/// Lock a mutex, recovering a poisoned lock.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
