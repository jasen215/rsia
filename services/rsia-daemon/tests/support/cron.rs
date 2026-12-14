//! The cron test harness shared by the daemon cron integration tests.
//!
//! It builds the same real data root a daemon reads: SQLite index, registry,
//! `config.toml`, `ConfigService`, and the cron service. Later scheduler tasks
//! only append fields and methods; the signatures below stay fixed.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_core::config::CronConfig;
use rsia_core::cron::{CRON_TOOL_IDS, CRON_TOOL_NAMES};
use rsia_core::domain::SessionStatus;
use rsia_core::tools::shell::ExecutionBackend;
use rsia_core::turn::{Clock, SystemClock};
use rsia_core::{EventStore, StorageError};
use rsia_daemon::channel::service::ChannelService;
use rsia_daemon::channel::settings::BotKey;
use rsia_daemon::{
    ConfigApplyRequest, ConfigService, ConfigServiceDeps, ConnectionContext, ConnectionSenders,
    CronCreate, CronDeliverySink, CronPrincipal, CronService, CronServiceDeps, CronSleeper,
    CronUpdate, DaemonCronDelivery, DaemonLog, DaemonShared, DeliveryOutcome, DeliveryRequest,
    Handler, NotificationQueue, ProviderFactory, PublicationStore, PublicationWriter, RequestMeta,
    Router, ShellExecutor, ShellRunOutcome, ShellRunRequest, TickReport, TurnEndNotice,
};
use rsia_extension::{
    CallCtx, Completion, CompletionRequest, DeltaSink, Provider, ProviderError, SeamFuture,
    ToolCall, ToolId, ToolResult,
};
use rsia_protocol::{
    BindingId, BindingStatus, BotId, ChannelId, ClientId, CronDelivery, CronDeliveryState,
    CronExecution, CronJobId, CronJobStatus, CronPayload, CronRule, CronStatusView, CronSummary,
    CronUpdateResult, CronView, DomainError, ErrorObject, GroupToolProfile, MemoryInjection,
    MessageId, MessageRole, Notification, Page, PeerId, SessionEvent, SessionId, SessionMessage,
    TargetKind, Timestamp, ToolCallId, TurnEndReason, TurnId,
};
use rsia_storage::channel::{ChannelBindingRow, ChannelConversationRow};
use rsia_storage::cron::{CronAdvance, CronClaim, CronRunRow};
use rsia_storage::registry::{CreateSession, RegisterWorkspace, Registry, RegistryService};
use rsia_storage::{DataPaths, Overrides, Platform, PlatformEnv, SqliteIndex, resolve_with};
use rsia_testkit::{ScriptedProvider, ScriptedTurn};
use tempfile::TempDir;

use super::channel_fixture::{build_channel_runtime, telegram_bot};
use super::channel_service::FakeAdapter;
use super::method_fixture::{Fixture, receipt_turn_id, user_message};

/// A harness Telegram bot whose token reference is unique per bot.
fn named_telegram_bot(name: &str) -> rsia_daemon::channel::settings::BotSettings {
    let mut settings = telegram_bot(name);
    if let rsia_core::config::BotCredential::Telegram { bot_token_ref, .. } =
        &mut settings.credential
    {
        *bot_token_ref = format!("keychain:channel-telegram-{name}");
    }
    settings
}

/// The registry type the harness exposes. It is the real service.
pub type TestRegistry = RegistryService;

/// A sleeper that records every requested duration and optionally waits.
#[derive(Debug, Default)]
pub struct RecordingSleeper {
    calls: Mutex<Vec<Duration>>,
    real: bool,
}

impl RecordingSleeper {
    /// A sleeper that waits the requested duration.
    #[must_use]
    pub fn real() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            real: true,
        }
    }

    /// The durations requested so far.
    #[must_use]
    pub fn calls(&self) -> Vec<Duration> {
        lock_fake(&self.calls).clone()
    }
}

impl CronSleeper for RecordingSleeper {
    fn sleep<'a>(&'a self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        lock_fake(&self.calls).push(duration);
        Box::pin(async move {
            if self.real {
                tokio::time::sleep(duration).await;
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryMode {
    Immediate,
    Blocking,
}

#[derive(Default)]
struct FakeState {
    in_flight: Mutex<HashMap<SessionId, usize>>,
    releases: Mutex<HashMap<SessionId, usize>>,
    max_in_flight: AtomicUsize,
    max_per_session: Mutex<HashMap<SessionId, usize>>,
    fail_next: AtomicBool,
    release_all: AtomicBool,
    calls: AtomicUsize,
    notify: tokio::sync::Notify,
}

/// A delivery sink the scheduler tests can block, release, and fail.
pub struct FakeDelivery {
    mode: DeliveryMode,
    state: Arc<FakeState>,
}

impl FakeDelivery {
    /// A sink that completes every delivery immediately.
    #[must_use]
    pub fn immediate() -> Self {
        Self {
            mode: DeliveryMode::Immediate,
            state: Arc::new(FakeState::default()),
        }
    }

    /// A sink that holds every delivery until released.
    #[must_use]
    pub fn blocking() -> Self {
        Self {
            mode: DeliveryMode::Blocking,
            state: Arc::new(FakeState::default()),
        }
    }

    /// Make the next delivery fail on both axes.
    pub fn fail_next(&self) {
        self.state.fail_next.store(true, Ordering::SeqCst);
    }

    /// How many deliveries this sink has started.
    #[must_use]
    pub fn calls(&self) -> usize {
        self.state.calls.load(Ordering::SeqCst)
    }

    /// The largest simultaneous delivery count seen so far.
    #[must_use]
    pub fn max_in_flight(&self) -> usize {
        self.state.max_in_flight.load(Ordering::SeqCst)
    }

    /// The deliveries currently in flight for `session`.
    #[must_use]
    pub fn in_flight_for(&self, session: SessionId) -> usize {
        *lock_fake(&self.state.in_flight).get(&session).unwrap_or(&0)
    }

    /// Every delivery currently in flight across all sessions.
    #[must_use]
    pub fn in_flight_total(&self) -> usize {
        lock_fake(&self.state.in_flight).values().sum()
    }

    /// Whether a delivery started now would block until released.
    #[must_use]
    pub fn holds_deliveries(&self) -> bool {
        self.mode == DeliveryMode::Blocking && !self.state.release_all.load(Ordering::SeqCst)
    }

    /// The largest simultaneous delivery count seen for `session`.
    #[must_use]
    pub fn max_in_flight_for(&self, session: SessionId) -> usize {
        *lock_fake(&self.state.max_per_session)
            .get(&session)
            .unwrap_or(&0)
    }

    /// Release one held delivery for `session`.
    pub fn release_one(&self, session: SessionId) {
        *lock_fake(&self.state.releases).entry(session).or_insert(0) += 1;
        self.state.notify.notify_waiters();
    }

    /// Release every held delivery.
    pub fn release_all(&self) {
        self.state.release_all.store(true, Ordering::SeqCst);
        self.state.notify.notify_waiters();
    }

    /// Hold deliveries again after [`Self::release_all`].
    pub fn rearm(&self) {
        self.state.release_all.store(false, Ordering::SeqCst);
    }
}

impl CronDeliverySink for FakeDelivery {
    fn deliver<'a>(
        &'a self,
        request: DeliveryRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = DeliveryOutcome> + Send + 'a>> {
        let state = Arc::clone(&self.state);
        let session = request.job.session_id;
        let blocking = self.mode == DeliveryMode::Blocking;
        let fail = state.fail_next.swap(false, Ordering::SeqCst);
        Box::pin(async move {
            state.calls.fetch_add(1, Ordering::SeqCst);
            {
                let mut in_flight = lock_fake(&state.in_flight);
                let count = in_flight.entry(session).or_insert(0);
                *count += 1;
                let count_now = *count;
                let total: usize = in_flight.values().sum();
                state.max_in_flight.fetch_max(total, Ordering::SeqCst);
                let mut maxima = lock_fake(&state.max_per_session);
                let entry = maxima.entry(session).or_insert(0);
                *entry = (*entry).max(count_now);
            }
            if blocking && !fail {
                wait_fake(&state, session).await;
            }
            {
                let mut in_flight = lock_fake(&state.in_flight);
                if let Some(count) = in_flight.get_mut(&session) {
                    *count = count.saturating_sub(1);
                }
            }
            if fail {
                DeliveryOutcome {
                    delivery: CronDeliveryState::Failed,
                    execution: Some(CronExecution::Error),
                    turn_id: None,
                    message_id: None,
                    error: Some("boom".to_owned()),
                    output_excerpt: None,
                }
            } else {
                DeliveryOutcome {
                    delivery: CronDeliveryState::Delivered,
                    execution: Some(CronExecution::Ok),
                    turn_id: None,
                    message_id: None,
                    error: None,
                    output_excerpt: None,
                }
            }
        })
    }
}

/// The two delivery modes the cron harness exposes behind one field.
pub struct HarnessDelivery {
    fake: Option<Arc<FakeDelivery>>,
    real: Option<Arc<DaemonCronDelivery>>,
    shell: std::sync::OnceLock<Arc<rsia_daemon::cron::ShellDelivery>>,
}

/// A shell executor that records commands and returns one scripted outcome.
pub struct FakeShellExecutor {
    outcome: Mutex<ShellRunOutcome>,
    commands: Mutex<Vec<(String, u32)>>,
    blocked: AtomicBool,
    notify: tokio::sync::Notify,
}

impl FakeShellExecutor {
    /// An executor that returns `outcome` for every run.
    #[must_use]
    pub fn new(outcome: ShellRunOutcome) -> Self {
        Self {
            outcome: Mutex::new(outcome),
            commands: Mutex::new(Vec::new()),
            blocked: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        }
    }

    /// Replace the outcome returned by later runs.
    pub fn set_outcome(&self, outcome: ShellRunOutcome) {
        *lock_fake(&self.outcome) = outcome;
    }

    /// The commands started so far, with their timeouts.
    #[must_use]
    pub fn commands(&self) -> Vec<(String, u32)> {
        lock_fake(&self.commands).clone()
    }

    /// Make later runs wait until [`Self::release`].
    pub fn block_next(&self) {
        self.blocked.store(true, Ordering::SeqCst);
    }

    /// Let blocked runs finish.
    pub fn release(&self) {
        self.blocked.store(false, Ordering::SeqCst);
        self.notify.notify_waiters();
    }
}

impl ShellExecutor for FakeShellExecutor {
    fn run<'a>(
        &'a self,
        request: ShellRunRequest,
    ) -> Pin<Box<dyn Future<Output = ShellRunOutcome> + Send + 'a>> {
        let ShellRunRequest {
            command,
            timeout_seconds,
            cancel,
            ..
        } = request;
        lock_fake(&self.commands).push((command, timeout_seconds));
        Box::pin(async move {
            if cancel.is_cancelled() {
                return cancelled_shell_outcome();
            }
            while self.blocked.load(Ordering::SeqCst) {
                tokio::select! {
                    () = self.notify.notified() => {}
                    () = cancel.cancelled() => return cancelled_shell_outcome(),
                }
            }
            if cancel.is_cancelled() {
                return cancelled_shell_outcome();
            }
            lock_fake(&self.outcome).clone()
        })
    }
}

fn cancelled_shell_outcome() -> ShellRunOutcome {
    ShellRunOutcome {
        status: None,
        stdout: Vec::new(),
        stderr: Vec::new(),
        timed_out: false,
        denied: false,
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: 1,
        error: Some("cancelled".to_owned()),
        backend: ExecutionBackend::Host,
        isolation: "none",
        group_kill: rsia_core::process::lifecycle::GroupKill::Unobserved,
        started: true,
    }
}

/// A completed shell run with the given status and output.
#[must_use]
pub fn shell_outcome(status: i32, stdout: &str, stderr: &str) -> ShellRunOutcome {
    ShellRunOutcome {
        status: Some(status),
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
        timed_out: false,
        denied: false,
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: 1,
        error: None,
        backend: ExecutionBackend::Host,
        isolation: "none",
        group_kill: rsia_core::process::lifecycle::GroupKill::Ok,
        started: true,
    }
}

impl HarnessDelivery {
    fn fake(&self) -> &FakeDelivery {
        self.fake
            .as_deref()
            .expect("the fake delivery sink is installed")
    }

    /// The production sink, when the harness runs real turns.
    #[must_use]
    pub fn real(&self) -> Option<&DaemonCronDelivery> {
        self.real.as_deref()
    }

    /// Install the shell sink after the harness is built. The cron service
    /// holds the same `Arc`, so the sink is visible to deliveries started
    /// afterwards.
    pub fn install_shell(&self, shell: Arc<rsia_daemon::cron::ShellDelivery>) {
        let _ = self.shell.set(shell);
    }

    pub fn fail_next(&self) {
        self.fake().fail_next();
    }

    pub fn max_in_flight(&self) -> usize {
        self.fake().max_in_flight()
    }

    pub fn in_flight_for(&self, session: SessionId) -> usize {
        self.fake().in_flight_for(session)
    }

    pub fn in_flight_total(&self) -> usize {
        self.fake().in_flight_total()
    }

    pub fn holds_deliveries(&self) -> bool {
        self.fake().holds_deliveries()
    }

    pub fn max_in_flight_for(&self, session: SessionId) -> usize {
        self.fake().max_in_flight_for(session)
    }

    pub fn release_one(&self, session: SessionId) {
        self.fake().release_one(session);
    }

    pub fn release_all(&self) {
        self.fake().release_all();
    }

    pub fn rearm(&self) {
        self.fake().rearm();
    }

    /// Deliveries started, from whichever sink is installed.
    #[must_use]
    pub fn calls(&self) -> usize {
        match (&self.real, &self.fake) {
            (Some(real), _) => usize::try_from(real.started()).unwrap_or(usize::MAX),
            (None, Some(fake)) => fake.calls(),
            (None, None) => 0,
        }
    }

    /// Wait for `job_id`'s delivery outcome.
    pub async fn wait_for_job(&self, job_id: CronJobId) -> DeliveryOutcome {
        self.real
            .as_ref()
            .expect("real turns are installed")
            .wait_for_job(job_id)
            .await
    }
}

impl CronDeliverySink for HarnessDelivery {
    fn deliver<'a>(
        &'a self,
        request: DeliveryRequest<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = DeliveryOutcome> + Send + 'a>> {
        if request.job.payload_kind == Some(rsia_protocol::CronPayloadKind::Shell) {
            let shell = self
                .shell
                .get()
                .expect("the shell delivery sink is installed");
            let cancel = request.cancel;
            return Box::pin(async move { shell.deliver(request.job, request.run, cancel).await });
        }
        match (&self.real, &self.fake) {
            (Some(real), _) => real.deliver(request),
            (None, Some(fake)) => fake.deliver(request),
            (None, None) => unreachable!("one delivery sink is installed"),
        }
    }
}

fn lock_fake<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

async fn wait_fake(state: &FakeState, session: SessionId) {
    loop {
        let notified = state.notify.notified();
        tokio::pin!(notified);
        // Register before reading the counters so a release that lands between
        // the check and the await cannot be lost.
        notified.as_mut().enable();
        if state.release_all.load(Ordering::SeqCst) {
            return;
        }
        {
            let mut releases = lock_fake(&state.releases);
            if let Some(pending) = releases.get_mut(&session)
                && *pending > 0
            {
                *pending -= 1;
                return;
            }
        }
        notified.await;
    }
}

/// A controllable wall clock.
pub struct TestClock(AtomicI64);

impl TestClock {
    /// A clock at `millis`.
    #[must_use]
    pub fn new(millis: i64) -> Self {
        Self(AtomicI64::new(millis))
    }

    /// Move the clock to `millis`.
    pub fn set(&self, millis: i64) {
        self.0.store(millis, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.0.load(Ordering::SeqCst))
    }
}

/// A provider factory that is never asked, because the harness config names
/// no provider.
struct NoProvider;

impl ProviderFactory for NoProvider {
    fn build(
        &self,
        _config: &rsia_core::config::ProviderConfig,
    ) -> Result<Arc<dyn Provider>, ProviderError> {
        Err(ProviderError::ProviderCapability)
    }
}

/// A provider wrapper that records the visible tool ids before delegating.
pub struct RecordingProvider {
    inner: Arc<dyn Provider>,
    tools: Mutex<Option<Vec<String>>>,
    message_ids: Mutex<Vec<Option<MessageId>>>,
}

impl RecordingProvider {
    /// Wrap `inner`.
    #[must_use]
    pub fn new(inner: Arc<dyn Provider>) -> Self {
        Self {
            inner,
            tools: Mutex::new(None),
            message_ids: Mutex::new(Vec::new()),
        }
    }

    /// The tool ids of the most recent request.
    #[must_use]
    pub fn tool_ids(&self) -> Option<Vec<String>> {
        lock_fake(&self.tools).clone()
    }

    /// Whether a request carrying `message_id` has reached the provider.
    #[must_use]
    pub fn served_message(&self, message_id: MessageId) -> bool {
        lock_fake(&self.message_ids).contains(&Some(message_id))
    }
}

impl Provider for RecordingProvider {
    fn id(&self) -> rsia_extension::ProviderId {
        self.inner.id()
    }

    fn complete<'a>(
        &'a self,
        req: CompletionRequest,
        sink: &'a dyn DeltaSink,
        ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        *lock_fake(&self.tools) = Some(
            req.tools
                .iter()
                .map(|tool| tool.id.as_str().to_owned())
                .collect(),
        );
        lock_fake(&self.message_ids).extend(req.messages.iter().map(|message| Some(message.id)));
        let inner = Arc::clone(&self.inner);
        Box::pin(async move { inner.complete(req, sink, ctx).await })
    }
}

/// Latest-run lookup for tests that know the job, not the run id.
pub trait CronRunFor {
    /// The newest run of `job_id`, if any.
    ///
    /// # Errors
    ///
    /// Returns the storage error for an unreadable run.
    fn cron_run_for(&self, job_id: CronJobId) -> Result<Option<CronRunRow>, StorageError>;
}

impl CronRunFor for SqliteIndex {
    fn cron_run_for(&self, job_id: CronJobId) -> Result<Option<CronRunRow>, StorageError> {
        Ok(self.cron_runs(job_id, None, 1)?.into_iter().next())
    }
}

/// One real data root and the cron service under test.
pub struct CronHarness {
    pub index: Arc<SqliteIndex>,
    pub cron: Arc<CronService>,
    pub clock: Arc<TestClock>,
    pub registry: Arc<TestRegistry>,
    pub config: Arc<ConfigService>,
    pub connections: Arc<ConnectionSenders>,
    pub paths: DataPaths,
    pub delivery: Arc<HarnessDelivery>,
    pub sleeper: Arc<RecordingSleeper>,
    pub shell_executor: Arc<FakeShellExecutor>,
    pub archive: Arc<rsia_daemon::cron::CronShellArchive>,
    pub log: Arc<DaemonLog>,
    channels: Option<Arc<ChannelService>>,
    channel_adapters: BTreeMap<BotKey, Arc<FakeAdapter>>,
    router: Option<Router>,
    routed_connection: Option<ConnectionContext>,
    notifications: Option<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Notification>>>,
    _root: Option<TempDir>,
    _project: Option<TempDir>,
    _channel_roots: Vec<TempDir>,
    session: SessionId,
    last_created: Mutex<Option<CronJobId>>,
    real_turns: Option<Fixture>,
    recording: Option<Arc<RecordingProvider>>,
}

impl Default for CronHarness {
    fn default() -> Self {
        Self::new()
    }
}

impl CronHarness {
    /// A harness whose clock starts at 0.
    #[must_use]
    pub fn new() -> Self {
        Self::new_at(0)
    }

    /// A harness whose clock starts at `ms`.
    #[must_use]
    pub fn new_at(ms: i64) -> Self {
        Self::build(ms, 30_000, 4, FakeDelivery::immediate(), false)
    }

    /// A harness with a chosen poll interval, run cap, and delivery sink.
    #[must_use]
    pub fn with_config(
        poll_interval_ms: u64,
        max_concurrent_runs: u32,
        delivery: FakeDelivery,
    ) -> Self {
        Self::build(0, poll_interval_ms, max_concurrent_runs, delivery, false)
    }

    /// A harness whose ticker sleeps in real time, so a test can observe how
    /// often the loop wakes.
    #[must_use]
    pub fn with_waiting_config(
        poll_interval_ms: u64,
        max_concurrent_runs: u32,
        delivery: FakeDelivery,
    ) -> Self {
        Self::build(0, poll_interval_ms, max_concurrent_runs, delivery, true)
    }

    /// A harness whose cron deliveries start real scripted turns.
    pub async fn with_real_turns() -> Self {
        let done = ScriptedTurn::Text {
            chunks: vec!["ok".into()],
            delay: None,
        };
        Self::with_real_turn_script(vec![done; 16]).await
    }

    /// A harness whose shell deliveries run through [`FakeShellExecutor`].
    ///
    /// The fake starts with a zero-status run with no output; tests replace it
    /// with [`FakeShellExecutor::set_outcome`] before the first tick.
    #[must_use]
    pub fn with_shell() -> Self {
        let harness = Self::new();
        harness.install_shell_sink();
        harness
    }

    /// Install the shell sink over the harness collaborators.
    ///
    /// The cron service holds the same `Arc<HarnessDelivery>`, so the sink is
    /// visible to every delivery started afterwards.
    pub fn install_shell_sink(&self) {
        let shell = Arc::new(rsia_daemon::cron::ShellDelivery::new(
            Arc::clone(&self.shell_executor) as Arc<dyn ShellExecutor>,
            Arc::clone(&self.archive),
            Arc::clone(&self.config),
            self.clock.clone(),
            self.channels.clone(),
            Arc::clone(&self.log),
        ));
        self.delivery.install_shell(shell);
    }

    /// A harness whose first client turn stays open until cancelled.
    pub async fn with_real_turns_holding() -> Self {
        let hold = ScriptedTurn::TextThenHang {
            chunks: vec!["holding".into()],
        };
        let done = ScriptedTurn::Text {
            chunks: vec!["ok".into()],
            delay: None,
        };
        let mut script = vec![hold];
        script.extend(vec![done; 15]);
        Self::with_real_turn_script(script).await
    }

    /// A harness whose cron turns fail at the provider.
    pub async fn with_real_turns_failing() -> Self {
        let failed = ScriptedTurn::Error(ProviderError::InternalError);
        Self::with_real_turn_script(vec![failed; 16]).await
    }

    /// A real-turn harness with one Telegram bot, `pa`, attached to the cron
    /// sink.
    pub async fn with_channel() -> Self {
        Self::with_channel_bots(vec![named_telegram_bot("pa")]).await
    }

    /// A real-turn harness with two Telegram bots, `pa` and `pb`.
    pub async fn with_two_telegram_bots() -> Self {
        Self::with_channel_bots(vec![named_telegram_bot("pa"), named_telegram_bot("pb")]).await
    }

    async fn with_channel_bots(bots: Vec<rsia_daemon::channel::settings::BotSettings>) -> Self {
        let mut harness = Self::with_real_turns().await;
        harness.attach_channel_runtime(bots);
        harness
            .channels
            .as_ref()
            .expect("the channel service is attached")
            .start()
            .await;
        harness
    }

    fn attach_channel_runtime(&mut self, bots: Vec<rsia_daemon::channel::settings::BotSettings>) {
        let fixture = self
            .real_turns
            .as_ref()
            .expect("the channel harness runs real turns");
        let (service, adapters, roots) = build_channel_runtime(fixture, bots);
        self.delivery
            .real()
            .expect("the real sink is installed")
            .attach_channels(&service);
        self.channels = Some(service);
        self.channel_adapters = adapters;
        self._channel_roots = roots;
        self.install_shell_sink();
    }

    /// A real-turn harness with a router over the same cron service.
    pub async fn routed() -> Self {
        let mut harness = Self::with_real_turns().await;
        harness.install_router(false);
        harness
    }

    /// The same harness with the routed connection's notification receiver.
    pub async fn routed_with_notifications() -> Self {
        let mut harness = Self::with_real_turns().await;
        harness.install_router(true);
        harness
    }

    fn install_router(&mut self, with_notifications: bool) {
        let router = {
            let fixture = self
                .real_turns
                .as_ref()
                .expect("the routed harness runs real turns");
            let (shutdown, _receiver) = tokio::sync::watch::channel(false);
            let (outbound, inbound) = NotificationQueue::channel();
            fixture.connections.register(99, outbound.clone());
            let routed = ConnectionContext::new(99, outbound);
            if with_notifications {
                // A hub slot whose receiver is dropped is closed on the first
                // committed event; the scheduled close then perturbs the
                // current-thread forced-run completion, so subscribe only when
                // this harness will drain the queue.
                fixture.subscribe_conn(&routed, fixture.session);
            }
            let shared = Arc::new(DaemonShared {
                paths: fixture.paths.clone(),
                started_at: std::time::Instant::now(),
                protocol_version: rsia_daemon::DAEMON_PROTOCOL_VERSION,
                index: Arc::clone(&fixture.index),
                registry: Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
                shutdown,
                log: Arc::clone(&fixture.runtime.log),
                config: Arc::clone(&fixture.config),
                provider_builder: Arc::clone(&fixture.provider_builder),
                provider_test_cache: Arc::new(rsia_daemon::provider_test::TestCache::new()),
                workspace_leases: Arc::clone(&fixture.leases),
                write_authorizations: Some(Arc::clone(&fixture.runtime.write_authorizations)),
                turn: Some(Arc::clone(&fixture.runtime)),
                estop: Arc::new(rsia_daemon::estop::EstopService::new(
                    Arc::clone(&fixture.index),
                    Arc::new(SystemClock),
                )),
                sandbox: Arc::clone(&fixture.sandbox),
                host_probe: "unavailable: test".to_owned(),
                sandbox_proxy: Arc::clone(&fixture.sandbox_proxy),
                secrets: Arc::clone(&fixture.secrets),
                oauth: Arc::new(rsia_provider::oauth::OAuthTokenManager::disabled()),
                connections: Arc::clone(&fixture.connections),
                attachment_hub: Arc::clone(&fixture.attachment_hub),
                mcp: Arc::clone(&fixture.runtime.mcp),
                channel: None,
                cron: Some(Arc::clone(&self.cron)),
            });
            if with_notifications {
                self.notifications = Some(tokio::sync::Mutex::new(inbound));
            }
            self.routed_connection = Some(routed);
            Router::from_catalog(shared)
        };
        self.router = Some(router);
    }

    /// Dispatch one method through the production router.
    ///
    /// # Errors
    ///
    /// Returns the router's `ErrorObject` unchanged.
    pub async fn dispatch(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObject> {
        self.router
            .as_ref()
            .expect("the routed harness is installed")
            .dispatch(
                method,
                params,
                self.routed_connection
                    .as_ref()
                    .expect("the routed connection is installed"),
            )
            .await
    }

    /// The next notification the routed connection received.
    pub async fn next_notification(&self) -> Notification {
        tokio::time::timeout(
            Duration::from_secs(5),
            self.notifications
                .as_ref()
                .expect("the notification harness is installed")
                .lock()
                .await
                .recv(),
        )
        .await
        .expect("a notification arrives")
        .expect("the notification channel stays open")
    }

    /// A harness whose cron deliveries start `turns`, in order.
    pub async fn with_real_turn_script(turns: Vec<ScriptedTurn>) -> Self {
        Self::with_real_turn_script_and_poll(turns, 30_000).await
    }

    /// A real-turn harness with a chosen ticker poll interval.
    pub async fn with_real_turn_script_and_poll(
        turns: Vec<ScriptedTurn>,
        poll_interval_ms: u64,
    ) -> Self {
        let scripted = Arc::new(ScriptedProvider::new(turns));
        let recording = Arc::new(RecordingProvider::new(
            Arc::clone(&scripted) as Arc<dyn Provider>
        ));
        let (announcer, events) = rsia_daemon::CronEventAnnouncer::channel();
        let fixture = Fixture::new_with_any_provider_and_announcer(
            recording.clone(),
            announcer as Arc<dyn rsia_daemon::EventAnnouncer>,
        );
        let paths = fixture.paths.clone();
        let index = Arc::clone(&fixture.index);
        let registry = fixture.registry.clone() as Arc<dyn Registry>;
        let config = Arc::clone(&fixture.config);
        let connections = Arc::clone(&fixture.connections);
        let session = fixture.session;
        let clock = Arc::new(TestClock::new(0));
        let sleeper = Arc::new(RecordingSleeper::real());
        let turns = Arc::new(fixture.handler());
        let daemon_delivery = Arc::new(DaemonCronDelivery::new(
            Arc::clone(&fixture.runtime),
            turns,
            Arc::clone(&fixture.runtime.clock),
            sleeper.clone(),
        ));
        let delivery = Arc::new(HarnessDelivery {
            fake: None,
            real: Some(daemon_delivery),
            shell: std::sync::OnceLock::new(),
        });
        let archive = Arc::new(rsia_daemon::cron::CronShellArchive::new(&paths));
        let log = Arc::new(DaemonLog::open(&paths.logs).expect("daemon log"));
        let cron = CronService::new(CronServiceDeps {
            paths: paths.clone(),
            index: Arc::clone(&index),
            registry,
            clock: clock.clone(),
            log: Arc::clone(&log),
            config: Arc::clone(&config),
            connections: connections.clone(),
            poll_interval_ms,
            delivery: delivery.clone(),
            archive: Arc::clone(&archive),
            sleeper: sleeper.clone(),
            events: Some(events),
        });
        cron.start_observer_pump_for_tests();
        Self {
            index,
            cron,
            clock,
            registry: Arc::clone(&fixture.registry),
            config,
            connections,
            paths,
            delivery,
            sleeper,
            shell_executor: Arc::new(FakeShellExecutor::new(shell_outcome(0, "", ""))),
            archive,
            log,
            channels: None,
            channel_adapters: BTreeMap::new(),
            router: None,
            routed_connection: None,
            notifications: None,
            _root: None,
            _project: None,
            _channel_roots: Vec::new(),
            session,
            last_created: Mutex::new(None),
            real_turns: Some(fixture),
            recording: Some(recording),
        }
    }

    fn build(
        ms: i64,
        poll_interval_ms: u64,
        max_concurrent_runs: u32,
        delivery: FakeDelivery,
        waiting: bool,
    ) -> Self {
        let root = tempfile::Builder::new()
            .prefix("rsia-cron-")
            .tempdir_in("/tmp")
            .expect("temporary data root under /tmp");
        let env = PlatformEnv {
            platform: Platform::Unix,
            home: Some(root.path().to_path_buf()),
            local_app_data: None,
            rsia_home: None,
        };
        let paths = resolve_with(
            &Overrides {
                root: Some(root.path().to_path_buf()),
                socket: None,
            },
            &env,
        )
        .expect("test layout");
        std::fs::create_dir_all(&paths.root).expect("data root");
        std::fs::write(
            paths.root.join("config.toml"),
            format!(
                "[cron]\nenabled = true\nmax_concurrent_runs = {max_concurrent_runs}\n\
                 poll_interval_ms = {poll_interval_ms}\n"
            ),
        )
        .expect("config.toml");

        let index = Arc::new(SqliteIndex::open(&paths.db).expect("index"));
        let registry = Arc::new(RegistryService::open(paths.clone()).expect("registry"));
        let agent = rsia_protocol::AgentId::parse("agent-a").expect("agent id");
        rsia_testkit::seed_agent(
            registry.as_ref(),
            agent.clone(),
            rsia_testkit::agent_config(agent.clone(), "Scout"),
        )
        .expect("agent");
        let project = tempfile::Builder::new()
            .prefix("rsia-cron-project-")
            .tempdir_in("/tmp")
            .expect("project root");
        let workspace = registry
            .register_workspace(RegisterWorkspace {
                path: project.path().to_path_buf(),
                to: None,
                id: None,
                name: None,
                mode: None,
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
        let session = created.session_id;

        let log = Arc::new(DaemonLog::open(&paths.logs).expect("daemon log"));
        let config = Arc::new(ConfigService::open(ConfigServiceDeps {
            paths: paths.clone(),
            store: Arc::clone(&index) as Arc<dyn PublicationStore>,
            registry: Some(registry.clone() as Arc<dyn rsia_storage::registry::Registry>),
            builder: Arc::new(NoProvider),
            clock: Arc::new(SystemClock),
            log: Arc::clone(&log),
            env: Arc::new(BTreeMap::new()),
            writer: Arc::new(rsia_storage::paths::PlatformFs) as Arc<dyn PublicationWriter>,
        }));
        config.reconcile_startup().expect("config reconciles");

        let clock = Arc::new(TestClock::new(ms));
        let connections = Arc::new(ConnectionSenders::new());
        let delivery = Arc::new(HarnessDelivery {
            fake: Some(Arc::new(delivery)),
            real: None,
            shell: std::sync::OnceLock::new(),
        });
        let archive = Arc::new(rsia_daemon::cron::CronShellArchive::new(&paths));
        let sleeper = Arc::new(if waiting {
            RecordingSleeper::real()
        } else {
            RecordingSleeper::default()
        });
        let cron = CronService::new(CronServiceDeps {
            paths: paths.clone(),
            index: Arc::clone(&index),
            registry: registry.clone(),
            clock: clock.clone(),
            log: Arc::clone(&log),
            config: Arc::clone(&config),
            connections: Arc::clone(&connections),
            poll_interval_ms,
            delivery: delivery.clone(),
            archive: Arc::clone(&archive),
            sleeper: sleeper.clone(),
            events: None,
        });
        Self {
            index,
            cron,
            clock,
            registry,
            config,
            connections,
            paths,
            delivery,
            sleeper,
            shell_executor: Arc::new(FakeShellExecutor::new(shell_outcome(0, "", ""))),
            archive,
            log,
            channels: None,
            channel_adapters: BTreeMap::new(),
            router: None,
            routed_connection: None,
            notifications: None,
            _root: Some(root),
            _project: Some(project),
            _channel_roots: Vec::new(),
            session,
            last_created: Mutex::new(None),
            real_turns: None,
            recording: None,
        }
    }

    /// The fixed session every management test creates under.
    #[must_use]
    pub fn session(&self) -> SessionId {
        self.session
    }

    fn remember_created(&self, id: CronJobId) {
        *lock_fake(&self.last_created) = Some(id);
    }

    /// The id of the most recently created job.
    #[must_use]
    pub fn last_created_id(&self) -> CronJobId {
        lock_fake(&self.last_created).expect("a job was created")
    }

    /// Move the controllable wall clock.
    pub fn set_clock(&self, millis: i64) {
        self.clock.set(millis);
    }

    /// A second active session bound to the same agent and workspace.
    #[must_use]
    pub fn new_session(&self) -> SessionId {
        let current = self
            .registry
            .get_session(self.session)
            .expect("the harness session exists");
        self.registry
            .create_session(CreateSession {
                agent_id: current.agent_id,
                workspace_id: Some(current.workspace_id),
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
            .expect("a second session")
            .session_id
    }

    /// Create a job with the harness's default title, prompt, and session.
    ///
    /// # Errors
    ///
    /// Returns the service error for an invalid rule.
    pub async fn create(&self, rule: CronRule) -> Result<CronView, DomainError> {
        let view = self
            .cron
            .create(
                &CronPrincipal::Operator,
                CronCreate {
                    title: "job".into(),
                    payload: CronPayload::Agent {
                        prompt: "ping".into(),
                    },
                    rule,
                    delivery: None,
                    session_id: Some(self.session),
                    paused: false,
                },
            )
            .await?;
        self.remember_created(view.id);
        Ok(view)
    }

    /// Create a job with an explicit title and prompt.
    ///
    /// # Errors
    ///
    /// Returns the service error for an invalid title or prompt.
    pub async fn try_create(&self, title: &str, prompt: &str) -> Result<CronView, DomainError> {
        let view = self
            .cron
            .create(
                &CronPrincipal::Operator,
                CronCreate {
                    title: title.into(),
                    payload: CronPayload::Agent {
                        prompt: prompt.into(),
                    },
                    rule: CronRule::Every { every_seconds: 60 },
                    delivery: None,
                    session_id: Some(self.session),
                    paused: false,
                },
            )
            .await?;
        self.remember_created(view.id);
        Ok(view)
    }

    /// Wait until the fake shell executor has received a command.
    pub async fn wait_for_shell_start(&self) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if !self.shell_executor.commands().is_empty() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the shell run starts");
    }

    /// Wait until no shell run is in flight.
    pub async fn wait_until_shells_idle(&self) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if self.cron.shell_runs_in_flight() == 0 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the shell runs settle");
    }

    /// Create a shell job with the harness's default title and session.
    ///
    /// # Errors
    ///
    /// Returns the service error for an invalid command or delivery.
    pub async fn create_shell(
        &self,
        command: &str,
        delivery: Option<CronDelivery>,
    ) -> Result<CronView, DomainError> {
        let view = self
            .cron
            .create(
                &CronPrincipal::Operator,
                CronCreate {
                    title: "shell".into(),
                    payload: CronPayload::Shell {
                        command: command.into(),
                        output_format: None,
                        timeout_seconds: None,
                    },
                    rule: CronRule::Every { every_seconds: 60 },
                    delivery,
                    session_id: Some(self.session),
                    paused: false,
                },
            )
            .await?;
        self.remember_created(view.id);
        Ok(view)
    }

    /// Create a shell job with explicit output overrides.
    ///
    /// # Errors
    ///
    /// Returns the service error for an invalid command or delivery.
    pub async fn create_shell_with(
        &self,
        command: &str,
        format: rsia_protocol::CronShellOutputFormat,
        timeout_seconds: u32,
    ) -> Result<CronView, DomainError> {
        let view = self
            .cron
            .create(
                &CronPrincipal::Operator,
                CronCreate {
                    title: "shell".into(),
                    payload: CronPayload::Shell {
                        command: command.into(),
                        output_format: Some(format),
                        timeout_seconds: Some(timeout_seconds),
                    },
                    rule: CronRule::Every { every_seconds: 60 },
                    delivery: None,
                    session_id: Some(self.session),
                    paused: false,
                },
            )
            .await?;
        self.remember_created(view.id);
        Ok(view)
    }

    /// Edit one job's payload through the service.
    ///
    /// # Errors
    ///
    /// Returns the service error for a stale revision or invalid payload.
    pub async fn update_payload(
        &self,
        id: CronJobId,
        expected: u32,
        payload: CronPayload,
    ) -> Result<CronUpdateResult, DomainError> {
        self.cron
            .update(
                &CronPrincipal::Operator,
                CronUpdate {
                    id,
                    expected_revision: expected,
                    title: None,
                    payload: Some(payload),
                    rule: None,
                    delivery: None,
                    status: None,
                },
            )
            .await
    }

    /// List one page filtered by payload kind.
    ///
    /// # Errors
    ///
    /// Returns the service error unchanged.
    pub async fn list_by_kind(
        &self,
        kind: rsia_protocol::CronPayloadKind,
    ) -> Result<Page<CronSummary>, DomainError> {
        self.cron
            .list(&CronPrincipal::Operator, None, Some(kind), None, None, 10)
            .await
    }

    /// Edit a job's rule and/or status.
    ///
    /// # Errors
    ///
    /// Returns the service error for a stale revision or invalid input.
    pub async fn update(
        &self,
        id: CronJobId,
        expected: u32,
        rule: Option<CronRule>,
        status: Option<CronJobStatus>,
    ) -> Result<CronUpdateResult, DomainError> {
        self.cron
            .update(
                &CronPrincipal::Operator,
                CronUpdate {
                    id,
                    expected_revision: expected,
                    title: None,
                    payload: None,
                    rule,
                    delivery: None,
                    status,
                },
            )
            .await
    }

    /// Set one job's status.
    ///
    /// # Errors
    ///
    /// Returns the service error for a stale revision or a non-status write.
    pub async fn set_status(
        &self,
        id: CronJobId,
        expected: u32,
        status: CronJobStatus,
    ) -> Result<CronUpdateResult, DomainError> {
        self.update(id, expected, None, Some(status)).await
    }

    /// Move the clock to `ms` and read `cron.status`.
    pub async fn status_at(&self, ms: i64) -> CronStatusView {
        self.clock.set(ms);
        self.cron.status().await.expect("cron status")
    }

    /// Record a successful tick at `ms`.
    pub fn set_heartbeat(&self, ms: i64) {
        self.cron.note_tick(Timestamp::from_millis(ms));
    }

    /// Start the observer pump, ticker, and config watch.
    pub async fn start(&self) {
        self.cron.start().await;
    }

    /// Stop the ticker, config watch, and observer pump.
    pub async fn shutdown(&self) {
        self.cron.shutdown().await;
    }

    /// Engage the global emergency stop.
    pub fn engage_estop(&self) {
        let value = serde_json::json!({ "engaged": true, "scope": "global" });
        self.index
            .with_connection(|conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO runtime_security_state (\"key\", value_json) \
                     VALUES ('estop', ?1)",
                    rusqlite::params![value.to_string()],
                )
            })
            .expect("engage estop");
    }

    /// Release the global emergency stop.
    pub fn release_estop(&self) {
        self.index
            .with_connection(|conn| {
                conn.execute(
                    "DELETE FROM runtime_security_state WHERE \"key\" = 'estop'",
                    [],
                )
            })
            .expect("release estop");
    }

    /// Every run row of `job_id`, newest first.
    #[must_use]
    pub fn runs(&self, job_id: CronJobId) -> Vec<CronRunRow> {
        self.index
            .cron_runs(job_id, None, 1_000)
            .expect("the run table reads")
    }

    /// The stored `next_run_at` of `job_id`.
    #[must_use]
    pub fn next_run_at(&self, job_id: CronJobId) -> Timestamp {
        self.index
            .cron_job(job_id)
            .expect("the job table reads")
            .expect("the job exists")
            .next_run_at
    }

    /// Create an `every` job for the harness's session.
    ///
    /// # Errors
    ///
    /// Returns the service error for an invalid interval.
    pub async fn create_every(&self, every_seconds: u64) -> Result<CronView, DomainError> {
        self.create(CronRule::Every { every_seconds }).await
    }

    /// Create an `every` job for `session`.
    ///
    /// # Errors
    ///
    /// Returns the service error for an invalid interval or unknown session.
    pub async fn create_every_for(
        &self,
        session: SessionId,
        every_seconds: u64,
    ) -> Result<CronView, DomainError> {
        let view = self
            .cron
            .create(
                &CronPrincipal::Operator,
                CronCreate {
                    title: "job".into(),
                    payload: CronPayload::Agent {
                        prompt: "ping".into(),
                    },
                    rule: CronRule::Every { every_seconds },
                    delivery: None,
                    session_id: Some(session),
                    paused: false,
                },
            )
            .await?;
        self.remember_created(view.id);
        Ok(view)
    }

    /// Run one tick at `ms` and wait for every spawned run to settle.
    pub async fn tick_at(&self, ms: i64) -> TickReport {
        self.clock.set(ms);
        let report = self.cron.tick(Timestamp::from_millis(ms)).await;
        if self.real_turns.is_some() {
            return report;
        }
        self.delivery.release_all();
        self.cron.wait_for_runs().await;
        report
    }

    /// Run one tick at `ms` and return after the claim phase.
    pub async fn tick_claim_at(&self, ms: i64) -> TickReport {
        self.clock.set(ms);
        let report = self.cron.tick(Timestamp::from_millis(ms)).await;
        let wanted = report.claimed as usize;
        if wanted == 0 || !self.delivery.holds_deliveries() {
            return report;
        }
        for _ in 0..1_000 {
            if self.delivery.in_flight_total() >= wanted {
                return report;
            }
            tokio::task::yield_now().await;
        }
        panic!(
            "only {} of {wanted} claimed deliveries started",
            self.delivery.in_flight_total()
        );
    }

    /// Release one held delivery for `session`.
    pub fn release_one(&self, session: SessionId) {
        self.delivery.release_one(session);
    }

    /// Release every held delivery.
    pub fn release_all(&self) {
        self.delivery.release_all();
    }

    /// Run `startup(now)` and wait for every catch-up delivery.
    pub async fn startup_at(&self, ms: i64) -> rsia_daemon::StartupReport {
        self.clock.set(ms);
        let report = self.cron.startup(Timestamp::from_millis(ms)).await;
        self.delivery.release_all();
        self.cron.wait_for_runs().await;
        report
    }

    /// Run `recover(now)` and wait for any retry delivery it starts.
    pub async fn recover_at(&self, ms: i64) -> rsia_daemon::RecoveryReport {
        self.clock.set(ms);
        let report = self.cron.recover(Timestamp::from_millis(ms)).await;
        self.delivery.release_all();
        self.cron.wait_for_runs().await;
        report
    }

    /// Create a one-shot job at `millis`.
    ///
    /// # Errors
    ///
    /// Returns the service error for an out-of-range instant.
    pub async fn create_at(&self, millis: i64) -> Result<CronView, DomainError> {
        let at = jiff::Timestamp::from_millisecond(millis)
            .expect("a representable instant")
            .to_string();
        self.create(CronRule::At { at }).await
    }

    /// Claim `scheduled_at` and leave the run unfinished, simulating a crash.
    pub fn claim_without_finish(&self, id: CronJobId, scheduled_at: i64) {
        let job = self.index.cron_job(id).unwrap().expect("job");
        let advance = match job.rule {
            Some(CronRule::At { .. }) => CronAdvance::Complete,
            _ => CronAdvance::Next(Timestamp::from_millis(scheduled_at)),
        };
        let claim = self
            .index
            .cron_claim(
                id,
                Timestamp::from_millis(scheduled_at),
                advance,
                Timestamp::from_millis(scheduled_at),
            )
            .unwrap();
        assert!(matches!(claim, CronClaim::Claimed(_)), "{claim:?}");
    }

    /// Insert one extra active job whose stored rule is `json`.
    pub fn corrupt_rule(&self, json: &str) {
        let id = CronJobId::new();
        self.index
            .with_connection(|conn| {
                conn.execute(
                    "INSERT INTO cron_jobs \
                     (id, owner, agent_id, title, prompt, rule_kind, rule_json, next_run_at, \
                      status, delivery_kind, session_id, created_at, updated_at, revision) \
                     VALUES (?1, 'local', 'agent-a', 'bad', 'ping', 'every', ?2, 60000, \
                             'active', 'session', ?3, 0, 0, 1)",
                    rusqlite::params![id.to_string(), json, self.session.to_string()],
                )
            })
            .expect("corrupt rule");
        self.remember_created(id);
    }

    /// Rewrite `config.toml` with one mutated `[cron]` table and apply it.
    pub fn apply_config(&self, f: impl FnOnce(&mut CronConfig)) {
        let mut cron = self
            .config
            .snapshot()
            .0
            .deployment
            .cron
            .clone()
            .unwrap_or_default();
        f(&mut cron);
        let zone = cron
            .time_zone
            .as_ref()
            .map(|zone| format!("time_zone = \"{zone}\"\n"))
            .unwrap_or_default();
        let text = format!(
            "[cron]\n{zone}enabled = {}\nmax_concurrent_runs = {}\npoll_interval_ms = {}\n\
             [cron.shell]\ndefault_timeout_seconds = {}\nmax_output_bytes = {}\n",
            cron.enabled,
            cron.max_concurrent_runs,
            cron.poll_interval_ms,
            cron.shell.default_timeout_seconds,
            cron.shell.max_output_bytes
        );
        std::fs::write(self.paths.root.join("config.toml"), text).expect("config.toml");
        self.config
            .apply(ConfigApplyRequest {
                generation: None,
                dry_run: false,
                content: None,
                expected_version: None,
            })
            .expect("config apply");
    }

    fn fixture(&self) -> &Fixture {
        self.real_turns
            .as_ref()
            .expect("the harness runs real turns")
    }

    /// Every persisted message of `session`, in log order.
    #[must_use]
    pub fn messages(&self, session: SessionId) -> Vec<SessionMessage> {
        let fixture = self.fixture();
        fixture
            .store
            .read_from(session, 0, 10_000)
            .expect("the session log reads")
            .into_iter()
            .filter_map(|event| match event.event {
                SessionEvent::Message(message) => Some(message),
                _ => None,
            })
            .collect()
    }

    /// Every message of `session` from index `since` onward.
    #[must_use]
    pub fn messages_after(&self, session: SessionId, since: usize) -> Vec<SessionMessage> {
        self.messages(session).into_iter().skip(since).collect()
    }

    /// The newest `user` message in the session log.
    #[must_use]
    pub fn last_user_message(&self, session: SessionId) -> Option<SessionMessage> {
        self.messages(session)
            .into_iter()
            .rfind(|message| message.role == MessageRole::User)
    }

    /// The newest message the cron producer appended to `session`.
    #[must_use]
    pub fn last_cron_message(&self, session: SessionId) -> Option<SessionMessage> {
        self.messages(session)
            .into_iter()
            .rfind(|message| message.source.producer == "cron")
    }

    /// The tool ids the provider last saw, visible or not.
    #[must_use]
    pub fn visible_tool_ids(&self) -> Vec<String> {
        self.recording
            .as_ref()
            .expect("the recording provider is installed")
            .tool_ids()
            .unwrap_or_default()
    }

    /// The tool ids the provider last offered a child turn.
    ///
    /// The isolated harness runs no other turn before the child, so the
    /// recording provider's last request is the child's frozen tool view.
    #[must_use]
    pub fn visible_tool_ids_for_child(&self) -> Vec<String> {
        self.visible_tool_ids()
    }

    /// The tool ids the last real turn offered the model.
    pub async fn visible_tool_ids_for_last_turn(&self) -> Vec<String> {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(ids) = self.recording.as_ref().and_then(|r| r.tool_ids()) {
                    return ids;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the provider serves the cron turn")
    }

    /// The registry status of the fixed session.
    #[must_use]
    pub fn session_status(&self) -> SessionStatus {
        self.registry
            .get_session(self.session)
            .expect("the harness session exists")
            .status
    }

    /// The turn currently open on the fixed session, if any.
    #[must_use]
    pub fn active_turn(&self) -> Option<TurnId> {
        self.fixture().runtime.active.active(self.session)
    }

    /// The turn currently open on `session`, if any.
    #[must_use]
    pub fn active_turn_of(&self, session: SessionId) -> Option<TurnId> {
        self.fixture().runtime.active.active(session)
    }

    /// Wait for the fixed session to have an open turn and return its id.
    pub async fn wait_for_active_turn(&self) -> TurnId {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(turn) = self.active_turn() {
                    return turn;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the session opens a turn")
    }

    async fn start_client_turn_with_message(&self, text: &str) -> (TurnId, MessageId) {
        let fixture = self.fixture();
        let (params, message) = user_message(text);
        let receipt = fixture
            .handler()
            .handle(params, &RequestMeta::default(), &fixture.conn())
            .await
            .expect("the client turn starts");
        (receipt_turn_id(&receipt), message)
    }

    /// Start one real client turn with `text` and return its id.
    pub async fn start_client_turn(&self, text: &str) -> TurnId {
        self.start_client_turn_with_message(text).await.0
    }

    /// Start a client turn that stays open until [`Self::finish_client_turn`].
    pub async fn start_client_turn_and_hold(&self) -> TurnId {
        let recording = self
            .recording
            .as_ref()
            .expect("the recording provider is installed");
        let (turn, message) = self.start_client_turn_with_message("hold").await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.active_turn() != Some(turn) {
                tokio::task::yield_now().await;
            }
            // The registration exists before the provider call. Waiting for the
            // request carrying this turn's input message proves the scripted
            // turn is the one hanging, so cancelling it cannot leave the
            // script's head intact for the next cron turn.
            while !recording.served_message(message) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the client turn is open");
        turn
    }

    /// Cancel one turn through the real `turn.cancel` handler.
    pub async fn cancel_turn(&self, turn_id: TurnId) {
        let fixture = self.fixture();
        let conn = fixture.conn();
        fixture
            .cancel_handler()
            .handle(
                serde_json::json!({ "turn_id": turn_id }),
                &RequestMeta::default(),
                &conn,
            )
            .await
            .expect("turn.cancel is served");
    }

    /// Cancel `turn_id` and wait for the session to go idle.
    pub async fn finish_client_turn(&self, turn_id: TurnId) {
        self.cancel_turn(turn_id).await;
        tokio::time::timeout(Duration::from_secs(20), async {
            while self.active_turn() == Some(turn_id) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the cancelled turn leaves the active registry");
    }

    /// Wait until the fixed session has no open turn.
    pub async fn wait_idle(&self) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.active_turn().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the session returns to idle");
    }

    /// Wait for the cron producer's message to appear in the session log.
    pub async fn wait_for_cron_message(&self) -> SessionMessage {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(message) = self.last_cron_message(self.session) {
                    return message;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the cron message is appended")
    }

    /// The newest run of `job_id`.
    #[must_use]
    pub fn last_run(&self, job_id: CronJobId) -> CronRunRow {
        self.index
            .cron_run_for(job_id)
            .expect("the run table reads")
            .expect("the job has a run")
    }

    /// The newest run's id.
    #[must_use]
    pub fn last_run_id(&self, job_id: CronJobId) -> i64 {
        self.last_run(job_id).id
    }

    /// Every `cron.fire` record the daemon log currently holds.
    #[must_use]
    pub fn fire_records(&self) -> Vec<String> {
        let path = self.paths.logs.join("daemon.log");
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains("cron.fire"))
            .map(str::to_owned)
            .collect()
    }

    /// Wait for at least `minimum` fire records and return them.
    pub async fn wait_for_fire_records(&self, minimum: usize) -> Vec<String> {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let records = self.fire_records();
                if records.len() >= minimum {
                    return records;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the daemon log records the fire")
    }

    /// The last `turn.end` event in the fixed session's log, if any.
    #[must_use]
    pub fn last_turn_id_opt(&self) -> Option<TurnId> {
        let fixture = self.fixture();
        fixture
            .store
            .read_from(fixture.session, 0, 10_000)
            .expect("the session log reads")
            .into_iter()
            .rev()
            .find_map(|event| match event.event {
                SessionEvent::TurnEnd { turn_id, .. } => Some(turn_id),
                _ => None,
            })
    }

    /// The last `turn.end` event's turn id.
    #[must_use]
    pub fn last_turn_id(&self) -> TurnId {
        self.last_turn_id_opt().expect("the session has a turn end")
    }

    /// Wait until the newest run of `job_id` has an execution axis.
    pub async fn wait_for_turn(&self, job_id: CronJobId) -> CronRunRow {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Some(run) = self
                    .index
                    .cron_run_for(job_id)
                    .expect("the run table reads")
                    && run.execution.is_some()
                {
                    return run;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the cron turn settles")
    }

    /// Wait until the newest run's turn has ended and return that turn id.
    pub async fn wait_for_turn_id(&self, job_id: CronJobId) -> TurnId {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let started = self
                    .index
                    .cron_run_for(job_id)
                    .expect("the run table reads")
                    .and_then(|run| run.turn_id);
                if let Some(turn_id) = started
                    && self.last_turn_id_opt() == Some(turn_id)
                {
                    return turn_id;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the cron turn ends")
    }

    /// Wait until the newest run records the turn it started.
    pub async fn wait_for_run_turn_id(&self, job_id: CronJobId) -> TurnId {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Some(turn_id) = self
                    .index
                    .cron_run_for(job_id)
                    .expect("the run table reads")
                    .and_then(|run| run.turn_id)
                {
                    return turn_id;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the cron run records its turn")
    }

    /// Tick at the job's next occurrence and wait for that run's execution.
    pub async fn tick_until_run(&self, job_id: CronJobId) {
        let job = self
            .index
            .cron_job(job_id)
            .expect("the job table reads")
            .expect("the job exists");
        self.tick_at(job.next_run_at.as_millis()).await;
        self.wait_for_turn(job_id).await;
    }

    /// Drive the observer entry directly for a fake-delivery run.
    pub async fn finish_by_observer(&self, job_id: CronJobId, reason: TurnEndReason) {
        let run = self.last_run(job_id);
        let turn_id = run.turn_id.unwrap_or_default();
        self.cron
            .finish_execution(run.id, turn_end_notice(self.session, turn_id, reason))
            .await
            .expect("the run settles");
    }

    /// Create a job that delivers into the fixed session.
    ///
    /// # Errors
    ///
    /// Returns the service error for an invalid title or prompt.
    pub async fn create_session_job(&self, prompt: &str) -> Result<CronView, DomainError> {
        let view = self
            .cron
            .create(
                &CronPrincipal::Operator,
                CronCreate {
                    title: prompt.into(),
                    payload: CronPayload::Agent {
                        prompt: prompt.into(),
                    },
                    rule: CronRule::Every { every_seconds: 60 },
                    delivery: None,
                    session_id: Some(self.session),
                    paused: false,
                },
            )
            .await?;
        self.remember_created(view.id);
        Ok(view)
    }

    /// Create a job owned by `session`.
    ///
    /// # Errors
    ///
    /// Returns the service create error.
    pub async fn create_job_for(
        &self,
        session: SessionId,
        prompt: &str,
    ) -> Result<CronView, DomainError> {
        let view = self
            .cron
            .create(
                &CronPrincipal::Operator,
                CronCreate {
                    title: prompt.into(),
                    payload: CronPayload::Agent {
                        prompt: prompt.into(),
                    },
                    rule: CronRule::Every { every_seconds: 60 },
                    delivery: None,
                    session_id: Some(session),
                    paused: false,
                },
            )
            .await?;
        self.remember_created(view.id);
        Ok(view)
    }

    /// Invoke one cron model tool for the harness session.
    ///
    /// # Errors
    ///
    /// Panics when `name` is not one of [`CRON_TOOL_NAMES`].
    pub async fn call_tool(&self, name: &str, args: serde_json::Value) -> ToolResult {
        let index = CRON_TOOL_NAMES
            .iter()
            .position(|candidate| *candidate == name)
            .expect("the name is a cron tool");
        let id = CRON_TOOL_IDS[index];
        let call = ToolCall::new(
            ToolCallId::new(),
            ToolId::new(id).expect("the id is valid"),
            args,
        );
        self.cron.execute_tool(id, self.session, call).await
    }

    /// Create a job whose prompt is `prompt`.
    ///
    /// # Errors
    ///
    /// Returns the service create error.
    pub async fn create_session_job_with_prompt(
        &self,
        prompt: &str,
    ) -> Result<CronView, DomainError> {
        self.create_session_job(prompt).await
    }

    /// Create a job whose run executes in a child session and returns to the
    /// harness session.
    ///
    /// # Errors
    ///
    /// Returns the service error for an invalid title or prompt.
    pub async fn create_isolated_job(&self, prompt: &str) -> Result<CronView, DomainError> {
        self.create_with_delivery(
            prompt,
            CronDelivery::Isolated {
                parent_session_id: self.session,
            },
        )
        .await
    }

    /// Create a channel job whose fire only enqueues `prompt`.
    ///
    /// # Errors
    ///
    /// Returns the service error for an invalid title, prompt, or target.
    pub async fn create_channel_job(
        &self,
        channel: &ChannelId,
        bot_id: Option<&str>,
        chat_id: &str,
        prompt: &str,
    ) -> Result<CronView, DomainError> {
        self.create_with_delivery(
            prompt,
            CronDelivery::Channel {
                channel: channel.clone(),
                bot_id: bot_id.map(BotId::new),
                chat_id: chat_id.to_owned(),
            },
        )
        .await
    }

    async fn create_with_delivery(
        &self,
        prompt: &str,
        delivery: CronDelivery,
    ) -> Result<CronView, DomainError> {
        let view = self
            .cron
            .create(
                &CronPrincipal::Operator,
                CronCreate {
                    title: prompt.into(),
                    payload: CronPayload::Agent {
                        prompt: prompt.into(),
                    },
                    rule: CronRule::Every { every_seconds: 60 },
                    delivery: Some(delivery),
                    session_id: Some(self.session),
                    paused: false,
                },
            )
            .await?;
        self.remember_created(view.id);
        Ok(view)
    }

    /// The session-status row for `session`.
    #[must_use]
    pub fn session_row(&self, session: SessionId) -> rsia_core::domain::Session {
        self.registry
            .get_session(session)
            .expect("the session exists")
    }

    /// Every session whose parent is `parent`.
    #[must_use]
    pub fn children_of(&self, parent: SessionId) -> Vec<SessionId> {
        self.index
            .with_connection(|conn| {
                let mut statement =
                    conn.prepare("SELECT id FROM sessions WHERE parent_session_id = ?1")?;
                let rows =
                    statement.query_map([parent.to_string()], |row| row.get::<_, String>(0))?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .expect("list child sessions")
            .into_iter()
            .map(|text| SessionId::parse(&text).expect("a stored session id"))
            .collect()
    }

    /// The child session one isolated job created.
    pub async fn child_session_for(&self, job_id: CronJobId) -> SessionId {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Some(child) = self.children_of(self.session).into_iter().next() {
                    return child;
                }
                if self
                    .index
                    .cron_run_for(job_id)
                    .expect("the run table reads")
                    .is_some_and(|run| run.execution.is_some())
                {
                    panic!("the isolated run settled without a child session");
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the isolated child is created")
    }

    /// Wait until an isolated run has settled and its child is archived.
    pub async fn wait_for_isolated(&self, job_id: CronJobId) -> CronRunRow {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let run = self
                    .index
                    .cron_run_for(job_id)
                    .expect("the run table reads")
                    .expect("the job has a run");
                if run.execution.is_some() {
                    let children = self.children_of(self.session);
                    let archived = children.iter().all(|child| {
                        self.registry
                            .get_session(*child)
                            .is_ok_and(|row| row.status == SessionStatus::Archived)
                    });
                    if archived {
                        return run;
                    }
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the isolated run settles and archives its child")
    }

    /// Set the `workspace-write` preset's approval policy.
    pub fn set_preset_approval(&self, approval: &str) {
        self.fixture().set_preset_approval(approval);
    }

    /// Register the fixture connection as the parent session's approver.
    ///
    /// The child has no approver, so an aliased child would wait here.
    pub fn register_parent_approver(&self) {
        let fixture = self.fixture();
        let connection = fixture.conn();
        fixture
            .approvals
            .router()
            .register_approver(self.session, connection.id);
    }

    /// One path inside the fixture workspace, for a tool to target.
    #[must_use]
    pub fn write_target(&self, name: &str) -> std::path::PathBuf {
        self.fixture().write_target(name)
    }

    /// The daemon log text.
    #[must_use]
    pub fn log_text(&self) -> String {
        std::fs::read_to_string(self.paths.logs.join("daemon.log")).unwrap_or_default()
    }

    /// Wait until the daemon log contains `fragment`.
    pub async fn wait_for_log_contains(&self, fragment: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                self.fixture().runtime.log.flush();
                if self.log_text().contains(fragment) {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the daemon log records the line");
    }

    /// Seed one binding and one conversation for `bot` at `target`.
    pub fn seed_conversation(
        &self,
        channel: &ChannelId,
        bot: &str,
        target_kind: TargetKind,
        peer: &str,
    ) -> SessionId {
        let binding = self
            .index
            .channel_binding(channel, &BotId::new(bot), target_kind, &PeerId::new(peer))
            .expect("read the binding")
            .map_or_else(
                || {
                    let binding = ChannelBindingRow {
                        binding_id: BindingId::new(),
                        channel_id: channel.clone(),
                        bot_id: BotId::new(bot),
                        target_kind,
                        target_id: PeerId::new(peer),
                        label: None,
                        status: BindingStatus::Normal,
                        memory_injection: MemoryInjection::On,
                        tool_profile: GroupToolProfile::Inherit,
                        shared_root: None,
                        paired_at: Timestamp::from_millis(0),
                        updated_at: Timestamp::from_millis(0),
                    };
                    self.index
                        .channel_insert_binding(&binding)
                        .expect("insert a binding");
                    binding.binding_id
                },
                |binding| binding.binding_id,
            );
        let session = SessionId::new();
        self.index
            .channel_upsert_conversation(&ChannelConversationRow {
                channel_id: channel.clone(),
                bot_id: BotId::new(bot),
                target_kind,
                target_id: PeerId::new(peer),
                thread_id: None,
                binding_id: binding,
                session_id: session,
                last_turn_id: None,
                updated_at: Timestamp::from_millis(0),
            })
            .expect("insert a conversation");
        session
    }

    /// Remove every conversation row one bot has with one target.
    pub fn remove_conversation(&self, channel: &ChannelId, bot: &str, peer: &str) {
        self.index
            .with_connection(|conn| {
                conn.execute(
                    "DELETE FROM channel_conversations \
                     WHERE channel_id = ?1 AND bot_id = ?2 AND target_id = ?3",
                    rusqlite::params![channel.as_str(), bot, peer],
                )
            })
            .expect("delete the conversation");
    }

    /// The bot ids named by pending outbox rows, sorted.
    #[must_use]
    pub fn outbox_bot_ids(&self) -> Vec<BotId> {
        self.index
            .with_connection(|conn| {
                let mut statement =
                    conn.prepare("SELECT DISTINCT bot_id FROM channel_outbox ORDER BY bot_id")?;
                let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .expect("read the outbox")
            .into_iter()
            .map(BotId::new)
            .collect()
    }
}

/// One synthetic turn-end notice for tests that drive settlement directly.
#[must_use]
pub fn turn_end_notice(
    session_id: SessionId,
    turn_id: TurnId,
    reason: TurnEndReason,
) -> TurnEndNotice {
    TurnEndNotice {
        session_id,
        turn_id,
        reason,
        error_code: None,
        output_message_id: None,
    }
}
