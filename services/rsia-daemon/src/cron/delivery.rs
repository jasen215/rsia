//! The delivery and sleep seams the scheduler depends on (spec 130 §4.2).
//!
//! Production wiring lives here (`TokioSleeper`); Task 8 builds the real
//! delivery sink on top of these types, and Task 9 pumps the turn-end notices
//! into [`CronRunObserver`].

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use rsia_core::cron::shell::{
    ShellArchiveFacts, is_silent, lossy, render_archive, render_failure, render_raw,
    render_wrapped, truncate_for_delivery,
};
use rsia_core::cron::{CRON_ISOLATED_EXCLUDED_IDS, CRON_ISOLATED_EXCLUDED_PREFIXES, CRON_TOOL_IDS};
use rsia_core::domain::SessionStatus;
use rsia_core::turn::Clock;
use rsia_extension::CancelToken;
use rsia_protocol::{
    ClientId, ContentBlock, CronDelivery, CronDeliveryState, CronExecution, CronJobId, CronPayload,
    CronShellOutputFormat, ErrorCode, MessageId, MessageRole, MessageSource, SessionEvent,
    SessionId, SessionMessage, TurnEndReason, TurnId,
};
use rsia_storage::cron::{CronJobRow, CronRunRow};
use rsia_storage::registry::CreateSubagentSession;

use crate::channel::service::ChannelService;
use crate::log::DaemonLog;
use crate::publication::ConfigService;
use crate::sync::lock;
use crate::turn::{TurnRuntime, TurnStartHandler};

use super::archive::CronShellArchive;
use super::shell::{ShellExecutor, ShellRunRequest};

/// The wall-clock budget for one run's delivery wait.
pub const RUN_TIMEOUT_SECONDS: u64 = 3_600;

/// One occurrence handed to a delivery sink.
pub struct DeliveryRequest<'a> {
    /// The job as it existed when the occurrence was claimed.
    pub job: &'a CronJobRow,
    /// The run row created by the claim.
    pub run: &'a CronRunRow,
    /// The observer that records and waits for the turn this delivery starts.
    pub observer: &'a dyn CronRunObserver,
    /// The tick's cancellation token, which stops a running shell process.
    pub cancel: CancelToken,
}

/// What one delivery did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryOutcome {
    /// The delivery axis.
    pub delivery: CronDeliveryState,
    /// The execution axis, when the delivery completed inline. `None` means
    /// the delivery started a turn that settles later through the observer.
    pub execution: Option<CronExecution>,
    /// The turn this delivery started.
    pub turn_id: Option<TurnId>,
    /// The message this delivery produced.
    pub message_id: Option<MessageId>,
    /// The failure detail.
    pub error: Option<String>,
    /// A bounded excerpt of the output.
    pub output_excerpt: Option<String>,
}

/// Where a fired reminder goes.
pub trait CronDeliverySink: Send + Sync {
    /// Deliver one occurrence.
    fn deliver<'a>(
        &'a self,
        request: DeliveryRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = DeliveryOutcome> + Send + 'a>>;
}

/// One closed turn's notice, as the observer pump will hand it over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnEndNotice {
    /// The session the turn belongs to.
    pub session_id: SessionId,
    /// The turn itself.
    pub turn_id: TurnId,
    /// Why the turn ended.
    pub reason: TurnEndReason,
    /// The failure class, when the turn failed.
    pub error_code: Option<ErrorCode>,
    /// The assistant message the turn produced.
    pub output_message_id: Option<MessageId>,
}

/// The turn-end observer the delivery sink registers with.
pub trait CronRunObserver: Send + Sync {
    /// Record that `run_id` is waiting for `turn_id` to end.
    fn watch(&self, session: SessionId, turn_id: TurnId, run_id: i64);
    /// Stop waiting for `turn_id`.
    fn unwatch(&self, session: SessionId, turn_id: TurnId);
    /// Receive the notice when `turn_id` ends.
    fn wait_for_end(
        &self,
        session: SessionId,
        turn_id: TurnId,
    ) -> tokio::sync::oneshot::Receiver<TurnEndNotice>;
}

/// The clock the scheduler sleeps on.
pub trait CronSleeper: Send + Sync {
    /// Sleep for `duration`.
    fn sleep<'a>(&'a self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

/// The production sleeper.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioSleeper;

impl CronSleeper for TokioSleeper {
    fn sleep<'a>(&'a self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(tokio::time::sleep(duration))
    }
}

/// What one in-process delivery is doing.
#[derive(Default)]
struct DeliveryState {
    /// Deliveries started since the process began.
    started: u64,
    /// Deliveries that have not returned yet.
    active: u64,
    /// Active jobs whose delivery is waiting for the session's turn boundary.
    waiting: HashSet<CronJobId>,
    /// The last outcome per job.
    completed: HashMap<CronJobId, DeliveryOutcome>,
}

/// The delivery path for a process-type job.
///
/// The shell runs through [`ShellExecutor`], the full output goes to the
/// archive, and the delivered text goes to the job's `none` or `channel`
/// target. The observer is unused: a shell run has no turn to observe.
pub struct ShellDelivery {
    shell: Arc<dyn ShellExecutor>,
    archive: Arc<CronShellArchive>,
    config: Arc<ConfigService>,
    clock: Arc<dyn Clock>,
    channels: Option<Arc<ChannelService>>,
    log: Arc<DaemonLog>,
}

impl ShellDelivery {
    /// Build the shell delivery from its collaborators.
    #[must_use]
    pub fn new(
        shell: Arc<dyn ShellExecutor>,
        archive: Arc<CronShellArchive>,
        config: Arc<ConfigService>,
        clock: Arc<dyn Clock>,
        channels: Option<Arc<ChannelService>>,
        log: Arc<DaemonLog>,
    ) -> Self {
        Self {
            shell,
            archive,
            config,
            clock,
            channels,
            log,
        }
    }

    /// Run one shell occurrence and deliver its output.
    pub async fn deliver(
        &self,
        job: &CronJobRow,
        run: &CronRunRow,
        cancel: CancelToken,
    ) -> DeliveryOutcome {
        let Some((command, output_format, timeout_seconds)) =
            job.payload.as_ref().and_then(CronPayload::shell)
        else {
            return invalid_payload();
        };
        let output_format = output_format.unwrap_or_default();
        let timeout_seconds = timeout_seconds.unwrap_or(300);
        let started_at = self.clock.now();
        let outcome = self
            .shell
            .run(ShellRunRequest {
                job_id: job.id,
                command: command.to_owned(),
                timeout_seconds,
                capture_max_bytes: rsia_core::cron::SHELL_ARCHIVE_MAX_BYTES,
                started_at,
                cancel,
            })
            .await;
        let truncated = outcome.stdout_truncated || outcome.stderr_truncated;
        let archive_bytes = render_archive(
            outcome.status.unwrap_or(-1),
            outcome.timed_out,
            truncated,
            ShellArchiveFacts {
                backend: outcome.backend.as_str(),
                isolation: outcome.isolation,
                started: outcome.started,
                group_kill: outcome.group_kill.as_str(),
            },
            &outcome.stdout,
            &outcome.stderr,
        );
        self.log.info(&format!(
            "cron.shell run={} job={} backend={} isolation={} started={} group_kill={} status={} error={}",
            run.id,
            job.id,
            outcome.backend.as_str(),
            outcome.isolation,
            outcome.started,
            outcome.group_kill.as_str(),
            outcome
                .status
                .map_or_else(|| "-".to_owned(), |status| status.to_string()),
            outcome.error.as_deref().unwrap_or(""),
        ));
        if let Err(error) = self.archive.write(job.id, run.id, &archive_bytes) {
            self.log.debug(&format!(
                "cron.archive_failed job={} run={} error={error}",
                job.id, run.id
            ));
        }

        let (execution, error, text, silent) = match outcome.error.as_deref() {
            Some("cancelled") => (
                CronExecution::Interrupted,
                Some("cancelled".to_owned()),
                None,
                false,
            ),
            Some(code) => {
                let text = if code == "cron_shell_timeout"
                    && output_format == CronShellOutputFormat::Wrapped
                {
                    render_wrapped(124, &outcome.stdout, &outcome.stderr)
                } else {
                    render_failure(code, output_format)
                };
                (
                    CronExecution::Error,
                    Some(code.to_owned()),
                    Some(text),
                    false,
                )
            }
            None => match outcome.status {
                Some(0) => (
                    CronExecution::Ok,
                    None,
                    Some(if output_format == CronShellOutputFormat::Raw {
                        render_raw(0, &outcome.stdout, &outcome.stderr)
                    } else {
                        render_wrapped(0, &outcome.stdout, &outcome.stderr)
                    }),
                    is_silent(&outcome.stdout, &outcome.stderr),
                ),
                Some(status) => (
                    CronExecution::Error,
                    Some(format!("exit_code_{status}")),
                    Some(render_wrapped(status, &outcome.stdout, &outcome.stderr)),
                    false,
                ),
                None => (
                    CronExecution::Error,
                    Some("spawn_failed".to_owned()),
                    Some(render_failure("spawn_failed", output_format)),
                    false,
                ),
            },
        };

        let cancelled = outcome.error.as_deref() == Some("cancelled");
        let mut text = text.unwrap_or_default();
        let max_output_bytes = usize::try_from(
            self.config
                .snapshot()
                .0
                .deployment
                .cron
                .clone()
                .unwrap_or_default()
                .shell
                .max_output_bytes,
        )
        .unwrap_or(usize::MAX);
        let (delivery, error) = if cancelled {
            (CronDeliveryState::Unknown, error)
        } else {
            match &job.delivery {
                CronDelivery::None => (CronDeliveryState::NotRequired, error),
                CronDelivery::Channel {
                    channel,
                    bot_id,
                    chat_id,
                } if silent => (CronDeliveryState::Skipped, error),
                CronDelivery::Channel {
                    channel,
                    bot_id,
                    chat_id,
                } => {
                    truncate_for_delivery(&mut text, max_output_bytes);
                    match &self.channels {
                        Some(service) => match service.enqueue_plain_text(
                            channel,
                            bot_id.as_ref(),
                            chat_id,
                            lossy(&text),
                        ) {
                            Ok(()) => (CronDeliveryState::Delivered, error),
                            Err(failure) => (CronDeliveryState::Failed, Some(failure.code())),
                        },
                        None => (
                            CronDeliveryState::Failed,
                            Some("cron_channel_unavailable".to_owned()),
                        ),
                    }
                }
                CronDelivery::Session | CronDelivery::Isolated { .. } => (
                    CronDeliveryState::Failed,
                    Some("cron_channel_invalid_target".to_owned()),
                ),
            }
        };
        let output_excerpt = if silent {
            None
        } else {
            Some(excerpt_text(&text))
        };
        DeliveryOutcome {
            delivery,
            execution: Some(execution),
            turn_id: None,
            message_id: None,
            error,
            output_excerpt,
        }
    }
}

impl CronDeliverySink for ShellDelivery {
    fn deliver<'a>(
        &'a self,
        request: DeliveryRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = DeliveryOutcome> + Send + 'a>> {
        Box::pin(async move {
            self.deliver(request.job, request.run, request.cancel.clone())
                .await
        })
    }
}

fn invalid_payload() -> DeliveryOutcome {
    DeliveryOutcome {
        delivery: CronDeliveryState::Unknown,
        execution: Some(CronExecution::Error),
        turn_id: None,
        message_id: None,
        error: Some("cron_invalid_rule".to_owned()),
        output_excerpt: None,
    }
}

fn excerpt_text(bytes: &[u8]) -> String {
    let text = lossy(bytes);
    excerpt_of(&text)
}

/// The production delivery sink over all three cron targets.
pub struct DaemonCronDelivery {
    runtime: Arc<TurnRuntime>,
    turns: Arc<TurnStartHandler>,
    clock: Arc<dyn Clock>,
    sleeper: Arc<dyn CronSleeper>,
    shell: Option<Arc<ShellDelivery>>,
    channels: OnceLock<Weak<ChannelService>>,
    run_timeout_ms: AtomicU64,
    state: Mutex<DeliveryState>,
    changed: tokio::sync::Notify,
}

impl DaemonCronDelivery {
    /// Build the sink over the daemon's registry, turn entry, and clocks.
    #[must_use]
    pub fn new(
        runtime: Arc<TurnRuntime>,
        turns: Arc<TurnStartHandler>,
        clock: Arc<dyn Clock>,
        sleeper: Arc<dyn CronSleeper>,
    ) -> Self {
        Self {
            runtime,
            turns,
            clock,
            sleeper,
            shell: None,
            channels: OnceLock::new(),
            run_timeout_ms: AtomicU64::new(RUN_TIMEOUT_SECONDS.saturating_mul(1_000)),
            state: Mutex::new(DeliveryState::default()),
            changed: tokio::sync::Notify::new(),
        }
    }

    /// Attach the shell delivery used by process-type jobs.
    #[must_use]
    pub fn with_shell(mut self, shell: Arc<ShellDelivery>) -> Self {
        self.shell = Some(shell);
        self
    }

    /// Attach the channel runtime, idempotently.
    pub fn attach_channels(&self, service: &Arc<ChannelService>) {
        let _ = self.channels.set(Arc::downgrade(service));
    }

    fn channels(&self) -> Option<Arc<ChannelService>> {
        self.channels.get()?.upgrade()
    }

    /// Replace the isolated run timeout.
    ///
    /// This exists for integration tests, which compile against the library
    /// without `cfg(test)`, so a test-only setter would be invisible to them.
    /// Production never calls it.
    #[doc(hidden)]
    pub fn set_run_timeout(&self, timeout: Duration) {
        self.run_timeout_ms.store(
            u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            Ordering::Release,
        );
    }

    fn run_timeout(&self) -> Duration {
        Duration::from_millis(self.run_timeout_ms.load(Ordering::Acquire))
    }

    /// How many deliveries have started since the sink was created.
    #[must_use]
    pub fn started(&self) -> u64 {
        lock(&self.state).started
    }

    /// How many deliveries are still running.
    #[must_use]
    pub fn active(&self) -> u64 {
        lock(&self.state).active
    }

    /// How many running deliveries are waiting for a turn boundary.
    #[must_use]
    pub fn waiting(&self) -> u64 {
        u64::try_from(lock(&self.state).waiting.len()).unwrap_or(u64::MAX)
    }

    /// Wait until at least `total` deliveries have started.
    pub async fn wait_until_started(&self, total: u64) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.started() >= total {
                return;
            }
            notified.await;
        }
    }

    /// Wait until every started delivery has finished or is waiting on a busy
    /// session.
    pub async fn wait_until_quiet(&self) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let quiet = {
                let state = lock(&self.state);
                state.active == 0
                    || u64::try_from(state.waiting.len()).unwrap_or(u64::MAX) == state.active
            };
            if quiet {
                return;
            }
            notified.await;
        }
    }

    /// Wait for the delivery of `job_id` and return its outcome.
    pub async fn wait_for_job(&self, job_id: CronJobId) -> DeliveryOutcome {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(outcome) = lock(&self.state).completed.get(&job_id).cloned() {
                return outcome;
            }
            notified.await;
        }
    }

    fn mark_waiting(&self, job_id: CronJobId) {
        lock(&self.state).waiting.insert(job_id);
        self.changed.notify_waiters();
    }

    fn clear_waiting(&self, job_id: CronJobId) {
        if lock(&self.state).waiting.remove(&job_id) {
            self.changed.notify_waiters();
        }
    }

    fn finish(&self, job_id: CronJobId, outcome: DeliveryOutcome) -> DeliveryOutcome {
        {
            let mut state = lock(&self.state);
            state.active = state.active.saturating_sub(1);
            state.waiting.remove(&job_id);
            state.completed.insert(job_id, outcome.clone());
        }
        self.changed.notify_waiters();
        outcome
    }

    async fn session_outcome(&self, request: &DeliveryRequest<'_>) -> DeliveryOutcome {
        let job = request.job;
        let run = request.run;
        let session = job.session_id;
        let unavailable = || DeliveryOutcome {
            delivery: CronDeliveryState::Failed,
            execution: Some(CronExecution::Error),
            turn_id: None,
            message_id: None,
            error: Some("session_unavailable".to_owned()),
            output_excerpt: None,
        };
        match self.runtime.registry.get_session(session) {
            Ok(stored) if stored.status == SessionStatus::Active => {}
            _ => return unavailable(),
        }
        let message = match SessionMessage::new(
            MessageId::new(),
            MessageRole::User,
            vec![ContentBlock::Text {
                text: job.prompt.clone(),
            }],
            MessageSource {
                producer: "cron".to_owned(),
                form: None,
            },
            None,
            false,
            self.clock.now(),
        ) {
            Ok(message) => message,
            Err(error) => return failed(error.code.as_str()),
        };
        let message_id = message.id;
        let turn_id = TurnId::new();
        request.observer.watch(session, turn_id, run.id);
        let started = Instant::now();
        loop {
            match self
                .turns
                .start_cron_turn(session, turn_id, message.clone(), CRON_TOOL_IDS, &[])
                .await
            {
                Ok(_) => {
                    self.clear_waiting(job.id);
                    return DeliveryOutcome {
                        delivery: CronDeliveryState::Delivered,
                        execution: None,
                        turn_id: Some(turn_id),
                        message_id: Some(message_id),
                        error: None,
                        output_excerpt: None,
                    };
                }
                Err(error) if error.code == ErrorCode::Conflict_ => {
                    // The session may have been archived while this delivery
                    // waited for the turn boundary; never keep retrying a target
                    // that can no longer accept a turn.
                    if !matches!(
                        self.runtime.registry.get_session(session),
                        Ok(stored) if stored.status == SessionStatus::Active
                    ) {
                        request.observer.unwatch(session, turn_id);
                        self.clear_waiting(job.id);
                        return unavailable();
                    }
                    if started.elapsed() >= Duration::from_secs(RUN_TIMEOUT_SECONDS) {
                        request.observer.unwatch(session, turn_id);
                        self.clear_waiting(job.id);
                        return failed("cron_timeout");
                    }
                    self.mark_waiting(job.id);
                    self.sleeper.sleep(Duration::from_secs(1)).await;
                }
                Err(error) => {
                    request.observer.unwatch(session, turn_id);
                    self.clear_waiting(job.id);
                    return failed(error.code.as_str());
                }
            }
        }
    }

    fn channel_outcome(&self, job: &CronJobRow) -> DeliveryOutcome {
        let CronDelivery::Channel {
            channel,
            bot_id,
            chat_id,
        } = &job.delivery
        else {
            return channel_failed("cron_channel_invalid_target");
        };
        let Some(service) = self.channels() else {
            return channel_failed("cron_channel_unavailable");
        };
        match service.enqueue_plain_text(channel, bot_id.as_ref(), chat_id, job.prompt.clone()) {
            Ok(()) => DeliveryOutcome {
                delivery: CronDeliveryState::Delivered,
                execution: Some(CronExecution::NotRequired),
                turn_id: None,
                message_id: None,
                error: None,
                output_excerpt: None,
            },
            Err(error) => channel_failed(&error.code()),
        }
    }

    async fn isolated_outcome(&self, request: &DeliveryRequest<'_>) -> DeliveryOutcome {
        let job = request.job;
        let CronDelivery::Isolated { parent_session_id } = &job.delivery else {
            return failed("session_unavailable");
        };
        let parent = *parent_session_id;
        if parent != job.session_id {
            return failed("session_unavailable");
        }
        match self.runtime.registry.get_session(parent) {
            Ok(session) if session.status == SessionStatus::Active => {}
            _ => return failed("session_unavailable"),
        }
        let binding = match self.runtime.registry.session_binding(parent) {
            Ok(binding) => binding,
            Err(_) => return failed("session_unavailable"),
        };
        let cwd = self.runtime.registry.session_cwd(parent).ok().flatten();
        let child = match self
            .runtime
            .registry
            .create_subagent_session(CreateSubagentSession {
                parent_session_id: parent,
                agent_id: binding.agent_id,
                workspace_id: binding.workspace_id,
                workspace_generation: binding.workspace_generation,
                cwd,
                client_id: ClientId::new(),
                preset_id: binding.preset_id,
            }) {
            Ok(handle) => handle.session_id,
            Err(_) => return failed("child_create_failed"),
        };
        let turn_id = TurnId::new();
        let message = match SessionMessage::new(
            MessageId::new(),
            MessageRole::User,
            vec![ContentBlock::Text {
                text: job.prompt.clone(),
            }],
            MessageSource {
                producer: "cron".to_owned(),
                form: None,
            },
            None,
            false,
            self.clock.now(),
        ) {
            Ok(message) => message,
            Err(error) => {
                self.archive_child(child);
                return failed(error.code.as_str());
            }
        };
        let rx = request.observer.wait_for_end(child, turn_id);
        if let Err(error) = self
            .turns
            .start_cron_turn(
                child,
                turn_id,
                message,
                CRON_ISOLATED_EXCLUDED_IDS,
                CRON_ISOLATED_EXCLUDED_PREFIXES,
            )
            .await
        {
            request.observer.unwatch(child, turn_id);
            self.archive_child(child);
            return failed(error.code.as_str());
        }
        let notice = match tokio::time::timeout(self.run_timeout(), rx).await {
            Ok(Ok(notice)) => notice,
            Ok(Err(_)) => {
                request.observer.unwatch(child, turn_id);
                self.archive_child(child);
                return failed("delivery_failed");
            }
            Err(_) => {
                let _ = self.runtime.active.cancel_turn(turn_id);
                request.observer.unwatch(child, turn_id);
                self.archive_child(child);
                return failed("cron_timeout");
            }
        };
        let (execution, error) = super::executor::execution_axis(notice.reason, notice.error_code);
        let reply = match assistant_reply(
            self.runtime.events.as_ref(),
            child,
            notice.output_message_id,
        ) {
            Ok(reply) => reply,
            Err(error) => {
                self.runtime.log.warn(&format!(
                    "cron.isolated_read_failed job={} error={}",
                    job.id,
                    storage_label(&error)
                ));
                String::new()
            }
        };
        if reply.is_empty() {
            self.deps_isolated_empty_log(job.id);
            self.archive_child(child);
            return DeliveryOutcome {
                delivery: CronDeliveryState::Delivered,
                execution: Some(execution),
                turn_id: Some(turn_id),
                message_id: None,
                error,
                output_excerpt: None,
            };
        }
        let excerpt = excerpt_of(&reply);
        let parent_message = match SessionMessage::new(
            MessageId::new(),
            MessageRole::Assistant,
            vec![ContentBlock::Text { text: reply }],
            MessageSource {
                producer: "cron".to_owned(),
                form: None,
            },
            None,
            false,
            self.clock.now(),
        ) {
            Ok(message) => message,
            Err(error) => {
                self.archive_child(child);
                return failed(error.code.as_str());
            }
        };
        let message_id = parent_message.id;
        if let Err(error) =
            self.runtime
                .writer
                .append(parent, None, SessionEvent::Message(parent_message))
        {
            self.runtime.log.warn(&format!(
                "cron.isolated_append_failed job={} error={error}",
                job.id
            ));
            self.archive_child(child);
            return DeliveryOutcome {
                delivery: CronDeliveryState::Failed,
                execution: Some(execution),
                turn_id: Some(turn_id),
                message_id: None,
                error: Some("append_failed".to_owned()),
                output_excerpt: None,
            };
        }
        self.archive_child(child);
        DeliveryOutcome {
            delivery: CronDeliveryState::Delivered,
            execution: Some(execution),
            turn_id: Some(turn_id),
            message_id: Some(message_id),
            error,
            output_excerpt: Some(excerpt),
        }
    }

    fn archive_child(&self, child: SessionId) {
        if let Err(error) = self.runtime.registry.archive_session(child) {
            self.runtime.log.warn(&format!(
                "cron.isolated_archive_failed session={child} error={error}"
            ));
        }
    }

    fn deps_isolated_empty_log(&self, job: CronJobId) {
        self.runtime
            .log
            .line(&format!("cron.isolated_empty_output job={job}"));
    }
}

fn channel_failed(code: &str) -> DeliveryOutcome {
    DeliveryOutcome {
        delivery: CronDeliveryState::Failed,
        execution: Some(CronExecution::NotRequired),
        turn_id: None,
        message_id: None,
        error: Some(code.to_owned()),
        output_excerpt: None,
    }
}

/// The child's reply, preferring the message the notice names.
fn assistant_reply(
    events: &dyn rsia_core::EventStore,
    session: SessionId,
    output_message_id: Option<MessageId>,
) -> Result<String, rsia_core::StorageError> {
    let mut last = String::new();
    let mut named = None;
    crate::turn::read_pages(events, session, |page| {
        for event in page {
            if let SessionEvent::Message(message) = &event.event
                && message.role == MessageRole::Assistant
            {
                last = message_text(message);
                if Some(message.id) == output_message_id {
                    named = Some(last.clone());
                }
            }
        }
    })?;
    Ok(named.unwrap_or(last))
}

/// The stable label of a storage failure, without its payload.
fn storage_label(error: &rsia_core::StorageError) -> &'static str {
    use rsia_core::StorageError;
    match error {
        StorageError::EventLogGap { .. } => "event_log_gap",
        StorageError::StorageFull { .. } => "storage_full",
        StorageError::TornTail { .. } => "torn_tail",
        StorageError::CorruptLine { .. } => "corrupt_line",
        StorageError::PermissionDenied { .. } => "permission_denied",
        StorageError::Io { .. } => "io",
        StorageError::Lock { .. } => "lock",
        StorageError::Serialization { .. } => "serialization",
        StorageError::BlobNotFound { .. } => "blob_not_found",
        StorageError::BlobCorrupt { .. } => "blob_corrupt",
        StorageError::SchemaTooNew { .. } => "schema_too_new",
        StorageError::MigrationFailed { .. } => "migration_failed",
        StorageError::Database { .. } => "database",
    }
}

fn message_text(message: &SessionMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

/// Truncate to 2048 bytes on a character boundary.
fn excerpt_of(text: &str) -> String {
    const MAX_OUTPUT_EXCERPT_BYTES: usize = 2_048;
    if text.len() <= MAX_OUTPUT_EXCERPT_BYTES {
        return text.to_owned();
    }
    let mut end = MAX_OUTPUT_EXCERPT_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

fn failed(code: &str) -> DeliveryOutcome {
    DeliveryOutcome {
        delivery: CronDeliveryState::Failed,
        execution: Some(CronExecution::Error),
        turn_id: None,
        message_id: None,
        error: Some(code.to_owned()),
        output_excerpt: None,
    }
}

impl CronDeliverySink for DaemonCronDelivery {
    fn deliver<'a>(
        &'a self,
        request: DeliveryRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = DeliveryOutcome> + Send + 'a>> {
        Box::pin(async move {
            {
                let mut state = lock(&self.state);
                state.started = state.started.saturating_add(1);
                state.active = state.active.saturating_add(1);
            }
            self.changed.notify_waiters();
            let job_id = request.job.id;
            let outcome = match request.job.payload.as_ref() {
                Some(CronPayload::Agent { .. }) => match request.job.delivery {
                    CronDelivery::Session => self.session_outcome(&request).await,
                    CronDelivery::Channel { .. } => self.channel_outcome(request.job),
                    CronDelivery::Isolated { .. } => self.isolated_outcome(&request).await,
                    CronDelivery::None => invalid_payload(),
                },
                Some(CronPayload::Shell { .. }) => match &self.shell {
                    Some(shell) => {
                        shell
                            .deliver(request.job, request.run, request.cancel.clone())
                            .await
                    }
                    None => {
                        let mut outcome = invalid_payload();
                        outcome.error = Some("sandbox_unavailable".to_owned());
                        outcome
                    }
                },
                None => invalid_payload(),
            };
            self.finish(job_id, outcome)
        })
    }
}
