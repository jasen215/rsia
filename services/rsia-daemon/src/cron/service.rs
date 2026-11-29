//! Job management for the cron surface (spec 130 §3.2-§3.4).
//!
//! Every write goes through [`SqliteIndex::cron_update_managed`], never a
//! read-modify-`cron_update_job`: a settlement can land between the read and
//! the write without moving the revision, and a plain update would resurrect
//! the settled run counters (the Task 5 ruling).

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rsia_core::config::{CronConfig, CronShellConfig};
use rsia_core::cron::shell::{validate_command, validate_timeout_seconds};
use rsia_core::cron::{CronRuleError, validate_rule};
use rsia_core::domain::SessionStatus;
use rsia_core::turn::Clock;
use rsia_extension::CancelToken;
use tokio::sync::mpsc;

use rsia_protocol::{
    Ack, CronBadRow, CronDelivery, CronJobId, CronJobStatus, CronPayload, CronPayloadKind,
    CronRule, CronShellOutputFormat, CronSummary, CronUpdateResult, CronView, Cursor, DomainError,
    ErrorCode, EventId, Page, SessionId, Timestamp, TurnId,
};
use rsia_storage::SqliteIndex;
use rsia_storage::cron::{
    CronJobFilter, CronJobRow, CronScheduleUpdate, CronUpdate as StorageUpdate,
};
use rsia_storage::registry::{Registry, RegistryError};

use crate::connection::ConnectionSenders;
use crate::log::DaemonLog;
use crate::publication::ConfigService;
use crate::sync::lock;

use super::delivery::{CronDeliverySink, CronSleeper, TurnEndNotice};

/// How long an unfinished run may hold a claim before status reports it.
pub const CLAIM_TTL_SECONDS: i64 = 3_660;

/// The largest accepted title, in characters.
const MAX_TITLE_CHARS: usize = 120;
/// The largest accepted prompt, in bytes.
const MAX_PROMPT_BYTES: usize = 8_192;
/// The page cap `cron.list` and `cron.runs` enforce here.
const MAX_PAGE_LIMIT: u32 = 100;
/// The sentinel owner every locally created job carries.
const LOCAL_OWNER: &str = "local";

/// Who is asking. `Operator` is the local CLI and may manage every job; a
/// session may only see and change its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CronPrincipal {
    /// The local operator.
    Operator,
    /// One session, by id.
    Session(SessionId),
}

/// One cached bad-row scan, valid while the job table keeps `signature`.
pub(super) struct BadRowMemo {
    /// The `(count, max updated_at)` the rows were scanned under.
    pub(super) signature: (u64, i64),
    /// The jobs whose rules failed to parse or validate.
    pub(super) rows: std::collections::BTreeMap<CronJobId, CronBadRow>,
}

/// A `cron.create` request, after parameter decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronCreate {
    /// The trimmed title, 1..=120 characters.
    pub title: String,
    /// The agent prompt or the shell command.
    pub payload: CronPayload,
    /// The schedule.
    pub rule: CronRule,
    /// Where a fire goes; the payload kind's default when omitted.
    pub delivery: Option<CronDelivery>,
    /// The creating session; a session principal may omit its own id.
    pub session_id: Option<SessionId>,
    /// Create the job already paused.
    pub paused: bool,
}

/// A `cron.update` request, after parameter decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronUpdate {
    /// The job to edit.
    pub id: CronJobId,
    /// The revision the caller read.
    pub expected_revision: u32,
    /// A new title, when supplied.
    pub title: Option<String>,
    /// A new prompt or command, when supplied.
    pub payload: Option<CronPayload>,
    /// A new rule, when supplied.
    pub rule: Option<CronRule>,
    /// A new delivery, when supplied.
    pub delivery: Option<CronDelivery>,
    /// A new status; only `Active` and `Paused` are accepted.
    pub status: Option<CronJobStatus>,
}

/// The collaborators `CronService` needs for management only.
///
/// Delivery, the sleeper, and the observer are added by the scheduler stage.
pub struct CronServiceDeps {
    /// The data root, for the `quarantine/` report files.
    pub paths: rsia_storage::DataPaths,
    /// The cron tables.
    pub index: Arc<SqliteIndex>,
    /// Session bindings and liveness.
    pub registry: Arc<dyn Registry>,
    /// The wall clock.
    pub clock: Arc<dyn Clock>,
    /// The daemon log.
    pub log: Arc<DaemonLog>,
    /// The published deployment, read for `[cron]`.
    pub config: Arc<ConfigService>,
    /// The connected clients `cron.changed` fans out to.
    pub connections: Arc<ConnectionSenders>,
    /// The poll interval this process started with.
    pub poll_interval_ms: u64,
    /// Where a fired occurrence is delivered.
    pub delivery: Arc<dyn CronDeliverySink>,
    /// The shell output archive, retained with the run rows.
    pub archive: Arc<super::CronShellArchive>,
    /// The sleep clock the ticker uses.
    pub sleeper: Arc<dyn CronSleeper>,
    /// Turn-end notices from the writer's announcer fan-out.
    pub events: Option<mpsc::UnboundedReceiver<TurnEndNotice>>,
}

/// The process-wide cron service.
pub struct CronService {
    pub(super) deps: CronServiceDeps,
    /// Whether the ticker has started.
    pub(super) started: AtomicBool,
    /// Whether the one-time startup pass has run.
    pub(super) start_once: AtomicBool,
    /// The last successful tick.
    pub(super) last_tick: Mutex<Option<Timestamp>>,
    /// The next instant the ticker intends to wake.
    pub(super) next_wake: Mutex<Option<Timestamp>>,
    /// The last tick's failure detail.
    pub(super) last_tick_error: Mutex<Option<String>>,
    /// The interval fixed when this process started.
    pub(super) poll_interval_ms: u64,
    /// Runs executing in this process.
    pub(super) active_runs: AtomicUsize,
    /// Shell runs executing in this process (spec 168 §5.1).
    pub(super) shell_runs: AtomicUsize,
    /// Wakes the ticker after a management write.
    pub(super) wake: tokio::sync::Notify,
    /// The bad rows discovered by the last status scan.
    pub(super) bad_rows: Mutex<std::collections::BTreeMap<CronJobId, CronBadRow>>,
    /// The last scan's `(count, max updated_at, rows)`, reused while the job
    /// table's signature is unchanged.
    pub(super) bad_rows_memo: Mutex<Option<BadRowMemo>>,
    /// Full bad-row scans performed in this process.
    pub(super) bad_row_scans: AtomicU64,
    /// Serializes scheduler passes.
    pub(super) tick_lock: tokio::sync::Mutex<()>,
    /// One asynchronous mutex per session, so a session runs one turn at a time.
    pub(super) lanes: Mutex<std::collections::BTreeMap<SessionId, Arc<tokio::sync::Mutex<()>>>>,
    /// The runs this process spawned, by run id.
    pub(super) running: Mutex<std::collections::BTreeMap<i64, tokio::task::JoinHandle<()>>>,
    /// The run waiting for each `(session, turn)`.
    pub(super) run_map: Mutex<HashMap<(SessionId, TurnId), i64>>,
    /// The cancellation token of each shell run in flight.
    pub(super) run_cancels: Mutex<HashMap<i64, CancelToken>>,
    /// The receivers waiting for each `(session, turn)` to end.
    pub(super) waiters:
        Mutex<HashMap<(SessionId, TurnId), tokio::sync::oneshot::Sender<TurnEndNotice>>>,
    /// Runs started by `cron.run(mode = "force")` that have not settled at the
    /// claim's own delivery step.
    pub(super) force_runs: Mutex<BTreeSet<i64>>,
    /// The turn-end receiver `start` takes once.
    pub(super) events: Mutex<Option<mpsc::UnboundedReceiver<TurnEndNotice>>>,
    /// Shutdown signal for every background task.
    pub(super) shutdown: tokio::sync::watch::Sender<bool>,
    /// The background tasks `shutdown` joins.
    pub(super) tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// Whether the previous ticker iteration saw the estop engaged.
    pub(super) estop_active: AtomicBool,
    /// The last estop read error, so an unchanged failure logs once.
    pub(super) estop_error: Mutex<Option<String>>,
}

impl CronService {
    /// Build the service. The ticker is not started.
    #[must_use]
    pub fn new(mut deps: CronServiceDeps) -> Arc<Self> {
        let poll_interval_ms = deps.poll_interval_ms;
        let events = Mutex::new(deps.events.take());
        Arc::new(Self {
            deps,
            started: AtomicBool::new(false),
            start_once: AtomicBool::new(false),
            last_tick: Mutex::new(None),
            next_wake: Mutex::new(None),
            last_tick_error: Mutex::new(None),
            poll_interval_ms,
            active_runs: AtomicUsize::new(0),
            shell_runs: AtomicUsize::new(0),
            wake: tokio::sync::Notify::new(),
            bad_rows: Mutex::new(std::collections::BTreeMap::new()),
            bad_rows_memo: Mutex::new(None),
            bad_row_scans: AtomicU64::new(0),
            tick_lock: tokio::sync::Mutex::new(()),
            lanes: Mutex::new(std::collections::BTreeMap::new()),
            running: Mutex::new(std::collections::BTreeMap::new()),
            run_map: Mutex::new(HashMap::new()),
            run_cancels: Mutex::new(HashMap::new()),
            waiters: Mutex::new(HashMap::new()),
            force_runs: Mutex::new(BTreeSet::new()),
            events,
            shutdown: tokio::sync::watch::channel(false).0,
            tasks: Mutex::new(Vec::new()),
            estop_active: AtomicBool::new(false),
            estop_error: Mutex::new(None),
        })
    }

    /// Wake the ticker after a management write.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// Record one successful tick.
    ///
    /// The ticker calls this after each pass; the management tests use it to
    /// pin `ticker_alive` without running the scheduler.
    pub fn note_tick(&self, at: Timestamp) {
        self.started.store(true, Ordering::SeqCst);
        *lock(&self.last_tick) = Some(at);
    }

    /// How many full bad-row scans this process has performed.
    ///
    /// Status reuses a scan while the job table's signature is unchanged, so
    /// this counter is the observable form of that cache.
    #[must_use]
    pub fn bad_row_scans(&self) -> u64 {
        self.bad_row_scans.load(Ordering::SeqCst)
    }

    /// How many cron shell runs are in flight in this process.
    ///
    /// Turn deliveries are counted by `active_runs` and are already visible to
    /// the turn registry; only shell runs need this counter (spec 168 §5.1).
    #[must_use]
    pub fn shell_runs_in_flight(&self) -> usize {
        self.shell_runs.load(Ordering::SeqCst)
    }

    /// Record one tick failure without failing the pass.
    pub(super) fn record_tick_error(&self, message: String) {
        lock(&self.last_tick_error).replace(message);
    }

    /// The `[cron]` table this publication carries.
    pub(super) fn cron_config(&self) -> CronConfig {
        self.deps
            .config
            .snapshot()
            .0
            .deployment
            .cron
            .clone()
            .unwrap_or_default()
    }

    /// One session's pinned agent and workspace.
    fn binding(&self, id: SessionId) -> Result<rsia_core::domain::SessionBinding, DomainError> {
        self.deps
            .registry
            .session_binding(id)
            .map_err(registry_error)
    }

    /// Resolve and validate the session a create request names.
    fn create_session(
        &self,
        principal: &CronPrincipal,
        requested: Option<SessionId>,
    ) -> Result<SessionId, DomainError> {
        let id = match principal {
            CronPrincipal::Operator => requested.ok_or_else(|| {
                invalid(
                    "session_id",
                    "an operator create must name the creating session",
                )
            })?,
            CronPrincipal::Session(own) => match requested {
                Some(id) if id != *own => {
                    return Err(DomainError::new(
                        ErrorCode::Forbidden,
                        "a session may not create a job for another session",
                    ));
                }
                _ => *own,
            },
        };
        let session = self.deps.registry.get_session(id).map_err(registry_error)?;
        if session.status != SessionStatus::Active {
            return Err(invalid("session_id", "the session is not active"));
        }
        Ok(id)
    }

    /// Enforce creator ownership on one row.
    pub(super) fn check_owner(
        &self,
        principal: &CronPrincipal,
        job: &CronJobRow,
    ) -> Result<(), DomainError> {
        match principal {
            CronPrincipal::Operator => Ok(()),
            CronPrincipal::Session(id) if *id == job.session_id => Ok(()),
            CronPrincipal::Session(_) => Err(DomainError::new(
                ErrorCode::Forbidden,
                "the cron job belongs to another session",
            )),
        }
    }

    pub(super) fn load_job(&self, id: CronJobId) -> Result<CronJobRow, DomainError> {
        self.deps
            .index
            .cron_job(id)
            .map_err(storage_error)?
            .ok_or_else(|| not_found(id))
    }

    /// The full view. A row whose stored rule no longer parses is
    /// `cron_invalid_rule`, never a faked rule.
    fn view(&self, job: &CronJobRow) -> Result<CronView, DomainError> {
        Ok(CronView {
            id: job.id,
            title: job.title.clone(),
            payload: job.payload.clone().ok_or_else(payload_none)?,
            rule: job.rule.clone().ok_or_else(rule_none)?,
            delivery: job.delivery.clone(),
            session_id: job.session_id,
            next_run_at: job.next_run_at,
            status: job.status,
            revision: job.revision,
            consecutive_failures: job.consecutive_failures,
            last_run_at: job.last_run_at,
            last_error: job.last_error.clone(),
            created_at: job.created_at,
            updated_at: job.updated_at,
        })
    }

    /// Broadcast one `cron.changed` (nothing else: clients re-read).
    pub(super) fn announce(&self, job_id: CronJobId, revision: u32) {
        let envelope = rsia_protocol::NotificationEnvelope::daemon(
            "cron.changed",
            crate::DAEMON_PROTOCOL_VERSION.to_string(),
            EventId::new(),
            self.deps.clock.now(),
            serde_json::json!({
                "job_id": job_id.to_string(),
                "revision": revision,
                "display": false,
            }),
        );
        self.deps.connections.broadcast(envelope.to_notification());
    }

    /// `cron.create`.
    ///
    /// # Errors
    ///
    /// `InvalidParams` for a title or delivery outside its bounds,
    /// `cron_invalid_rule` for a payload value, `Forbidden` for another
    /// session's id, and `NotFound_` for an unknown session.
    pub async fn create(
        &self,
        principal: &CronPrincipal,
        input: CronCreate,
    ) -> Result<CronView, DomainError> {
        let now = self.deps.clock.now();
        let title = input.title.trim().to_owned();
        if !(1..=MAX_TITLE_CHARS).contains(&title.chars().count()) {
            return Err(invalid(
                "title",
                format!("the title must be 1..={MAX_TITLE_CHARS} characters"),
            ));
        }
        let cron = self.cron_config();
        let resolved = resolve_payload(input.payload, None, cron.shell)?;
        let session_id = self.create_session(principal, input.session_id)?;
        let binding = self.binding(session_id)?;
        let kind = resolved.payload.kind();
        let delivery = input.delivery.unwrap_or_else(|| default_delivery(kind));
        validate_delivery_for_kind(&delivery, kind, session_id)?;

        let rule = trim_rule(input.rule);
        let compiled = validate_rule(&rule, now).map_err(rule_error)?;
        let next = compiled
            .next_after(now.as_millis())
            .ok_or_else(rule_no_occurrence)?;
        let status = if input.paused {
            CronJobStatus::Paused
        } else {
            CronJobStatus::Active
        };
        let job = CronJobRow {
            id: CronJobId::new(),
            owner: LOCAL_OWNER.to_owned(),
            agent_id: binding.agent_id,
            workspace_id: Some(binding.workspace_id),
            title,
            prompt: resolved.prompt,
            payload_kind: Some(kind),
            payload: Some(resolved.payload),
            shell_command: resolved.shell_command,
            shell_output_format: resolved.shell_output_format,
            shell_timeout_seconds: resolved.shell_timeout_seconds,
            rule_json: serde_json::to_string(&rule)
                .map_err(|error| storage_error_message(error.to_string()))?,
            rule: Some(rule.clone()),
            tz: rule_tz(&rule),
            next_run_at: Timestamp::from_millis(next),
            status,
            delivery,
            session_id,
            created_at: now,
            updated_at: now,
            revision: 1,
            consecutive_failures: 0,
            run_count: 0,
            last_run_at: None,
            last_error: None,
            claimed_at: None,
        };
        self.deps
            .index
            .cron_insert_job(&job)
            .map_err(storage_error)?;
        self.announce(job.id, job.revision);
        self.wake();
        self.view(&job)
    }

    /// `cron.get`.
    ///
    /// # Errors
    ///
    /// `NotFound_` for an unknown id, `Forbidden` for another session's job,
    /// and `cron_invalid_rule` for a row whose rule no longer parses.
    pub async fn get(
        &self,
        principal: &CronPrincipal,
        id: CronJobId,
    ) -> Result<CronView, DomainError> {
        let job = self.load_job(id)?;
        self.check_owner(principal, &job)?;
        self.view(&job)
    }

    /// `cron.list`, newest creation first.
    ///
    /// # Errors
    ///
    /// `Forbidden` when a session asks for another session's rows,
    /// `CursorInvalid` for a malformed cursor, and the storage error otherwise.
    pub async fn list(
        &self,
        principal: &CronPrincipal,
        status: Option<CronJobStatus>,
        payload_kind: Option<CronPayloadKind>,
        session_id: Option<SessionId>,
        cursor: Option<String>,
        limit: u32,
    ) -> Result<Page<CronSummary>, DomainError> {
        let (session_filter, status_filter) = match principal {
            CronPrincipal::Operator => (session_id, status),
            CronPrincipal::Session(own) => {
                if session_id.is_some_and(|requested| requested != *own) {
                    return Err(DomainError::new(
                        ErrorCode::Forbidden,
                        "a session may only list its own cron jobs",
                    ));
                }
                (Some(*own), status)
            }
        };
        let after = cursor
            .as_deref()
            .map(parse_list_cursor)
            .transpose()
            .map_err(|detail| DomainError::new(ErrorCode::CursorInvalid, detail))?;
        let limit = limit.clamp(1, MAX_PAGE_LIMIT);
        let mut rows = self
            .deps
            .index
            .cron_jobs(
                &CronJobFilter {
                    owner: None,
                    session_id: session_filter,
                    status: status_filter,
                    payload_kind,
                },
                after,
                limit.saturating_add(1),
            )
            .map_err(storage_error)?;
        let has_more = rows.len() > limit as usize;
        rows.truncate(limit as usize);
        let next_cursor = has_more.then(|| {
            let last = rows.last().expect("a non-empty page has a last row");
            Cursor::new(format!("{}:{}", last.created_at.as_millis(), last.id))
        });
        // A bad row cannot produce a `CronSummary`: its rule is not nullable,
        // so it is skipped here and reported by `cron.status` instead.
        let items: Vec<CronSummary> = rows
            .iter()
            .filter_map(|job| self.view(job).ok())
            .map(|view| CronSummary::from(&view))
            .collect();
        Ok(Page {
            items,
            next_cursor,
            has_more,
        })
    }

    /// `cron.runs`, newest occurrence first.
    ///
    /// # Errors
    ///
    /// `NotFound_` for an unknown job, `Forbidden` for another session's job,
    /// `CursorInvalid` for a non-numeric cursor, and `ResyncRequired` for a
    /// cursor that names no run of this job.
    pub async fn runs(
        &self,
        principal: &CronPrincipal,
        id: CronJobId,
        cursor: Option<String>,
        limit: u32,
    ) -> Result<Page<rsia_protocol::CronRunView>, DomainError> {
        let job = self.load_job(id)?;
        self.check_owner(principal, &job)?;
        let after = match cursor.as_deref() {
            None => None,
            Some(raw) => {
                let run_id: i64 = raw
                    .parse()
                    .map_err(|_| DomainError::new(ErrorCode::CursorInvalid, "cursor"))?;
                let run = self.deps.index.cron_run(run_id).map_err(storage_error)?;
                match run {
                    Some(run) if run.job_id == id => Some(run.id),
                    _ => {
                        return Err(DomainError::new(
                            ErrorCode::ResyncRequired,
                            "the cursor names no run of this job",
                        ));
                    }
                }
            }
        };
        let limit = limit.clamp(1, MAX_PAGE_LIMIT);
        let mut rows = self
            .deps
            .index
            .cron_runs(id, after, limit.saturating_add(1))
            .map_err(storage_error)?;
        let has_more = rows.len() > limit as usize;
        rows.truncate(limit as usize);
        let next_cursor = has_more.then(|| {
            let last = rows.last().expect("a non-empty page has a last row");
            Cursor::new(last.id.to_string())
        });
        let items = rows
            .iter()
            .map(|run| {
                Ok(rsia_protocol::CronRunView {
                    id: u64::try_from(run.id).map_err(|_| {
                        DomainError::new(ErrorCode::InternalError, "negative run id")
                    })?,
                    job_id: run.job_id,
                    scheduled_at: run.scheduled_at,
                    claimed_at: run.claimed_at,
                    finished_at: run.finished_at,
                    execution: run.execution,
                    delivery: run.delivery,
                    turn_id: run.turn_id,
                    message_id: run.message_id,
                    error: run.error.clone(),
                    output_excerpt: run.output_excerpt.clone(),
                })
            })
            .collect::<Result<Vec<_>, DomainError>>()?;
        Ok(Page {
            items,
            next_cursor,
            has_more,
        })
    }

    /// `cron.update`, with the equivalence and resume rules of spec 130.
    ///
    /// # Errors
    ///
    /// `NotFound_`, `Forbidden`, `VersionConflict`, `InvalidParams`, or
    /// `cron_invalid_rule` when a recomputed rule cannot fire again.
    pub async fn update(
        &self,
        principal: &CronPrincipal,
        input: CronUpdate,
    ) -> Result<CronUpdateResult, DomainError> {
        let now = self.deps.clock.now();
        let job = self.load_job(input.id)?;
        self.check_owner(principal, &job)?;
        if job.payload.is_none() {
            return Err(payload_none());
        }
        if input.expected_revision != job.revision || job.claimed_at.is_some() {
            return Err(version_conflict());
        }

        let mut edited = job.clone();
        let mut changed = false;
        let payload_changed = input.payload.is_some();
        if let Some(title) = input.title {
            let title = title.trim().to_owned();
            if !(1..=MAX_TITLE_CHARS).contains(&title.chars().count()) {
                return Err(invalid(
                    "title",
                    format!("the title must be 1..={MAX_TITLE_CHARS} characters"),
                ));
            }
            if title != job.title {
                edited.title = title;
                changed = true;
            }
        }
        if let Some(payload) = input.payload {
            let resolved =
                resolve_payload(payload, job.payload.as_ref(), self.cron_config().shell)?;
            if Some(&resolved.payload) != job.payload.as_ref() {
                changed = true;
            }
            edited.prompt = resolved.prompt;
            edited.payload_kind = Some(resolved.payload.kind());
            edited.payload = Some(resolved.payload);
            edited.shell_command = resolved.shell_command;
            edited.shell_output_format = resolved.shell_output_format;
            edited.shell_timeout_seconds = resolved.shell_timeout_seconds;
        }
        let kind = edited.payload.as_ref().ok_or_else(payload_none)?.kind();
        if let Some(delivery) = input.delivery {
            validate_delivery_for_kind(&delivery, kind, job.session_id)?;
            if delivery != job.delivery {
                edited.delivery = delivery;
                changed = true;
            }
        } else if payload_changed && !delivery_allowed(&edited.delivery, kind) {
            let delivery = default_delivery(kind);
            if delivery != edited.delivery {
                edited.delivery = delivery;
                changed = true;
            }
        }

        let mut reset_failures = false;
        if let Some(status) = input.status {
            if !matches!(status, CronJobStatus::Active | CronJobStatus::Paused) {
                return Err(invalid(
                    "status",
                    "only `active` and `paused` may be set by an update",
                ));
            }
            if status != job.status {
                edited.status = status;
                changed = true;
                if status == CronJobStatus::Active {
                    reset_failures = true;
                    edited.consecutive_failures = 0;
                    edited.last_error = None;
                }
            }
        }

        let mut schedule = CronScheduleUpdate::Keep;
        let mut recomputed = false;
        if let Some(rule) = input.rule {
            let rule = trim_rule(rule);
            let equivalent = job
                .rule
                .as_ref()
                .is_some_and(|existing| rule.equivalent(existing));
            if !equivalent {
                let compiled = validate_rule(&rule, now).map_err(rule_error)?;
                let next = compiled
                    .next_after(now.as_millis())
                    .ok_or_else(rule_no_occurrence)?;
                edited.rule_json = serde_json::to_string(&rule)
                    .map_err(|error| storage_error_message(error.to_string()))?;
                edited.tz = rule_tz(&rule);
                edited.rule = Some(rule);
                schedule = CronScheduleUpdate::Set(Timestamp::from_millis(next));
                recomputed = true;
                changed = true;
            }
        }

        // A resume without a rule edit still moves the schedule into the
        // future; `At` rules that already passed are rejected here.
        if reset_failures && !recomputed {
            let rule = edited.rule.as_ref().ok_or_else(rule_none)?;
            let compiled = validate_rule(rule, now).map_err(rule_error)?;
            let next = compiled
                .next_after(now.as_millis())
                .ok_or_else(rule_no_occurrence)?;
            schedule = CronScheduleUpdate::Set(Timestamp::from_millis(next));
        }

        if !changed {
            return Ok(CronUpdateResult {
                updated: false,
                cron: self.view(&job)?,
            });
        }
        edited.updated_at = now;
        edited.revision = job.revision.saturating_add(1);
        match self.deps.index.cron_update_managed(
            &edited,
            input.expected_revision,
            schedule,
            reset_failures,
        ) {
            Ok(StorageUpdate::Updated(row)) => {
                self.announce(row.id, row.revision);
                self.wake();
                Ok(CronUpdateResult {
                    updated: true,
                    cron: self.view(&row)?,
                })
            }
            Ok(_) => Err(version_conflict()),
            Err(error) => Err(storage_error(error)),
        }
    }

    /// `cron.delete`; the run rows cascade.
    ///
    /// # Errors
    ///
    /// `NotFound_` for an unknown id, `Forbidden` for another session's job.
    pub async fn delete(
        &self,
        principal: &CronPrincipal,
        id: CronJobId,
    ) -> Result<Ack, DomainError> {
        let job = self.load_job(id)?;
        self.check_owner(principal, &job)?;
        let deleted = self.deps.index.cron_delete_job(id).map_err(storage_error)?;
        if !deleted {
            return Err(not_found(id));
        }
        if let Err(error) = self.deps.archive.remove_job(id) {
            self.deps.log.warn(&format!(
                "cron.archive_remove_failed job={id} error={error}"
            ));
        }
        // The stored revision, not a hypothetical next one: a client caching
        // revisions must never see a value no row ever carried.
        self.announce(id, job.revision);
        self.wake();
        Ok(Ack {
            accepted: true,
            idempotent_replay: false,
        })
    }
}

/// The dotted field a rejected rule names.
fn rule_error(error: CronRuleError) -> DomainError {
    DomainError::new(ErrorCode::CronInvalidRule, error.to_string())
        .with_details(serde_json::json!({ "field": error.field }))
}

fn rule_none() -> DomainError {
    DomainError::new(
        ErrorCode::CronInvalidRule,
        "the stored rule cannot be parsed",
    )
    .with_details(serde_json::json!({ "field": "rule" }))
}

fn rule_no_occurrence() -> DomainError {
    DomainError::new(
        ErrorCode::CronInvalidRule,
        "the rule has no future occurrence",
    )
    .with_details(serde_json::json!({ "field": "rule" }))
}

fn invalid(field: &str, message: impl Into<String>) -> DomainError {
    DomainError::new(ErrorCode::InvalidParams, message)
        .with_details(serde_json::json!({ "field": field }))
}

fn version_conflict() -> DomainError {
    DomainError::new(
        ErrorCode::VersionConflict,
        "the job moved or is claimed by a running tick",
    )
}

fn not_found(id: CronJobId) -> DomainError {
    DomainError::new(ErrorCode::NotFound_, format!("no cron job {id}"))
}

fn storage_error(error: rsia_core::StorageError) -> DomainError {
    DomainError::new(ErrorCode::InternalError, error.to_string())
}

fn storage_error_message(message: String) -> DomainError {
    DomainError::new(ErrorCode::InternalError, message)
}

fn registry_error(error: RegistryError) -> DomainError {
    match error {
        RegistryError::NotFound { .. } => DomainError::new(ErrorCode::NotFound_, error.to_string()),
        RegistryError::Validation { field, detail } => invalid(field, detail),
        RegistryError::InvalidParams { field, detail } => invalid(field, detail),
        RegistryError::Forbidden { detail, .. } => DomainError::new(ErrorCode::Forbidden, detail),
        RegistryError::CursorInvalid { detail } => {
            DomainError::new(ErrorCode::CursorInvalid, detail)
        }
        other => DomainError::new(ErrorCode::InternalError, other.to_string()),
    }
}

/// A payload after defaults and validation, plus the columns it writes.
struct ResolvedPayload {
    payload: CronPayload,
    prompt: String,
    shell_command: Option<String>,
    shell_output_format: CronShellOutputFormat,
    shell_timeout_seconds: u32,
}

/// Validate one payload and resolve the values a new or edited row stores.
///
/// A shell edit inherits the existing format and timeout when it omits them;
/// an agent payload always stores the wrapped format and 300 seconds, so a
/// kind switch leaves no shell column behind.
fn resolve_payload(
    payload: CronPayload,
    existing: Option<&CronPayload>,
    shell: CronShellConfig,
) -> Result<ResolvedPayload, DomainError> {
    match payload {
        CronPayload::Agent { prompt } => {
            if prompt.is_empty() || prompt.len() > MAX_PROMPT_BYTES {
                return Err(payload_error(
                    "prompt",
                    format!("the prompt must be 1..={MAX_PROMPT_BYTES} bytes"),
                ));
            }
            Ok(ResolvedPayload {
                payload: CronPayload::Agent {
                    prompt: prompt.clone(),
                },
                prompt,
                shell_command: None,
                shell_output_format: CronShellOutputFormat::Wrapped,
                shell_timeout_seconds: 300,
            })
        }
        CronPayload::Shell {
            command,
            output_format,
            timeout_seconds,
        } => {
            let command = validate_command(&command)
                .map_err(|(field, message)| payload_error(field, message))?
                .to_owned();
            let inherited = existing.and_then(CronPayload::shell);
            let output_format = output_format
                .or_else(|| inherited.and_then(|(_, format, _)| format))
                .unwrap_or_default();
            let timeout_seconds = timeout_seconds
                .or_else(|| inherited.and_then(|(_, _, timeout)| timeout))
                .unwrap_or(shell.default_timeout_seconds);
            validate_timeout_seconds(timeout_seconds)
                .map_err(|(field, message)| payload_error(field, message))?;
            Ok(ResolvedPayload {
                payload: CronPayload::Shell {
                    command: command.clone(),
                    output_format: Some(output_format),
                    timeout_seconds: Some(timeout_seconds),
                },
                prompt: String::new(),
                shell_command: Some(command),
                shell_output_format: output_format,
                shell_timeout_seconds: timeout_seconds,
            })
        }
    }
}

/// The delivery a payload kind uses when the request omits one.
fn default_delivery(kind: CronPayloadKind) -> CronDelivery {
    match kind {
        CronPayloadKind::Agent => CronDelivery::Session,
        CronPayloadKind::Shell => CronDelivery::None,
    }
}

/// Whether `delivery` is meaningful for `kind`.
fn delivery_allowed(delivery: &CronDelivery, kind: CronPayloadKind) -> bool {
    match kind {
        CronPayloadKind::Agent => !matches!(delivery, CronDelivery::None),
        CronPayloadKind::Shell => {
            matches!(delivery, CronDelivery::None | CronDelivery::Channel { .. })
        }
    }
}

/// Validate a delivery against both its own shape and the payload kind.
fn validate_delivery_for_kind(
    delivery: &CronDelivery,
    kind: CronPayloadKind,
    session_id: SessionId,
) -> Result<(), DomainError> {
    if !delivery_allowed(delivery, kind) {
        return Err(invalid(
            "delivery",
            format!(
                "a {} job cannot use the {:?} delivery",
                kind.as_str(),
                delivery
            ),
        ));
    }
    validate_delivery(delivery, session_id)
}

fn payload_error(field: &str, message: impl Into<String>) -> DomainError {
    DomainError::new(ErrorCode::CronInvalidRule, message)
        .with_details(serde_json::json!({ "field": field }))
}

fn payload_none() -> DomainError {
    DomainError::new(
        ErrorCode::CronInvalidRule,
        "the stored payload cannot be parsed",
    )
    .with_details(serde_json::json!({ "field": "payload" }))
}

/// The stored zone: only a `cron` rule has one.
pub(super) fn rule_tz(rule: &CronRule) -> Option<String> {
    match rule {
        CronRule::Cron { time_zone, .. } => Some(time_zone.clone()),
        _ => None,
    }
}

/// Trim a cron expression before it is stored or compared. `at` and `every`
/// keep their exact value.
fn trim_rule(rule: CronRule) -> CronRule {
    match rule {
        CronRule::Cron {
            expression,
            time_zone,
        } => CronRule::Cron {
            expression: expression.trim().to_owned(),
            time_zone,
        },
        other => other,
    }
}

/// An isolated delivery must be parented by the creating session.
fn validate_delivery(delivery: &CronDelivery, session_id: SessionId) -> Result<(), DomainError> {
    if let CronDelivery::Isolated { parent_session_id } = delivery
        && *parent_session_id != session_id
    {
        return Err(invalid(
            "delivery.parent_session_id",
            "an isolated delivery must be parented by the creating session",
        ));
    }
    Ok(())
}

/// Parse the `cron.list` cursor `"<millis>:<ulid>"`.
fn parse_list_cursor(raw: &str) -> Result<(Timestamp, CronJobId), String> {
    let (millis, id) = raw.split_once(':').ok_or("cursor")?;
    let millis: i64 = millis.parse().map_err(|_| "cursor")?;
    let id = CronJobId::parse(id).map_err(|_| "cursor")?;
    Ok((Timestamp::from_millis(millis), id))
}
