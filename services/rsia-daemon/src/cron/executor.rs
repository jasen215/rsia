//! The scheduler tick, claim, lanes, and settlement (spec 130 §3.6, §4.1-4.3).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use rsia_core::cron::compile_rule;
use rsia_protocol::{
    CronDeliveryState, CronExecution, CronJobId, CronJobStatus, CronRule, CronRunView, DomainError,
    ErrorCode, SessionId, Timestamp, TurnEndReason, TurnId,
};
use rsia_storage::cron::{CronAdvance, CronClaim, CronFinish, CronJobRow, CronRunRow};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use rsia_extension::CancelToken;

use super::MAX_CONCURRENT_RUNS_CEILING;
use super::delivery::{CronRunObserver, DeliveryOutcome, DeliveryRequest, TurnEndNotice};
use super::service::{CLAIM_TTL_SECONDS, CronService};
use crate::sync::lock;

/// Whether this job runs a process instead of a turn.
fn is_shell(job: &CronJobRow) -> bool {
    matches!(job.payload, Some(rsia_protocol::CronPayload::Shell { .. }))
}

/// The pause threshold of the failure streak.
pub const AUTO_PAUSE_AFTER_FAILURES: u32 = 5;
/// The backoff sequence a failing job follows, in seconds.
pub const RETRY_BACKOFF_SECONDS: [i64; 5] = [30, 60, 300, 900, 3_600];
/// The runs kept per job.
const RUNS_RETAINED: u32 = 200;

/// The counters one tick reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TickReport {
    /// Occurrences claimed by this tick.
    pub claimed: u32,
    /// Interrupted runs recovered before the claim pass.
    pub recovered: u32,
    /// Active rows quarantined because their rule cannot schedule.
    pub bad_rows: u32,
}

/// One live run's join handle.
type RunHandle = tokio::task::JoinHandle<()>;

/// The slot guard that releases one `active_runs` reservation exactly once.
struct RunSlot(Arc<CronService>);

impl Drop for RunSlot {
    fn drop(&mut self) {
        self.0.active_runs.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The slot guard that releases one `shell_runs` reservation on every exit path.
struct ShellSlot(Arc<CronService>);

impl Drop for ShellSlot {
    fn drop(&mut self) {
        self.0.shell_runs.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The lane a claimed run holds until it settles.
struct LaneHold {
    _lane: Arc<AsyncMutex<()>>,
    _guard: OwnedMutexGuard<()>,
}

impl CronService {
    /// One scheduler pass.
    ///
    /// The order is fixed: tick lock, heartbeat, config/estop gate, recovery,
    /// due jobs, bad-row quarantine, cap check, lane `try_lock`, claim,
    /// synchronous reservation, then spawn.
    pub async fn tick(self: &Arc<Self>, now: Timestamp) -> TickReport {
        let _guard = self.tick_lock.lock().await;
        let estop = self.update_estop(now);
        self.started.store(true, Ordering::SeqCst);
        *lock(&self.last_tick) = Some(now);

        let mut report = TickReport::default();
        let cron = self.cron_config();
        if !cron.enabled || estop {
            self.refresh_next_wake(now);
            return report;
        }
        let max_runs = cron
            .max_concurrent_runs
            .clamp(1, MAX_CONCURRENT_RUNS_CEILING) as usize;

        let recovery = self
            .recover_expired(now, CLAIM_TTL_SECONDS.saturating_mul(1_000))
            .await;
        report.recovered = recovery.interrupted;

        let due = match self
            .deps
            .index
            .cron_due_jobs(now, MAX_CONCURRENT_RUNS_CEILING)
        {
            Ok(due) => due,
            Err(error) => {
                self.record_tick_error(format!("cron due jobs: {error}"));
                self.refresh_next_wake(now);
                return report;
            }
        };

        for job in due {
            let Some(rule) = job.rule.as_ref() else {
                report.bad_rows = report.bad_rows.saturating_add(1);
                self.quarantine_bad_row(&job, "rule_json does not parse")
                    .await;
                continue;
            };
            if let Some(reason) = super::status::bad_reason(&job) {
                report.bad_rows = report.bad_rows.saturating_add(1);
                self.quarantine_bad_row(&job, &reason).await;
                continue;
            }
            let advance = match rule {
                CronRule::At { .. } => CronAdvance::Complete,
                CronRule::Every { .. } | CronRule::Cron { .. } => {
                    let compiled = match compile_rule(rule) {
                        Ok(compiled) => compiled,
                        Err(error) => {
                            report.bad_rows = report.bad_rows.saturating_add(1);
                            self.quarantine_bad_row(
                                &job,
                                &format!("the rule cannot compile: {error}"),
                            )
                            .await;
                            continue;
                        }
                    };
                    match compiled.advance_after_fire(job.next_run_at.as_millis(), now.as_millis())
                    {
                        Some(next) => CronAdvance::Next(Timestamp::from_millis(next)),
                        None => {
                            report.bad_rows = report.bad_rows.saturating_add(1);
                            self.quarantine_bad_row(&job, "the rule has no next occurrence")
                                .await;
                            continue;
                        }
                    }
                }
            };

            if self.active_runs.load(Ordering::SeqCst) >= max_runs {
                break;
            }
            let (lane, lane_guard) = if is_shell(&job) {
                let lane = Arc::new(AsyncMutex::new(()));
                let guard = Arc::clone(&lane)
                    .try_lock_owned()
                    .expect("a fresh shell lane is free");
                (lane, guard)
            } else {
                let lane = self.lane_for(job.session_id);
                match Arc::clone(&lane).try_lock_owned() {
                    Ok(guard) => (lane, guard),
                    Err(_) => continue,
                }
            };
            match self
                .deps
                .index
                .cron_claim(job.id, job.next_run_at, advance, now)
            {
                Ok(CronClaim::Claimed(run)) => {
                    self.spawn_claimed_locked(job, run, false, lane, lane_guard);
                    report.claimed = report.claimed.saturating_add(1);
                }
                Ok(CronClaim::AlreadyClaimed | CronClaim::NotDue | CronClaim::NotFound) => {
                    drop(lane_guard);
                    drop(lane);
                    self.prune_lane(job.session_id);
                }
                Err(error) => {
                    self.record_tick_error(format!("cron claim: {error}"));
                    drop(lane_guard);
                    drop(lane);
                    self.prune_lane(job.session_id);
                }
            }
        }

        self.refresh_next_wake(now);
        report
    }

    /// Wait until every run this process spawned has settled.
    pub async fn wait_for_runs(&self) {
        loop {
            let handles: Vec<RunHandle> = {
                let mut running = lock(&self.running);
                std::mem::take(&mut *running).into_values().collect()
            };
            if handles.is_empty() {
                return;
            }
            for handle in handles {
                let _ = handle.await;
            }
        }
    }

    /// Whether `run_id` still carries the async force marker.
    ///
    /// Test hook only: production code never needs to read this set.
    #[doc(hidden)]
    #[must_use]
    pub fn force_marker_pending(&self, run_id: i64) -> bool {
        lock(&self.force_runs).contains(&run_id)
    }

    fn refresh_next_wake(&self, now: Timestamp) {
        let poll = i64::try_from(self.poll_interval_ms).unwrap_or(i64::MAX);
        let fallback = now
            .checked_add_millis(poll)
            .unwrap_or(Timestamp::from_millis(i64::MAX));
        let next = match self
            .deps
            .index
            .cron_due_jobs(Timestamp::from_millis(i64::MAX), 1)
        {
            Ok(jobs) => jobs
                .first()
                .map_or(fallback, |job| job.next_run_at.min(fallback)),
            Err(error) => {
                self.record_tick_error(format!("cron next wake: {error}"));
                fallback
            }
        };
        // A due row this pass did not claim (lane busy, cap reached, claim
        // error) stays due; without a floor the loop would re-tick every 1 ms.
        let next = if next.as_millis() <= now.as_millis() {
            now.checked_add_millis(poll.clamp(1, 1_000)).unwrap_or(next)
        } else {
            next
        };
        *lock(&self.next_wake) = Some(next);
    }

    fn lane_for(&self, session: SessionId) -> Arc<AsyncMutex<()>> {
        lock(&self.lanes)
            .entry(session)
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    /// Track one spawned run, dropping a handle that already finished before
    /// the insertion landed.
    fn track_run(&self, run_id: i64, task: RunHandle) {
        let mut running = lock(&self.running);
        running.insert(run_id, task);
        let finished = running.get(&run_id).is_some_and(RunHandle::is_finished);
        if finished {
            running.remove(&run_id);
        }
    }

    /// Reserve one active slot, then spawn `run_claimed` for it.
    ///
    /// The reservation happens before `spawn`, so one pass can never overshoot
    /// the cap while the spawned tasks are still starting. The run waits for
    /// its session lane inside the task; `tick` uses [`Self::spawn_claimed_locked`]
    /// because it already checked `try_lock`.
    pub(super) fn spawn_claimed(self: &Arc<Self>, job: CronJobRow, run: CronRunRow, force: bool) {
        let lane = if is_shell(&job) {
            Arc::new(AsyncMutex::new(()))
        } else {
            self.lane_for(job.session_id)
        };
        self.spawn_with_lane(job, run, force, lane, None);
    }

    /// Spawn a run whose lane was already acquired by `try_lock` in `tick`.
    pub(super) fn spawn_claimed_locked(
        self: &Arc<Self>,
        job: CronJobRow,
        run: CronRunRow,
        force: bool,
        lane: Arc<AsyncMutex<()>>,
        lane_guard: OwnedMutexGuard<()>,
    ) {
        self.spawn_with_lane(job, run, force, lane, Some(lane_guard));
    }

    fn spawn_with_lane(
        self: &Arc<Self>,
        job: CronJobRow,
        run: CronRunRow,
        force: bool,
        lane: Arc<AsyncMutex<()>>,
        lane_guard: Option<OwnedMutexGuard<()>>,
    ) {
        let run_id = run.id;
        self.active_runs.fetch_add(1, Ordering::SeqCst);
        let cancel = CancelToken::new();
        lock(&self.run_cancels).insert(run_id, cancel.clone());
        let slot = RunSlot(Arc::clone(self));
        let shell_slot = is_shell(&job).then(|| {
            self.shell_runs.fetch_add(1, Ordering::SeqCst);
            ShellSlot(Arc::clone(self))
        });
        let service = Arc::clone(self);
        let guarded_lane = Arc::clone(&lane);
        let task = tokio::spawn(async move {
            let _shell_slot = shell_slot;
            let lane_guard = match lane_guard {
                Some(guard) => guard,
                None => Arc::clone(&guarded_lane).lock_owned().await,
            };
            let hold = LaneHold {
                _lane: guarded_lane,
                _guard: lane_guard,
            };
            service
                .run_claimed(job, run, slot, hold, force, cancel)
                .await;
        });
        self.track_run(run_id, task);
    }

    /// Drop the lane entry once this process holds the only reference.
    fn prune_lane(&self, session: SessionId) {
        let mut lanes = lock(&self.lanes);
        if lanes
            .get(&session)
            .is_some_and(|lane| Arc::strong_count(lane) == 1)
        {
            lanes.remove(&session);
        }
    }

    /// One claimed run: hold the lane through delivery, settle, retain, log.
    async fn run_claimed(
        self: Arc<Self>,
        job: CronJobRow,
        run: CronRunRow,
        _slot: RunSlot,
        hold: LaneHold,
        force: bool,
        cancel: CancelToken,
    ) {
        let request = DeliveryRequest {
            job: &job,
            run: &run,
            observer: self.as_ref(),
            cancel: cancel.clone(),
        };
        let outcome = self.deps.delivery.deliver(request).await;
        let now = self.deps.clock.now();
        let result = if outcome.execution.is_none() {
            self.deps.index.cron_set_delivery(
                run.id,
                outcome.delivery,
                outcome.turn_id,
                outcome.message_id,
            )
        } else {
            if force {
                // An inline force settlement consumes the marker here; the
                // observer path consumes it in `finish_execution`.
                lock(&self.force_runs).remove(&run.id);
            }
            self.finish_run(&job, &run, &outcome, now, force)
        };
        if let Err(error) = result {
            self.record_tick_error(format!("cron settle {}: {error}", job.id));
        }
        if let Err(error) = self.deps.index.cron_retain_runs(job.id, RUNS_RETAINED) {
            self.record_tick_error(format!("cron retain {}: {error}", job.id));
        }
        if let Ok(runs) = self.deps.index.cron_runs(job.id, None, RUNS_RETAINED) {
            let keep: std::collections::BTreeSet<i64> = runs.iter().map(|run| run.id).collect();
            if let Err(error) = self.deps.archive.retain(job.id, &keep) {
                self.record_tick_error(format!("cron archive retain {}: {error}", job.id));
            }
        }
        // An async session delivery logs once in `finish_execution`, when the
        // execution axis is known; logging the pending delivery here would
        // produce two records for one fire (spec §4.7).
        if outcome.execution.is_some() {
            self.log_fire(&job, &run, &outcome, now);
        }
        lock(&self.running).remove(&run.id);
        lock(&self.run_cancels).remove(&run.id);
        drop(hold);
        self.prune_lane(job.session_id);
    }

    /// Settle one inline delivery through `cron_finish`.
    fn finish_run(
        &self,
        job: &CronJobRow,
        run: &CronRunRow,
        outcome: &DeliveryOutcome,
        now: Timestamp,
        force: bool,
    ) -> Result<(), rsia_core::StorageError> {
        let current =
            self.deps
                .index
                .cron_job(job.id)?
                .ok_or_else(|| rsia_core::StorageError::Database {
                    detail: format!("cron job {} disappeared", job.id),
                })?;
        // A forced settlement is an operator probe, not a scheduled attempt, so
        // it must not move the failure streak or auto-pause the job.
        let failure = !force
            && (outcome.execution == Some(CronExecution::Error)
                || outcome.delivery == CronDeliveryState::Failed);
        let failure_count = if failure {
            current.consecutive_failures.saturating_add(1)
        } else {
            current.consecutive_failures
        };
        let (next_run_at, status) = if force {
            (None, None)
        } else {
            let next_run_at = failure.then(|| {
                let index = failure_count.saturating_sub(1) as usize;
                let backoff = RETRY_BACKOFF_SECONDS[index.min(RETRY_BACKOFF_SECONDS.len() - 1)];
                let backoff = backoff.saturating_mul(1_000);
                let not_before = now.checked_add_millis(backoff).unwrap_or(now);
                current.next_run_at.max(not_before)
            });
            let status = (failure
                && failure_count >= AUTO_PAUSE_AFTER_FAILURES
                && current.status == CronJobStatus::Active)
                .then_some(CronJobStatus::Paused);
            (next_run_at, status)
        };
        let finish = CronFinish {
            execution: outcome.execution,
            delivery: Some(outcome.delivery),
            turn_id: outcome.turn_id,
            message_id: outcome.message_id,
            error: outcome.error.clone(),
            output_excerpt: outcome.output_excerpt.clone(),
            next_run_at,
            status,
            failure,
            now,
        };
        let finished = self.deps.index.cron_finish(run.id, &finish)?;
        if finished.status == CronJobStatus::Paused && current.status != CronJobStatus::Paused {
            self.announce(finished.id, finished.revision);
        }
        Ok(())
    }

    /// The observer entry point Task 9's pump calls when a turn ends.
    ///
    /// # Errors
    ///
    /// `NotFound_` when the run or its job is gone, and `InternalError` when
    /// the settlement cannot be stored.
    pub async fn finish_execution(
        &self,
        run_id: i64,
        notice: TurnEndNotice,
    ) -> Result<(), DomainError> {
        let force = lock(&self.force_runs).remove(&run_id);
        let run = self
            .deps
            .index
            .cron_run(run_id)
            .map_err(storage_error)?
            .ok_or_else(|| {
                DomainError::new(ErrorCode::NotFound_, format!("no cron run {run_id}"))
            })?;
        let already_finished = run.finished_at.is_some();
        let job = self
            .deps
            .index
            .cron_job(run.job_id)
            .map_err(storage_error)?
            .ok_or_else(|| {
                DomainError::new(ErrorCode::NotFound_, format!("no cron job {}", run.job_id))
            })?;
        if already_finished {
            // A repeated notice must not count the failure again or log a
            // second fire; the claim's delivery step already settled the run.
            return Ok(());
        }
        let (execution, error) = execution_axis(notice.reason, notice.error_code);
        let delivery = run.delivery.unwrap_or(CronDeliveryState::Delivered);
        let error = error.or_else(|| {
            (delivery == CronDeliveryState::Failed).then(|| {
                run.error
                    .clone()
                    .unwrap_or_else(|| "delivery_failed".to_owned())
            })
        });
        let outcome = DeliveryOutcome {
            delivery,
            execution: Some(execution),
            turn_id: run.turn_id.or(Some(notice.turn_id)),
            message_id: run.message_id,
            error,
            output_excerpt: None,
        };
        let now = self.deps.clock.now();
        self.finish_run(&job, &run, &outcome, now, force)
            .map_err(storage_error)?;
        self.log_fire(&job, &run, &outcome, now);
        if let Err(error) = self.deps.index.cron_retain_runs(job.id, RUNS_RETAINED) {
            self.record_tick_error(format!("cron retain {}: {error}", job.id));
        }
        Ok(())
    }

    /// `cron.run(mode = "force")`.
    ///
    /// # Errors
    ///
    /// `NotFound_`, `Forbidden`, or `VersionConflict` for a live claim.
    pub async fn force_run(
        self: &Arc<Self>,
        principal: &super::service::CronPrincipal,
        id: CronJobId,
    ) -> Result<CronRunView, DomainError> {
        let job = self.load_job(id)?;
        self.check_owner(principal, &job)?;
        let now = self.deps.clock.now();
        match self.deps.index.cron_force_claim(id, now, now) {
            Ok(CronClaim::Claimed(run)) => {
                let frame = run_view(&run)?;
                lock(&self.force_runs).insert(run.id);
                self.spawn_claimed(job, run, true);
                Ok(frame)
            }
            Ok(CronClaim::AlreadyClaimed) => Err(DomainError::new(
                ErrorCode::VersionConflict,
                "the job already has a live claim",
            )),
            Ok(CronClaim::NotFound) => Err(DomainError::new(
                ErrorCode::NotFound_,
                format!("no cron job {id}"),
            )),
            Ok(CronClaim::NotDue) => Err(DomainError::new(
                ErrorCode::VersionConflict,
                "the job cannot be force-claimed",
            )),
            Err(error) => Err(storage_error(error)),
        }
    }

    fn log_fire(
        &self,
        job: &CronJobRow,
        run: &CronRunRow,
        outcome: &DeliveryOutcome,
        now: Timestamp,
    ) {
        let execution = outcome
            .execution
            .map_or_else(|| "pending".to_owned(), |value| value.as_str().to_owned());
        let error = outcome.error.as_deref().unwrap_or("");
        let (label, bytes) = match job
            .payload
            .as_ref()
            .and_then(rsia_protocol::CronPayload::shell)
        {
            Some((command, _, _)) => ("command", command.as_bytes()),
            None => ("prompt", job.prompt.as_bytes()),
        };
        let digest = Sha256::digest(bytes);
        let mut sha256 = String::with_capacity(digest.len() * 2);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(sha256, "{byte:02x}");
        }
        self.deps.log.info(&format!(
            "cron.fire job_id={} scheduled_at={} execution={} delivery={} duration_ms={} \
             error={} {label}_sha256={sha256} {label}_len={}",
            job.id,
            run.scheduled_at.as_millis(),
            execution,
            outcome.delivery.as_str(),
            now.as_millis().saturating_sub(run.claimed_at.as_millis()),
            error,
            bytes.len(),
        ));
    }

    /// Take the turn-end receiver once and spawn the observer pump.
    pub(super) fn spawn_observer_pump(self: &Arc<Self>) {
        let Some(events) = lock(&self.events).take() else {
            return;
        };
        let service = Arc::clone(self);
        let handle = tokio::spawn(async move {
            service.pump(events).await;
        });
        lock(&self.tasks).push(handle);
    }

    async fn pump(&self, mut events: tokio::sync::mpsc::UnboundedReceiver<TurnEndNotice>) {
        let mut shutdown = self.shutdown.subscribe();
        loop {
            if *shutdown.borrow() {
                break;
            }
            let notice = tokio::select! {
                result = shutdown.changed() => {
                    if result.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                notice = events.recv() => match notice {
                    Some(notice) => notice,
                    None => break,
                },
            };
            let key = (notice.session_id, notice.turn_id);
            let notice = if let Some(sender) = lock(&self.waiters).remove(&key) {
                match sender.send(notice) {
                    Ok(()) => continue,
                    Err(notice) => notice,
                }
            } else {
                notice
            };
            let run_id = lock(&self.run_map).remove(&key);
            if let Some(run_id) = run_id {
                if let Err(error) = self.finish_execution(run_id, notice).await {
                    self.deps.log.debug(&format!(
                        "cron observer run={run_id} settle_error={}",
                        error.message
                    ));
                }
                continue;
            }
            self.deps.log.debug(&format!(
                "cron observer session={} turn={} unmatched",
                key.0, key.1
            ));
        }
    }
}

impl CronRunObserver for CronService {
    fn watch(&self, session: SessionId, turn_id: TurnId, run_id: i64) {
        lock(&self.run_map).insert((session, turn_id), run_id);
    }

    fn unwatch(&self, session: SessionId, turn_id: TurnId) {
        lock(&self.run_map).remove(&(session, turn_id));
    }

    fn wait_for_end(
        &self,
        session: SessionId,
        turn_id: TurnId,
    ) -> tokio::sync::oneshot::Receiver<TurnEndNotice> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        lock(&self.waiters).insert((session, turn_id), sender);
        receiver
    }
}

/// The JSON-visible run view `cron.run` returns.
pub(crate) fn run_view(run: &CronRunRow) -> Result<CronRunView, DomainError> {
    Ok(CronRunView {
        id: u64::try_from(run.id)
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "negative run id"))?,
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
}

fn storage_error(error: rsia_core::StorageError) -> DomainError {
    DomainError::new(ErrorCode::InternalError, error.to_string())
}

/// The execution axis a closed turn maps to.
pub(super) fn execution_axis(
    reason: TurnEndReason,
    error_code: Option<ErrorCode>,
) -> (CronExecution, Option<String>) {
    match reason {
        TurnEndReason::Completed | TurnEndReason::Forked => (CronExecution::Ok, None),
        TurnEndReason::Cancelled => (CronExecution::Error, Some("cancelled".to_owned())),
        TurnEndReason::Failed => (
            CronExecution::Error,
            Some(error_code.map_or_else(|| "failed".to_owned(), |code| code.as_str().to_owned())),
        ),
        TurnEndReason::BudgetExceeded => (CronExecution::Error, Some("budget_exceeded".to_owned())),
    }
}
