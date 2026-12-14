//! Startup recovery, misfire classification, and bounded catch-up (spec 130
//! §4.4-4.5).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rsia_core::cron::{CompiledRule, MAX_MISFIRE_GRACE_MS, compile_rule};
use rsia_protocol::{CronDeliveryState, CronExecution, CronJobStatus, CronRule, Timestamp};
use rsia_storage::cron::{
    CronAdvance, CronClaim, CronFinish, CronJobFilter, CronJobRow, CronRunRow, CronScheduleUpdate,
    CronUpdate,
};

use crate::sync::lock;

use super::service::CronService;

/// The grace an `at` occurrence keeps before it is missed.
pub const AT_MISFIRE_GRACE_MS: i64 = 120_000;
/// The smallest periodic grace, also the floor for a fast rule.
pub const MIN_PERIODIC_GRACE_MS: i64 = 120_000;
/// The most jobs one startup pass fires; the rest are recorded as skipped.
pub const CATCH_UP_LIMIT: u32 = 5;
/// The pause between two startup fires.
pub const CATCH_UP_DELAY_MS: u64 = 5_000;
/// How recently an interrupted one-shot may be retried.
const ONE_SHOT_RETRY_WINDOW_MS: i64 = 120_000;

/// What a stored occurrence should do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Misfire {
    /// The occurrence is still in the future.
    NotDue,
    /// It is inside its grace window and should run.
    Fire,
    /// It is too old to run; record it as skipped.
    SkipMissed,
}

/// What one interrupted-claim recovery pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Unfinished runs claimed by a previous process.
    pub interrupted: u32,
    /// Interrupted one-shots reactivated for a fresh occurrence.
    pub retried: u32,
}

/// What one startup pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StartupReport {
    /// Occurrences delivered as catch-up fires.
    pub fired: u32,
    /// Occurrences recorded as skipped, including over-limit fires.
    pub skipped: u32,
    /// Unfinished runs recovered before catch-up.
    pub interrupted: u32,
    /// Interrupted one-shots reactivated for a fresh occurrence.
    pub retried: u32,
}

/// Classify one stored occurrence against `now`.
///
/// A rule that cannot compile is `SkipMissed`; callers quarantine the row
/// instead of claiming it.
#[must_use]
pub fn classify_misfire(rule: &CronRule, next_run_at: Timestamp, now: Timestamp) -> Misfire {
    let Ok(compiled) = compile_rule(rule) else {
        return Misfire::SkipMissed;
    };
    classify_compiled(&compiled, next_run_at, now).0
}

/// The classification plus the latest occurrence it is about.
fn classify_compiled(
    compiled: &CompiledRule,
    next_run_at: Timestamp,
    now: Timestamp,
) -> (Misfire, Timestamp) {
    if next_run_at.as_millis() > now.as_millis() {
        return (Misfire::NotDue, next_run_at);
    }
    let latest_ms = compiled.latest_at_or_before(next_run_at.as_millis(), now.as_millis());
    let latest = Timestamp::from_millis(latest_ms);
    let grace = match compiled {
        CompiledRule::At { .. } => AT_MISFIRE_GRACE_MS,
        _ => {
            (compiled.period_hint(latest_ms) / 2).clamp(MIN_PERIODIC_GRACE_MS, MAX_MISFIRE_GRACE_MS)
        }
    };
    let late = now.as_millis().saturating_sub(latest_ms);
    let misfire = if late <= grace {
        Misfire::Fire
    } else {
        Misfire::SkipMissed
    };
    (misfire, latest)
}

impl CronService {
    /// Recover interrupted claims and retry a recent one-shot.
    ///
    /// Storage problems are recorded through `last_tick_error` rather than
    /// failing the pass.
    pub async fn recover(&self, now: Timestamp) -> RecoveryReport {
        self.recover_expired(now, 0).await
    }

    /// Recovery with an explicit claim TTL: startup uses `0` because every
    /// unfinished run belongs to the previous process; a tick uses
    /// [`super::service::CLAIM_TTL_SECONDS`].
    pub(super) async fn recover_expired(
        &self,
        now: Timestamp,
        claim_ttl_ms: i64,
    ) -> RecoveryReport {
        let recovered = match self.deps.index.cron_recover_expired(now, claim_ttl_ms) {
            Ok(recovered) => recovered,
            Err(error) => {
                self.record_tick_error(format!("cron recover: {error}"));
                return RecoveryReport::default();
            }
        };
        let mut report = RecoveryReport::default();
        for run in recovered {
            report.interrupted = report.interrupted.saturating_add(1);
            self.deps.log.info(&format!(
                "cron.recover job_id={} run_id={} scheduled_at={} action=interrupted",
                run.job_id,
                run.id,
                run.scheduled_at.as_millis(),
            ));
            let Some(job) = self.deps.index.cron_job(run.job_id).ok().flatten() else {
                continue;
            };
            if !self.retry_one_shot(&job, &run, now) {
                continue;
            }
            report.retried = report.retried.saturating_add(1);
            self.deps.log.info(&format!(
                "cron.recover job_id={} run_id={} scheduled_at={} action=retried",
                run.job_id,
                run.id,
                run.scheduled_at.as_millis(),
            ));
        }
        report
    }

    /// Reactivate a recently interrupted one-shot with a fresh occurrence.
    fn retry_one_shot(&self, job: &CronJobRow, run: &CronRunRow, now: Timestamp) -> bool {
        if matches!(job.payload, Some(rsia_protocol::CronPayload::Shell { .. })) {
            return false;
        }
        if job.status != CronJobStatus::Completed
            || run.delivery != Some(CronDeliveryState::Unknown)
            || !matches!(job.rule, Some(CronRule::At { .. }))
            || now.as_millis().saturating_sub(run.scheduled_at.as_millis())
                > ONE_SHOT_RETRY_WINDOW_MS
        {
            return false;
        }
        let mut retried = job.clone();
        retried.status = CronJobStatus::Active;
        retried.updated_at = now;
        match self.deps.index.cron_update_managed(
            &retried,
            job.revision,
            CronScheduleUpdate::Set(now),
            false,
        ) {
            Ok(CronUpdate::Updated(_) | CronUpdate::Unchanged(_)) => true,
            Ok(CronUpdate::Conflict) => {
                self.record_tick_error(format!("cron retry {}: revision moved", job.id));
                false
            }
            Err(error) => {
                self.record_tick_error(format!("cron retry {}: {error}", job.id));
                false
            }
        }
    }

    /// Run one bounded catch-up pass after recovery.
    ///
    /// Storage problems are recorded through `last_tick_error` rather than
    /// failing the pass.
    pub async fn startup(self: &Arc<Self>, now: Timestamp) -> StartupReport {
        let recovery = self.recover(now).await;
        let mut report = StartupReport {
            interrupted: recovery.interrupted,
            retried: recovery.retried,
            ..StartupReport::default()
        };
        if !self.cron_config().enabled {
            return report;
        }
        if self.update_estop(now) {
            return report;
        }
        let due = match self.deps.index.cron_due_jobs(now, u32::MAX) {
            Ok(due) => due,
            Err(error) => {
                self.record_tick_error(format!("cron startup due jobs: {error}"));
                return report;
            }
        };
        for job in due {
            if let Some(reason) = super::status::bad_reason(&job) {
                self.quarantine_bad_row(&job, &reason).await;
                continue;
            }
            let Some(rule) = job.rule.as_ref() else {
                continue;
            };
            let Ok(compiled) = compile_rule(rule) else {
                self.quarantine_bad_row(&job, "invalid_rule").await;
                continue;
            };
            let (misfire, latest) = classify_compiled(&compiled, job.next_run_at, now);
            if misfire == Misfire::NotDue {
                continue;
            }
            let advance = match rule {
                CronRule::At { .. } => CronAdvance::Complete,
                _ => match compiled.advance_after_fire(latest.as_millis(), now.as_millis()) {
                    Some(next) => CronAdvance::Next(Timestamp::from_millis(next)),
                    None => {
                        self.quarantine_bad_row(&job, "the rule has no next occurrence")
                            .await;
                        continue;
                    }
                },
            };
            match self
                .deps
                .index
                .cron_claim_catch_up(job.id, latest, advance, now)
            {
                Ok(CronClaim::Claimed(run)) => {
                    if misfire == Misfire::Fire && report.fired < CATCH_UP_LIMIT {
                        if report.fired > 0 {
                            self.deps
                                .sleeper
                                .sleep(Duration::from_millis(CATCH_UP_DELAY_MS))
                                .await;
                        }
                        report.fired = report.fired.saturating_add(1);
                        self.spawn_claimed(job, run, false);
                    } else {
                        self.record_missed(&job, &run, now, latest, &mut report);
                    }
                }
                Ok(CronClaim::AlreadyClaimed | CronClaim::NotDue | CronClaim::NotFound) => {}
                Err(error) => self.record_tick_error(format!("cron startup claim: {error}")),
            }
        }
        report
    }

    /// Finish one occurrence as skipped without delivering it.
    fn record_missed(
        &self,
        job: &CronJobRow,
        run: &CronRunRow,
        now: Timestamp,
        latest: Timestamp,
        report: &mut StartupReport,
    ) {
        let late = now.as_millis().saturating_sub(latest.as_millis()) / 1_000;
        let error = format!("missed_by_{late}s");
        let finish = CronFinish {
            execution: Some(CronExecution::Skipped),
            delivery: Some(CronDeliveryState::NotRequired),
            turn_id: None,
            message_id: None,
            error: Some(error.clone()),
            output_excerpt: None,
            next_run_at: None,
            status: None,
            failure: false,
            now,
        };
        if let Err(error) = self.deps.index.cron_finish(run.id, &finish) {
            self.record_tick_error(format!("cron startup skip {}: {error}", job.id));
            return;
        }
        report.skipped = report.skipped.saturating_add(1);
        self.deps.log.info(&format!(
            "cron.missed job_id={} run_id={} scheduled_at={} duration={late}s",
            job.id,
            run.id,
            run.scheduled_at.as_millis(),
        ));
    }

    /// Whether the stored emergency stop is engaged.
    ///
    /// A row that cannot be read or decoded counts as engaged: standing work
    /// must not run while the stop is in an unknown state.
    pub(super) fn estop_engaged(&self) -> bool {
        let snapshot = crate::estop::snapshot(&self.deps.index);
        match snapshot.degraded {
            None => self.clear_estop_error(),
            Some(detail) => self.note_estop_error(detail),
        }
        snapshot.state.engaged
    }

    fn note_estop_error(&self, message: String) {
        let mut last = lock(&self.estop_error);
        if last.as_deref() != Some(message.as_str()) {
            self.deps
                .log
                .warn(&format!("cron.estop_read_failed error={message}"));
            *last = Some(message);
        }
    }

    fn clear_estop_error(&self) {
        let mut last = lock(&self.estop_error);
        if last.is_some() {
            *last = None;
        }
    }

    /// Apply the estop transition and return whether it is engaged now.
    pub(super) fn update_estop(&self, now: Timestamp) -> bool {
        let engaged = self.estop_engaged();
        let was = self.estop_active.swap(engaged, Ordering::SeqCst);
        if engaged {
            if !was {
                self.cancel_shell_runs();
                self.deps.log.info("cron.estop_engaged");
            }
        } else if was {
            self.skip_estop_window(now);
            self.deps.log.info("cron.estop_released");
            self.wake();
        }
        engaged
    }

    /// Cancel every shell process this process is running.
    pub(super) fn cancel_shell_runs(&self) {
        for token in lock(&self.run_cancels).values() {
            token.cancel();
        }
    }

    /// Move every due job past the estop window without writing a run.
    pub(super) fn skip_estop_window(&self, now: Timestamp) {
        let filter = CronJobFilter {
            status: Some(CronJobStatus::Active),
            ..CronJobFilter::default()
        };
        let jobs = match self.deps.index.cron_jobs(&filter, None, u32::MAX) {
            Ok(jobs) => jobs,
            Err(error) => {
                self.record_tick_error(format!("cron estop skip list: {error}"));
                return;
            }
        };
        for mut job in jobs {
            if job.next_run_at.as_millis() > now.as_millis() {
                continue;
            }
            let Some(rule) = job.rule.clone() else {
                continue;
            };
            match rule {
                CronRule::At { .. } => job.status = CronJobStatus::Completed,
                CronRule::Every { .. } | CronRule::Cron { .. } => {
                    let Ok(compiled) = compile_rule(&rule) else {
                        continue;
                    };
                    match compiled.next_after(now.as_millis()) {
                        Some(next) => job.next_run_at = Timestamp::from_millis(next),
                        None => job.status = CronJobStatus::Completed,
                    }
                }
            }
            job.updated_at = now;
            match self.deps.index.cron_update_job(&job, job.revision) {
                Ok(CronUpdate::Updated(_) | CronUpdate::Unchanged(_)) => {
                    self.deps.log.info(&format!(
                        "cron.estop_skipped job_id={} next_run_at={}",
                        job.id,
                        job.next_run_at.as_millis()
                    ))
                }
                Ok(CronUpdate::Conflict) => {
                    self.deps.log.warn(&format!(
                        "cron.estop_skip_conflict job_id={} revision={}",
                        job.id, job.revision
                    ));
                    self.record_tick_error(format!(
                        "cron estop skip {}: the row moved or is claimed",
                        job.id
                    ));
                }
                Err(error) => {
                    self.record_tick_error(format!("cron estop skip {}: {error}", job.id));
                }
            }
        }
    }

    /// Abort every run this process still owns.
    pub(super) async fn cancel_live(&self) {
        let handles: Vec<(i64, tokio::task::JoinHandle<()>)> = {
            let mut running = lock(&self.running);
            std::mem::take(&mut *running).into_iter().collect()
        };
        let now = self.deps.clock.now();
        for (run_id, handle) in handles {
            handle.abort();
            match self.deps.index.cron_abandon_run(run_id, now) {
                Ok(Some(job)) => self.deps.log.info(&format!(
                    "cron.estop_abandoned job_id={} run_id={}",
                    job.id, run_id
                )),
                Ok(None) => {}
                Err(error) => {
                    self.record_tick_error(format!("cron estop abandon {run_id}: {error}"));
                }
            }
        }
        lock(&self.force_runs).clear();
        lock(&self.run_map).clear();
        lock(&self.waiters).clear();
    }

    fn interval_ms(&self) -> u64 {
        self.poll_interval_ms.clamp(1, 60_000)
    }

    fn next_wake_set(&self, at: Timestamp) {
        *lock(&self.next_wake) = Some(at);
    }

    fn spawn_ticker(self: &Arc<Self>) {
        let service = Arc::clone(self);
        let handle = tokio::spawn(async move { service.ticker_loop().await });
        lock(&self.tasks).push(handle);
    }

    async fn ticker_loop(self: &Arc<Self>) {
        let mut shutdown = self.shutdown.subscribe();
        loop {
            if *shutdown.borrow() {
                break;
            }
            let interval = self.interval_ms();
            let now = self.deps.clock.now();
            let wait = lock(&self.next_wake).map_or(interval, |at| {
                (at.as_millis().saturating_sub(now.as_millis()))
                    .clamp(1, i64::try_from(interval).unwrap_or(i64::MAX)) as u64
            });
            tokio::select! {
                result = shutdown.changed() => {
                    if result.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                () = self.deps.sleeper.sleep(Duration::from_millis(wait)) => {}
                () = self.wake.notified() => {}
            }
            if *shutdown.borrow() {
                break;
            }
            let now = self.deps.clock.now();
            if self.update_estop(now) {
                self.cancel_live().await;
                self.next_wake_set(
                    now.checked_add_millis(i64::try_from(interval).unwrap_or(i64::MAX))
                        .unwrap_or(Timestamp::from_millis(i64::MAX)),
                );
                continue;
            }
            if !self.cron_config().enabled {
                self.next_wake_set(
                    now.checked_add_millis(i64::try_from(interval).unwrap_or(i64::MAX))
                        .unwrap_or(Timestamp::from_millis(i64::MAX)),
                );
                continue;
            }
            self.tick(now).await;
        }
    }

    fn spawn_config_watch(self: &Arc<Self>) {
        let service = Arc::clone(self);
        let handle = tokio::spawn(async move { service.config_watch_loop().await });
        lock(&self.tasks).push(handle);
    }

    async fn config_watch_loop(self: &Arc<Self>) {
        let mut generations = self.deps.config.subscribe();
        let mut shutdown = self.shutdown.subscribe();
        let mut previous_enabled = Some(
            self.deps
                .config
                .snapshot()
                .0
                .deployment
                .cron
                .clone()
                .unwrap_or_default()
                .enabled,
        );
        let mut logged_poll = None;
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                result = shutdown.changed() => {
                    if result.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                result = generations.changed() => {
                    if result.is_err() {
                        break;
                    }
                }
            }
            if *shutdown.borrow() {
                break;
            }
            let (snapshot, _) = self.deps.config.snapshot();
            let cron = snapshot.deployment.cron.clone().unwrap_or_default();
            if cron.poll_interval_ms != self.poll_interval_ms
                && logged_poll != Some(cron.poll_interval_ms)
            {
                self.deps.log.warn(&format!(
                    "cron.poll_interval_ignored frozen={} published={}",
                    self.poll_interval_ms, cron.poll_interval_ms
                ));
                logged_poll = Some(cron.poll_interval_ms);
            }
            if let Some(previous) = previous_enabled
                && previous != cron.enabled
            {
                if cron.enabled {
                    let _guard = self.tick_lock.lock().await;
                    self.startup(self.deps.clock.now()).await;
                } else {
                    self.cancel_live().await;
                }
            }
            previous_enabled = Some(cron.enabled);
            self.wake();
        }
    }

    /// Run the observer pump without the ticker, for integration harnesses.
    #[doc(hidden)]
    pub fn start_observer_pump_for_tests(self: &Arc<Self>) {
        self.spawn_observer_pump();
    }

    /// Stop the ticker, config watch, and observer pump.
    pub async fn shutdown(&self) {
        self.shutdown.send_replace(true);
        self.wake.notify_waiters();
        let mut handles = std::mem::take(&mut *lock(&self.tasks));
        let timed = tokio::time::timeout(Duration::from_secs(5), async {
            for handle in &mut handles {
                let _ = handle.await;
            }
        })
        .await;
        if timed.is_err() {
            for handle in &handles {
                handle.abort();
            }
            self.deps.log.warn("cron.shutdown_aborted task=background");
        }
    }

    /// Run startup once and mark the ticker as alive.
    pub async fn start(self: &Arc<Self>) {
        if self.start_once.swap(true, Ordering::SeqCst) {
            return;
        }
        self.spawn_observer_pump();
        let now = self.deps.clock.now();
        self.startup(now).await;
        self.note_tick(self.deps.clock.now());
        self.spawn_ticker();
        self.spawn_config_watch();
    }
}
