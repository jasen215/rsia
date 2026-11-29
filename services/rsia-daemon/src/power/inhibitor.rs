//! The inhibitor state machine and the work signal it follows (spec 168 §5).

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::cron::CronService;
use crate::log::DaemonLog;
use crate::turn::ActiveTurnRegistry;

use super::backend::{InhibitBackend, InhibitGuard};
use super::{RECONCILE_INTERVAL, RELEASE_GRACE};

/// The work the inhibitor follows.
pub trait WorkSignal: Send + Sync {
    /// `(live turns, in-flight cron shell runs)`.
    fn counts(&self) -> (usize, usize);
}

/// The daemon's live work: 39 active turns plus 130.1 shell runs.
pub struct DaemonWork {
    turns: Arc<ActiveTurnRegistry>,
    cron: Option<Arc<CronService>>,
}

impl DaemonWork {
    /// A signal over the daemon's registries.
    #[must_use]
    pub fn new(turns: Arc<ActiveTurnRegistry>, cron: Option<Arc<CronService>>) -> Self {
        Self { turns, cron }
    }
}

impl WorkSignal for DaemonWork {
    fn counts(&self) -> (usize, usize) {
        let shells = self
            .cron
            .as_ref()
            .map_or(0, |cron| cron.shell_runs_in_flight());
        (self.turns.active_count(), shells)
    }
}

/// The sleep-inhibitor supervisor.
pub struct SleepInhibitor<S: WorkSignal> {
    signal: Arc<S>,
    backend: Arc<dyn InhibitBackend>,
    log: Arc<DaemonLog>,
    grace: Duration,
    held: Option<Box<dyn InhibitGuard>>,
    grace_deadline: Option<Instant>,
    failure_logged: bool,
}

impl<S: WorkSignal> SleepInhibitor<S> {
    /// A supervisor that follows `signal` through `backend`.
    #[must_use]
    pub fn new(signal: Arc<S>, backend: Arc<dyn InhibitBackend>, log: Arc<DaemonLog>) -> Self {
        Self {
            signal,
            backend,
            log,
            grace: RELEASE_GRACE,
            held: None,
            grace_deadline: None,
            failure_logged: false,
        }
    }

    /// Use `grace` instead of [`RELEASE_GRACE`]; tests shorten the wait.
    #[must_use]
    pub fn with_grace(mut self, grace: Duration) -> Self {
        self.grace = grace;
        self
    }

    /// Advance the state machine to `now`.
    ///
    /// The order is fixed: drop a dead hold, read the signal, then engage,
    /// keep, start the grace, or release.
    pub async fn reconcile(&mut self, now: Instant) {
        // A hold we had at tick start makes the next engage a repair, not the
        // first turn of a work period.
        let had_hold = self.held.is_some();
        if self.held.as_mut().is_some_and(|guard| !guard.is_alive()) {
            self.held = None;
            self.grace_deadline = None;
        }
        let (turns, shells) = self.signal.counts();
        let active = turns > 0 || shells > 0;

        if active {
            self.grace_deadline = None;
            if self.held.is_none() {
                match self.backend.engage(std::process::id()).await {
                    Ok(guard) => {
                        self.held = Some(guard);
                        self.failure_logged = false;
                        let reason = if had_hold { "respawn" } else { "first-turn" };
                        self.log.info(&format!(
                            "power inhibit engaged backend={} turns={turns} shell_runs={shells} reason={reason}",
                            self.backend.name()
                        ));
                    }
                    Err(error) => {
                        if !self.failure_logged {
                            self.failure_logged = true;
                            self.log.warn(&format!(
                                "power inhibit failed backend={} error={error}",
                                self.backend.name()
                            ));
                        }
                    }
                }
            }
        } else if self.held.is_some() {
            let deadline = *self.grace_deadline.get_or_insert(now + self.grace);
            if now >= deadline {
                self.release(turns, shells);
            }
        } else {
            // A new turn starts a new failure streak.
            self.failure_logged = false;
        }
    }

    /// Drop the hold and log one release line.
    fn release(&mut self, turns: usize, shells: usize) {
        if let Some(mut guard) = self.held.take() {
            guard.release();
        }
        self.grace_deadline = None;
        self.failure_logged = false;
        self.log.info(&format!(
            "power inhibit released backend={} turns={turns} shell_runs={shells} reason=grace-expired",
            self.backend.name()
        ));
    }

    /// Reconcile every [`RECONCILE_INTERVAL`] until shutdown begins.
    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>)
    where
        S: 'static,
    {
        let mut ticker = tokio::time::interval(RECONCILE_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow_and_update() {
                        break;
                    }
                }
                _ = ticker.tick() => self.reconcile(Instant::now()).await,
            }
        }
        // The daemon is stopping; end the hold before the process exits. No
        // release line: §4.3's reasons describe work transitions, not exit.
        if let Some(mut guard) = self.held.take() {
            guard.release();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use tempfile::TempDir;
    use tokio::sync::watch;

    use super::*;
    use crate::log::DaemonLog;
    use crate::power::backend::EngageFuture;

    #[derive(Default)]
    struct FakeState {
        engages: AtomicUsize,
        releases: AtomicUsize,
        pids: Mutex<Vec<u32>>,
        alive: AtomicBool,
        failures_left: AtomicUsize,
    }

    struct FakeBackend(Arc<FakeState>);

    struct FakeGuard(Arc<FakeState>);

    impl InhibitGuard for FakeGuard {
        fn is_alive(&mut self) -> bool {
            self.0.alive.load(Ordering::SeqCst)
        }
        fn release(&mut self) {
            self.0.releases.fetch_add(1, Ordering::SeqCst);
            self.0.alive.store(false, Ordering::SeqCst);
        }
    }

    impl InhibitBackend for FakeBackend {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn engage(&self, daemon_pid: u32) -> EngageFuture<'_> {
            self.0.engages.fetch_add(1, Ordering::SeqCst);
            self.0.pids.lock().expect("fake pids").push(daemon_pid);
            Box::pin(async move {
                if self.0.failures_left.load(Ordering::SeqCst) > 0 {
                    self.0.failures_left.fetch_sub(1, Ordering::SeqCst);
                    return Err("fake failure".to_owned());
                }
                self.0.alive.store(true, Ordering::SeqCst);
                Ok(Box::new(FakeGuard(Arc::clone(&self.0))) as Box<dyn InhibitGuard>)
            })
        }
    }

    struct FakeSignal {
        turns: AtomicUsize,
        shells: AtomicUsize,
    }

    impl FakeSignal {
        fn new(turns: usize, shells: usize) -> Arc<Self> {
            Arc::new(Self {
                turns: AtomicUsize::new(turns),
                shells: AtomicUsize::new(shells),
            })
        }
        fn set(&self, turns: usize, shells: usize) {
            self.turns.store(turns, Ordering::SeqCst);
            self.shells.store(shells, Ordering::SeqCst);
        }
    }

    impl WorkSignal for FakeSignal {
        fn counts(&self) -> (usize, usize) {
            (
                self.turns.load(Ordering::SeqCst),
                self.shells.load(Ordering::SeqCst),
            )
        }
    }

    fn log_dir() -> (TempDir, Arc<DaemonLog>) {
        let dir = TempDir::new().expect("temp dir");
        let log = Arc::new(DaemonLog::open(dir.path()).expect("daemon log"));
        (dir, log)
    }

    fn log_text(log: &DaemonLog, dir: &TempDir) -> String {
        log.flush();
        std::fs::read_to_string(dir.path().join("daemon.log")).expect("daemon.log")
    }

    fn inhibitor(
        state: &Arc<FakeState>,
        signal: &Arc<FakeSignal>,
        log: &Arc<DaemonLog>,
    ) -> SleepInhibitor<FakeSignal> {
        SleepInhibitor::new(
            Arc::clone(signal),
            Arc::new(FakeBackend(Arc::clone(state))),
            Arc::clone(log),
        )
    }

    #[tokio::test]
    async fn a_zero_to_one_transition_engages_once() {
        let (dir, log) = log_dir();
        let state = Arc::new(FakeState::default());
        let signal = FakeSignal::new(0, 0);
        let mut inhibitor = inhibitor(&state, &signal, &log);
        let t0 = Instant::now();

        inhibitor.reconcile(t0).await;
        assert_eq!(state.engages.load(Ordering::SeqCst), 0);

        signal.set(1, 0);
        inhibitor.reconcile(t0).await;
        assert_eq!(state.engages.load(Ordering::SeqCst), 1);
        inhibitor.reconcile(t0 + Duration::from_secs(5)).await;
        assert_eq!(state.engages.load(Ordering::SeqCst), 1);
        assert_eq!(
            state.pids.lock().expect("fake pids").as_slice(),
            [std::process::id()]
        );

        let text = log_text(&log, &dir);
        assert!(
            text.contains(
                "power inhibit engaged backend=fake turns=1 shell_runs=0 reason=first-turn"
            ),
            "{text}"
        );
    }

    #[tokio::test]
    async fn release_waits_for_the_grace_and_then_releases() {
        let (dir, log) = log_dir();
        let state = Arc::new(FakeState::default());
        let signal = FakeSignal::new(1, 0);
        let mut inhibitor = inhibitor(&state, &signal, &log);
        let t0 = Instant::now();
        inhibitor.reconcile(t0).await;

        signal.set(0, 0);
        inhibitor.reconcile(t0 + Duration::from_secs(1)).await;
        assert_eq!(state.releases.load(Ordering::SeqCst), 0);

        inhibitor.reconcile(t0 + Duration::from_secs(60)).await;
        assert_eq!(
            state.releases.load(Ordering::SeqCst),
            0,
            "59s is inside the grace"
        );

        inhibitor.reconcile(t0 + Duration::from_secs(61)).await;
        assert_eq!(state.releases.load(Ordering::SeqCst), 1);
        let text = log_text(&log, &dir);
        assert!(
            text.contains(
                "power inhibit released backend=fake turns=0 shell_runs=0 reason=grace-expired"
            ),
            "{text}"
        );
    }

    #[tokio::test]
    async fn a_signal_returning_inside_the_grace_keeps_the_same_process() {
        let (_dir, log) = log_dir();
        let state = Arc::new(FakeState::default());
        let signal = FakeSignal::new(1, 0);
        let mut inhibitor = inhibitor(&state, &signal, &log);
        let t0 = Instant::now();
        inhibitor.reconcile(t0).await;

        signal.set(0, 0);
        inhibitor.reconcile(t0 + Duration::from_secs(1)).await;
        signal.set(1, 0);
        inhibitor.reconcile(t0 + Duration::from_secs(30)).await;
        assert_eq!(state.engages.load(Ordering::SeqCst), 1);
        assert_eq!(state.releases.load(Ordering::SeqCst), 0);

        signal.set(0, 0);
        inhibitor.reconcile(t0 + Duration::from_secs(40)).await;
        inhibitor.reconcile(t0 + Duration::from_secs(99)).await;
        assert_eq!(
            state.releases.load(Ordering::SeqCst),
            0,
            "the grace restarted at t+40"
        );
        inhibitor.reconcile(t0 + Duration::from_secs(100)).await;
        assert_eq!(state.releases.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_expected_hold_with_a_dead_process_is_respawned_once() {
        let (dir, log) = log_dir();
        let state = Arc::new(FakeState::default());
        let signal = FakeSignal::new(1, 0);
        let mut inhibitor = inhibitor(&state, &signal, &log);
        let t0 = Instant::now();
        inhibitor.reconcile(t0).await;
        assert_eq!(state.engages.load(Ordering::SeqCst), 1);

        state.alive.store(false, Ordering::SeqCst);
        inhibitor.reconcile(t0 + Duration::from_secs(5)).await;
        assert_eq!(state.engages.load(Ordering::SeqCst), 2);
        inhibitor.reconcile(t0 + Duration::from_secs(10)).await;
        assert_eq!(state.engages.load(Ordering::SeqCst), 2);

        let text = log_text(&log, &dir);
        assert!(text.contains("reason=respawn"), "{text}");
    }

    #[tokio::test]
    async fn a_failing_engage_warns_once_and_is_retried_every_tick() {
        let (dir, log) = log_dir();
        let state = Arc::new(FakeState::default());
        state.failures_left.store(3, Ordering::SeqCst);
        let signal = FakeSignal::new(1, 0);
        let mut inhibitor = inhibitor(&state, &signal, &log);
        let t0 = Instant::now();

        for tick in 0..3 {
            inhibitor
                .reconcile(t0 + Duration::from_secs(5 * tick))
                .await;
        }
        assert_eq!(state.engages.load(Ordering::SeqCst), 3);
        assert_eq!(state.releases.load(Ordering::SeqCst), 0);
        let text = log_text(&log, &dir);
        assert_eq!(
            text.matches("power inhibit failed backend=fake").count(),
            1,
            "one warn for a failure streak: {text}"
        );

        inhibitor.reconcile(t0 + Duration::from_secs(15)).await;
        assert_eq!(state.engages.load(Ordering::SeqCst), 4);
        assert!(state.alive.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_new_turn_after_a_failed_streak_warns_again() {
        let (dir, log) = log_dir();
        let state = Arc::new(FakeState::default());
        state.failures_left.store(1, Ordering::SeqCst);
        let signal = FakeSignal::new(1, 0);
        let mut inhibitor = inhibitor(&state, &signal, &log);
        let t0 = Instant::now();

        inhibitor.reconcile(t0).await;
        signal.set(0, 0);
        inhibitor.reconcile(t0 + Duration::from_secs(5)).await;
        signal.set(1, 0);
        state.failures_left.store(1, Ordering::SeqCst);
        inhibitor.reconcile(t0 + Duration::from_secs(10)).await;

        let text = log_text(&log, &dir);
        assert_eq!(
            text.matches("power inhibit failed backend=fake").count(),
            2,
            "{text}"
        );
    }

    #[tokio::test]
    async fn the_run_loop_engages_then_stops_on_shutdown() {
        let (_dir, log) = log_dir();
        let state = Arc::new(FakeState::default());
        let signal = FakeSignal::new(1, 0);
        let (shutdown, receiver) = watch::channel(false);
        let inhibitor = inhibitor(&state, &signal, &log);
        let handle = tokio::spawn(inhibitor.run(receiver));

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if state.engages.load(Ordering::SeqCst) == 1 {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the first tick engages");

        shutdown.send(true).expect("the receiver is live");
        handle.await.expect("the loop stops");
        assert_eq!(state.releases.load(Ordering::SeqCst), 1);
    }
}
