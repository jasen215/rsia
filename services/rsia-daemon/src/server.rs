//! The accept supervisor: one listener, a bounded connection set, and an
//! ordered shutdown.
//!
//! [`serve`] spawns a single supervisor task that accepts connections until
//! shutdown begins or the listener fails. Each accepted stream becomes one
//! [`serve_connection`] task; the live count is bounded by
//! [`DaemonRunConfig::max_connections`](crate::DaemonRunConfig::max_connections)
//! and a connection over the ceiling is refused without taking a slot.
//!
//! Shutdown stops accepting first, waits for the connection tasks up to the
//! configured grace period, aborts whatever survives it, and removes the
//! socket file only while it is still the file this process bound. The lock
//! guard stays in [`Running`], so the process keeps single-instance ownership
//! until the daemon value itself goes away.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use rsia_protocol::{ErrorCode, ErrorObject, Outgoing, Response, encode_frame};
use rsia_storage::paths::LockGuard;
use tokio::io::AsyncWriteExt;
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

use crate::config::DaemonRunConfig;
use crate::connection::serve_connection;
use crate::error::StartupError;
use crate::log::DaemonLog;
use crate::router::Router;
use crate::startup::{Prepared, SocketIdentity, prepare};
use crate::turn::ActiveTurnRegistry;
use crate::workspace_lease::WorkspaceLeases;

/// How often the daemon sweeps the workspace leases.
const LEASE_RECLAIM_INTERVAL: Duration = Duration::from_secs(60);

/// A running daemon: the socket it serves, its ready line, and the handles
/// that stop it.
///
/// The value owns the single-instance lock, so holding it is what keeps a
/// second daemon from starting. Dropping it aborts the supervisor and tries to
/// remove the socket, which is the safe last resort when nobody called
/// [`abort`](Self::abort).
pub struct Running {
    /// The socket this daemon is bound to.
    pub socket: PathBuf,
    /// The line the caller prints once the daemon may accept connections.
    pub ready_line: String,
    shutdown: watch::Sender<bool>,
    server: Option<JoinHandle<()>>,
    reclaim: Option<JoinHandle<()>>,
    cleanup: SocketCleanup,
    _lock: LockGuard,
}

impl Running {
    /// Tell the supervisor to stop accepting and drain.
    ///
    /// The send is best effort: a closed channel means the supervisor already
    /// stopped or was aborted, which is what the caller wanted anyway.
    pub fn request_shutdown(&self) {
        let _ = self.shutdown.send(true);
    }

    /// Wait for the supervisor to finish its ordered shutdown.
    ///
    /// The wait is cancel safe: `&mut JoinHandle` is itself a future, so a
    /// dropped `wait` leaves the handle in place. A caller that waits in a
    /// `select!` against a second signal can abort the same supervisor when
    /// that signal arrives instead of detaching it. The handle is only released
    /// once the supervisor has completed. The sweep task is awaited afterwards
    /// so the daemon value never outlives either task.
    pub async fn wait(&mut self) {
        if let Some(server) = self.server.as_mut() {
            let _ = (&mut *server).await;
            self.server = None;
        }
        if let Some(reclaim) = self.reclaim.take() {
            let _ = reclaim.await;
        }
    }

    /// Abort the supervisor immediately and remove the socket if it is ours.
    ///
    /// This skips the grace period on purpose; it is the hard stop for a
    /// caller that cannot wait. The lock is released when `self` drops.
    pub fn abort(&mut self) {
        if let Some(server) = self.server.take() {
            server.abort();
        }
        if let Some(reclaim) = self.reclaim.take() {
            reclaim.abort();
        }
        self.cleanup.remove_if_ours();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Serve a prepared daemon until it shuts down.
///
/// On unix the supervisor task is spawned immediately, so the returned
/// [`Running`] may announce the ready line as soon as it exists. The lock
/// travels into the returned value, not into the task.
pub fn serve(prepared: Prepared, router: Router) -> Running {
    let ready_line = prepared.ready_line();
    let parts = prepared.into_parts();
    let cleanup = SocketCleanup {
        socket: parts.socket.clone(),
        identity: parts.identity,
    };
    let shutdown = parts.shared.shutdown.clone();
    let sandbox_proxy = Arc::clone(&parts.shared.sandbox_proxy);
    // The sweep task owns its own shutdown receiver so the supervisor's
    // borrow of the watch never delays the stop.
    let active = parts
        .shared
        .turn
        .as_ref()
        .map(|turn| Arc::clone(&turn.active));
    let reclaim = tokio::spawn(sweep_workspace_leases(
        Arc::clone(&parts.shared.workspace_leases),
        active,
        Arc::clone(&parts.log),
        parts.shared.shutdown.subscribe(),
    ));
    let server = {
        #[cfg(unix)]
        {
            let supervisor = Supervisor {
                listener: parts.listener,
                router: Arc::new(router),
                sandbox_proxy,
                log: parts.log,
                cleanup: cleanup.clone(),
                max_connections: parts.max_connections,
                idle: parts.connection_idle_timeout,
                grace: parts.shutdown_grace,
                shutdown: parts.shared.shutdown.subscribe(),
            };
            Some(tokio::spawn(supervise(supervisor)))
        }
        #[cfg(not(unix))]
        {
            // `prepare` refuses before a platform without Unix sockets reaches
            // this point; the unused parts keep the signature intact.
            let _ = (parts.listener, router, sandbox_proxy, parts.log);
            None
        }
    };
    Running {
        socket: parts.socket,
        ready_line,
        shutdown,
        server,
        reclaim: Some(reclaim),
        cleanup,
        _lock: parts.lock,
    }
}

/// Sweep the workspace leases every interval until shutdown begins.
///
/// A pass renews every holder with a live turn and releases every holder
/// without one. The first pass waits a full interval: a lease a live session
/// holds expires on its own clock, never at startup. A failure only logs,
/// because a sweep never changes the result of a write that already succeeded.
async fn sweep_workspace_leases(
    leases: Arc<WorkspaceLeases>,
    active: Option<Arc<ActiveTurnRegistry>>,
    log: Arc<DaemonLog>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            () = tokio::time::sleep(LEASE_RECLAIM_INTERVAL) => {
                sweep_pass(&leases, active.as_deref(), &log);
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    break;
                }
            }
        }
    }
}

/// One sweep pass plus the three operational log lines (spec 51.1 §3.2/§3.5).
fn sweep_pass(leases: &WorkspaceLeases, active: Option<&ActiveTurnRegistry>, log: &DaemonLog) {
    let report = match active {
        Some(registry) => leases.sweep(|session| registry.active(session).is_some()),
        // A daemon with no turn registry cannot start a turn, and it also
        // cannot prove a holder is dead; only the TTL fallback is safe.
        None => leases.sweep_expired(),
    };

    if report.lost > 0 {
        log.warn(&format!("lease.sweep_lost count={}", report.lost));
    }
    if report.panicked {
        log.warn(&format!(
            "lease.sweep_failed count=1 detail={}",
            report.detail.as_deref().unwrap_or("panic")
        ));
    } else if report.failed > 0 {
        log.warn(&format!(
            "lease.sweep_failed count={} detail={}",
            report.failed,
            report.detail.as_deref().unwrap_or("unknown")
        ));
    }
    log.line(&format!(
        "workspace lease sweep renewed={} released={} reclaimed={}",
        report.renewed, report.released, report.reclaimed
    ));
}

/// Prepare and serve the daemon in one step.
///
/// # Errors
///
/// Every startup failure is returned unchanged, so the caller reports the same
/// stage and exit code as a bare [`prepare`].
pub async fn start(config: &DaemonRunConfig) -> Result<Running, StartupError> {
    let prepared = prepare(config).await?;
    let router = Router::from_catalog(Arc::clone(&prepared.shared));
    Ok(serve(prepared, router))
}

/// Everything the supervisor task owns.
#[cfg(unix)]
struct Supervisor {
    listener: UnixListener,
    router: Arc<Router>,
    sandbox_proxy: Arc<crate::sandbox_proxy::SandboxProxyRegistry>,
    log: Arc<DaemonLog>,
    cleanup: SocketCleanup,
    max_connections: usize,
    idle: Duration,
    grace: Duration,
    shutdown: watch::Receiver<bool>,
}

/// Accept connections until shutdown, then drain, abort, and clean up.
#[cfg(unix)]
async fn supervise(supervisor: Supervisor) {
    let Supervisor {
        listener,
        router,
        sandbox_proxy,
        log,
        cleanup,
        max_connections,
        idle,
        grace,
        mut shutdown,
    } = supervisor;
    let live = Arc::new(AtomicUsize::new(0));
    let next_id = AtomicU64::new(1);
    let mut connections: JoinSet<()> = JoinSet::new();

    loop {
        // Check the current flag first: `changed` only reports later changes.
        if *shutdown.borrow_and_update() {
            break;
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    break;
                }
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, _address)) => {
                    if live.load(Ordering::Acquire) >= max_connections {
                        tokio::spawn(refuse(stream, Arc::clone(&log)));
                    } else {
                        live.fetch_add(1, Ordering::AcqRel);
                        let slot = ConnectionSlot {
                            live: Arc::clone(&live),
                        };
                        let id = next_id.fetch_add(1, Ordering::Relaxed);
                        let router = Arc::clone(&router);
                        let log = Arc::clone(&log);
                        let shutdown = shutdown.clone();
                        connections.spawn(async move {
                            let _slot = slot;
                            serve_connection(stream, id, router, idle, shutdown, log).await;
                        });
                    }
                }
                Err(error) => {
                    log.error(&format!("accept failed: {error}"));
                    break;
                }
            },
            // Reap finished tasks so the set does not grow without bound.
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }

    // No execution can outlive the accept loop, so every session proxy stops
    // with it rather than waiting for the per-session delete path.
    sandbox_proxy.stop_all();

    // Stop accepting first: the listener is dropped before any wait, so new
    // clients are refused by the kernel instead of joining the drain.
    drop(listener);

    let drained = tokio::time::timeout(grace, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        log.line(&format!(
            "shutdown grace of {grace:?} expired; aborting remaining connections"
        ));
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }

    cleanup.remove_if_ours();
    log.line("daemon stopped");
}

/// One live connection. Dropping the guard releases its slot.
struct ConnectionSlot {
    live: Arc<AtomicUsize>,
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Write exactly one conflict frame, then close.
///
/// The refusal is a single [`Response::error`] with a null id; the client sees
/// the error and then end of stream.
#[cfg(unix)]
async fn refuse(mut stream: UnixStream, log: Arc<DaemonLog>) {
    let response = Response::error(
        None,
        ErrorObject::from_code(
            ErrorCode::Conflict_,
            "connection limit reached; retry when a connection frees",
        ),
    );
    if let Ok(bytes) = encode_frame(&Outgoing::Response(response)) {
        let _ = stream.write_all(&bytes).await;
        let _ = stream.flush().await;
    }
    let _ = stream.shutdown().await;
    log.line("connection refused: limit reached");
}

/// Removes the bound socket file at shutdown, but only while it is still ours.
#[derive(Clone)]
struct SocketCleanup {
    socket: PathBuf,
    identity: SocketIdentity,
}

impl SocketCleanup {
    /// Remove the path if and only if it still names this process's socket.
    fn remove_if_ours(&self) -> bool {
        self.identity.remove_if_ours(&self.socket)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use rsia_core::turn::{AbortCell, Clock};
    use rsia_protocol::{AgentId, SessionId, Timestamp, TurnId, WorkspaceId};
    use rsia_storage::{
        LeaseError, LeaseId, LeaseManager, SqliteIndex, SqliteLeaseManager, WorkspaceLease,
    };
    use tempfile::TempDir;

    use super::sweep_pass;
    use crate::log::DaemonLog;
    use crate::sync::lock;
    use crate::turn::{ActiveTurnRegistry, TurnRegistration};
    use crate::workspace_lease::WorkspaceLeases;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Failure {
        None,
        Unavailable,
        NotHolder,
        PanicOnce,
        ReleaseUnavailable,
    }

    struct FlakyManager {
        inner: SqliteLeaseManager,
        failure: Mutex<Failure>,
    }

    impl LeaseManager for FlakyManager {
        // The fixture can fail `renew`, `release`, and `release_session`;
        // `acquire` must keep working so a test can seed a holder before a
        // pass runs.
        fn acquire(
            &self,
            ws: WorkspaceId,
            checkout_root: Option<&str>,
            session: SessionId,
            now: Timestamp,
        ) -> Result<WorkspaceLease, LeaseError> {
            self.inner.acquire(ws, checkout_root, session, now)
        }

        fn renew(
            &self,
            lease: LeaseId,
            session: SessionId,
            now: Timestamp,
        ) -> Result<WorkspaceLease, LeaseError> {
            let failure = *lock(&self.failure);
            match failure {
                Failure::None | Failure::ReleaseUnavailable => {
                    self.inner.renew(lease, session, now)
                }
                Failure::Unavailable => Err(LeaseError::Unavailable {
                    detail: "injected".to_owned(),
                }),
                Failure::NotHolder => Err(LeaseError::NotHolder),
                Failure::PanicOnce => {
                    *lock(&self.failure) = Failure::None;
                    std::panic::panic_any("injected renewal panic");
                }
            }
        }

        fn release(&self, lease: LeaseId, session: SessionId) -> Result<(), LeaseError> {
            let failure = *lock(&self.failure);
            match failure {
                Failure::ReleaseUnavailable => Err(LeaseError::Unavailable {
                    detail: "injected release".to_owned(),
                }),
                _ => self.inner.release(lease, session),
            }
        }

        fn holders(&self) -> Result<Vec<WorkspaceLease>, LeaseError> {
            self.inner.holders()
        }

        fn release_session(&self, session: SessionId) -> Result<u64, LeaseError> {
            let failure = *lock(&self.failure);
            match failure {
                Failure::ReleaseUnavailable => Err(LeaseError::Unavailable {
                    detail: "injected release".to_owned(),
                }),
                _ => self.inner.release_session(session),
            }
        }

        fn reclaim(&self, now: Timestamp) -> Result<u64, LeaseError> {
            self.inner.reclaim(now)
        }

        fn clear_on_startup(&self) -> Result<u64, LeaseError> {
            self.inner.clear_on_startup()
        }
    }

    struct TestClock(Arc<AtomicI64>);

    impl Clock for TestClock {
        fn now(&self) -> Timestamp {
            Timestamp(self.0.load(Ordering::SeqCst))
        }
    }

    struct SweepFixture {
        log: Arc<DaemonLog>,
        index: Arc<SqliteIndex>,
        leases: Arc<WorkspaceLeases>,
        manager: Arc<FlakyManager>,
        now: Arc<AtomicI64>,
        session: SessionId,
        _dir: TempDir,
    }

    impl SweepFixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let log = Arc::new(DaemonLog::open(dir.path()).expect("log"));
            let index = Arc::new(SqliteIndex::open_in_memory().expect("index"));
            let manager = Arc::new(FlakyManager {
                inner: SqliteLeaseManager::with_ttl(Arc::clone(&index), Duration::from_secs(60)),
                failure: Mutex::new(Failure::None),
            });
            let now = Arc::new(AtomicI64::new(1_000));
            let clock = Arc::new(TestClock(Arc::clone(&now)));
            let leases = Arc::new(WorkspaceLeases::with_manager(
                Arc::clone(&manager) as Arc<dyn LeaseManager>,
                clock,
            ));
            let workspace = WorkspaceId::parse("workspace-a").unwrap();
            let session = SessionId::new();
            leases
                .acquire_at(workspace, None, session, Timestamp(1_000))
                .expect("acquire");
            Self {
                log,
                index,
                leases,
                manager,
                now,
                session,
                _dir: dir,
            }
        }

        fn set_failure(&self, failure: Failure) {
            *lock(&self.manager.failure) = failure;
        }

        fn advance(&self, millis: i64) {
            self.now.store(millis, Ordering::SeqCst);
        }

        fn active(&self) -> (Arc<ActiveTurnRegistry>, TurnRegistration) {
            let registry = Arc::new(ActiveTurnRegistry::new());
            let guard = registry.register(
                self.session,
                AgentId::parse("agent-a").expect("an agent id"),
                TurnId::new(),
                Arc::new(AbortCell::new()),
            );
            (registry, guard)
        }

        fn rows(&self) -> i64 {
            self.index.with_connection(|conn| {
                conn.query_row("SELECT count(*) FROM workspace_leases", [], |row| {
                    row.get(0)
                })
                .expect("count workspace_leases")
            })
        }

        fn expires_at(&self) -> Option<i64> {
            self.index
                .with_connection(|conn| {
                    conn.query_row("SELECT expires_at FROM workspace_leases", [], |row| {
                        row.get::<_, Option<i64>>(0)
                    })
                    .ok()
                })
                .flatten()
        }

        fn log_text(&self) -> String {
            self.log.flush();
            std::fs::read_to_string(self.log.path()).expect("read daemon log")
        }
    }

    #[test]
    fn sweep_pass_releases_a_dead_holder_and_logs_the_count() {
        let fixture = SweepFixture::new();
        let registry = ActiveTurnRegistry::new();
        sweep_pass(&fixture.leases, Some(&registry), &fixture.log);

        let text = fixture.log_text();
        assert!(
            text.contains("workspace lease sweep renewed=0 released=1 reclaimed=0"),
            "{text}"
        );
        assert_eq!(fixture.rows(), 0);
    }

    #[test]
    fn a_pass_without_a_liveness_source_only_reclaims() {
        let fixture = SweepFixture::new();
        fixture.advance(1_500);
        sweep_pass(&fixture.leases, None, &fixture.log);
        assert_eq!(fixture.rows(), 1, "an unexpired row is never released");
        let text = fixture.log_text();
        assert!(
            text.contains("workspace lease sweep renewed=0 released=0 reclaimed=0"),
            "{text}"
        );

        fixture.advance(200_000);
        sweep_pass(&fixture.leases, None, &fixture.log);
        assert_eq!(fixture.rows(), 0, "the TTL fallback still applies");
        assert!(
            fixture
                .log_text()
                .contains("workspace lease sweep renewed=0 released=0 reclaimed=1")
        );
    }

    #[test]
    fn sweep_pass_logs_a_lost_holder() {
        let fixture = SweepFixture::new();
        fixture.set_failure(Failure::NotHolder);
        let (registry, _guard) = fixture.active();
        sweep_pass(&fixture.leases, Some(registry.as_ref()), &fixture.log);

        let text = fixture.log_text();
        assert!(text.contains("lease.sweep_lost count=1"), "{text}");
        assert_eq!(
            fixture
                .leases
                .release_session(fixture.session)
                .expect("release after lost"),
            1,
            "the lost row is still in the table"
        );
    }

    #[test]
    fn sweep_pass_keeps_a_holder_across_a_backend_failure() {
        let fixture = SweepFixture::new();
        fixture.set_failure(Failure::Unavailable);
        let (registry, _guard) = fixture.active();
        sweep_pass(&fixture.leases, Some(registry.as_ref()), &fixture.log);
        let text = fixture.log_text();
        assert!(text.contains("lease.sweep_failed count=1"), "{text}");
        assert_eq!(fixture.rows(), 1, "the failure must keep the row");

        fixture.set_failure(Failure::None);
        fixture.advance(40_000);
        sweep_pass(&fixture.leases, Some(registry.as_ref()), &fixture.log);
        let text = fixture.log_text();
        assert!(text.contains("renewed=1"), "{text}");
        assert_eq!(fixture.expires_at(), Some(100_000));
    }

    #[test]
    fn a_panicking_pass_does_not_stop_the_next_one() {
        let fixture = SweepFixture::new();
        fixture.set_failure(Failure::PanicOnce);
        let (registry, _guard) = fixture.active();
        sweep_pass(&fixture.leases, Some(registry.as_ref()), &fixture.log);
        let text = fixture.log_text();
        assert!(
            text.contains("lease.sweep_failed count=1 detail=panic in lease sweep pass"),
            "{text}"
        );
        assert_eq!(fixture.rows(), 1);

        fixture.advance(40_000);
        sweep_pass(&fixture.leases, Some(registry.as_ref()), &fixture.log);
        let text = fixture.log_text();
        assert!(text.contains("renewed=1"), "{text}");
        assert_eq!(fixture.expires_at(), Some(100_000));
    }

    #[test]
    fn sweep_pass_releases_a_row_left_by_a_failed_turn_release() {
        let fixture = SweepFixture::new();
        fixture.set_failure(Failure::ReleaseUnavailable);
        assert!(
            fixture.leases.release_session(fixture.session).is_err(),
            "the injected backend failure surfaces"
        );
        assert_eq!(fixture.rows(), 1, "the failed release keeps the row");

        fixture.set_failure(Failure::None);
        let registry = ActiveTurnRegistry::new();
        sweep_pass(&fixture.leases, Some(&registry), &fixture.log);
        assert_eq!(fixture.rows(), 0);
        assert!(fixture.log_text().contains("released=1"));
    }
}
