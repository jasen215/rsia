//! The daemon-held process session registry (spec 52.1 §3, D2, D5, D6; spec
//! 52.7 §3 rule 10).
//!
//! One registry is shared by every turn, so a session can outlive the turn
//! that started it. Every record carries the `owner: SessionId` that owns it
//! (the Session that started it, or the parent Session it was handed to;
//! spec 52.9 §3 rule 1); a [`super::scope::SessionManager`] view forwards every action with its
//! owner and can only see that owner's records. Every session is a child whose
//! output a blocking reader appends to a bounded head-tail buffer and whose
//! exit a blocking wait observes. Waits wake on a version channel the readers
//! and the exit wake bump, so a waiter never polls. `Drop` terminates what is
//! still running, so a daemon exit cannot leak a process group.

use std::borrow::Cow;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rsia_extension::tool::output::{
    CaptureEdge, CaptureFacts, DEFAULT_MAX_LINES, DigestScope, OutputLimits, RedactionPolicy,
    Retention,
};
use rsia_extension::{CallCtx, CancelToken};
use rsia_protocol::{SessionId, Timestamp};
use tokio::sync::watch;

use crate::process::identity::{IdentityRegistry, PersistPosture, PersistRecord, ProcessIdentity};
use crate::process::lifecycle::{self, GroupKill};
use crate::sandbox::backend::{create_private_dir, open_private_file};
use crate::sandbox::clock::{Clock, SystemClock};
use crate::tools::output::{effective_max_bytes, process, trim_partial_utf8_prefix};
use crate::tools::shell::audit::{
    SessionEvictionCause, SessionLifecycleAction, SessionLifecycleAudit, ShellAuditEvent,
    ShellAuditSink,
};
use crate::tools::shell::capture::{CapturedStream, StreamCapture, sha256_hex};
use crate::tools::shell::error::ShellError;
use crate::tools::shell::exec::{
    CommandExecutor, ExecRequest, PersistFiles, PersistProcess, SIGTERM_GRACE_MS,
    SessionDenialFacts,
};
use crate::tools::shell::provider::SHELL_MAX_OUTPUT_BYTES;
use crate::tools::shell::spill::is_private_dir_through_ancestors;
use crate::tools::shell::types::{CommandPolicy, SandboxCapabilities};

use super::ansi::{AnsiState, SessionModes, strip_ansi_bytes};
use super::buffer::{BufferedWindow, HeadTailBuffer};
use super::error::SessionError;
use super::handoff::handoff_excerpt;
use super::notice::{SessionNotice, tail_excerpt};
use super::posture;
use super::spawn::read_exit_file;
use super::types::{
    OutputSlice, ProcessSessionId, ResidentShutdown, SessionHandle, SessionStatus, SessionSummary,
    TerminationReason, TerminationSource, WaitStop, new_session_id, session_id_epoch,
};

/// The longest `open` waits for the first output or an immediate exit.
///
/// A fast command then carries its output in the very first handle, and a
/// silent command still hands off promptly (spec 52.1 §3 rule 7: the running
/// process becomes the handle, it is never restarted). The wait is capped by
/// the caller's own handoff window, so `yield_ms = 0` waits nothing.
pub const SETTLE_WINDOW_MS: u64 = 200;

/// Read block size of one session reader thread, shared with the sticky shell
/// reader (spec 52.6 §3 rule 12).
///
/// One block is one wake of the session's version channel, so a wide block
/// keeps a fast producer from waking waiters thousands of times per second.
pub(crate) const READ_BLOCK_BYTES: usize = 64 * 1024;

/// How long the one-shot view and the sticky shell wait for their readers to
/// reach end of file (spec 52.4 D27, spec 52.6 §3 rule 12).
///
/// A grandchild that inherited the pipes keeps them open after the command
/// exits; the projection still returns what was captured so far.
pub(crate) const READER_DRAIN_MS: u64 = 500;

/// Which stream a session reader appends to (spec 52.4 D27).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamKind {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// The one-shot shape of an exited session (spec 52.4 D27).
///
/// The default-budget projection builds the one-shot result from these facts
/// exactly as the one-shot path builds it from a [`CommandCapture`].
///
/// [`CommandCapture`]: crate::tools::shell::CommandCapture
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionOneShot {
    /// The final session status.
    pub status: SessionStatus,
    /// How long the process ran.
    pub duration_ms: u64,
    /// The bounded stdout capture: its tail, exact byte count, and digest.
    pub stdout: CapturedStream,
    /// The bounded stderr capture: its tail, exact byte count, and digest.
    pub stderr: CapturedStream,
    /// The denial facts the executor reports for this exit.
    pub denials: SessionDenialFacts,
}

/// The part of the one-shot view that a session denial diagnostic reads
/// (spec 52.14 §3 rule 3): the final status, the denial facts, and the stderr
/// tail. The stdout stream and the run duration are not copied.
pub struct SessionDenialView {
    /// The final session status.
    pub status: SessionStatus,
    /// The denial facts the executor reports for this exit.
    pub denials: SessionDenialFacts,
    /// The bounded stderr tail the unverified path hint is extracted from.
    pub stderr_tail: Vec<u8>,
}

/// The default residency TTL in milliseconds: 30 minutes (spec 52.7 §3 rule
/// 1, D1).
pub const DEFAULT_SESSION_TTL_MS: u64 = 1_800_000;
/// The shortest residency TTL in milliseconds: 1 minute (spec 52.7 §3 rule 1).
pub const SESSION_TTL_MIN_MS: u64 = 60_000;
/// The longest residency TTL in milliseconds: 3 hours (spec 52.7 §3 rule 1).
pub const SESSION_TTL_MAX_MS: u64 = 10_800_000;
/// The most sessions one TTL sweep tick terminates or evicts (spec 52.7 §6,
/// borrowing the shape of spec 120 §4.2).
pub const SWEEP_BATCH_MAX: usize = 16;
/// The retained buffer window a notice tail summary is cut from (spec 52.7
/// §3 rule 3).
const NOTICE_TAIL_WINDOW_BYTES: u64 = 64 * 1024;

/// Clamps a residency TTL into the documented 1 minute to 3 hour range (spec
/// 52.7 §3 rule 1).
#[must_use]
pub(crate) fn clamp_session_ttl(ttl_ms: u64) -> u64 {
    ttl_ms.clamp(SESSION_TTL_MIN_MS, SESSION_TTL_MAX_MS)
}

/// The configured limits of one registry (spec 52.1 §3 rules 3 and 13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLimits {
    /// The concurrent `Running` session ceiling.
    pub max_active: usize,
    /// The per-session buffer capacity in bytes.
    pub buffer_bytes: usize,
}

/// What one startup persist recovery scan did (spec 52.10 §3 rule 5, plan
/// P-7).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersistRecovery {
    /// Sessions recovered as still running.
    pub recovered_running: Vec<ProcessSessionId>,
    /// Sessions recovered as already exited.
    pub recovered_terminal: Vec<ProcessSessionId>,
    /// Records whose pid was gone and whose files were removed.
    pub removed: Vec<ProcessSessionId>,
    /// Records whose identity or owner could not be confirmed and were kept.
    pub unconfirmed: Vec<ProcessSessionId>,
    /// Expired terminal records removed at once.
    pub evicted_now: Vec<ProcessSessionId>,
    /// Why the registry file could not be read; the file was left untouched.
    pub error: Option<String>,
}

/// One session start request (spec 52.1 §3, D7).
pub struct SessionSpawn {
    /// The executor that starts the process under the turn's isolation.
    pub executor: Arc<dyn CommandExecutor>,
    /// The evaluated request: plan, capture ceiling, identity, protected view.
    pub request: ExecRequest,
    /// Whether the process runs behind a pseudo-terminal.
    pub pty: bool,
    /// Whether the session survives a daemon restart (spec 52.10 §3 rule 1).
    pub persist: bool,
    /// The caller's handoff window in milliseconds: `open` waits at most
    /// [`SETTLE_WINDOW_MS`] and never longer than this, so `0` starts the
    /// process in the background and hands the handle off at once.
    pub settle_ms: u64,
    /// The start command-policy snapshot the posture guard judges against
    /// (spec 52.14 §3 rules 1 and 2). `None` fails the guard closed.
    pub policy: Option<CommandPolicy>,
}

/// The result of one `wait` (spec 52.1 §3 rule 9).
pub struct WaitOutcome {
    /// The session handle after the wait.
    pub handle: SessionHandle,
    /// The output window this wait consumed.
    pub slice: OutputSlice,
    /// How long the wait blocked.
    pub waited_ms: u64,
    /// Why the wait returned.
    pub stop: WaitStop,
}

/// The result of one `reside` (spec 52.7 §3 rule 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResideOutcome {
    /// The session handle after the declaration.
    pub handle: SessionHandle,
    /// The residency deadline in milliseconds since the Unix epoch.
    pub expires_at_ms: u64,
}

/// What one TTL sweep tick did (spec 52.7 §6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Whether the tick was skipped because the table was busy.
    pub skipped: bool,
    /// The ids of running resident sessions this tick terminated.
    pub terminated: Vec<ProcessSessionId>,
    /// The ids of terminated resident records this tick evicted.
    pub evicted: Vec<ProcessSessionId>,
}

/// The session surface a key or paste write reads before approval (spec 52.5
/// §3 rule 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteSurface {
    /// Whether the session runs behind a pseudo-terminal.
    pub pty: bool,
    /// The DECCKM and bracketed paste modes recorded so far.
    pub modes: SessionModes,
}

/// The bytes one key or paste write will send, frozen before approval (spec
/// 52.5 §3 rule 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenWrite {
    /// The session the payload was encoded for.
    pub session_id: String,
    /// The exact bytes to write.
    pub bytes: Vec<u8>,
}

/// The daemon-held, cross-turn process session registry (spec 52.7 §3 rule
/// 10).
pub struct SessionRegistry {
    limits: SessionLimits,
    redaction: RedactionPolicy,
    identity_registry: Option<Arc<IdentityRegistry>>,
    /// The private directory the persist output and exit files live in (spec
    /// 52.10 §3 rule 2).
    persist_dir: Option<PathBuf>,
    /// The platform probe a persist declaration asks before it starts (spec
    /// 52.10 §3 rule 7).
    start_time_probe: Arc<dyn Fn() -> bool + Send + Sync>,
    /// This daemon's session id epoch (spec 52.10 §3 rule 5).
    epoch: String,
    /// The default residency TTL in milliseconds (spec 52.7 §3 rule 1).
    residency_ttl_ms: u64,
    table: Mutex<SessionTable>,
    /// Bumped whenever a session may have become noticeable (spec 52.7 §3
    /// rule 6).
    notice_version: watch::Sender<u64>,
    /// The lifecycle audit sink (spec 52.7 §3 rule 5, plan P-9).
    audit: Option<Arc<dyn ShellAuditSink>>,
}

/// Whether a resident session's completion notice was claimed yet (spec 52.7
/// §3 rules 6 and 7). A claim is final: it either delivered the notice or
/// suppressed it, and a delivery failure is not retried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoticeState {
    /// No notice was claimed yet; the next claim decides.
    Idle,
    /// The notice was claimed; this session never notifies again.
    Claimed,
}

/// The session records of the registry in creation order.
#[derive(Default)]
struct SessionTable {
    sessions: Vec<Arc<SessionSlot>>,
}

/// One session record: its process identity, its stdin, and its state.
struct SessionSlot {
    id: ProcessSessionId,
    /// The Session that owns this record (spec 52.7 §3 rule 10); a subagent
    /// handoff moves it to the parent Session (spec 52.9 §3 rule 1).
    ///
    /// The mutex is a leaf: it is taken alone under the table lock, or while
    /// one record's `SlotState` lock is held (the handoff write and the audit
    /// builders), and no other lock is taken while it is held. The order
    /// table → state → owner therefore has no cycle.
    owner: Mutex<SessionId>,
    command_summary: String,
    cwd: PathBuf,
    started_at_ms: u64,
    pid: Option<u32>,
    /// The monotonic instant the process started (spec 52.4 D27).
    started: Instant,
    /// The wall-clock instant the process started, for the denial probe.
    started_wall: Timestamp,
    /// The executor that started the process; asked for denial facts at exit.
    /// A recovered persist session has none (spec 52.10 §3 rule 2).
    executor: Option<Arc<dyn CommandExecutor>>,
    /// The reader thread handles, joined before an exit projection.
    readers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// Whether the process runs behind a pseudo-terminal (spec 52.1 §3 rule 12).
    pty: bool,
    /// The bounded ANSI state of a pty session; its modes feed key encoding
    /// (spec 52.5 §3 rule 5) and never change for a pipe session.
    ansi: Arc<Mutex<AnsiState>>,
    /// The command policy the session was started under (spec 52.14 §3 rule
    /// 2); only the posture guard reads it.
    start_policy: Option<PersistPosture>,
    /// Whether the session was declared `persist` (spec 52.10 §3 rule 1).
    persist: bool,
    /// The merged stdout and stderr file of a persist session.
    output_path: Option<PathBuf>,
    /// The exit-code file of a persist session.
    exit_path: Option<PathBuf>,
    /// Held open for the session lifetime; the write action sends through it.
    stdin: Mutex<Option<Box<dyn Write + Send>>>,
    state: Mutex<SlotState>,
    /// Bumped on every output append, exit, and status change.
    version: watch::Sender<u64>,
    /// The registry's notice channel, shared by every record (spec 52.7 §3
    /// rule 6).
    notice_version: watch::Sender<u64>,
    /// The lifecycle audit sink, shared by every record (spec 52.7 §3 rule 5).
    audit: Option<Arc<dyn ShellAuditSink>>,
}

/// The state a session record guards.
struct SlotState {
    buffer: HeadTailBuffer,
    status: SessionStatus,
    last_output_at: Instant,
    last_returned_watermark: u64,
    /// The reason a termination is in flight, so the exit wake reports it.
    terminating: Option<TerminationReason>,
    /// The bounded stdout capture (spec 52.4 D27).
    ///
    /// The session buffer merges both streams for `shell.session`; a capture
    /// also keeps one stream's exact count and full-stream digest so the
    /// one-shot projection builds the same [`CapturedStream`] a one-shot call
    /// builds.
    stdout: StreamCapture,
    /// The bounded stderr capture (spec 52.4 D27).
    stderr: StreamCapture,
    /// When the process was observed to exit.
    ended_at: Option<Instant>,
    /// Whether the session was declared resident across turns (spec 52.7 §3
    /// rule 1).
    resident: bool,
    /// The residency TTL in milliseconds (spec 52.7 §3 rule 1).
    ttl_ms: u64,
    /// The wall-clock residency or retention deadline (spec 52.7 §3 rule 1).
    expires_at_ms: Option<u64>,
    /// The monotonic instant the running residency ends (spec 52.7 §3 rule
    /// 1), so the TTL sweep never depends on the wall clock.
    reside_deadline: Option<Instant>,
    /// The monotonic instant a terminated resident record is evicted (spec
    /// 52.7 §3 rules 1 and 8).
    retain_deadline: Option<Instant>,
    /// When the process was observed to end, in milliseconds since the Unix
    /// epoch (spec 52.7 §3 rule 1).
    ended_at_ms: Option<u64>,
    /// What ended the session (spec 52.7 §3 rule 5).
    termination_source: Option<TerminationSource>,
    /// Whether the model already observed the terminal state (spec 52.7 §3
    /// rule 6). Generation checks it and never resets it.
    terminal_observed: bool,
    /// How many output reader tasks still hold a pipe (spec 52.7 §3 rule 6).
    readers_open: usize,
    /// The completion notice state (spec 52.7 §3 rules 6 and 7).
    notice: NoticeState,
    /// Whether the termination audit event was already recorded.
    termination_audited: bool,
    /// The redacted handoff purpose, once a subagent handed the record to its
    /// parent (spec 52.9 §3 rule 8).
    handoff_note: Option<String>,
    /// Whether a recovered session was adopted by an action (spec 52.10 §3
    /// rule 6). A freshly declared session is already adopted.
    adopted: bool,
}

impl SlotState {
    /// The stream capture a reader appends to.
    fn stream_mut(&mut self, kind: StreamKind) -> &mut StreamCapture {
        match kind {
            StreamKind::Stdout => &mut self.stdout,
            StreamKind::Stderr => &mut self.stderr,
        }
    }

    /// Whether the status is terminal.
    fn is_terminal(&self) -> bool {
        !matches!(self.status, SessionStatus::Running)
    }

    /// Whether a completion notice could still be claimed for this record
    /// (spec 52.7 §3 rule 6): resident, unclaimed, terminal, and every output
    /// reader drained.
    fn notice_pending(&self) -> bool {
        self.resident
            && self.adopted
            && self.notice == NoticeState::Idle
            && self.readers_open == 0
            && self.is_terminal()
    }
}

impl SessionSlot {
    /// The Session that currently owns this record (spec 52.7 §3 rule 10;
    /// spec 52.9 §3 rule 1). Taken only as a short copy under the table lock.
    fn owner(&self) -> SessionId {
        *lock(&self.owner)
    }

    /// Moves the record to `owner` on a handoff (spec 52.9 §3 rule 1). Called
    /// only under the table lock.
    fn set_owner(&self, owner: SessionId) {
        *lock(&self.owner) = owner;
    }

    /// The output watermark: the file size for a persist session, the buffer
    /// total otherwise (spec 52.10 §3 rule 2).
    fn watermark(&self, state: &SlotState) -> u64 {
        if self.persist {
            self.output_path.as_deref().map_or(0, file_len)
        } else {
            state.buffer.total()
        }
    }

    /// The merged output file of a persist session.
    fn persist_output(&self) -> Option<&std::path::Path> {
        self.persist
            .then_some(self.output_path.as_deref())
            .flatten()
    }

    /// The handle a caller sees right now.
    fn handle(&self, state: &SlotState) -> SessionHandle {
        SessionHandle {
            id: self.id.clone(),
            watermark: self.watermark(state),
            status: state.status.clone(),
            started_at_ms: self.started_at_ms,
        }
    }

    /// Wakes the daemon's notice task (spec 52.7 §3 rule 6).
    fn notify_notices(&self) {
        self.notice_version.send_modify(|version| {
            *version = version.wrapping_add(1);
        });
    }

    /// Whether this record still counts against the active limit.
    fn is_running(&self) -> bool {
        matches!(lock(&self.state).status, SessionStatus::Running)
    }

    /// Whether this record still runs and is not resident across turns (spec
    /// 52.7 §3 rules 1 and 5).
    fn is_running_and_not_resident(&self) -> bool {
        let state = lock(&self.state);
        matches!(state.status, SessionStatus::Running) && !state.resident
    }

    /// Wakes every waiter subscribed to this record.
    fn bump(&self) {
        self.version.send_modify(|version| {
            *version = version.wrapping_add(1);
        });
    }
}

/// Awaits the reader tasks of `slot` up to [`READER_DRAIN_MS`], consuming the
/// handles so the drain runs once per record (spec 52.4 §3 rule 9).
async fn drain_readers(slot: &SessionSlot) {
    let readers: Vec<tokio::task::JoinHandle<()>> = {
        let mut guard = lock(&slot.readers);
        guard.drain(..).collect()
    };
    let drain = async {
        for handle in readers {
            let _ = handle.await;
        }
    };
    let _ = tokio::time::timeout(Duration::from_millis(READER_DRAIN_MS), drain).await;
}

/// The process exit code, or `-1` when the session is still running or was
/// terminated without one.
fn status_code(status: &SessionStatus) -> i32 {
    match status {
        SessionStatus::Exited { exit_code } => *exit_code,
        SessionStatus::Running | SessionStatus::Terminated { .. } => -1,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The next step of `await_exit_or_yield`, decided under the state lock.
enum AwaitStep {
    /// Return this handle now.
    Done(SessionHandle),
    /// The explicit deadline expired; terminate and return the handle.
    ExpireTimeout,
    /// Sleep until this instant, then decide again; `None` waits on the
    /// version channel alone.
    Wait(Option<Instant>),
}

impl SessionRegistry {
    /// Builds an empty registry with its limits and redaction policy.
    #[must_use]
    pub fn new(
        limits: SessionLimits,
        redaction: RedactionPolicy,
        identity_registry: Option<Arc<IdentityRegistry>>,
    ) -> Self {
        Self {
            limits,
            redaction,
            identity_registry,
            persist_dir: None,
            start_time_probe: Arc::new(crate::process::identity::process_start_time_supported),
            epoch: new_epoch(),
            residency_ttl_ms: DEFAULT_SESSION_TTL_MS,
            table: Mutex::new(SessionTable::default()),
            notice_version: watch::channel(0_u64).0,
            audit: None,
        }
    }

    /// Sets the lifecycle audit sink (spec 52.7 §3 rule 5, plan P-9).
    #[must_use]
    pub fn with_audit(mut self, audit: Arc<dyn ShellAuditSink>) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Sets the private directory persist output and exit files live in (spec
    /// 52.10 §3 rule 2). Without it a persist declaration is refused.
    #[must_use]
    pub fn with_persist_dir(mut self, dir: PathBuf) -> Self {
        self.persist_dir = Some(dir);
        self
    }

    /// Replaces the platform start-time probe a persist declaration asks
    /// (spec 52.10 §3 rule 7).
    #[must_use]
    pub fn with_start_time_probe(mut self, probe: Arc<dyn Fn() -> bool + Send + Sync>) -> Self {
        self.start_time_probe = probe;
        self
    }

    /// Sets the default residency TTL in milliseconds (spec 52.7 §3 rule 1),
    /// clamped to [`SESSION_TTL_MIN_MS`]..=[`SESSION_TTL_MAX_MS`].
    #[must_use]
    pub fn with_residency_ttl(mut self, ttl_ms: u64) -> Self {
        self.residency_ttl_ms = clamp_session_ttl(ttl_ms);
        self
    }

    /// The default residency TTL in milliseconds (spec 52.7 §3 rule 1).
    #[must_use]
    pub fn residency_ttl_ms(&self) -> u64 {
        self.residency_ttl_ms
    }

    /// This daemon's session id epoch (spec 52.10 §3 rule 5).
    #[must_use]
    pub fn epoch(&self) -> &str {
        &self.epoch
    }

    /// Starts one session and returns its handle (spec 52.1 §3 rule 7).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::PtyUnavailable`] for a pseudo-terminal request
    /// this build cannot honour, [`SessionError::SessionLimit`] when the
    /// active ceiling is reached, and [`SessionError::Internal`] when the
    /// process cannot start.
    pub async fn open(
        &self,
        owner: &SessionId,
        spawn: SessionSpawn,
        ctx: &CallCtx<'_>,
    ) -> Result<SessionHandle, SessionError> {
        let pty = spawn.pty;
        let persist = spawn.persist;
        if pty && !spawn.executor.supports_pty() {
            return Err(SessionError::PtyUnavailable {
                reason: "pty requires the local host backend".to_owned(),
            });
        }
        // A persist session has no stdin and cannot run behind a PTY; the
        // combination is refused before a process starts (spec 52.10 §3 rule
        // 1).
        if persist && pty {
            return Err(SessionError::InvalidParams {
                field: "persist".to_owned(),
                message: "persist cannot be combined with pty".to_owned(),
            });
        }
        if persist && !spawn.executor.supports_persist() {
            return Err(SessionError::InvalidParams {
                field: "persist".to_owned(),
                message: "persist requires the local host backend".to_owned(),
            });
        }
        // Refused before a process starts (rule 13: a new session is not
        // created over the limit), and checked again under the table lock once
        // it started, because two opens can pass the first check together.
        self.ensure_capacity(owner)?;
        if persist && !(self.start_time_probe)() {
            return Err(SessionError::InvalidParams {
                field: "persist".to_owned(),
                message: "this platform cannot read a process start time".to_owned(),
            });
        }
        let start_policy = spawn.policy.as_ref().map(posture::snapshot);
        let persist_setup = if persist {
            let Some(dir) = self.persist_dir.clone() else {
                return Err(SessionError::Internal {
                    detail: "persist storage is not configured".to_owned(),
                });
            };
            let Some(registry) = self.identity_registry.clone() else {
                return Err(SessionError::Internal {
                    detail: "persist storage is not configured".to_owned(),
                });
            };
            if let Err(error) = create_private_dir(&dir) {
                return Err(SessionError::Internal {
                    detail: format!("the persist directory could not be created: {error}"),
                });
            }
            if !is_private_dir_through_ancestors(&dir) {
                return Err(SessionError::Internal {
                    detail: "the persist directory is not private".to_owned(),
                });
            }
            let Some(snapshot) = start_policy.clone() else {
                return Err(SessionError::Internal {
                    detail: "persist session has no start policy snapshot".to_owned(),
                });
            };
            Some((dir, registry, snapshot))
        } else {
            None
        };
        let settle_ms = spawn.settle_ms;
        let mut request = spawn.request;
        request.identity_registry = self.identity_registry.clone();
        let command_summary = truncate_summary(&request.plan.launch.display_command());
        let cwd = request.plan.cwd.clone();
        let capture_max = request.capture_max_bytes;
        let started = Instant::now();
        let started_wall = SystemClock.now();
        let started_at_ms = u64::try_from(started_wall.as_millis()).unwrap_or(0);
        let initial_expires_at_ms = started_at_ms.saturating_add(self.residency_ttl_ms);
        let executor = Arc::clone(&spawn.executor);
        let session_id = new_session_id(&self.epoch);
        let mut output_path: Option<PathBuf> = None;
        let mut exit_path: Option<PathBuf> = None;
        let pid: Option<u32>;
        let mut process: Option<Box<dyn rsia_extension::SandboxProcess>> = None;
        let mut persist_process: Option<Box<dyn PersistProcess>> = None;
        let mut stdin: Option<Box<dyn Write + Send>> = None;
        let mut stdout: Option<Box<dyn Read + Send>> = None;
        let mut stderr: Option<Box<dyn Read + Send>> = None;
        if let Some((dir, registry, snapshot)) = persist_setup {
            let output = dir.join(format!("{session_id}.out"));
            let exit = dir.join(format!("{session_id}.exit"));
            if let Err(error) = open_private_file(&output, true) {
                return Err(SessionError::Internal {
                    detail: format!("the persist output file could not be created: {error}"),
                });
            }
            output_path = Some(output.clone());
            exit_path = Some(exit.clone());
            let mut child = match spawn
                .executor
                .spawn_persist_session(
                    request,
                    PersistFiles {
                        output: output.clone(),
                        exit: exit.clone(),
                    },
                )
                .await
            {
                Ok(child) => child,
                Err(error) => {
                    remove_persist_files(Some(&output), Some(&exit));
                    return Err(map_spawn_error(error));
                }
            };
            let child_pid = child.pid();
            let Some(identity) = ProcessIdentity::capture(child_pid) else {
                abort_persist_start(child, &registry, &session_id, &output, &exit);
                return Err(SessionError::Internal {
                    detail: "the process start time could not be read".to_owned(),
                });
            };
            let record = PersistRecord {
                session_id: session_id.clone(),
                owner: owner.to_string(),
                pid: child_pid,
                start_time: identity.start_time,
                command_summary: command_summary.clone(),
                cwd: cwd.clone(),
                started_at_ms,
                expires_at_ms: initial_expires_at_ms,
                ttl_ms: self.residency_ttl_ms,
                persist: true,
                posture: snapshot,
                output_path: output.clone(),
                exit_path: exit.clone(),
                watermark: 0,
            };
            if let Err(error) = registry.record_persist(&record) {
                abort_persist_start(child, &registry, &session_id, &output, &exit);
                return Err(SessionError::Internal {
                    detail: format!("the persist record could not be written: {error}"),
                });
            }
            if let Err(error) = child.release_gate() {
                abort_persist_start(child, &registry, &session_id, &output, &exit);
                return Err(SessionError::Internal {
                    detail: format!("the persist gate could not be released: {error}"),
                });
            }
            pid = Some(child_pid);
            persist_process = Some(child);
        } else {
            let mut started_process = if pty {
                super::pty::open_pty_child(
                    &request.plan,
                    request.git_author.as_ref(),
                    request.identity_registry.clone(),
                )
                .map_err(map_spawn_error)?
            } else {
                spawn
                    .executor
                    .spawn_session(request, ctx.cancel.clone())
                    .await
                    .map_err(map_spawn_error)?
            };
            pid = started_process.pid();
            stdin = started_process.take_stdin();
            stdout = started_process.take_stdout();
            stderr = started_process.take_stderr();
            process = Some(started_process);
        }
        let readers_open = usize::from(stdout.is_some()) + usize::from(stderr.is_some());
        let (version, _) = watch::channel(0_u64);
        let slot = Arc::new(SessionSlot {
            id: session_id,
            owner: Mutex::new(*owner),
            command_summary,
            cwd,
            started_at_ms,
            pid,
            started,
            started_wall,
            executor: Some(executor),
            readers: Mutex::new(Vec::new()),
            pty,
            ansi: Arc::new(Mutex::new(AnsiState::default())),
            start_policy,
            persist,
            output_path,
            exit_path,
            stdin: Mutex::new(stdin),
            state: Mutex::new(SlotState {
                notice: NoticeState::Idle,
                buffer: HeadTailBuffer::new(self.limits.buffer_bytes),
                status: SessionStatus::Running,
                last_output_at: Instant::now(),
                last_returned_watermark: 0,
                terminating: None,
                stdout: StreamCapture::new(capture_max),
                stderr: StreamCapture::new(capture_max),
                ended_at: None,
                resident: persist,
                ttl_ms: self.residency_ttl_ms,
                expires_at_ms: persist.then_some(initial_expires_at_ms),
                reside_deadline: persist
                    .then(|| started + Duration::from_millis(self.residency_ttl_ms)),
                retain_deadline: None,
                ended_at_ms: None,
                termination_source: None,
                terminal_observed: false,
                readers_open,
                termination_audited: false,
                handoff_note: None,
                adopted: true,
            }),
            version,
            notice_version: self.notice_version.clone(),
            audit: self.audit.clone(),
        });
        let limit_hit = {
            let mut table = lock(&self.table);
            let running = running_ids(&table, owner);
            if running.len() >= self.limits.max_active {
                Some(running)
            } else {
                table.sessions.push(Arc::clone(&slot));
                None
            }
        };
        if let Some(running) = limit_hit {
            lifecycle::terminate_pid(pid, SIGTERM_GRACE_MS).await;
            if let Some(mut child) = persist_process.take() {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = child.wait();
                })
                .await;
                self.forget_persist_slot(&slot);
            } else if let Some(mut started_process) = process.take() {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = started_process.wait();
                })
                .await;
            }
            return Err(SessionError::SessionLimit {
                limit: self.limits.max_active,
                sessions: running,
            });
        }
        if let Some(reader) = stdout {
            let handle = spawn_reader(Arc::clone(&slot), reader, StreamKind::Stdout);
            lock(&slot.readers).push(handle);
        }
        if let Some(reader) = stderr {
            let handle = spawn_reader(Arc::clone(&slot), reader, StreamKind::Stderr);
            lock(&slot.readers).push(handle);
        }
        let registry = self.identity_registry.clone();
        if let Some(mut child) = persist_process.take() {
            let exit_slot = Arc::clone(&slot);
            tokio::task::spawn_blocking(move || {
                let code = child.wait();
                finish_session_exit(&exit_slot, Some(code), registry.as_deref());
            });
        } else if let Some(mut started_process) = process.take() {
            let exit_slot = Arc::clone(&slot);
            tokio::task::spawn_blocking(move || {
                let code = started_process.wait().ok();
                drop(started_process);
                finish_session_exit(&exit_slot, code, registry.as_deref());
            });
        }
        if slot.persist {
            let state = lock(&slot.state);
            let audit = SessionLifecycleAudit {
                session: slot.id.clone(),
                owner: slot.owner().to_string(),
                action: SessionLifecycleAction::PersistDeclared,
                source: None,
                reason: None,
                ttl_ms: Some(state.ttl_ms),
                expires_at_ms: state.expires_at_ms,
                cause: None,
                from_owner: None,
                to_owner: None,
                note: None,
            };
            drop(state);
            record_slot_lifecycle(&slot, audit);
        } else {
            // A persist session has no reader streams, so there is no initial
            // settle window (spec 52.10 §3 rule 2).
            self.settle_initial_output(&slot, settle_ms).await;
        }
        let state = lock(&slot.state);
        Ok(slot.handle(&state))
    }

    /// Scans the persist records at startup and recovers or cleans each one
    /// (spec 52.10 §3 rule 5, plan P-7).
    ///
    /// The judgement order is fixed: a readable exit-code file is a terminal
    /// recovery; a matching process identity with an active owner is a
    /// running recovery; a pid that no longer exists without an exit file is
    /// removed with `pid_gone`; everything else is kept unconfirmed and never
    /// signalled.
    #[must_use]
    pub fn recover_persist(&self, owner_active: &dyn Fn(&SessionId) -> bool) -> PersistRecovery {
        let mut report = PersistRecovery::default();
        let Some(registry) = self.identity_registry.as_ref() else {
            report.error = Some("persist storage is not configured".to_owned());
            return report;
        };
        let records = match registry.persist_records() {
            Ok(records) => records,
            Err(error) => {
                report.error = Some(error.to_string());
                return report;
            }
        };
        let now_ms = current_wall_ms();
        for record in records {
            let ttl_ms = record_ttl_ms(&record);
            if let Some(exit_code) = read_exit_file(&record.exit_path) {
                let ended_at_ms = file_mtime_ms(&record.exit_path).unwrap_or(now_ms);
                let expires_at_ms = ended_at_ms.saturating_add(ttl_ms);
                let owner = SessionId::parse(&record.owner).ok();
                if now_ms >= expires_at_ms
                    && let Some(owner) = owner
                {
                    self.record_recovered_audit(
                        &record,
                        Some(owner),
                        SessionLifecycleAction::Evicted,
                        Some(expires_at_ms),
                        Some(SessionEvictionCause::Expired),
                    );
                    self.forget_persist_record(&record);
                    report.evicted_now.push(record.session_id.clone());
                    continue;
                }
                let Some(owner) = owner else {
                    self.unconfirmed_record(&record, &mut report);
                    continue;
                };
                let slot = self.build_recovered_slot(
                    &record,
                    owner,
                    SessionStatus::Exited { exit_code },
                    expires_at_ms,
                    Some(ended_at_ms),
                    now_ms,
                );
                self.insert_recovered_slot(&slot);
                self.record_recovered_audit(
                    &record,
                    Some(owner),
                    SessionLifecycleAction::Recovered,
                    Some(expires_at_ms),
                    None,
                );
                report.recovered_terminal.push(record.session_id.clone());
                continue;
            }
            let current = ProcessIdentity::capture(record.pid);
            let identity_matches = !record.start_time.is_empty()
                && current
                    .as_ref()
                    .is_some_and(|current| current.start_time == record.start_time);
            let owner = SessionId::parse(&record.owner).ok();
            if let Some(owner_id) = owner
                && identity_matches
                && owner_active(&owner_id)
            {
                let slot = self.build_recovered_slot(
                    &record,
                    owner_id,
                    SessionStatus::Running,
                    record.expires_at_ms,
                    None,
                    now_ms,
                );
                self.insert_recovered_slot(&slot);
                let identity = ProcessIdentity {
                    pid: record.pid,
                    start_time: record.start_time.clone(),
                };
                spawn_recovered_exit_poll(
                    Arc::clone(&slot),
                    identity,
                    self.identity_registry.clone(),
                );
                self.record_recovered_audit(
                    &record,
                    Some(owner_id),
                    SessionLifecycleAction::Recovered,
                    None,
                    None,
                );
                report.recovered_running.push(record.session_id.clone());
                continue;
            }
            if current.is_none() && !record.exit_path.exists() {
                self.record_recovered_audit(
                    &record,
                    owner,
                    SessionLifecycleAction::Evicted,
                    Some(record.expires_at_ms),
                    Some(SessionEvictionCause::PidGone),
                );
                self.forget_persist_record(&record);
                report.removed.push(record.session_id.clone());
                continue;
            }
            self.unconfirmed_record(&record, &mut report);
        }
        report
    }

    /// Builds one recovered slot without inserting it (spec 52.10 §3 rule 5).
    fn build_recovered_slot(
        &self,
        record: &PersistRecord,
        owner: SessionId,
        status: SessionStatus,
        expires_at_ms: u64,
        ended_at_ms: Option<u64>,
        now_ms: u64,
    ) -> Arc<SessionSlot> {
        let ttl_ms = record_ttl_ms(record);
        let running = matches!(status, SessionStatus::Running);
        let remaining = Duration::from_millis(expires_at_ms.saturating_sub(now_ms));
        let deadline = Instant::now().checked_add(remaining);
        let terminal = !running;
        let (version, _) = watch::channel(0_u64);
        Arc::new(SessionSlot {
            id: record.session_id.clone(),
            owner: Mutex::new(owner),
            command_summary: record.command_summary.clone(),
            cwd: record.cwd.clone(),
            started_at_ms: record.started_at_ms,
            pid: Some(record.pid),
            started: Instant::now(),
            started_wall: Timestamp::from_millis(i64::try_from(record.started_at_ms).unwrap_or(0)),
            executor: None,
            readers: Mutex::new(Vec::new()),
            pty: false,
            ansi: Arc::new(Mutex::new(AnsiState::default())),
            start_policy: Some(record.posture.clone()),
            persist: true,
            output_path: Some(record.output_path.clone()),
            exit_path: Some(record.exit_path.clone()),
            stdin: Mutex::new(None),
            state: Mutex::new(SlotState {
                notice: if terminal {
                    NoticeState::Claimed
                } else {
                    NoticeState::Idle
                },
                buffer: HeadTailBuffer::new(self.limits.buffer_bytes),
                status,
                last_output_at: Instant::now(),
                last_returned_watermark: record.watermark,
                terminating: None,
                stdout: StreamCapture::new(0),
                stderr: StreamCapture::new(0),
                ended_at: terminal.then(Instant::now),
                resident: true,
                ttl_ms,
                expires_at_ms: Some(expires_at_ms),
                reside_deadline: if running { deadline } else { None },
                retain_deadline: if terminal { deadline } else { None },
                ended_at_ms,
                termination_source: terminal.then_some(TerminationSource::Natural),
                terminal_observed: false,
                readers_open: 0,
                termination_audited: false,
                handoff_note: None,
                adopted: false,
            }),
            version,
            notice_version: self.notice_version.clone(),
            audit: self.audit.clone(),
        })
    }

    /// Inserts one recovered slot into the table (spec 52.10 §3 rule 5).
    fn insert_recovered_slot(&self, slot: &Arc<SessionSlot>) {
        lock(&self.table).sessions.push(Arc::clone(slot));
    }

    /// Records one recovery lifecycle audit (spec 52.10 §3 rule 10).
    fn record_recovered_audit(
        &self,
        record: &PersistRecord,
        owner: Option<SessionId>,
        action: SessionLifecycleAction,
        expires_at_ms: Option<u64>,
        cause: Option<SessionEvictionCause>,
    ) {
        let audit = SessionLifecycleAudit {
            session: record.session_id.clone(),
            owner: owner.map_or_else(String::new, |owner| owner.to_string()),
            action,
            source: None,
            reason: None,
            ttl_ms: cause.map(|_| record_ttl_ms(record)),
            expires_at_ms,
            cause,
            from_owner: None,
            to_owner: None,
            note: None,
        };
        self.record_lifecycle_audit(audit);
    }

    /// Keeps one unconfirmed record, writes its audit and operator log line
    /// (spec 52.10 §3 rule 5).
    fn unconfirmed_record(&self, record: &PersistRecord, report: &mut PersistRecovery) {
        self.record_recovered_audit(
            record,
            SessionId::parse(&record.owner).ok(),
            SessionLifecycleAction::Unconfirmed,
            None,
            None,
        );
        report.unconfirmed.push(record.session_id.clone());
    }

    /// Marks one recovered slot adopted and writes the one-time audit (spec
    /// 52.10 §3 rule 6).
    fn adopt_slot(&self, slot: &SessionSlot) {
        let changed = {
            let mut state = lock(&slot.state);
            if state.adopted {
                false
            } else {
                state.adopted = true;
                true
            }
        };
        if !changed {
            return;
        }
        let audit = SessionLifecycleAudit {
            session: slot.id.clone(),
            owner: slot.owner().to_string(),
            action: SessionLifecycleAction::Adopted,
            source: None,
            reason: None,
            ttl_ms: None,
            expires_at_ms: None,
            cause: None,
            from_owner: None,
            to_owner: None,
            note: None,
        };
        record_slot_lifecycle(slot, audit);
    }

    /// Reads the output at or after `offset`, or after the last returned
    /// watermark when `offset` is absent (spec 52.1 §3 rule 9).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown or closed id.
    pub fn read(
        &self,
        owner: &SessionId,
        id: &str,
        offset: Option<u64>,
        max_output_bytes: usize,
    ) -> Result<(SessionHandle, OutputSlice), SessionError> {
        let slot = self.slot_for(owner, id)?;
        let result = (|| -> Result<(SessionHandle, OutputSlice), SessionError> {
            let (handle, window, watermark) = if slot.persist {
                let (handle, window, next) =
                    self.read_persist_window(&slot, offset, offset.is_none())?;
                (handle, window, offset.is_none().then_some(next))
            } else {
                let (handle, window) = {
                    let mut state = lock(&slot.state);
                    let from = offset.unwrap_or(state.last_returned_watermark);
                    let window = state.buffer.read_from(from);
                    if offset.is_none() {
                        state.last_returned_watermark = state.buffer.total();
                    }
                    (slot.handle(&state), window)
                };
                (handle, window, None)
            };
            if let Some(watermark) = watermark {
                self.write_persist_watermark(&slot, watermark);
            }
            let slice = render_window(&self.redaction, window, max_output_bytes)?;
            Ok((handle, slice))
        })();
        if result.is_ok() && slot.persist {
            self.adopt_slot(&slot);
        }
        result
    }

    /// Reads the handoff output from the buffer start and moves the default
    /// cursor past it in one step (spec 52.1 §3 rules 7 and 9).
    ///
    /// `shell.exec` shows this window to the model, so a later default `read`
    /// or `wait` must return only what arrived afterwards.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown or closed id.
    pub fn read_handoff(
        &self,
        owner: &SessionId,
        id: &str,
        max_output_bytes: usize,
    ) -> Result<(SessionHandle, OutputSlice), SessionError> {
        let slot = self.slot_for(owner, id)?;
        let (handle, window, watermark) = if slot.persist {
            let (handle, window, next) = self.read_persist_window(&slot, Some(0), true)?;
            (handle, window, Some(next))
        } else {
            let (handle, window) = {
                let mut state = lock(&slot.state);
                let window = state.buffer.read_from(0);
                state.last_returned_watermark = state.buffer.total();
                (slot.handle(&state), window)
            };
            (handle, window, None)
        };
        if let Some(watermark) = watermark {
            self.write_persist_watermark(&slot, watermark);
        }
        let slice = render_window(&self.redaction, window, max_output_bytes)?;
        Ok((handle, slice))
    }

    /// Reads one persist session window from the merged output file and moves
    /// the default cursor (spec 52.10 §3 rules 2 and 7).
    ///
    /// Returns the handle, the bounded window, and the new default cursor.
    fn read_persist_window(
        &self,
        slot: &SessionSlot,
        offset: Option<u64>,
        advance: bool,
    ) -> Result<(SessionHandle, BufferedWindow, u64), SessionError> {
        let Some(path) = slot.persist_output() else {
            return Err(SessionError::Internal {
                detail: format!("persist session {} has no output file", slot.id),
            });
        };
        let mut from = {
            let state = lock(&slot.state);
            offset.unwrap_or(state.last_returned_watermark)
        };
        loop {
            let (total, window) = read_file_window(path, from, self.limits.buffer_bytes);
            let handle = {
                let mut state = lock(&slot.state);
                if advance && state.last_returned_watermark != from {
                    drop(state);
                    from = lock(&slot.state).last_returned_watermark;
                    continue;
                }
                if advance {
                    state.last_returned_watermark = total;
                }
                slot.handle(&state)
            };
            return Ok((handle, window, total));
        }
    }

    /// Writes the default read cursor back to the persist record; a failed
    /// write is logged and never fails the call (spec 52.10 §3 rule 7).
    fn write_persist_watermark(&self, slot: &SessionSlot, watermark: u64) {
        if !slot.persist {
            return;
        }
        let Some(registry) = self.identity_registry.as_ref() else {
            return;
        };
        if let Err(error) = registry.update_persist(&slot.id, |record| {
            record.watermark = watermark;
        }) {
            tracing::warn!(
                session = %slot.id,
                %error,
                "could not write the persist session watermark"
            );
        }
    }

    /// Writes the new owner of a handed-off persist record (spec 52.10 §3
    /// rule 8).
    fn write_persist_owner(&self, slot: &SessionSlot, owner: &SessionId) {
        if !slot.persist {
            return;
        }
        let Some(registry) = self.identity_registry.as_ref() else {
            return;
        };
        if let Err(error) = registry.update_persist(&slot.id, |record| {
            record.owner = owner.to_string();
        }) {
            tracing::warn!(
                session = %slot.id,
                %error,
                "could not write the persist session owner"
            );
        }
    }

    /// Writes the residency or retention deadline and TTL back to the persist
    /// record (spec 52.10 §3 rule 7).
    fn write_persist_deadline(
        &self,
        slot: &SessionSlot,
        expires_at_ms: Option<u64>,
        ttl_ms: Option<u64>,
    ) {
        if !slot.persist {
            return;
        }
        update_persist_deadline(
            self.identity_registry.as_deref(),
            &slot.id,
            expires_at_ms,
            ttl_ms,
        );
    }

    /// Removes one persist slot's record and its output and exit files (spec
    /// 52.10 §3 rule 7).
    fn forget_persist_slot(&self, slot: &SessionSlot) {
        self.remove_persist_record(&slot.id);
        remove_persist_files(slot.output_path.as_deref(), slot.exit_path.as_deref());
    }

    /// Removes one persist record and its output and exit files (spec 52.10 §3
    /// rule 7).
    fn forget_persist_record(&self, record: &PersistRecord) {
        self.remove_persist_record(&record.session_id);
        remove_persist_files(Some(&record.output_path), Some(&record.exit_path));
    }

    /// Removes the persist record and its output and exit files, logging any
    /// failure (spec 52.10 §3 rule 7).
    fn remove_persist_record(&self, session_id: &str) {
        let Some(registry) = self.identity_registry.as_ref() else {
            return;
        };
        if let Err(error) = registry.remove_persist(session_id) {
            tracing::warn!(session = %session_id, %error, "could not remove the persist record");
        }
    }

    /// Returns the handle, waiting until the process exits, is terminated, its
    /// output has been idle for `idle_ms`, or `timeout_ms` expires (spec 52.1
    /// §3 rule 9).
    ///
    /// `idle_ms == 0` disables the idle return. The wait never kills the
    /// process. A cancelled wait returns [`SessionError::Cancelled`] and leaves
    /// the session untouched.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown or closed id and
    /// [`SessionError::Cancelled`] when `cancel` fires.
    pub async fn wait(
        &self,
        owner: &SessionId,
        id: &str,
        timeout_ms: u64,
        idle_ms: u64,
        max_output_bytes: usize,
        cancel: CancelToken,
    ) -> Result<WaitOutcome, SessionError> {
        let slot = self.slot_for(owner, id)?;
        if slot.persist {
            let result = self
                .wait_persist(&slot, timeout_ms, idle_ms, max_output_bytes, cancel)
                .await;
            if result.is_ok() {
                self.adopt_slot(&slot);
            }
            return result;
        }
        let started = Instant::now();
        // A model-supplied `u64` deadline that overflows `Instant` means "no
        // deadline", never a panic (spec 52.1 §4).
        let deadline = started.checked_add(Duration::from_millis(timeout_ms));
        let mut version = slot.version.subscribe();
        loop {
            let next = {
                let mut state = lock(&slot.state);
                let now = Instant::now();
                let idle_at = idle_deadline(idle_ms, state.last_output_at);
                let stop = match &state.status {
                    SessionStatus::Exited { .. } => Some(WaitStop::Exited),
                    SessionStatus::Terminated { .. } => Some(WaitStop::Terminated),
                    SessionStatus::Running => {
                        if idle_at.is_some_and(|at| now >= at) {
                            Some(WaitStop::Idle)
                        } else if deadline.is_some_and(|at| now >= at) {
                            Some(WaitStop::WaitExpired)
                        } else {
                            None
                        }
                    }
                };
                if let Some(stop) = stop {
                    // The window is claimed under the lock; the pipeline runs
                    // after it is released so the reader task is never blocked
                    // behind a large render (spec 52.1 D5).
                    let window = claim_window(&mut state);
                    let handle = slot.handle(&state);
                    drop(state);
                    let slice = render_window(&self.redaction, window, max_output_bytes)?;
                    return Ok(WaitOutcome {
                        handle,
                        slice,
                        waited_ms: elapsed_ms(started),
                        stop,
                    });
                }
                match (idle_at, deadline) {
                    (Some(idle), Some(limit)) => Some(idle.min(limit)),
                    (Some(idle), None) => Some(idle),
                    (None, limit) => limit,
                }
            };
            tokio::select! {
                changed = version.changed() => {
                    if changed.is_err() {
                        return Err(SessionError::Internal {
                            detail: "the session version channel closed".to_owned(),
                        });
                    }
                }
                () = wait_until(next) => {}
                () = cancel.cancelled() => return Err(SessionError::Cancelled),
            }
        }
    }

    /// The longest pause between checks of a persist session's output size
    /// (spec 52.10 §3 rule 2).
    const PERSIST_POLL_STEP_MS: u64 = 100;

    /// The persist branch of `wait` (spec 52.10 §3 rule 2): the merged output
    /// file supplies the window, the file size is the idle signal, and an exit
    /// wakes through the session version channel.
    async fn wait_persist(
        &self,
        slot: &Arc<SessionSlot>,
        timeout_ms: u64,
        idle_ms: u64,
        max_output_bytes: usize,
        cancel: CancelToken,
    ) -> Result<WaitOutcome, SessionError> {
        let started = Instant::now();
        let deadline = started.checked_add(Duration::from_millis(timeout_ms));
        let mut version = slot.version.subscribe();
        let mut last_size = {
            let state = lock(&slot.state);
            slot.watermark(&state)
        };
        let mut last_change = Instant::now();
        loop {
            let now = Instant::now();
            let size = {
                let state = lock(&slot.state);
                slot.watermark(&state)
            };
            if size != last_size {
                last_size = size;
                last_change = now;
            }
            let idle_at = idle_deadline(idle_ms, last_change);
            let stop = {
                let state = lock(&slot.state);
                match &state.status {
                    SessionStatus::Exited { .. } => Some(WaitStop::Exited),
                    SessionStatus::Terminated { .. } => Some(WaitStop::Terminated),
                    SessionStatus::Running => {
                        if idle_at.is_some_and(|at| now >= at) {
                            Some(WaitStop::Idle)
                        } else if deadline.is_some_and(|at| now >= at) {
                            Some(WaitStop::WaitExpired)
                        } else {
                            None
                        }
                    }
                }
            };
            if let Some(stop) = stop {
                let (handle, window, next) = self.read_persist_window(slot, None, true)?;
                self.write_persist_watermark(slot, next);
                let slice = render_window(&self.redaction, window, max_output_bytes)?;
                return Ok(WaitOutcome {
                    handle,
                    slice,
                    waited_ms: elapsed_ms(started),
                    stop,
                });
            }
            let poll =
                (idle_ms > 0).then(|| now + Duration::from_millis(Self::PERSIST_POLL_STEP_MS));
            let next = [idle_at, deadline, poll].into_iter().flatten().min();
            tokio::select! {
                changed = version.changed() => {
                    if changed.is_err() {
                        return Err(SessionError::Internal {
                            detail: "the session version channel closed".to_owned(),
                        });
                    }
                }
                () = wait_until(next) => {}
                () = cancel.cancelled() => return Err(SessionError::Cancelled),
            }
        }
    }

    /// Waits for the process to exit within `yield_ms`, or hands the running
    /// process off as a handle (spec 52.1 §3 rules 7 and 8).
    ///
    /// An explicit `timeout_ms` that expires first terminates the process group
    /// with [`TerminationReason::Timeout`] and returns the terminated handle.
    /// Either way the default read cursor moves to the handoff watermark.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown or closed id and
    /// [`SessionError::Cancelled`] when `cancel` fires.
    pub async fn await_exit_or_yield(
        &self,
        owner: &SessionId,
        id: &str,
        yield_ms: u64,
        timeout_ms: Option<u64>,
        cancel: CancelToken,
    ) -> Result<SessionHandle, SessionError> {
        let slot = self.slot_for(owner, id)?;
        let started = Instant::now();
        let yield_at = started
            .checked_add(Duration::from_millis(yield_ms))
            .unwrap_or(started);
        let timeout_at =
            timeout_ms.and_then(|timeout| started.checked_add(Duration::from_millis(timeout)));
        let mut version = slot.version.subscribe();
        loop {
            let step = {
                let mut state = lock(&slot.state);
                if !matches!(state.status, SessionStatus::Running) {
                    state.last_returned_watermark = slot.watermark(&state);
                    AwaitStep::Done(slot.handle(&state))
                } else if timeout_at.is_some_and(|at| Instant::now() >= at) {
                    AwaitStep::ExpireTimeout
                } else if Instant::now() >= yield_at {
                    state.last_returned_watermark = slot.watermark(&state);
                    AwaitStep::Done(slot.handle(&state))
                } else {
                    AwaitStep::Wait(Some(timeout_at.map_or(yield_at, |at| at.min(yield_at))))
                }
            };
            match step {
                AwaitStep::Done(handle) => {
                    if slot.persist {
                        self.write_persist_watermark(&slot, handle.watermark);
                    }
                    return Ok(handle);
                }
                AwaitStep::ExpireTimeout => {
                    let _ = self
                        .terminate(
                            &slot,
                            TerminationReason::Timeout,
                            TerminationSource::ExplicitTimeout,
                        )
                        .await;
                    let (handle, watermark) = {
                        let mut state = lock(&slot.state);
                        state.last_returned_watermark = slot.watermark(&state);
                        (slot.handle(&state), state.last_returned_watermark)
                    };
                    if slot.persist {
                        self.write_persist_watermark(&slot, watermark);
                    }
                    return Ok(handle);
                }
                AwaitStep::Wait(next) => {
                    tokio::select! {
                        changed = version.changed() => {
                            if changed.is_err() {
                                return Err(SessionError::Internal {
                                    detail: "the session version channel closed".to_owned(),
                                });
                            }
                        }
                        () = wait_until(next) => {}
                        () = cancel.cancelled() => return Err(SessionError::Cancelled),
                    }
                }
            }
        }
    }

    /// Terminates the process group after the fixed TERM, grace, KILL sequence
    /// and keeps the record (spec 52.1 §3 rule 9).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown or closed id.
    pub async fn kill(
        &self,
        owner: &SessionId,
        id: &str,
    ) -> Result<(SessionHandle, Option<GroupKill>), SessionError> {
        let slot = self.slot_for(owner, id)?;
        let group_kill = self
            .terminate(&slot, TerminationReason::Killed, TerminationSource::Kill)
            .await;
        if slot.persist {
            self.adopt_slot(&slot);
        }
        let state = lock(&slot.state);
        Ok((slot.handle(&state), group_kill))
    }

    /// Terminates the process group and releases the record (spec 52.1 §3
    /// rule 9). An unconfirmed termination keeps the record.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown or closed id and
    /// [`SessionError::KillUnconfirmed`] when the process group did not
    /// disappear.
    pub async fn close(
        &self,
        owner: &SessionId,
        id: &str,
    ) -> Result<(ProcessSessionId, Option<GroupKill>), SessionError> {
        let slot = self.slot_for(owner, id)?;
        let group_kill = self
            .terminate(&slot, TerminationReason::Killed, TerminationSource::Close)
            .await;
        if let Some(group_kill) = group_kill
            && group_kill != GroupKill::Ok
        {
            return Err(SessionError::KillUnconfirmed {
                session_id: slot.id.clone(),
                group_kill,
            });
        }
        let mut table = lock(&self.table);
        table.sessions.retain(|record| record.id != slot.id);
        drop(table);
        let state = lock(&slot.state);
        let audit = eviction_audit(&slot, &state, SessionEvictionCause::Closed);
        drop(state);
        record_slot_lifecycle(&slot, audit);
        if slot.persist {
            self.adopt_slot(&slot);
            self.forget_persist_slot(&slot);
        }
        Ok((slot.id.clone(), group_kill))
    }

    /// Writes `text` and one optional submit byte to the session stdin (spec
    /// 52.1 §3 rule 9). A pty session receives CR for submit, a pipe session
    /// LF. The returned count includes the submit byte.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown or closed id,
    /// [`SessionError::InvalidParams`] when the session has exited, and
    /// [`SessionError::Internal`] when stdin is closed or the write fails.
    pub fn write(
        &self,
        owner: &SessionId,
        id: &str,
        text: &str,
        submit: bool,
    ) -> Result<(SessionHandle, u64), SessionError> {
        let slot = self.slot_for(owner, id)?;
        if slot.persist {
            return Err(SessionError::WriteUnavailable {
                session_id: slot.id.clone(),
            });
        }
        let mut bytes = Vec::with_capacity(text.len() + usize::from(submit));
        bytes.extend_from_slice(text.as_bytes());
        if submit {
            bytes.push(super::keys::submit_byte(slot.pty));
        }
        write_to_slot(&slot, &bytes)
    }

    /// Writes the exact bytes of a prepared payload to the session stdin
    /// (spec 52.5 §3 rule 1) and reports how many bytes were written.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown or closed id,
    /// [`SessionError::InvalidParams`] when the session has exited, and
    /// [`SessionError::Internal`] when stdin is closed or the write fails.
    pub fn write_payload(
        &self,
        owner: &SessionId,
        id: &str,
        bytes: &[u8],
    ) -> Result<(SessionHandle, u64), SessionError> {
        let slot = self.slot_for(owner, id)?;
        if slot.persist {
            return Err(SessionError::WriteUnavailable {
                session_id: slot.id.clone(),
            });
        }
        write_to_slot(&slot, bytes)
    }

    /// The surface a key or paste write reads before approval: whether the
    /// session is a pty and its current mode bits (spec 52.5 §3 rules 4 and 5).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown or closed id.
    pub fn write_surface(&self, owner: &SessionId, id: &str) -> Result<WriteSurface, SessionError> {
        let slot = self.slot_for(owner, id)?;
        if slot.persist {
            return Err(SessionError::WriteUnavailable {
                session_id: slot.id.clone(),
            });
        }
        if !matches!(lock(&slot.state).status, SessionStatus::Running) {
            return Err(SessionError::InvalidParams {
                field: "session_id".to_owned(),
                message: "session has exited".to_owned(),
            });
        }
        let modes = if slot.pty {
            lock(&slot.ansi).modes()
        } else {
            SessionModes::default()
        };
        Ok(WriteSurface {
            pty: slot.pty,
            modes,
        })
    }

    /// The launch command summary of one session, for the approval card.
    #[must_use]
    pub fn command_summary(&self, owner: &SessionId, id: &str) -> Option<String> {
        let slot = self.slot_for(owner, id).ok()?;
        Some(slot.command_summary.clone())
    }

    /// Declares a running session resident across turns (spec 52.7 §3 rule
    /// 1). Repeating the action refreshes the TTL and is idempotent.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id, and [`SessionError::InvalidParams`] when the session has
    /// already exited or been terminated.
    pub fn reside(
        &self,
        owner: &SessionId,
        id: &str,
        ttl_ms: Option<u64>,
    ) -> Result<ResideOutcome, SessionError> {
        let slot = self.slot_for(owner, id)?;
        let ttl_ms = clamp_session_ttl(ttl_ms.unwrap_or(self.residency_ttl_ms));
        let mut state = lock(&slot.state);
        if slot.persist && !state.adopted {
            return Err(SessionError::StaleSession {
                session_id: slot.id.clone(),
            });
        }
        if !matches!(state.status, SessionStatus::Running) {
            return Err(SessionError::InvalidParams {
                field: "session_id".to_owned(),
                message: "session has exited".to_owned(),
            });
        }
        let expires_at_ms = slot.started_at_ms.saturating_add(ttl_ms);
        state.resident = true;
        state.ttl_ms = ttl_ms;
        state.expires_at_ms = Some(expires_at_ms);
        // TTL starts at session creation, the same base `expires_at_ms` uses
        // (spec 52.7 §3 rule 1). A recovered slot's `started` is the recovery
        // instant, so derive the remaining window from the wall-clock deadline.
        let remaining_ms = expires_at_ms.saturating_sub(current_wall_ms());
        state.reside_deadline = Some(Instant::now() + Duration::from_millis(remaining_ms));
        let handle = slot.handle(&state);
        let audit = SessionLifecycleAudit {
            session: slot.id.clone(),
            owner: slot.owner().to_string(),
            action: SessionLifecycleAction::Resided,
            source: None,
            reason: None,
            ttl_ms: Some(ttl_ms),
            expires_at_ms: Some(expires_at_ms),
            cause: None,
            from_owner: None,
            to_owner: None,
            note: None,
        };
        drop(state);
        record_slot_lifecycle(&slot, audit);
        self.write_persist_deadline(&slot, Some(expires_at_ms), Some(ttl_ms));
        Ok(ResideOutcome {
            handle,
            expires_at_ms,
        })
    }

    /// Hands one running session of `caller` to `parent` (spec 52.9 §3 rules
    /// 4 and 5): the ownership check, the status check, the parent's active
    /// limit, the owner change, and the stored handoff note all happen under
    /// one table lock; only a success writes the `HandedOff` audit after the
    /// lock is released.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, evicted, or
    /// other owner's id, [`SessionError::InvalidParams`] when the record is
    /// no longer running, and [`SessionError::ParentSessionLimit`] when the
    /// parent Session already holds the active limit.
    pub fn handoff(
        &self,
        caller: &SessionId,
        parent: &SessionId,
        id: &str,
        data: &str,
    ) -> Result<(), SessionError> {
        // Redaction depends only on `data`, so it stays outside the registry
        // lock (spec 52.7 §3 rule 3 uses the same rule for the notice tail).
        let note = self.redacted_handoff_note(data);
        let (slot, audit) = {
            let table = lock(&self.table);
            let slot = table
                .sessions
                .iter()
                .find(|slot| slot.owner() == *caller && slot.id == id)
                .cloned()
                .ok_or_else(|| SessionError::NotFound {
                    session_id: id.to_owned(),
                })?;
            // Counted before locking the target record's state, so no two
            // state locks are held at once.
            let parent_active = running_slots(&table, parent).count();
            {
                let mut state = lock(&slot.state);
                if !matches!(state.status, SessionStatus::Running) {
                    return Err(SessionError::InvalidParams {
                        field: "session_id".to_owned(),
                        message: "session has exited".to_owned(),
                    });
                }
                if parent_active >= self.limits.max_active {
                    return Err(SessionError::ParentSessionLimit {
                        limit: self.limits.max_active,
                    });
                }
                // Owner and note change in one critical section, so the exit
                // wake never sees a handed-off note under the old owner.
                slot.set_owner(*parent);
                state.handoff_note = Some(note.clone());
            }
            let audit = SessionLifecycleAudit {
                session: slot.id.clone(),
                owner: parent.to_string(),
                action: SessionLifecycleAction::HandedOff,
                source: None,
                reason: None,
                ttl_ms: None,
                expires_at_ms: None,
                cause: None,
                from_owner: Some(caller.to_string()),
                to_owner: Some(parent.to_string()),
                note: Some(note),
            };
            (slot, audit)
        };
        record_slot_lifecycle(&slot, audit);
        self.write_persist_owner(&slot, parent);
        Ok(())
    }

    /// The redacted purpose of one handoff, cut to the note limit (spec 52.9
    /// §3 rule 3). The purpose is trimmed here as well, so a direct registry
    /// caller stores the same note the tool surface does.
    fn redacted_handoff_note(&self, data: &str) -> String {
        handoff_excerpt(&self.redact_text(data.trim()))
    }

    /// Runs `text` through the redaction policy; a redaction failure yields
    /// the fixed placeholder instead of leaking the raw text.
    fn redact_text(&self, text: &str) -> String {
        crate::tools::output::redact(text, &self.redaction)
            .map(|redacted| redacted.text)
            .unwrap_or_else(|_| "[unavailable]".to_owned())
    }

    /// Marks the terminal state observed by a `wait` that returned `Exited`
    /// or `Terminated` (spec 52.7 §3 rule 6).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn mark_observed(&self, owner: &SessionId, id: &str) -> Result<(), SessionError> {
        let slot = self.slot_for(owner, id)?;
        lock(&slot.state).terminal_observed = true;
        Ok(())
    }

    /// Marks the terminal state observed by a `read` that returned terminal
    /// output, only once every output reader has drained (spec 52.7 §3 rule
    /// 6).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn mark_observed_if_drained(
        &self,
        owner: &SessionId,
        id: &str,
    ) -> Result<(), SessionError> {
        let slot = self.slot_for(owner, id)?;
        let mut state = lock(&slot.state);
        if !matches!(state.status, SessionStatus::Running) && state.readers_open == 0 {
            state.terminal_observed = true;
        }
        Ok(())
    }

    /// Whether the terminal state was already observed (spec 52.7 §3 rule 6).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn terminal_observed(&self, owner: &SessionId, id: &str) -> Result<bool, SessionError> {
        let slot = self.slot_for(owner, id)?;
        Ok(lock(&slot.state).terminal_observed)
    }

    /// What ended the session, or `None` while it still runs (spec 52.7 §3
    /// rule 5).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn termination_source(
        &self,
        owner: &SessionId,
        id: &str,
    ) -> Result<Option<TerminationSource>, SessionError> {
        let slot = self.slot_for(owner, id)?;
        Ok(lock(&slot.state).termination_source)
    }

    /// When the session ended, in milliseconds since the Unix epoch (spec
    /// 52.7 §3 rule 1).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn ended_at_ms(&self, owner: &SessionId, id: &str) -> Result<Option<u64>, SessionError> {
        let slot = self.slot_for(owner, id)?;
        Ok(lock(&slot.state).ended_at_ms)
    }

    /// The one-shot shape of an exited session (spec 52.4 §3 rule 9, D27).
    ///
    /// Waits at most [`READER_DRAIN_MS`] for the readers to reach end of file,
    /// then returns both streams, the final status, the run duration, and the
    /// executor's denial facts. The reader handles are consumed, so the drain
    /// runs once per record. The record, its buffer, and the default read
    /// cursor are left untouched.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown or closed id.
    pub async fn one_shot_view(
        &self,
        owner: &SessionId,
        id: &str,
    ) -> Result<SessionOneShot, SessionError> {
        let slot = self.slot_for(owner, id)?;
        if slot.persist {
            return Err(SessionError::Internal {
                detail: format!(
                    "persist session {} has only a merged output stream",
                    slot.id
                ),
            });
        }
        drain_readers(&slot).await;
        let (status, duration_ms, stdout, stderr) = {
            let state = lock(&slot.state);
            let ended = state.ended_at.unwrap_or_else(Instant::now);
            let duration_ms =
                u64::try_from(ended.saturating_duration_since(slot.started).as_millis())
                    .unwrap_or(u64::MAX);
            (
                state.status.clone(),
                duration_ms,
                state.stdout.clone().finish(),
                state.stderr.clone().finish(),
            )
        };
        let denials = match slot.executor.as_ref() {
            Some(executor) => {
                executor.session_denial_facts(slot.started_wall, status_code(&status), &stderr.tail)
            }
            None => SessionDenialFacts::default(),
        };
        Ok(SessionOneShot {
            status,
            duration_ms,
            stdout,
            stderr,
            denials,
        })
    }

    /// The status, denial facts, and stderr tail of one session (spec 52.14
    /// §3 rule 3).
    ///
    /// The same reader drain and fact resolution as
    /// [`SessionRegistry::one_shot_view`], without copying or hashing the
    /// stdout stream: the session denial diagnostic never reads stdout.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub async fn denial_view(
        &self,
        owner: &SessionId,
        id: &str,
    ) -> Result<SessionDenialView, SessionError> {
        let slot = self.slot_for(owner, id)?;
        if slot.persist {
            return Err(SessionError::Internal {
                detail: format!(
                    "persist session {} has only a merged output stream",
                    slot.id
                ),
            });
        }
        drain_readers(&slot).await;
        let (status, stderr) = {
            let state = lock(&slot.state);
            (state.status.clone(), state.stderr.clone().finish())
        };
        let denials = match slot.executor.as_ref() {
            Some(executor) => {
                executor.session_denial_facts(slot.started_wall, status_code(&status), &stderr.tail)
            }
            None => SessionDenialFacts::default(),
        };
        Ok(SessionDenialView {
            status,
            denials,
            stderr_tail: stderr.tail,
        })
    }

    /// Whether `current` no longer covers the boundary session `id` started
    /// under (spec 52.14 §3 rule 1).
    ///
    /// A missing start snapshot and an unreadable current policy both fail
    /// closed; an unknown id is still [`SessionError::NotFound`].
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn posture_narrowed(
        &self,
        owner: &SessionId,
        id: &str,
        current: Option<&CommandPolicy>,
    ) -> Result<bool, SessionError> {
        let slot = self.slot_for(owner, id)?;
        Ok(posture::refuses_snapshot(
            slot.start_policy.as_ref(),
            current,
        ))
    }

    /// The sandbox capabilities session `id` started under, when its record
    /// carries a start snapshot (spec 52.14 §3 rule 3).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn start_capabilities(
        &self,
        owner: &SessionId,
        id: &str,
    ) -> Result<Option<SandboxCapabilities>, SessionError> {
        let slot = self.slot_for(owner, id)?;
        Ok(slot
            .start_policy
            .as_ref()
            .map(|posture| SandboxCapabilities {
                files: posture.files,
                network: posture.network,
            }))
    }

    /// Lists `owner`'s sessions, its active count, and the active limit (spec
    /// 52.7 §3 rules 9 and 10).
    #[must_use]
    pub fn list(&self, owner: &SessionId) -> (Vec<SessionSummary>, usize, usize) {
        let table = lock(&self.table);
        let mut active = 0;
        let summaries = table
            .sessions
            .iter()
            .filter(|slot| slot.owner() == *owner)
            .map(|slot| {
                let state = lock(&slot.state);
                if matches!(state.status, SessionStatus::Running) {
                    active += 1;
                }
                SessionSummary {
                    id: slot.id.clone(),
                    command_summary: slot.command_summary.clone(),
                    cwd: slot.cwd.clone(),
                    status: state.status.clone(),
                    started_at_ms: slot.started_at_ms,
                    watermark: slot.watermark(&state),
                    resident: state.resident,
                    expires_at_ms: state.expires_at_ms,
                    persist: slot.persist,
                }
            })
            .collect();
        (summaries, active, self.limits.max_active)
    }

    /// Terminates every running session owned by `owner` (spec 52.1 §3 rules
    /// 4 and 13; spec 52.7 §3 rule 10).
    pub async fn shutdown_owned(&self, owner: &SessionId, reason: TerminationReason) {
        let slots: Vec<Arc<SessionSlot>> = lock(&self.table)
            .sessions
            .iter()
            .filter(|slot| slot.owner() == *owner)
            .cloned()
            .collect();
        // One signal round trip per session is independent of the others, and
        // each can wait out the whole grace period, so they run together.
        let mut pending = Vec::with_capacity(slots.len());
        for slot in slots {
            // Resident sessions outlive the turn boundary (spec 52.7 §3 rules
            // 1 and 5); only sessions that never declared residency end here.
            if !slot.is_running_and_not_resident() {
                continue;
            }
            pending.push(async move {
                let _ = self
                    .terminate(&slot, reason, TerminationSource::Close)
                    .await;
            });
        }
        futures_util::future::join_all(pending).await;
        // 52.1 rule 4: a non-resident session ends with its turn, records
        // included (spec 52.7 §3 rule 8). Resident records stay until `close`
        // or their retention deadline.
        let removed: Vec<Arc<SessionSlot>> = {
            let mut table = lock(&self.table);
            let mut removed = Vec::new();
            table.sessions.retain(|slot| {
                let keep = slot.owner() != *owner || lock(&slot.state).resident;
                if !keep {
                    removed.push(Arc::clone(slot));
                }
                keep
            });
            removed
        };
        for slot in removed {
            let state = lock(&slot.state);
            let audit = eviction_audit(&slot, &state, SessionEvictionCause::Closed);
            drop(state);
            record_slot_lifecycle(&slot, audit);
        }
    }

    /// Terminates every running resident session for an estop or an ordered
    /// daemon shutdown (spec 52.7 §3 rule 5). `owners` narrows the set for a
    /// session or agent scoped estop; `None` covers every owner.
    ///
    /// Returns each attempted session id and what the termination observed,
    /// so a failed or unconfirmed group kill is reported instead of hidden.
    pub async fn shutdown_resident(
        &self,
        shutdown: ResidentShutdown,
        owners: Option<&std::collections::HashSet<SessionId>>,
    ) -> Vec<(ProcessSessionId, Option<GroupKill>)> {
        let reason = shutdown.reason();
        let source = shutdown.source();
        let slots: Vec<Arc<SessionSlot>> = lock(&self.table)
            .sessions
            .iter()
            .filter(|slot| owners.is_none_or(|set| set.contains(&slot.owner())))
            .filter(|slot| !slot.persist || shutdown.affects_persist())
            .filter(|slot| {
                let state = lock(&slot.state);
                matches!(state.status, SessionStatus::Running) && state.resident
            })
            .cloned()
            .collect();
        let pending = slots.into_iter().map(|slot| async move {
            let id = slot.id.clone();
            let group_kill = self.terminate(&slot, reason, source).await;
            (slot, id, group_kill)
        });
        let results = futures_util::future::join_all(pending).await;
        let mut report = Vec::with_capacity(results.len());
        for (slot, id, group_kill) in results {
            if slot.persist && group_kill == Some(GroupKill::Ok) {
                lock(&self.table)
                    .sessions
                    .retain(|record| record.id != slot.id);
                let state = lock(&slot.state);
                let audit = eviction_audit(&slot, &state, SessionEvictionCause::Closed);
                drop(state);
                record_slot_lifecycle(&slot, audit);
                self.forget_persist_slot(&slot);
            }
            report.push((id, group_kill));
        }
        report
    }

    /// Stops the persist records that are not in memory, such as unconfirmed
    /// records and records left by an earlier scan (spec 52.10 §3 rule 9, plan
    /// P-9).
    ///
    /// A matching identity is signalled and its record and files are removed
    /// only after a confirmed group kill; an identity mismatch or a vanished
    /// pid removes the record and files without a signal; an unconfirmed kill
    /// keeps the record and writes the `unconfirmed` audit.
    pub async fn estop_persist_records(
        &self,
        owners: Option<&std::collections::HashSet<SessionId>>,
    ) -> Vec<(ProcessSessionId, Option<GroupKill>)> {
        let Some(registry) = self.identity_registry.clone() else {
            return Vec::new();
        };
        let records = match registry.persist_records() {
            Ok(records) => records,
            Err(error) => {
                tracing::warn!(%error, "could not read the persist records for estop");
                return Vec::new();
            }
        };
        let in_memory: std::collections::HashSet<String> = lock(&self.table)
            .sessions
            .iter()
            .map(|slot| slot.id.clone())
            .collect();
        let mut report = Vec::new();
        for record in records {
            if in_memory.contains(&record.session_id) {
                continue;
            }
            let owner = SessionId::parse(&record.owner).ok();
            if let Some(set) = owners
                && !owner.is_some_and(|owner| set.contains(&owner))
            {
                continue;
            }
            let identity = ProcessIdentity {
                pid: record.pid,
                start_time: record.start_time.clone(),
            };
            if !identity.matches() {
                self.record_recovered_audit(
                    &record,
                    owner,
                    SessionLifecycleAction::Evicted,
                    Some(record.expires_at_ms),
                    Some(SessionEvictionCause::PidGone),
                );
                self.forget_persist_record(&record);
                report.push((record.session_id.clone(), None));
                continue;
            }
            let pid = record.pid;
            let termination = lifecycle::terminate_pid(Some(pid), SIGTERM_GRACE_MS).await;
            let group_kill = termination.group_kill;
            if group_kill == GroupKill::Ok {
                let audit = SessionLifecycleAudit {
                    session: record.session_id.clone(),
                    owner: owner.map_or_else(String::new, |owner| owner.to_string()),
                    action: SessionLifecycleAction::Terminated,
                    source: Some(TerminationSource::Estop.as_str().to_owned()),
                    reason: Some(TerminationReason::Cancelled.as_str().to_owned()),
                    ttl_ms: Some(record_ttl_ms(&record)),
                    expires_at_ms: Some(record.expires_at_ms),
                    cause: None,
                    from_owner: None,
                    to_owner: None,
                    note: None,
                };
                self.record_lifecycle_audit(audit);
                self.record_recovered_audit(
                    &record,
                    owner,
                    SessionLifecycleAction::Evicted,
                    Some(record.expires_at_ms),
                    Some(SessionEvictionCause::Closed),
                );
                self.forget_persist_record(&record);
            } else {
                let audit = SessionLifecycleAudit {
                    session: record.session_id.clone(),
                    owner: owner.map_or_else(String::new, |owner| owner.to_string()),
                    action: SessionLifecycleAction::Unconfirmed,
                    source: None,
                    reason: None,
                    ttl_ms: None,
                    expires_at_ms: None,
                    cause: None,
                    from_owner: None,
                    to_owner: None,
                    note: None,
                };
                self.record_lifecycle_audit(audit);
            }
            report.push((record.session_id.clone(), Some(group_kill)));
        }
        report
    }

    /// Sends one already-built lifecycle audit to this registry's sink.
    fn record_lifecycle_audit(&self, audit: SessionLifecycleAudit) {
        if let Some(sink) = self.audit.as_ref() {
            sink.record(ShellAuditEvent::session_lifecycle(audit));
        }
    }

    /// Subscribes to the registry's notice wakeups (spec 52.7 §3 rule 6).
    #[must_use]
    pub fn subscribe_notices(&self) -> watch::Receiver<u64> {
        self.notice_version.subscribe()
    }

    /// The owners with a resident terminal session whose notice was not
    /// claimed yet and whose output readers have drained (spec 52.7 §3 rule
    /// 6).
    #[must_use]
    pub fn owners_with_pending_notices(&self) -> Vec<SessionId> {
        let table = lock(&self.table);
        let mut owners = Vec::new();
        for slot in &table.sessions {
            let state = lock(&slot.state);
            let owner = slot.owner();
            if state.notice_pending() && !owners.contains(&owner) {
                owners.push(owner);
            }
        }
        owners
    }

    /// Claims the owner's pending notices and returns what to append (spec
    /// 52.7 §3 rules 6 and 7). Each claim is final: the record moves to `Sent`
    /// or `Suppressed`, and a second claim returns nothing.
    ///
    /// The caller must hold the owner's turn gate lease, so the terminal state
    /// it reads cannot change under an open turn.
    #[must_use]
    pub fn claim_due_notices_for(&self, owner: &SessionId) -> Vec<SessionNotice> {
        /// Where one claimed notice's tail bytes come from.
        enum NoticeSource {
            Buffer(Vec<u8>),
            File { path: PathBuf, start: u64, len: u64 },
        }
        let mut claimed = Vec::new();
        {
            let table = lock(&self.table);
            for slot in &table.sessions {
                if slot.owner() != *owner {
                    continue;
                }
                let mut state = lock(&slot.state);
                if !state.notice_pending() {
                    continue;
                }
                let total = slot.watermark(&state);
                let eligible = match state.termination_source {
                    Some(TerminationSource::Natural) | Some(TerminationSource::TtlSweep) => {
                        !state.terminal_observed
                            && !(matches!(state.status, SessionStatus::Exited { exit_code: 0 })
                                && total == 0)
                    }
                    _ => false,
                };
                if !eligible {
                    state.notice = NoticeState::Claimed;
                    continue;
                }
                // Only the buffer window is copied under the locks; redaction
                // runs after both are released, like `read` (spec 52.7 §3
                // rule 3). A persist session reads its merged output file
                // after the locks are released.
                let start = total.saturating_sub(NOTICE_TAIL_WINDOW_BYTES);
                let source = if let Some(path) = slot.persist_output() {
                    NoticeSource::File {
                        path: path.to_owned(),
                        start,
                        len: total.saturating_sub(start),
                    }
                } else {
                    NoticeSource::Buffer(state.buffer.read_from(start).bytes)
                };
                state.notice = NoticeState::Claimed;
                claimed.push((
                    slot.id.clone(),
                    slot.command_summary.clone(),
                    state.status.clone(),
                    source,
                    state.handoff_note.clone(),
                ));
            }
        }
        claimed
            .into_iter()
            .map(
                |(session_id, command_summary, status, source, handoff_note)| SessionNotice {
                    session_id,
                    status,
                    command_summary,
                    tail: self.notice_tail(match source {
                        NoticeSource::Buffer(bytes) => bytes,
                        NoticeSource::File { path, start, len } => {
                            read_file_range(&path, start, len)
                        }
                    }),
                    handoff_note,
                },
            )
            .collect()
    }

    /// The redacted tail summary of one claimed window (spec 52.7 §3 rule 3):
    /// the recent retained bytes, run through the redaction policy, cut to the
    /// notice limit.
    fn notice_tail(&self, window: Vec<u8>) -> String {
        let raw = trim_partial_utf8_suffix(trim_partial_utf8_prefix(&window));
        let text = String::from_utf8_lossy(raw);
        tail_excerpt(&self.redact_text(&text))
    }

    /// Terminates due running resident sessions and evicts terminated resident
    /// records whose retention deadline passed (spec 52.7 §3 rules 1, 5 and
    /// 8; §6).
    ///
    /// `now` is a monotonic instant: the sweep never compares wall clocks, so
    /// a system time change cannot extend or cut a residency. A contended
    /// table skips the tick, and one tick handles at most [`SWEEP_BATCH_MAX`]
    /// sessions.
    pub async fn sweep(&self, now: Instant) -> SweepReport {
        let due: Vec<Arc<SessionSlot>> = {
            let table = match self.table.try_lock() {
                Ok(table) => table,
                Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {
                    return SweepReport {
                        skipped: true,
                        ..SweepReport::default()
                    };
                }
            };
            table
                .sessions
                .iter()
                .filter(|slot| {
                    let state = lock(&slot.state);
                    matches!(state.status, SessionStatus::Running)
                        && state.resident
                        && state
                            .reside_deadline
                            .is_some_and(|deadline| deadline <= now)
                })
                .take(SWEEP_BATCH_MAX)
                .cloned()
                .collect()
        };
        let mut report = SweepReport::default();
        // Each termination can wait out the TERM and KILL grace, so they run
        // together like `shutdown_resident` (spec 52.7 §6).
        let pending = due.into_iter().map(|slot| async move {
            let terminated = self
                .terminate(
                    &slot,
                    TerminationReason::Timeout,
                    TerminationSource::TtlSweep,
                )
                .await
                .is_some();
            (slot.id.clone(), terminated)
        });
        for (id, terminated) in futures_util::future::join_all(pending).await {
            if terminated {
                report.terminated.push(id);
            }
        }
        let budget = SWEEP_BATCH_MAX.saturating_sub(report.terminated.len());
        if budget > 0 {
            let mut table = lock(&self.table);
            let mut evicted = Vec::new();
            let mut audits = Vec::new();
            table.sessions.retain(|slot| {
                let state = lock(&slot.state);
                let expired = state.resident
                    && !matches!(state.status, SessionStatus::Running)
                    && state
                        .retain_deadline
                        .is_some_and(|deadline| deadline <= now);
                if expired && evicted.len() < budget {
                    evicted.push(slot.id.clone());
                    audits.push((
                        Arc::clone(slot),
                        eviction_audit(slot, &state, SessionEvictionCause::Expired),
                    ));
                    false
                } else {
                    true
                }
            });
            drop(table);
            for (slot, audit) in audits {
                record_slot_lifecycle(&slot, audit);
                if slot.persist {
                    self.forget_persist_slot(&slot);
                }
            }
            report.evicted = evicted;
        }
        report
    }

    /// Whether `owner`'s session `id` was declared `persist` (spec 52.10 §3
    /// rule 6).
    #[must_use]
    pub fn is_persist(&self, owner: &SessionId, id: &str) -> bool {
        self.slot_for(owner, id).is_ok_and(|slot| slot.persist)
    }

    /// The session record for `id` when `owner` owns it (spec 52.7 §3 rule
    /// 10); an unknown id and another owner's id both return `NotFound`.
    fn slot_for(&self, owner: &SessionId, id: &str) -> Result<Arc<SessionSlot>, SessionError> {
        if let Some(slot) = lock(&self.table)
            .sessions
            .iter()
            .find(|slot| slot.owner() == *owner && slot.id == id)
            .cloned()
        {
            return Ok(slot);
        }
        // An id minted by another daemon run is stale; an unknown shape, an id
        // from this run that was closed, and another owner's id stay
        // `not_found` (spec 52.10 §3 rule 5, plan P-6).
        if let Some(epoch) = session_id_epoch(id)
            && epoch != self.epoch
        {
            return Err(SessionError::StaleSession {
                session_id: id.to_owned(),
            });
        }
        Err(SessionError::NotFound {
            session_id: id.to_owned(),
        })
    }

    /// Fails fast when `owner`'s active limit is already reached.
    fn ensure_capacity(&self, owner: &SessionId) -> Result<(), SessionError> {
        let running = running_ids(&lock(&self.table), owner);
        if running.len() >= self.limits.max_active {
            return Err(SessionError::SessionLimit {
                limit: self.limits.max_active,
                sessions: running,
            });
        }
        Ok(())
    }

    /// Waits briefly for the first output or an immediate exit, for at most
    /// `SETTLE_WINDOW_MS` and never longer than `settle_ms`.
    async fn settle_initial_output(&self, slot: &SessionSlot, settle_ms: u64) {
        let window_ms = settle_ms.min(SETTLE_WINDOW_MS);
        if window_ms == 0 {
            return;
        }
        let deadline = Instant::now() + Duration::from_millis(window_ms);
        let mut version = slot.version.subscribe();
        loop {
            {
                let state = lock(&slot.state);
                if !matches!(state.status, SessionStatus::Running)
                    || state.buffer.total() > 0
                    || Instant::now() >= deadline
                {
                    return;
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::select! {
                changed = version.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                () = tokio::time::sleep(remaining) => return,
            }
        }
    }

    /// Terminates the process group of `slot` when it still runs.
    ///
    /// Returns `None` when nothing was signalled because the process had
    /// already exited, and the observed [`GroupKill`] otherwise. A termination
    /// the exit wake observed is reported as `Terminated { reason }`; one that
    /// was not confirmed leaves the handle `Running`.
    async fn terminate(
        &self,
        slot: &SessionSlot,
        reason: TerminationReason,
        source: TerminationSource,
    ) -> Option<GroupKill> {
        let pid = slot.pid?;
        {
            let mut state = lock(&slot.state);
            if !matches!(state.status, SessionStatus::Running) {
                return None;
            }
            state.terminating = Some(reason);
            if state.termination_source.is_none() {
                state.termination_source = Some(source);
            }
        }
        let report = lifecycle::terminate_pid(Some(pid), SIGTERM_GRACE_MS).await;
        let confirmed = report.group_kill == GroupKill::Ok;
        let mut state = lock(&slot.state);
        if confirmed {
            if matches!(state.status, SessionStatus::Running) {
                state.status = SessionStatus::Terminated { reason };
            }
            state.terminating = None;
            mark_ended(&mut state);
            let audit = take_terminated_audit(slot, &mut state);
            let expires_at_ms = state.expires_at_ms;
            drop(state);
            slot.bump();
            slot.notify_notices();
            if let Some(audit) = audit {
                record_slot_lifecycle(slot, audit);
            }
            self.write_persist_deadline(slot, expires_at_ms, None);
        } else {
            // Unconfirmed: the handle must not claim an exit nobody observed.
            state.terminating = None;
            let audit = slot.persist.then(|| SessionLifecycleAudit {
                session: slot.id.clone(),
                owner: slot.owner().to_string(),
                action: SessionLifecycleAction::Unconfirmed,
                source: None,
                reason: None,
                ttl_ms: None,
                expires_at_ms: None,
                cause: None,
                from_owner: None,
                to_owner: None,
                note: None,
            });
            drop(state);
            if let Some(audit) = audit {
                record_slot_lifecycle(slot, audit);
            }
        }
        Some(report.group_kill)
    }
}

/// Stops a persist child that failed before its slot existed, removing any
/// record and its files (spec 52.10 §3 rule 2).
fn abort_persist_start(
    mut child: Box<dyn PersistProcess>,
    registry: &IdentityRegistry,
    session_id: &str,
    output: &Path,
    exit: &Path,
) {
    child.abort();
    if let Err(error) = registry.remove_persist(session_id) {
        tracing::warn!(session = %session_id, %error, "could not remove the persist record");
    }
    remove_persist_files(Some(output), Some(exit));
}

/// One persist record's TTL, falling back to the recorded window for records
/// written before `ttl_ms` existed (spec 52.10 §3 rules 3 and 7).
fn record_ttl_ms(record: &PersistRecord) -> u64 {
    if record.ttl_ms == 0 {
        clamp_session_ttl(record.expires_at_ms.saturating_sub(record.started_at_ms))
    } else {
        clamp_session_ttl(record.ttl_ms)
    }
}

/// Updates a persist record's deadline and TTL, logging a failed write (spec
/// 52.10 §3 rule 7).
fn update_persist_deadline(
    registry: Option<&IdentityRegistry>,
    session_id: &str,
    expires_at_ms: Option<u64>,
    ttl_ms: Option<u64>,
) {
    if expires_at_ms.is_none() && ttl_ms.is_none() {
        return;
    }
    let Some(registry) = registry else {
        return;
    };
    if let Err(error) = registry.update_persist(session_id, |record| {
        if let Some(expires) = expires_at_ms {
            record.expires_at_ms = expires;
        }
        if let Some(ttl) = ttl_ms {
            record.ttl_ms = ttl;
        }
    }) {
        tracing::warn!(
            session = %session_id,
            %error,
            "could not write the persist session deadline"
        );
    }
}

/// Records a session end into the slot state and its persist record (spec
/// 52.1 §3 rule 9, spec 52.10 §3 rule 7).
fn finish_session_exit(
    exit_slot: &Arc<SessionSlot>,
    code: Option<i32>,
    registry: Option<&IdentityRegistry>,
) {
    let mut state = lock(&exit_slot.state);
    if matches!(state.status, SessionStatus::Running) {
        state.status = match state.terminating.take() {
            Some(reason) => SessionStatus::Terminated { reason },
            None => SessionStatus::Exited {
                exit_code: code.unwrap_or(-1),
            },
        };
        if matches!(state.status, SessionStatus::Exited { .. })
            && state.termination_source.is_none()
        {
            state.termination_source = Some(TerminationSource::Natural);
        }
    }
    mark_ended(&mut state);
    let expires_at_ms = state.expires_at_ms;
    let audit = take_terminated_audit(exit_slot, &mut state);
    drop(state);
    exit_slot.bump();
    exit_slot.notify_notices();
    if let Some(audit) = audit {
        record_slot_lifecycle(exit_slot, audit);
    }
    if exit_slot.persist {
        update_persist_deadline(registry, &exit_slot.id, expires_at_ms, None);
    }
}

/// How often a recovered session polls its exit file and identity (spec 52.10
/// §3 rule 5, plan P-7).
const PERSIST_POLL_MS: u64 = 500;

/// The wall clock in milliseconds since the Unix epoch.
fn current_wall_ms() -> u64 {
    u64::try_from(SystemClock.now().as_millis()).unwrap_or(0)
}

/// The modification time of one file in milliseconds since the Unix epoch.
fn file_mtime_ms(path: &Path) -> Option<u64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let duration = modified.duration_since(std::time::UNIX_EPOCH).ok()?;
    u64::try_from(duration.as_millis()).ok()
}

/// Polls a recovered running session's exit file and process identity until it
/// ends or the registry lets go of the record (spec 52.10 §3 rule 5).
fn spawn_recovered_exit_poll(
    slot: Arc<SessionSlot>,
    identity: ProcessIdentity,
    registry: Option<Arc<IdentityRegistry>>,
) {
    let slot = Arc::downgrade(&slot);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(PERSIST_POLL_MS)).await;
            let Some(strong) = slot.upgrade() else {
                break;
            };
            {
                let state = lock(&strong.state);
                if !matches!(state.status, SessionStatus::Running) {
                    break;
                }
            }
            if let Some(path) = strong.exit_path.as_deref()
                && let Some(code) = read_exit_file(path)
            {
                let ended_at_ms = file_mtime_ms(path).unwrap_or_else(current_wall_ms);
                finish_recovered_exit(&strong, code, ended_at_ms, registry.as_deref());
                break;
            }
            if !identity.matches() {
                finish_recovered_exit(&strong, -1, current_wall_ms(), registry.as_deref());
                break;
            }
        }
    });
}

/// Records the end of a recovered running session discovered by polling (spec
/// 52.10 §3 rules 2 and 5).
fn finish_recovered_exit(
    slot: &Arc<SessionSlot>,
    code: i32,
    ended_at_ms: u64,
    registry: Option<&IdentityRegistry>,
) {
    let mut state = lock(&slot.state);
    if !matches!(state.status, SessionStatus::Running) {
        return;
    }
    state.status = match state.terminating.take() {
        Some(reason) => SessionStatus::Terminated { reason },
        None => SessionStatus::Exited { exit_code: code },
    };
    if matches!(state.status, SessionStatus::Exited { .. }) && state.termination_source.is_none() {
        state.termination_source = Some(TerminationSource::Natural);
    }
    state.ended_at = Some(Instant::now());
    state.ended_at_ms = Some(ended_at_ms);
    let expires_at_ms = ended_at_ms.saturating_add(state.ttl_ms);
    state.expires_at_ms = Some(expires_at_ms);
    let remaining = expires_at_ms.saturating_sub(current_wall_ms());
    state.retain_deadline = Some(Instant::now() + Duration::from_millis(remaining));
    let audit = take_terminated_audit(slot, &mut state);
    drop(state);
    slot.bump();
    slot.notify_notices();
    if let Some(audit) = audit {
        record_slot_lifecycle(slot, audit);
    }
    if slot.persist {
        update_persist_deadline(registry, &slot.id, Some(expires_at_ms), None);
    }
}

/// One random 16-character lowercase hexadecimal daemon epoch (spec 52.10 §3
/// rule 5).
fn new_epoch() -> String {
    let mut bytes = [0_u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0_u64, |duration| duration.as_nanos() as u64);
        let mixed = nanos ^ (u64::from(std::process::id()) << 32);
        bytes = mixed.to_le_bytes();
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The size of one file, or `0` when it is absent (spec 52.10 §3 rule 2).
fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |metadata| metadata.len())
}

/// Reads `len` bytes at `start` of one file, best effort (spec 52.10 §3 rule
/// 2).
fn read_file_range(path: &Path, start: u64, len: u64) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    let Ok(mut file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    if file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut bytes = Vec::new();
    let _ = file.take(len).read_to_end(&mut bytes);
    bytes
}

/// The head-tail window of one persist output file at `offset` (spec 52.10 §3
/// rule 2, the same bounds as spec 52.1 rule 3).
fn read_file_window(path: &Path, offset: u64, capacity: usize) -> (u64, BufferedWindow) {
    let total = file_len(path);
    if offset >= total {
        return (
            total,
            BufferedWindow {
                bytes: Vec::new(),
                omitted: 0,
                gap_at: None,
            },
        );
    }
    let capacity = u64::try_from(capacity).unwrap_or(u64::MAX);
    let head_cap = capacity / 2;
    let head_len = total.min(head_cap);
    let tail_len = (total - head_len).min(capacity - head_len);
    let tail_start = total - tail_len;
    if offset < head_len {
        let kept_head = usize::try_from(head_len - offset).unwrap_or(usize::MAX);
        let mut bytes = read_file_range(path, offset, head_len - offset);
        bytes.extend(read_file_range(path, tail_start, tail_len));
        let omitted = tail_start - head_len;
        (
            total,
            BufferedWindow {
                bytes,
                omitted,
                gap_at: (omitted > 0).then_some(kept_head),
            },
        )
    } else if offset < tail_start {
        (
            total,
            BufferedWindow {
                bytes: read_file_range(path, tail_start, tail_len),
                omitted: tail_start - offset,
                gap_at: Some(0),
            },
        )
    } else {
        (
            total,
            BufferedWindow {
                bytes: read_file_range(path, offset, total - offset),
                omitted: 0,
                gap_at: None,
            },
        )
    }
}

/// Removes the output, exit-code, and temporary exit-code files of one persist
/// session, logging failures other than absence (spec 52.10 §3 rule 7).
fn remove_persist_files(output: Option<&Path>, exit: Option<&Path>) {
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Some(output) = output {
        paths.push(output.to_path_buf());
    }
    if let Some(exit) = exit {
        paths.push(exit.to_path_buf());
        let mut tmp = exit.as_os_str().to_os_string();
        tmp.push(".tmp");
        paths.push(PathBuf::from(tmp));
    }
    for path in paths {
        if let Err(error) = std::fs::remove_file(&path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                path = %path.display(),
                %error,
                "could not remove a persist session file"
            );
        }
    }
}

impl Drop for SessionRegistry {
    fn drop(&mut self) {
        let table = self.table.get_mut().unwrap_or_else(PoisonError::into_inner);
        let mut orphans = Vec::new();
        for slot in &table.sessions {
            // A persist session outlives the daemon on purpose (spec 52.10 §3
            // rule 4).
            if slot.persist {
                continue;
            }
            let pid = slot.pid;
            let running = slot
                .state
                .lock()
                .map(|state| matches!(state.status, SessionStatus::Running))
                .unwrap_or(true);
            if let (true, Some(pid)) = (running, pid) {
                orphans.push(pid);
            }
        }
        if orphans.is_empty() {
            return;
        }
        // `Drop` can run on a tokio worker (a turn that ended without
        // `shutdown_owned`), and one termination waits out a grace period plus a
        // confirm window. The groups are still terminated, off the worker.
        lifecycle::terminate_groups_off_worker("rsia-session-reap", SIGTERM_GRACE_MS, orphans);
    }
}

/// The lifecycle audit event of a confirmed end, recorded once per record
/// (spec 52.7 §3 rule 5, plan P-9).
fn take_terminated_audit(
    slot: &SessionSlot,
    state: &mut SlotState,
) -> Option<SessionLifecycleAudit> {
    if state.termination_audited {
        return None;
    }
    state.termination_audited = true;
    slot.audit.as_ref()?;
    let reason = match &state.status {
        SessionStatus::Terminated { reason } => Some(reason.as_str().to_owned()),
        _ => None,
    };
    Some(SessionLifecycleAudit {
        session: slot.id.clone(),
        owner: slot.owner().to_string(),
        action: SessionLifecycleAction::Terminated,
        source: state
            .termination_source
            .map(|source| source.as_str().to_owned()),
        reason,
        ttl_ms: state.resident.then_some(state.ttl_ms),
        expires_at_ms: state.expires_at_ms,
        cause: None,
        from_owner: None,
        to_owner: None,
        note: None,
    })
}

/// The lifecycle audit event of an evicted record (spec 52.7 §3 rules 5 and
/// 8, plan P-9).
fn eviction_audit(
    slot: &SessionSlot,
    state: &SlotState,
    cause: SessionEvictionCause,
) -> SessionLifecycleAudit {
    SessionLifecycleAudit {
        session: slot.id.clone(),
        owner: slot.owner().to_string(),
        action: SessionLifecycleAction::Evicted,
        source: None,
        reason: None,
        ttl_ms: state.resident.then_some(state.ttl_ms),
        expires_at_ms: state.expires_at_ms,
        cause: Some(cause),
        from_owner: None,
        to_owner: None,
        note: None,
    }
}

/// Sends one lifecycle audit event to the record's sink, when one is wired.
fn record_slot_lifecycle(slot: &SessionSlot, audit: SessionLifecycleAudit) {
    if let Some(sink) = slot.audit.as_ref() {
        sink.record(ShellAuditEvent::session_lifecycle(audit));
    }
}

/// Records the wall-clock end of `state` and recomputes a resident session's
/// retention deadline as `ended_at_ms + ttl_ms` (spec 52.7 §3 rule 1).
fn mark_ended(state: &mut SlotState) {
    if state.ended_at.is_none() {
        state.ended_at = Some(Instant::now());
    }
    if state.ended_at_ms.is_some() {
        return;
    }
    let ended_ms = u64::try_from(SystemClock.now().as_millis()).unwrap_or(0);
    state.ended_at_ms = Some(ended_ms);
    if state.resident {
        state.expires_at_ms = Some(ended_ms.saturating_add(state.ttl_ms));
        state.retain_deadline = Some(Instant::now() + Duration::from_millis(state.ttl_ms));
    }
}

/// The ids of every running session of `table` owned by `owner`.
fn running_ids(table: &SessionTable, owner: &SessionId) -> Vec<String> {
    running_slots(table, owner)
        .map(|slot| slot.id.clone())
        .collect()
}

/// Every running session of `table` owned by `owner`.
fn running_slots<'a>(
    table: &'a SessionTable,
    owner: &'a SessionId,
) -> impl Iterator<Item = &'a Arc<SessionSlot>> + 'a {
    table
        .sessions
        .iter()
        .filter(move |slot| slot.owner() == *owner && slot.is_running())
}

/// Writes `bytes` to one slot's stdin (spec 52.1 §3 rule 9).
fn write_to_slot(slot: &SessionSlot, bytes: &[u8]) -> Result<(SessionHandle, u64), SessionError> {
    {
        let state = lock(&slot.state);
        if !matches!(state.status, SessionStatus::Running) {
            return Err(SessionError::InvalidParams {
                field: "session_id".to_owned(),
                message: "session has exited".to_owned(),
            });
        }
    }
    {
        let mut guard = lock(&slot.stdin);
        let Some(stdin) = guard.as_mut() else {
            return Err(SessionError::Internal {
                detail: format!("stdin is closed for {}", slot.id),
            });
        };
        if let Err(error) = stdin.write_all(bytes).and_then(|()| stdin.flush()) {
            return Err(SessionError::Internal {
                detail: format!("write to session stdin failed: {error}"),
            });
        }
    }
    let state = lock(&slot.state);
    let written = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    Ok((slot.handle(&state), written))
}

/// Starts one blocking reader that appends to the session buffer and to the
/// stream's bounded tail.
fn spawn_reader(
    slot: Arc<SessionSlot>,
    mut reader: Box<dyn Read + Send>,
    kind: StreamKind,
) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_blocking(move || {
        let mut block = [0_u8; READ_BLOCK_BYTES];
        loop {
            match reader.read(&mut block) {
                Ok(0) => break,
                Ok(read) => {
                    let plain = if slot.pty {
                        let mut ansi = lock(&slot.ansi);
                        strip_ansi_bytes(&block[..read], &mut ansi)
                    } else {
                        block[..read].to_vec()
                    };
                    if plain.is_empty() {
                        continue;
                    }
                    let mut state = lock(&slot.state);
                    state.buffer.append(&plain);
                    state.stream_mut(kind).push(&plain);
                    state.last_output_at = Instant::now();
                    drop(state);
                    slot.bump();
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let mut state = lock(&slot.state);
        state.readers_open = state.readers_open.saturating_sub(1);
        drop(state);
        slot.bump();
        slot.notify_notices();
    })
}

/// Claims the unread window and moves the default cursor to the watermark.
fn claim_window(state: &mut SlotState) -> BufferedWindow {
    let cursor = state.last_returned_watermark;
    let window = state.buffer.read_from(cursor);
    state.last_returned_watermark = state.buffer.total();
    window
}

/// Runs one output window through the output-processing pipeline (spec 46 and
/// spec 52.1 D5).
///
/// A failure fails closed: the raw bytes never bypass redaction.
fn render_window(
    redaction: &RedactionPolicy,
    window: BufferedWindow,
    max_output_bytes: usize,
) -> Result<OutputSlice, SessionError> {
    let omitted = window.omitted;
    let marker = (omitted > 0).then(|| omission_marker(omitted));
    let raw = with_gap_marker(&window, marker.as_deref());
    let trimmed = trim_partial_utf8_suffix(trim_partial_utf8_prefix(raw.as_ref()));
    let budget = effective_max_bytes(SHELL_MAX_OUTPUT_BYTES, max_output_bytes).min(trimmed.len());
    let limits = OutputLimits {
        max_bytes: budget,
        max_capture_bytes: trimmed.len(),
        max_lines: Some(DEFAULT_MAX_LINES),
        retention: Retention::Tail,
        lines: None,
    };
    let facts = CaptureFacts {
        bytes_seen: trimmed.len(),
        bytes_seen_exact: true,
        capture_truncated: false,
        edge: CaptureEdge::Whole,
        digest: sha256_hex(trimmed),
        digest_partial: false,
        digest_scope: DigestScope::CapturedStream,
        selection: None,
    };
    match process(trimmed, &facts, &limits, redaction) {
        Ok(processed) => {
            let text = match marker {
                // Tail retention dropped a head that carried the marker; the gap
                // is then ahead of the whole visible body (spec 52.1 rule 3).
                Some(marker) if !processed.text.contains(&marker) => {
                    if processed.text.is_empty() {
                        marker
                    } else {
                        format!("{marker}\n{}", processed.text)
                    }
                }
                _ => processed.text,
            };
            Ok(OutputSlice {
                output: text,
                truncated: processed.meta.truncated,
                omitted_bytes: omitted,
            })
        }
        Err(error) => Err(SessionError::Internal {
            detail: format!("session output could not be processed: {error}"),
        }),
    }
}

/// The fixed buffer-gap marker line (spec 52.1 §3 rule 3, D36).
fn omission_marker(omitted: u64) -> String {
    format!("... {omitted} bytes omitted ...")
}

/// Places the gap marker line into the raw window bytes, on its own line.
///
/// Borrows the window unchanged when nothing was dropped, so the common read
/// path pays no copy.
fn with_gap_marker<'a>(window: &'a BufferedWindow, marker: Option<&str>) -> Cow<'a, [u8]> {
    let (Some(at), Some(marker)) = (window.gap_at, marker) else {
        return Cow::Borrowed(&window.bytes);
    };
    let at = at.min(window.bytes.len());
    let mut bytes = Vec::with_capacity(window.bytes.len() + marker.len() + 2);
    bytes.extend_from_slice(&window.bytes[..at]);
    if at > 0 && window.bytes[at - 1] != b'\n' {
        bytes.push(b'\n');
    }
    bytes.extend_from_slice(marker.as_bytes());
    if at < window.bytes.len() && window.bytes[at] != b'\n' {
        bytes.push(b'\n');
    }
    bytes.extend_from_slice(&window.bytes[at..]);
    Cow::Owned(bytes)
}

/// Drops a trailing incomplete multi-byte sequence at the window end.
fn trim_partial_utf8_suffix(raw: &[u8]) -> &[u8] {
    let len = raw.len();
    for back in 1..=3.min(len) {
        let index = len - back;
        let byte = raw[index];
        if byte & 0b1100_0000 == 0b1000_0000 {
            continue;
        }
        let expected = utf8_sequence_len(byte);
        if expected == 0 {
            return raw;
        }
        return if len - index >= expected {
            raw
        } else {
            &raw[..index]
        };
    }
    raw
}

/// The UTF-8 sequence length a lead byte announces, or `0` for a non-lead.
const fn utf8_sequence_len(byte: u8) -> usize {
    match byte {
        0x00..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => 0,
    }
}

/// When an idle return becomes due, or `None` when idle returns are disabled
/// or the delay overflows `Instant` (then the deadline never arrives).
fn idle_deadline(idle_ms: u64, last_output_at: Instant) -> Option<Instant> {
    (idle_ms > 0)
        .then(|| last_output_at.checked_add(Duration::from_millis(idle_ms)))
        .flatten()
}

/// Sleeps until `at`, or forever when `at` is absent.
///
/// The sleep is capped at one hour per iteration: the callers re-check their
/// own deadlines after every wake, and a model-supplied near-`u64::MAX`
/// timeout must not hand tokio an instant outside its timer range.
async fn wait_until(at: Option<Instant>) {
    const MAX_SLEEP: Duration = Duration::from_secs(3_600);
    match at {
        Some(at) => {
            let remaining = at.saturating_duration_since(Instant::now()).min(MAX_SLEEP);
            tokio::time::sleep(remaining).await;
        }
        None => std::future::pending().await,
    }
}

/// Milliseconds since `started`.
fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The launch command truncated to 120 bytes at a character boundary.
pub(crate) fn truncate_summary(command: &str) -> String {
    const LIMIT_BYTES: usize = 120;
    if command.len() <= LIMIT_BYTES {
        return command.to_owned();
    }
    let mut end = LIMIT_BYTES;
    while end > 0 && !command.is_char_boundary(end) {
        end -= 1;
    }
    command[..end].to_owned()
}

/// Maps a spawn refusal onto the session failure a caller sees.
fn map_spawn_error(error: ShellError) -> SessionError {
    match error {
        ShellError::Cancelled => SessionError::Cancelled,
        ShellError::Spawn { detail }
        | ShellError::Io { detail }
        | ShellError::Internal { detail } => SessionError::Internal { detail },
        other => SessionError::Backend {
            code: other.code(),
            message: other.message(),
            details: other.details(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rsia_extension::tool::output::{RedactionMode, SourceKind};

    use super::*;
    use crate::tools::output::default_policy;

    fn empty_registry() -> Arc<SessionRegistry> {
        Arc::new(SessionRegistry::new(
            SessionLimits {
                max_active: 8,
                buffer_bytes: 1_048_576,
            },
            default_policy(SourceKind::Terminal, RedactionMode::Mask),
            None,
        ))
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the test holds the table lock across the tick to prove try_lock skips it"
    )]
    async fn a_contended_table_skips_the_tick_without_waiting() {
        let registry = empty_registry();
        let held = lock(&registry.table);
        let report = registry.sweep(Instant::now()).await;
        assert!(report.skipped);
        assert!(report.terminated.is_empty());
        assert!(report.evicted.is_empty());
        drop(held);
        assert!(!registry.sweep(Instant::now()).await.skipped);
    }
}
