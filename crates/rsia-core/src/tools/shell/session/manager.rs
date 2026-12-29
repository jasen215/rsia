//! Per-turn process session management (spec 52.1 §3, D2, D5, D6).
//!
//! One manager belongs to one turn. Every session it starts is a child whose
//! output a blocking reader appends to a bounded head-tail buffer and whose
//! exit a blocking wait observes. Waits wake on a version channel the readers
//! and the exit wake bump, so a waiter never polls. `Drop` terminates what is
//! still running, so a cancelled turn cannot leak a process group.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rsia_extension::tool::output::{
    CaptureEdge, CaptureFacts, DEFAULT_MAX_LINES, DigestScope, OutputLimits, RedactionPolicy,
    Retention,
};
use rsia_extension::{CallCtx, CancelToken};
use rsia_protocol::{Timestamp, ToolCallId};
use tokio::sync::watch;

use crate::process::identity::IdentityRegistry;
use crate::process::lifecycle::{self, GroupKill};
use crate::sandbox::clock::{Clock, SystemClock};
use crate::tools::output::{effective_max_bytes, process, trim_partial_utf8_prefix};
use crate::tools::shell::capture::{CapturedStream, StreamCapture, sha256_hex};
use crate::tools::shell::error::ShellError;
use crate::tools::shell::exec::{
    CommandExecutor, ExecRequest, SIGTERM_GRACE_MS, SessionDenialFacts,
};
use crate::tools::shell::provider::SHELL_MAX_OUTPUT_BYTES;
use crate::tools::shell::types::{CommandPolicy, SandboxCapabilities};

use super::ansi::{AnsiState, SessionModes, strip_ansi_bytes};
use super::buffer::{BufferedWindow, HeadTailBuffer};
use super::error::SessionError;
use super::posture;
use super::types::{
    OutputSlice, ProcessSessionId, SessionHandle, SessionStatus, SessionSummary, TerminationReason,
    WaitStop, new_session_id,
};

/// The longest `open` waits for the first output or an immediate exit.
///
/// A fast command then carries its output in the very first handle, and a
/// silent command still hands off promptly (spec 52.1 §3 rule 7: the running
/// process becomes the handle, it is never restarted). The wait is capped by
/// the caller's own handoff window, so `yield_ms = 0` waits nothing.
pub const SETTLE_WINDOW_MS: u64 = 200;

/// Read block size of one session reader thread.
///
/// One block is one wake of the session's version channel, so a wide block
/// keeps a fast producer from waking waiters thousands of times per second.
const READ_BLOCK_BYTES: usize = 64 * 1024;

/// How long a termination waits for the group to disappear after SIGKILL.
const KILL_CONFIRM: Duration = Duration::from_secs(5);

/// How long the one-shot view waits for the readers to reach end of file
/// (spec 52.4 D27).
///
/// A grandchild that inherited the pipes keeps them open after the command
/// exits; the projection still returns what was captured so far.
const READER_DRAIN_MS: u64 = 500;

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

/// The configured limits of one manager (spec 52.1 §3 rules 3 and 13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLimits {
    /// The concurrent `Running` session ceiling.
    pub max_active: usize,
    /// The per-session buffer capacity in bytes.
    pub buffer_bytes: usize,
}

/// One session start request (spec 52.1 §3, D7).
pub struct SessionSpawn {
    /// The executor that starts the process under the turn's isolation.
    pub executor: Arc<dyn CommandExecutor>,
    /// The evaluated request: plan, capture ceiling, identity, protected view.
    pub request: ExecRequest,
    /// Whether the process runs behind a pseudo-terminal.
    pub pty: bool,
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

/// The per-turn process session registry.
pub struct SessionManager {
    limits: SessionLimits,
    redaction: RedactionPolicy,
    identity_registry: Option<Arc<IdentityRegistry>>,
    table: Mutex<SessionTable>,
    /// Payloads encoded before approval, keyed by the call that will write them.
    frozen: Mutex<FrozenWrites>,
}

/// How many frozen payloads one manager keeps. A denied or timed-out approval
/// never reaches the provider, so the oldest entry is evicted once the map is
/// full instead of holding up to 8 KiB per refused call for the whole turn.
const MAX_FROZEN_WRITES: usize = 16;

/// The frozen payloads of one manager in insertion order.
#[derive(Default)]
struct FrozenWrites {
    entries: HashMap<ToolCallId, FrozenWrite>,
    order: VecDeque<ToolCallId>,
}

/// The session records of one manager in creation order.
#[derive(Default)]
struct SessionTable {
    sessions: Vec<Arc<SessionSlot>>,
}

/// One session record: its process identity, its stdin, and its state.
struct SessionSlot {
    id: ProcessSessionId,
    command_summary: String,
    cwd: PathBuf,
    started_at_ms: u64,
    pid: Option<u32>,
    /// The monotonic instant the process started (spec 52.4 D27).
    started: Instant,
    /// The wall-clock instant the process started, for the denial probe.
    started_wall: Timestamp,
    /// The executor that started the process; asked for denial facts at exit.
    executor: Arc<dyn CommandExecutor>,
    /// The reader thread handles, joined before an exit projection.
    readers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// Whether the process runs behind a pseudo-terminal (spec 52.1 §3 rule 12).
    pty: bool,
    /// The bounded ANSI state of a pty session; its modes feed key encoding
    /// (spec 52.5 §3 rule 5) and never change for a pipe session.
    ansi: Arc<Mutex<AnsiState>>,
    /// The command policy the session was started under (spec 52.14 §3 rule
    /// 2); only the posture guard reads it.
    start_policy: Option<CommandPolicy>,
    /// Held open for the session lifetime; the write action sends through it.
    stdin: Mutex<Option<Box<dyn Write + Send>>>,
    state: Mutex<SlotState>,
    /// Bumped on every output append, exit, and status change.
    version: watch::Sender<u64>,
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
}

impl SlotState {
    /// The stream capture a reader appends to.
    fn stream_mut(&mut self, kind: StreamKind) -> &mut StreamCapture {
        match kind {
            StreamKind::Stdout => &mut self.stdout,
            StreamKind::Stderr => &mut self.stderr,
        }
    }
}

impl SessionSlot {
    /// The handle a caller sees right now.
    fn handle(&self, state: &SlotState) -> SessionHandle {
        SessionHandle {
            id: self.id.clone(),
            watermark: state.buffer.total(),
            status: state.status.clone(),
            started_at_ms: self.started_at_ms,
        }
    }

    /// Whether this record still counts against the active limit.
    fn is_running(&self) -> bool {
        matches!(lock(&self.state).status, SessionStatus::Running)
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

impl SessionManager {
    /// Builds an empty manager with its limits and redaction policy.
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
            table: Mutex::new(SessionTable::default()),
            frozen: Mutex::new(FrozenWrites::default()),
        }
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
        spawn: SessionSpawn,
        ctx: &CallCtx<'_>,
    ) -> Result<SessionHandle, SessionError> {
        let pty = spawn.pty;
        if pty && !spawn.executor.supports_pty() {
            return Err(SessionError::PtyUnavailable {
                reason: "pty requires the local host backend".to_owned(),
            });
        }
        // Refused before a process starts (rule 13: a new session is not
        // created over the limit), and checked again under the table lock once
        // it started, because two opens can pass the first check together.
        self.ensure_capacity()?;
        let settle_ms = spawn.settle_ms;
        let start_policy = spawn.policy;
        let mut request = spawn.request;
        request.identity_registry = self.identity_registry.clone();
        let command_summary = truncate_summary(&request.plan.launch.display_command());
        let cwd = request.plan.cwd.clone();
        let capture_max = request.capture_max_bytes;
        let started = Instant::now();
        let started_wall = SystemClock.now();
        let started_at_ms = u64::try_from(started_wall.as_millis()).unwrap_or(0);
        let executor = Arc::clone(&spawn.executor);
        let mut process = if pty {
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
        let pid = process.pid();
        let stdin = process.take_stdin();
        let stdout = process.take_stdout();
        let stderr = process.take_stderr();
        let (version, _) = watch::channel(0_u64);
        let slot = Arc::new(SessionSlot {
            id: new_session_id(),
            command_summary,
            cwd,
            started_at_ms,
            pid,
            started,
            started_wall,
            executor,
            readers: Mutex::new(Vec::new()),
            pty,
            ansi: Arc::new(Mutex::new(AnsiState::default())),
            start_policy,
            stdin: Mutex::new(stdin),
            state: Mutex::new(SlotState {
                buffer: HeadTailBuffer::new(self.limits.buffer_bytes),
                status: SessionStatus::Running,
                last_output_at: Instant::now(),
                last_returned_watermark: 0,
                terminating: None,
                stdout: StreamCapture::new(capture_max),
                stderr: StreamCapture::new(capture_max),
                ended_at: None,
            }),
            version,
        });
        let limit_hit = {
            let mut table = lock(&self.table);
            let running = running_ids(&table);
            if running.len() >= self.limits.max_active {
                Some(running)
            } else {
                table.sessions.push(Arc::clone(&slot));
                None
            }
        };
        if let Some(running) = limit_hit {
            terminate_pid(pid, SIGTERM_GRACE_MS).await;
            let _ = tokio::task::spawn_blocking(move || process.wait()).await;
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
        let exit_slot = Arc::clone(&slot);
        tokio::task::spawn_blocking(move || {
            let code = process.wait().ok();
            drop(process);
            let mut state = lock(&exit_slot.state);
            if matches!(state.status, SessionStatus::Running) {
                state.status = match state.terminating.take() {
                    Some(reason) => SessionStatus::Terminated { reason },
                    None => SessionStatus::Exited {
                        exit_code: code.unwrap_or(-1),
                    },
                };
            }
            state.ended_at = Some(Instant::now());
            drop(state);
            exit_slot.bump();
        });
        self.settle_initial_output(&slot, settle_ms).await;
        let state = lock(&slot.state);
        Ok(slot.handle(&state))
    }

    /// Reads the output at or after `offset`, or after the last returned
    /// watermark when `offset` is absent (spec 52.1 §3 rule 9).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown or closed id.
    pub fn read(
        &self,
        id: &str,
        offset: Option<u64>,
        max_output_bytes: usize,
    ) -> Result<(SessionHandle, OutputSlice), SessionError> {
        let slot = self.slot(id)?;
        let (handle, window) = {
            let mut state = lock(&slot.state);
            let from = offset.unwrap_or(state.last_returned_watermark);
            let window = state.buffer.read_from(from);
            if offset.is_none() {
                state.last_returned_watermark = state.buffer.total();
            }
            (slot.handle(&state), window)
        };
        let slice = render_window(&self.redaction, window, max_output_bytes)?;
        Ok((handle, slice))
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
        id: &str,
        max_output_bytes: usize,
    ) -> Result<(SessionHandle, OutputSlice), SessionError> {
        let slot = self.slot(id)?;
        let (handle, window) = {
            let mut state = lock(&slot.state);
            let window = state.buffer.read_from(0);
            state.last_returned_watermark = state.buffer.total();
            (slot.handle(&state), window)
        };
        let slice = render_window(&self.redaction, window, max_output_bytes)?;
        Ok((handle, slice))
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
        id: &str,
        timeout_ms: u64,
        idle_ms: u64,
        max_output_bytes: usize,
        cancel: CancelToken,
    ) -> Result<WaitOutcome, SessionError> {
        let slot = self.slot(id)?;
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
        id: &str,
        yield_ms: u64,
        timeout_ms: Option<u64>,
        cancel: CancelToken,
    ) -> Result<SessionHandle, SessionError> {
        let slot = self.slot(id)?;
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
                    state.last_returned_watermark = state.buffer.total();
                    AwaitStep::Done(slot.handle(&state))
                } else if timeout_at.is_some_and(|at| Instant::now() >= at) {
                    AwaitStep::ExpireTimeout
                } else if Instant::now() >= yield_at {
                    state.last_returned_watermark = state.buffer.total();
                    AwaitStep::Done(slot.handle(&state))
                } else {
                    AwaitStep::Wait(Some(timeout_at.map_or(yield_at, |at| at.min(yield_at))))
                }
            };
            match step {
                AwaitStep::Done(handle) => return Ok(handle),
                AwaitStep::ExpireTimeout => {
                    let _ = self.terminate(&slot, TerminationReason::Timeout).await;
                    let mut state = lock(&slot.state);
                    state.last_returned_watermark = state.buffer.total();
                    return Ok(slot.handle(&state));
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
    pub async fn kill(&self, id: &str) -> Result<(SessionHandle, Option<GroupKill>), SessionError> {
        let slot = self.slot(id)?;
        let group_kill = self.terminate(&slot, TerminationReason::Killed).await;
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
        id: &str,
    ) -> Result<(ProcessSessionId, Option<GroupKill>), SessionError> {
        let slot = self.slot(id)?;
        let group_kill = self.terminate(&slot, TerminationReason::Killed).await;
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
        id: &str,
        text: &str,
        submit: bool,
    ) -> Result<(SessionHandle, u64), SessionError> {
        let slot = self.slot(id)?;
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
        id: &str,
        bytes: &[u8],
    ) -> Result<(SessionHandle, u64), SessionError> {
        let slot = self.slot(id)?;
        write_to_slot(&slot, bytes)
    }

    /// The surface a key or paste write reads before approval: whether the
    /// session is a pty and its current mode bits (spec 52.5 §3 rules 4 and 5).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown or closed id.
    pub fn write_surface(&self, id: &str) -> Result<WriteSurface, SessionError> {
        let slot = self.slot(id)?;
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
    pub fn command_summary(&self, id: &str) -> Option<String> {
        let slot = self.slot(id).ok()?;
        Some(slot.command_summary.clone())
    }

    /// Freezes the bytes of one key or paste write for `call_id` so the write
    /// after approval sends exactly what was approved (spec 52.5 §3 rule 3).
    pub fn freeze_write(&self, call_id: &ToolCallId, write: FrozenWrite) {
        let mut frozen = lock(&self.frozen);
        if frozen.entries.insert(*call_id, write).is_none() {
            frozen.order.push_back(*call_id);
        }
        while frozen.entries.len() > MAX_FROZEN_WRITES {
            let Some(oldest) = frozen.order.pop_front() else {
                break;
            };
            frozen.entries.remove(&oldest);
        }
    }

    /// Takes the frozen write for `call_id`, if any. Only the first taker
    /// receives it.
    #[must_use]
    pub fn take_frozen_write(&self, call_id: &ToolCallId) -> Option<FrozenWrite> {
        lock(&self.frozen).entries.remove(call_id)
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
    pub async fn one_shot_view(&self, id: &str) -> Result<SessionOneShot, SessionError> {
        let slot = self.slot(id)?;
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
        let denials = slot.executor.session_denial_facts(
            slot.started_wall,
            status_code(&status),
            &stderr.tail,
        );
        Ok(SessionOneShot {
            status,
            duration_ms,
            stdout,
            stderr,
            denials,
        })
    }

    /// The status, denial facts, and stderr tail of session `id`
    /// (spec 52.14 §3 rule 3).
    ///
    /// The same reader drain and fact resolution as
    /// [`SessionManager::one_shot_view`], without copying or hashing the
    /// stdout stream: the session denial diagnostic never reads stdout.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown or closed id.
    pub async fn denial_view(&self, id: &str) -> Result<SessionDenialView, SessionError> {
        let slot = self.slot(id)?;
        drain_readers(&slot).await;
        let (status, stderr) = {
            let state = lock(&slot.state);
            (state.status.clone(), state.stderr.clone().finish())
        };
        let denials = slot.executor.session_denial_facts(
            slot.started_wall,
            status_code(&status),
            &stderr.tail,
        );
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
    /// Returns [`SessionError::NotFound`] for an unknown or closed id.
    pub fn posture_narrowed(
        &self,
        id: &str,
        current: Option<&CommandPolicy>,
    ) -> Result<bool, SessionError> {
        let slot = self.slot(id)?;
        Ok(posture::refuses(slot.start_policy.as_ref(), current))
    }

    /// The sandbox capabilities session `id` started under, when its record
    /// carries a start snapshot (spec 52.14 §3 rule 3).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown or closed id.
    pub fn start_capabilities(
        &self,
        id: &str,
    ) -> Result<Option<SandboxCapabilities>, SessionError> {
        let slot = self.slot(id)?;
        Ok(slot.start_policy.as_ref().map(|policy| policy.capabilities))
    }

    /// Lists this manager's sessions, the active count, and the active limit.
    #[must_use]
    pub fn list(&self) -> (Vec<SessionSummary>, usize, usize) {
        let table = lock(&self.table);
        let mut active = 0;
        let summaries = table
            .sessions
            .iter()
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
                    watermark: state.buffer.total(),
                }
            })
            .collect();
        (summaries, active, self.limits.max_active)
    }

    /// Terminates every running session of this manager (spec 52.1 §3 rules 4
    /// and 13).
    pub async fn shutdown_all(&self, reason: TerminationReason) {
        let slots: Vec<Arc<SessionSlot>> = lock(&self.table).sessions.clone();
        // One signal round trip per session is independent of the others, and
        // each can wait out the whole grace period, so they run together.
        let mut pending = Vec::with_capacity(slots.len());
        for slot in slots {
            pending.push(async move {
                let _ = self.terminate(&slot, reason).await;
            });
        }
        futures_util::future::join_all(pending).await;
    }

    /// The session record for `id`.
    fn slot(&self, id: &str) -> Result<Arc<SessionSlot>, SessionError> {
        lock(&self.table)
            .sessions
            .iter()
            .find(|slot| slot.id == id)
            .cloned()
            .ok_or_else(|| SessionError::NotFound {
                session_id: id.to_owned(),
            })
    }

    /// Fails fast when the active limit is already reached.
    fn ensure_capacity(&self) -> Result<(), SessionError> {
        let running = running_ids(&lock(&self.table));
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
    async fn terminate(&self, slot: &SessionSlot, reason: TerminationReason) -> Option<GroupKill> {
        let pid = slot.pid?;
        {
            let mut state = lock(&slot.state);
            if !matches!(state.status, SessionStatus::Running) {
                return None;
            }
            state.terminating = Some(reason);
        }
        let report = terminate_pid(Some(pid), SIGTERM_GRACE_MS).await;
        let confirmed = report.group_kill == GroupKill::Ok;
        let mut state = lock(&slot.state);
        if confirmed {
            if matches!(state.status, SessionStatus::Running) {
                state.status = SessionStatus::Terminated { reason };
            }
            state.terminating = None;
            drop(state);
            slot.bump();
        } else {
            // Unconfirmed: the handle must not claim an exit nobody observed.
            state.terminating = None;
        }
        Some(report.group_kill)
    }
}

impl Drop for SessionManager {
    fn drop(&mut self) {
        let table = self.table.get_mut().unwrap_or_else(PoisonError::into_inner);
        let mut orphans = Vec::new();
        for slot in &table.sessions {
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
        // `shutdown_all`), and one termination waits out a grace period plus a
        // confirm window. The groups are still terminated, off the worker.
        let _ = std::thread::Builder::new()
            .name("rsia-session-reap".into())
            .spawn(move || {
                for pid in orphans {
                    let _ = lifecycle::terminate_group(
                        pid,
                        Duration::from_millis(SIGTERM_GRACE_MS),
                        KILL_CONFIRM,
                    );
                }
            });
    }
}

/// The ids of every running session of `table`.
fn running_ids(table: &SessionTable) -> Vec<String> {
    table
        .sessions
        .iter()
        .filter(|slot| slot.is_running())
        .map(|slot| slot.id.clone())
        .collect()
}

/// Sends TERM, waits `grace_ms`, sends KILL, and reports what happened.
async fn terminate_pid(pid: Option<u32>, grace_ms: u64) -> lifecycle::TerminationReport {
    let unobserved = lifecycle::TerminationReport::unobserved();
    let Some(pid) = pid else {
        return unobserved;
    };
    let grace = Duration::from_millis(grace_ms);
    match tokio::task::spawn_blocking(move || lifecycle::terminate_group(pid, grace, KILL_CONFIRM))
        .await
    {
        Ok(report) => report,
        Err(_) => unobserved,
    }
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
    let trimmed = trim_partial_utf8_suffix(trim_partial_utf8_prefix(&window.bytes));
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
        Ok(processed) => Ok(OutputSlice {
            output: processed.text,
            truncated: processed.meta.truncated,
            omitted_bytes: window.omitted,
        }),
        Err(error) => Err(SessionError::Internal {
            detail: format!("session output could not be processed: {error}"),
        }),
    }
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
