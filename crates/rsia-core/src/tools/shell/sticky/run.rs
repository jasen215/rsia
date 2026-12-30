//! The resident pipe shell of sticky reuse (spec 52.6 §3 rules 1 to 3, 10, 12).
//!
//! One `StickyShell` is one long-lived `bash` (or `/bin/sh`) process with a
//! private stdin and two blocking readers, one per stream. A command is one
//! wrapper line written to stdin; its end marker is read from stdout while
//! stderr is captured on its own stream. Each call replaces both captures
//! (a new generation), so bytes a background process wrote after the previous
//! end marker are dropped instead of leaking into the next call.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rsia_extension::CancelToken;
use tokio::sync::watch;

use crate::process::identity::IdentityRegistry;
use crate::process::lifecycle::{self, GroupKill};
use crate::tools::shell::capture::{CapturedStream, StreamCapture};
use crate::tools::shell::error::ShellError;
use crate::tools::shell::exec::{CommandExecutor, ExecRequest, SIGTERM_GRACE_MS};
use crate::tools::shell::session::registry::{READ_BLOCK_BYTES, READER_DRAIN_MS};
use crate::tools::shell::shell_path::{default_shell, is_supported_shell, resident_shell_args};
use crate::tools::shell::types::{Launch, MAX_CAPTURE_BYTES_PER_STREAM};

use super::binding::{BindingView, StickyBinding, cwd_is_usable};
use super::wrapper::{Delimited, Delimiter, StderrSync, new_nonce, wrap_command};

/// The outcome of one sticky command, ready for the one-shot result builder
/// (spec 52.6 §4).
pub(crate) enum StickyOutcome {
    /// The end marker settled: the command ran and reported its status.
    Complete {
        /// The command's exit status.
        exit_code: i32,
        /// Captured stdout body, markers excluded.
        stdout: CapturedStream,
        /// Captured stderr.
        stderr: CapturedStream,
        /// Wall-clock duration.
        duration_ms: u64,
    },
    /// The shell exited before the end marker was printed.
    Exited {
        /// The shell process's exit status.
        exit_code: i32,
        /// Captured stdout body.
        stdout: CapturedStream,
        /// Captured stderr.
        stderr: CapturedStream,
        /// Wall-clock duration.
        duration_ms: u64,
    },
    /// The command deadline expired; the shell was terminated.
    Timeout {
        /// Captured stdout body.
        stdout: CapturedStream,
        /// Captured stderr.
        stderr: CapturedStream,
        /// Wall-clock duration.
        duration_ms: u64,
        /// What the termination of the resident shell observed (spec 52.6 §3
        /// rule 3): `Unobserved` while the command is still running, the
        /// observed report once the caller discarded the shell.
        group_kill: GroupKill,
    },
    /// The boundary could not be read; the shell was terminated.
    Uncertain,
    /// The caller cancelled; the shell was terminated.
    Cancelled,
    /// The shell could not start or accept the command.
    Failed(ShellError),
}

/// Which stream one reader appends to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamKind {
    /// Standard output; feeds the delimiter.
    Stdout,
    /// Standard error; captured verbatim.
    Stderr,
}

/// One resident sticky shell.
pub(crate) struct StickyShell {
    binding: StickyBinding,
    cwd: Mutex<PathBuf>,
    pid: Option<u32>,
    stdin: Mutex<Option<Box<dyn Write + Send>>>,
    inner: Arc<ShellInner>,
}

/// The state shared with the reader tasks and the exit watcher.
struct ShellInner {
    state: Mutex<ShellState>,
    version: watch::Sender<u64>,
}

/// What the readers and the waiter share.
struct ShellState {
    /// The shell process's exit status, once observed.
    exited: Option<i32>,
    /// Whether the stdout reader reached end of file.
    stdout_done: bool,
    /// Whether the stderr reader reached end of file.
    stderr_done: bool,
    /// The stdout body capture of the current generation.
    stdout: StreamCapture,
    /// The stderr capture of the current generation.
    stderr: StreamCapture,
    /// The line-anchored stderr sync filter of the current command.
    stderr_sync: StderrSync,
    /// The armed delimiter of the current command, if one is running.
    delimiter: Option<Delimiter>,
    /// The settled boundary of the current command.
    outcome: Option<Delimited>,
}

impl ShellState {
    fn new() -> Self {
        Self {
            exited: None,
            stdout_done: false,
            stderr_done: false,
            stdout: StreamCapture::new(MAX_CAPTURE_BYTES_PER_STREAM),
            stderr: StreamCapture::new(MAX_CAPTURE_BYTES_PER_STREAM),
            stderr_sync: StderrSync::new(),
            delimiter: None,
            outcome: None,
        }
    }

    /// Takes both captures of the current generation, leaving empty ones in
    /// their place so an idle shell retains no captured bytes.
    fn take_captures(&mut self) -> (CapturedStream, CapturedStream) {
        let stdout = std::mem::replace(
            &mut self.stdout,
            StreamCapture::new(MAX_CAPTURE_BYTES_PER_STREAM),
        )
        .finish();
        // Bytes the sync filter still holds back are command output: the
        // window closed before they could complete a sync line.
        {
            let Self {
                stderr,
                stderr_sync,
                ..
            } = self;
            let mut push = |chunk: &[u8]| stderr.push(chunk);
            stderr_sync.flush(&mut push);
        }
        let stderr = std::mem::replace(
            &mut self.stderr,
            StreamCapture::new(MAX_CAPTURE_BYTES_PER_STREAM),
        )
        .finish();
        (stdout, stderr)
    }
}

impl ShellInner {
    /// Wakes every waiter subscribed to this shell.
    fn bump(&self) {
        self.version.send_modify(|version| {
            *version = version.wrapping_add(1);
        });
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The decision of one waiter iteration.
enum Snapshot {
    /// The boundary settled (`Complete` or `Ambiguous`).
    Settled {
        outcome: Delimited,
        stdout: CapturedStream,
        stderr: CapturedStream,
    },
    /// The shell exited and its readers drained; the command never printed an
    /// end marker.
    Exited {
        exit_code: i32,
        stdout: CapturedStream,
        stderr: CapturedStream,
    },
    /// The command deadline expired.
    TimedOut {
        stdout: CapturedStream,
        stderr: CapturedStream,
    },
    /// Wait until this instant (or on the version channel alone).
    Wait(Option<Instant>),
}

impl StickyShell {
    /// Starts one resident shell under `binding`.
    ///
    /// `request` is the evaluated request of the spawning call; its plan keeps
    /// the cwd, environment, and isolation, and only the launch becomes the
    /// shell argv (spec 52.6 §3 rule 1). The shell has no executor deadline:
    /// the per-command deadline is enforced by the waiter (rule 3).
    ///
    /// # Errors
    ///
    /// Returns the executor's spawn error, or [`ShellError::Internal`] when the
    /// resolved shell is unsupported or the process comes back without a pipe.
    pub(crate) async fn spawn(
        executor: Arc<dyn CommandExecutor>,
        mut request: ExecRequest,
        binding: StickyBinding,
        identity_registry: Option<Arc<IdentityRegistry>>,
        cancel: CancelToken,
    ) -> Result<Self, ShellError> {
        let shell = default_shell();
        if !is_supported_shell(&shell) {
            return Err(ShellError::Internal {
                detail: format!("sticky shell {} is not supported", shell.display()),
            });
        }
        let cwd = request.plan.cwd.clone();
        request.identity_registry = identity_registry;
        let mut argv = vec![shell.to_string_lossy().into_owned()];
        argv.extend(resident_shell_args(&shell));
        request.plan.launch = Launch::Argv(argv);
        request.plan.timeout_ms = u64::MAX;
        let mut process = executor.spawn_session(request, cancel).await?;
        let pid = process.pid();
        let stdin = process.take_stdin();
        let stdout = process.take_stdout();
        let stderr = process.take_stderr();
        let (version, _) = watch::channel(0_u64);
        let inner = Arc::new(ShellInner {
            state: Mutex::new(ShellState::new()),
            version,
        });
        let pipes = [(StreamKind::Stdout, stdout), (StreamKind::Stderr, stderr)];
        for (kind, reader) in pipes {
            match reader {
                Some(reader) => spawn_reader(Arc::clone(&inner), reader, kind),
                None => {
                    // A shell without both pipes can never be delimited: stop it
                    // and report the spawn failure instead of leaving it running.
                    let _ = lifecycle::terminate_pid(pid, SIGTERM_GRACE_MS).await;
                    drop(process);
                    return Err(missing_pipe(stream_name(kind)));
                }
            }
        }
        let exit_inner = Arc::clone(&inner);
        tokio::task::spawn_blocking(move || {
            let code = process.wait().ok();
            drop(process);
            let mut state = lock(&exit_inner.state);
            if state.exited.is_none() {
                state.exited = Some(code.unwrap_or(-1));
            }
            drop(state);
            exit_inner.bump();
        });
        Ok(Self {
            binding,
            cwd: Mutex::new(cwd),
            pid,
            stdin: Mutex::new(stdin),
            inner,
        })
    }

    /// The shell's current working directory (spec 52.6 §3 rule 1).
    #[must_use]
    pub(crate) fn current_cwd(&self) -> PathBuf {
        lock(&self.cwd).clone()
    }

    /// Whether the shell may serve one call with this binding view.
    ///
    /// The binding facts must cover the view and the shell's current cwd must
    /// still pass `PathChecker::check_cwd` (spec 52.6 §3 rule 6).
    #[must_use]
    pub(crate) fn accepts(&self, view: &BindingView<'_>) -> bool {
        self.binding.covers(view) && cwd_is_usable(view.policy, &lock(&self.cwd))
    }

    /// Whether the shell process has exited.
    #[must_use]
    pub(crate) fn has_exited(&self) -> bool {
        lock(&self.inner.state).exited.is_some()
    }

    /// Records the cwd the last end marker reported, canonicalized when it
    /// still resolves.
    pub(crate) fn update_cwd(&self, cwd: PathBuf) {
        *lock(&self.cwd) = cwd;
    }

    /// The shell's process id, when the executor reported one.
    #[must_use]
    pub(crate) fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Terminates the shell's process group with the shared TERM, grace, KILL
    /// sequence (spec 52.6 §3 rule 10; spec 52.1 §3 rule 9).
    pub(crate) async fn terminate(&self) -> GroupKill {
        lifecycle::terminate_pid(self.pid, SIGTERM_GRACE_MS)
            .await
            .group_kill
    }

    /// Runs one command line and waits for its end marker, the shell exit, the
    /// deadline, or cancellation (spec 52.6 §3 rules 1 to 3, 12).
    pub(crate) async fn run_command(
        &self,
        command: &str,
        timeout_ms: u64,
        cancel: &CancelToken,
    ) -> StickyOutcome {
        let nonce = match new_nonce() {
            Ok(nonce) => nonce,
            Err(error) => return StickyOutcome::Failed(error),
        };
        let line = format!("{}\n", wrap_command(&nonce, command));
        {
            let mut state = lock(&self.inner.state);
            if let Some(exit_code) = state.exited {
                let (stdout, stderr) = state.take_captures();
                return StickyOutcome::Exited {
                    exit_code,
                    stdout,
                    stderr,
                    duration_ms: 0,
                };
            }
            // A new generation: everything read before this line is residue
            // from an earlier command's background writer (rule 12).
            state.stdout = StreamCapture::new(MAX_CAPTURE_BYTES_PER_STREAM);
            state.stderr = StreamCapture::new(MAX_CAPTURE_BYTES_PER_STREAM);
            state.stderr_sync.arm(&nonce);
            state.delimiter = Some(Delimiter::new(&nonce));
            state.outcome = None;
        }
        if let Err(error) = self.write_line(&line) {
            return StickyOutcome::Failed(error);
        }
        let started = Instant::now();
        let deadline = started.checked_add(Duration::from_millis(timeout_ms));
        let mut exit_drain_deadline: Option<Instant> = None;
        let mut sync_deadline: Option<Instant> = None;
        let mut version = self.inner.version.subscribe();
        loop {
            let snapshot = {
                let mut state = lock(&self.inner.state);
                snapshot(
                    &mut state,
                    deadline,
                    &mut exit_drain_deadline,
                    &mut sync_deadline,
                )
            };
            match snapshot {
                Snapshot::Settled {
                    outcome,
                    stdout,
                    stderr,
                } => {
                    let duration_ms = elapsed_ms(started);
                    return match outcome {
                        Delimited::Complete { exit_code, cwd } => {
                            // The end marker prints the shell's logical `$PWD`;
                            // canonicalize it so the next call's classification
                            // baseline is the real directory (spec 52.6 §3 rules
                            // 1 and 4). A cwd that no longer resolves is kept as
                            // printed and fails `check_cwd` next time.
                            self.update_cwd(std::fs::canonicalize(&cwd).unwrap_or(cwd));
                            StickyOutcome::Complete {
                                exit_code,
                                stdout,
                                stderr,
                                duration_ms,
                            }
                        }
                        Delimited::Ambiguous => StickyOutcome::Uncertain,
                        // `snapshot` settles `Incomplete` itself, so this arm is
                        // defensive: keep the last observed exit status rather
                        // than claiming a clean one.
                        Delimited::Incomplete => StickyOutcome::Exited {
                            exit_code: lock(&self.inner.state).exited.unwrap_or(-1),
                            stdout,
                            stderr,
                            duration_ms,
                        },
                    };
                }
                Snapshot::Exited {
                    exit_code,
                    stdout,
                    stderr,
                } => {
                    return StickyOutcome::Exited {
                        exit_code,
                        stdout,
                        stderr,
                        duration_ms: elapsed_ms(started),
                    };
                }
                Snapshot::TimedOut { stdout, stderr } => {
                    return StickyOutcome::Timeout {
                        stdout,
                        stderr,
                        duration_ms: elapsed_ms(started),
                        group_kill: GroupKill::Unobserved,
                    };
                }
                Snapshot::Wait(next) => {
                    tokio::select! {
                        changed = version.changed() => {
                            let _ = changed;
                        }
                        () = wait_until(next) => {}
                        () = cancel.cancelled() => return StickyOutcome::Cancelled,
                    }
                }
            }
        }
    }

    /// Writes one wrapper line and flushes it.
    fn write_line(&self, line: &str) -> Result<(), ShellError> {
        let mut guard = lock(&self.stdin);
        let Some(stdin) = guard.as_mut() else {
            return Err(ShellError::Io {
                detail: "the sticky shell has no stdin pipe".to_owned(),
            });
        };
        stdin
            .write_all(line.as_bytes())
            .and_then(|()| stdin.flush())
            .map_err(|error| ShellError::Io {
                detail: format!("write to the sticky shell failed: {error}"),
            })
    }
}

/// The waiter's decision for the current state.
fn snapshot(
    state: &mut ShellState,
    deadline: Option<Instant>,
    exit_drain_deadline: &mut Option<Instant>,
    sync_deadline: &mut Option<Instant>,
) -> Snapshot {
    if let Some(outcome) = state.outcome.clone() {
        // The stdout boundary settled, but the stderr reader runs on its own
        // thread: close the stderr window only after it has read the sync line
        // the wrapper printed after the end marker, so every stderr byte the
        // command wrote before the marker is captured (rule 12). End of file
        // closes the window too; the deadline is the safety net for a shell
        // whose stderr never reaches this pipe.
        if state.stderr_sync.is_synced() || state.stderr_done {
            return settle(state, outcome);
        }
        let at = *sync_deadline
            .get_or_insert_with(|| Instant::now() + Duration::from_millis(READER_DRAIN_MS));
        if Instant::now() >= at {
            return settle(state, outcome);
        }
        return Snapshot::Wait(Some(at));
    }
    if let Some(exit_code) = state.exited {
        // The shell exited: give the readers their bounded drain so the last
        // output written before the exit is read before the window closes.
        let drained = state.stdout_done && state.stderr_done;
        let at = *exit_drain_deadline
            .get_or_insert_with(|| Instant::now() + Duration::from_millis(READER_DRAIN_MS));
        if drained || Instant::now() >= at {
            let outcome = finish_scan(state);
            return match outcome {
                Delimited::Incomplete => {
                    let (stdout, stderr) = state.take_captures();
                    Snapshot::Exited {
                        exit_code,
                        stdout,
                        stderr,
                    }
                }
                settled => settle(state, settled),
            };
        }
        return Snapshot::Wait(Some(at));
    }
    if deadline.is_some_and(|at| Instant::now() >= at) {
        let outcome = finish_scan(state);
        return match outcome {
            Delimited::Incomplete => {
                let (stdout, stderr) = state.take_captures();
                Snapshot::TimedOut { stdout, stderr }
            }
            settled => settle(state, settled),
        };
    }
    Snapshot::Wait(deadline)
}

/// Snapshots both captures for one settled boundary.
fn settle(state: &mut ShellState, outcome: Delimited) -> Snapshot {
    let (stdout, stderr) = state.take_captures();
    Snapshot::Settled {
        outcome,
        stdout,
        stderr,
    }
}

/// Closes the delimiter when the call ended without a settled boundary: the
/// held-back body tail is emitted and the verdict is recorded (spec 52.6 §3
/// rules 2 and 12).
fn finish_scan(state: &mut ShellState) -> Delimited {
    if let Some(outcome) = state.outcome.clone() {
        return outcome;
    }
    let ShellState {
        delimiter,
        stdout,
        outcome,
        ..
    } = state;
    let Some(delimiter) = delimiter.as_mut() else {
        return Delimited::Incomplete;
    };
    let mut body = |chunk: &[u8]| stdout.push(chunk);
    let settled = delimiter.finish(&mut body);
    *outcome = Some(settled.clone());
    settled
}

/// Starts one blocking reader for one stream of the shell.
///
/// A chunk only wakes the waiter when it settles the boundary: the waiter
/// reads `outcome`, `exited`, and the two end-of-file flags, so bytes alone
/// never change its decision.
fn spawn_reader(inner: Arc<ShellInner>, mut reader: Box<dyn Read + Send>, kind: StreamKind) {
    tokio::task::spawn_blocking(move || {
        let mut block = [0_u8; READ_BLOCK_BYTES];
        loop {
            match reader.read(&mut block) {
                Ok(0) => break,
                Ok(read) => {
                    let wake = {
                        let mut state = lock(&inner.state);
                        match kind {
                            StreamKind::Stdout => {
                                if state.outcome.is_some() {
                                    false
                                } else {
                                    let settled = {
                                        let ShellState {
                                            delimiter, stdout, ..
                                        } = &mut *state;
                                        delimiter.as_mut().and_then(|delimiter| {
                                            let mut body = |chunk: &[u8]| stdout.push(chunk);
                                            delimiter.push(&block[..read], &mut body)
                                        })
                                    };
                                    if let Some(settled) = settled {
                                        state.outcome = Some(settled);
                                        true
                                    } else {
                                        false
                                    }
                                }
                            }
                            StreamKind::Stderr => {
                                // Stderr keeps feeding the sync filter after the
                                // stdout boundary settles: the line written
                                // after the end marker is what closes its
                                // window, and later bytes are dropped.
                                let ShellState {
                                    stderr,
                                    stderr_sync,
                                    ..
                                } = &mut *state;
                                let mut body = |chunk: &[u8]| stderr.push(chunk);
                                stderr_sync.push(&block[..read], &mut body)
                            }
                        }
                    };
                    if wake {
                        inner.bump();
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        {
            let mut state = lock(&inner.state);
            match kind {
                StreamKind::Stdout => state.stdout_done = true,
                StreamKind::Stderr => state.stderr_done = true,
            }
        }
        inner.bump();
    });
}

/// The name of one stream for an error message.
fn stream_name(kind: StreamKind) -> &'static str {
    match kind {
        StreamKind::Stdout => "stdout",
        StreamKind::Stderr => "stderr",
    }
}

/// A spawn that came back without one of the two pipes.
fn missing_pipe(stream: &str) -> ShellError {
    ShellError::Internal {
        detail: format!("the sticky shell started without a {stream} pipe"),
    }
}

/// Wall-clock milliseconds since `started`.
fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Sleeps until `at`, or forever when no deadline exists.
async fn wait_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
        None => std::future::pending::<()>().await,
    }
}
