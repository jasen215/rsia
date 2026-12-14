//! Spawning one child process, enforcing its deadline, and bounding both
//! streams (spec 52 §4.5-4.6, shared with spec 53).
//!
//! The caller owns policy: it builds the command, sets the working directory,
//! environment, and stdio, then hands the command here. This module owns the
//! mechanics that must not diverge between callers: the process group, the
//! SIGTERM-then-SIGKILL sequence, the bounded tail capture, and the identity
//! record that lets a restarted daemon reap an orphan.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rsia_extension::CancelToken;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};

use super::capture::{CapturedStream, StreamCapture};
use super::identity::IdentityRegistry;
use super::identity::ProcessIdentity;
use super::lifecycle::{self, GroupKill, TerminationReport};

/// Grace period between SIGTERM and SIGKILL, in milliseconds.
pub const SIGTERM_GRACE_MS: u64 = 2_000;

/// Read buffer for one stream.
const READ_BUFFER_BYTES: usize = 64 * 1024;

/// Independent budget for reading output already buffered when the child
/// exits. It is not constrained by the command deadline.
const DRAIN_BUDGET: Duration = Duration::from_secs(5);

/// The status and bounded streams of one finished command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessCapture {
    /// The exit code, or `128 + signal` on Unix.
    pub status: i32,
    /// Whether the deadline stopped it.
    pub timed_out: bool,
    /// Wall-clock duration.
    pub duration_ms: u64,
    /// Bounded stdout.
    pub stdout: CapturedStream,
    /// Bounded stderr.
    pub stderr: CapturedStream,
    /// What the termination attempt observed about the process group.
    pub group_kill: GroupKill,
    /// Whether both streams were read to EOF within the drain budget.
    pub drain_complete: bool,
    /// The identity recorded for this process, when a registry was supplied.
    pub identity: Option<ProcessIdentity>,
}

/// Why a command could not be run or observed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProcessError {
    /// The child could not be started.
    #[error("spawn failed: {detail}")]
    Spawn {
        /// The platform error, secret-free.
        detail: String,
    },
    /// The child was started but could not be observed.
    #[error("io failed: {detail}")]
    Io {
        /// The platform error, secret-free.
        detail: String,
    },
    /// The caller cancelled the command.
    #[error("cancelled")]
    Cancelled {
        /// What the termination attempt observed.
        group_kill: GroupKill,
        /// Whether both streams drained before the budget expired.
        drain_complete: bool,
    },
}

/// The mechanics this module owns, plus the optional identity record.
#[derive(Debug, Clone)]
pub struct ProcessRunOptions {
    /// The deadline the command must finish within.
    pub timeout_ms: u64,
    /// The grace between TERM and KILL.
    pub grace_ms: u64,
    /// Per-stream capture ceiling.
    pub max_bytes: usize,
    /// Whether the child receives a parent-death signal on Linux.
    pub parent_death_signal: bool,
    /// The registry that records the child for orphan recovery.
    pub identity_registry: Option<Arc<IdentityRegistry>>,
}

impl ProcessRunOptions {
    /// The defaults every existing caller keeps.
    #[must_use]
    pub const fn new(timeout_ms: u64, max_bytes: usize, grace_ms: u64) -> Self {
        Self {
            timeout_ms,
            grace_ms,
            max_bytes,
            parent_death_signal: true,
            identity_registry: None,
        }
    }
}

/// Sets the mechanics this module owns, then runs `command`.
///
/// # Errors
///
/// Returns [`ProcessError::Spawn`] when the child cannot start,
/// [`ProcessError::Io`] when a pipe is missing or a stream cannot be read, and
/// [`ProcessError::Cancelled`] when `cancel` fires.
pub async fn run(
    command: &mut Command,
    timeout_ms: u64,
    cancel: CancelToken,
    max_bytes: usize,
    grace_ms: u64,
) -> Result<ProcessCapture, ProcessError> {
    run_with_options(
        command,
        ProcessRunOptions::new(timeout_ms, max_bytes, grace_ms),
        cancel,
    )
    .await
}

/// Runs one child with full lifecycle options.
///
/// # Errors
///
/// Same as [`run`].
pub async fn run_with_options(
    command: &mut Command,
    options: ProcessRunOptions,
    cancel: CancelToken,
) -> Result<ProcessCapture, ProcessError> {
    let started = Instant::now();
    command.kill_on_drop(true);
    #[cfg(unix)]
    {
        install_child_hardening(command, options.parent_death_signal);
    }

    let mut child = command.spawn().map_err(|error| ProcessError::Spawn {
        detail: error.to_string(),
    })?;
    let pid = child.id();
    let group_registered = pid.is_some_and(lifecycle::group_ready);
    let registry = options.identity_registry.clone();
    let identity = match (pid, registry.as_ref()) {
        (Some(pid), Some(registry)) => ProcessIdentity::capture(pid).inspect(|identity| {
            let _ = registry.record(identity);
        }),
        _ => None,
    };
    let stdout = child.stdout.take().ok_or_else(|| ProcessError::Io {
        detail: "stdout pipe was not created".to_owned(),
    })?;
    let stderr = child.stderr.take().ok_or_else(|| ProcessError::Io {
        detail: "stderr pipe was not created".to_owned(),
    })?;
    let max_bytes = options.max_bytes;
    let mut stdout_task = tokio::spawn(async move {
        let mut stdout = stdout;
        read_bounded(&mut stdout, max_bytes).await
    });
    let mut stderr_task = tokio::spawn(async move {
        let mut stderr = stderr;
        read_bounded(&mut stderr, max_bytes).await
    });

    let joined = async {
        let (out, err, status) = tokio::join!(&mut stdout_task, &mut stderr_task, child.wait());
        (out, err, status)
    };
    let deadline = tokio::time::sleep(Duration::from_millis(options.timeout_ms));

    let outcome = tokio::select! {
        result = joined => Ok(result),
        () = deadline => Err(StopReason::Timeout),
        () = cancel.cancelled() => Err(StopReason::Cancelled),
    };

    match outcome {
        Ok((out, err, status)) => {
            let status = status.map_err(|error| ProcessError::Io {
                detail: error.to_string(),
            })?;
            let (stdout, stderr) = (join_capture(out), join_capture(err));
            let drain_complete = stdout.bytes_seen_exact && stderr.bytes_seen_exact;
            let capture = ProcessCapture {
                status: status_code(status),
                timed_out: false,
                duration_ms: elapsed_ms(started),
                stdout,
                stderr,
                group_kill: if group_registered {
                    GroupKill::Ok
                } else {
                    GroupKill::Degraded
                },
                drain_complete,
                identity: identity.clone(),
            };
            remove_identity(registry.as_ref(), identity.as_ref());
            Ok(capture)
        }
        Err(StopReason::Timeout) => {
            let (out, err, report, drain_complete) = terminate_and_collect(
                &mut child,
                &mut stdout_task,
                &mut stderr_task,
                options.grace_ms,
            )
            .await;
            if report.confirmed_exit {
                remove_identity(registry.as_ref(), identity.as_ref());
            }
            Ok(ProcessCapture {
                status: 124,
                timed_out: true,
                duration_ms: elapsed_ms(started),
                stdout: out,
                stderr: err,
                group_kill: report.group_kill,
                drain_complete,
                identity,
            })
        }
        Err(StopReason::Cancelled) => {
            let (out, err, report, drain_complete) = terminate_and_collect(
                &mut child,
                &mut stdout_task,
                &mut stderr_task,
                options.grace_ms,
            )
            .await;
            let _ = (out, err);
            remove_identity(registry.as_ref(), identity.as_ref());
            Err(ProcessError::Cancelled {
                group_kill: report.group_kill,
                drain_complete,
            })
        }
    }
}

#[cfg(unix)]
#[allow(unsafe_code)] // pre_exec is the only place to set async-signal-safe child state.
fn install_child_hardening(command: &mut Command, parent_death_signal: bool) {
    let max_fd = lifecycle::open_max();
    #[cfg(not(target_os = "linux"))]
    let _ = parent_death_signal;
    // SAFETY: the closure only calls async-signal-safe syscalls: setpgid,
    // prctl, close_range, and fcntl. It performs no allocation and no locks.
    unsafe {
        command.pre_exec(move || {
            // SAFETY: setpgid only changes the calling child's process group.
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            #[cfg(target_os = "linux")]
            if parent_death_signal {
                lifecycle::install_parent_death_signal();
            }
            lifecycle::mark_fds_close_on_exec(max_fd)
        });
    }
}

fn remove_identity(registry: Option<&Arc<IdentityRegistry>>, identity: Option<&ProcessIdentity>) {
    if let (Some(registry), Some(identity)) = (registry, identity) {
        let _ = registry.remove(identity);
    }
}

enum StopReason {
    Timeout,
    Cancelled,
}

/// Reads one stream to EOF, retaining only the bounded tail.
///
/// # Errors
///
/// Returns the underlying [`std::io::Error`] when the stream cannot be read.
pub(crate) async fn read_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> std::io::Result<CapturedStream> {
    let mut capture = StreamCapture::new(max);
    let mut buffer = vec![0u8; READ_BUFFER_BYTES];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            return Ok(capture.finish());
        }
        capture.push(&buffer[..read]);
    }
}

async fn terminate_and_collect(
    child: &mut Child,
    stdout: &mut tokio::task::JoinHandle<std::io::Result<CapturedStream>>,
    stderr: &mut tokio::task::JoinHandle<std::io::Result<CapturedStream>>,
    grace_ms: u64,
) -> (CapturedStream, CapturedStream, TerminationReport, bool) {
    let report = lifecycle::terminate(child, grace_ms).await;
    let drain = async {
        let (out, err) = tokio::join!(&mut *stdout, &mut *stderr);
        (out, err)
    };
    match tokio::time::timeout(DRAIN_BUDGET, drain).await {
        Ok((out, err)) => {
            let (out, err) = (join_capture(out), join_capture(err));
            let complete = out.bytes_seen_exact && err.bytes_seen_exact;
            (out, err, report, complete)
        }
        Err(_) => {
            stdout.abort();
            stderr.abort();
            (
                CapturedStream::unobserved(),
                CapturedStream::unobserved(),
                report,
                false,
            )
        }
    }
}

fn join_capture(
    result: Result<std::io::Result<CapturedStream>, tokio::task::JoinError>,
) -> CapturedStream {
    match result {
        Ok(Ok(capture)) => capture,
        _ => CapturedStream::unobserved(),
    }
}

fn status_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.signal().map_or(1, |signal| 128 + signal)
    }
    #[cfg(not(unix))]
    {
        1
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::join_capture;
    use crate::process::capture::CapturedStream;
    use std::io;

    #[test]
    fn an_unread_stream_is_not_an_exact_zero() {
        let capture = join_capture(Ok(Err(io::Error::other("broken pipe"))));
        assert!(!capture.bytes_seen_exact);
        assert!(capture.digest_partial);
        assert_eq!(capture, CapturedStream::unobserved());
    }

    #[tokio::test]
    async fn a_read_task_that_never_finished_is_not_an_exact_zero() {
        let handle =
            tokio::spawn(async { std::future::pending::<std::io::Result<CapturedStream>>().await });
        handle.abort();
        let error = handle.await.unwrap_err();
        let capture = join_capture(Err(error));
        assert!(!capture.bytes_seen_exact);
        assert_eq!(capture, CapturedStream::unobserved());
    }
}
