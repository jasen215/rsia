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
    let mut child =
        spawn_child(command, options.parent_death_signal).map_err(|error| ProcessError::Spawn {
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

/// Applies the mechanics this module owns and starts a running child.
///
/// # Errors
///
/// Returns the OS error when the child cannot start.
pub(crate) fn spawn_child(
    command: &mut Command,
    parent_death_signal: bool,
) -> std::io::Result<Child> {
    command.kill_on_drop(true);
    #[cfg(unix)]
    install_child_hardening(command, parent_death_signal);
    command.spawn()
}

/// The child setup a std spawn applies between fork and exec (spec 52.10
/// §3 rule 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StdChildSetup {
    /// Whether the child receives the Linux parent-death signal.
    pub(crate) parent_death_signal: bool,
    /// Whether the child calls `setsid` instead of joining a process group.
    pub(crate) new_session: bool,
}

impl StdChildSetup {
    /// The setup every existing std spawn keeps: own process group and the
    /// parent-death signal.
    pub(crate) const DEFAULT: Self = Self {
        parent_death_signal: true,
        new_session: false,
    };
}

/// Applies the same mechanics to a [`std::process::Command`] and starts the
/// child (spec 52.1 §3 rule 5).
///
/// A started process lives past the call that created it, so its owner reaps it
/// through `SandboxProcess` instead of a deadline task; the process group, the
/// parent-death signal, and the close-on-exec sweep stay identical.
///
/// # Errors
///
/// Returns the OS error when the child cannot start.
pub(crate) fn spawn_std_command(
    command: &mut std::process::Command,
) -> std::io::Result<std::process::Child> {
    spawn_std_command_with(command, StdChildSetup::DEFAULT)
}

/// Applies `setup` to a [`std::process::Command`] and starts the child.
///
/// A persist session asks for `parent_death_signal: false` and
/// `new_session: true` so the child survives the daemon and leaves its
/// controlling terminal (spec 52.10 §3 rule 4).
///
/// # Errors
///
/// Returns the OS error when the child cannot start.
pub(crate) fn spawn_std_command_with(
    command: &mut std::process::Command,
    setup: StdChildSetup,
) -> std::io::Result<std::process::Child> {
    #[cfg(unix)]
    install_std_child_hardening(command, setup);
    #[cfg(not(unix))]
    let _ = setup;
    command.spawn()
}

#[cfg(unix)]
#[allow(unsafe_code)] // pre_exec is the only place to set async-signal-safe child state.
fn install_std_child_hardening(command: &mut std::process::Command, setup: StdChildSetup) {
    use std::os::unix::process::CommandExt as _;
    // SAFETY: the closure only calls [`child_setup`], which makes
    // async-signal-safe syscalls.
    unsafe {
        command.pre_exec(child_hardening(
            Some(setup.parent_death_signal),
            setup.new_session,
        ));
    }
}

#[cfg(unix)]
#[allow(unsafe_code)] // pre_exec is the only place to set async-signal-safe child state.
fn install_child_hardening(command: &mut Command, parent_death_signal: bool) {
    // SAFETY: the closure only calls [`child_setup`], which makes
    // async-signal-safe syscalls.
    unsafe {
        command.pre_exec(child_hardening(Some(parent_death_signal), false));
    }
}

/// The child-state closure both spawn paths register: the process group, the
/// parent-death signal, and the close-on-exec sweep.
///
/// `parent_death_signal` is `None` for a process that outlives its call, so the
/// signal is always installed; a one-shot run decides it per call.
#[cfg(unix)]
#[allow(unsafe_code)] // the returned closure is only ever called between fork and exec.
fn child_hardening(
    parent_death_signal: Option<bool>,
    new_session: bool,
) -> impl FnMut() -> std::io::Result<()> + Send + Sync + 'static {
    let max_fd = lifecycle::open_max();
    move || {
        // SAFETY: `pre_exec` runs between fork and exec, as `child_setup` requires.
        unsafe { child_setup(max_fd, parent_death_signal, new_session) }
    }
}

/// Sets the child's process group, parent-death signal, and close-on-exec flag.
///
/// # Safety
///
/// Runs between `fork` and `exec`, so it must stay async-signal-safe: it only
/// calls `setpgid` or `setsid`, `prctl`, `close_range`, and `fcntl`, and performs no
/// allocation and takes no lock.
#[cfg(unix)]
#[allow(unsafe_code)]
unsafe fn child_setup(
    max_fd: i32,
    parent_death_signal: Option<bool>,
    new_session: bool,
) -> std::io::Result<()> {
    if new_session {
        // SAFETY: setsid only changes the calling child's session.
        if unsafe { libc::setsid() } == -1 {
            let error = std::io::Error::last_os_error();
            // EPERM means the child already leads a process group (jcode's
            // reading, spec 52.10 §3 rule 4): the requirement is satisfied.
            if error.raw_os_error() != Some(libc::EPERM) {
                return Err(error);
            }
        }
    } else {
        // SAFETY: setpgid only changes the calling child's process group.
        if unsafe { libc::setpgid(0, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    // SAFETY: the child runs between fork and exec.
    unsafe { close_fds_and_parent_death(max_fd, parent_death_signal.unwrap_or(true)) }
}

/// The tail every spawn path shares after its session or process-group setup:
/// the parent-death signal on Linux and the close-on-exec sweep. A PTY child is
/// a session leader already, so it cannot join a process group with `setpgid`
/// and calls this tail directly.
///
/// # Safety
///
/// Runs between `fork` and `exec`, so it stays async-signal-safe.
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) unsafe fn close_fds_and_parent_death(
    max_fd: i32,
    parent_death_signal: bool,
) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    if parent_death_signal {
        // SAFETY: the child calls prctl before exec; see the caller's contract.
        unsafe { lifecycle::install_parent_death_signal() };
    }
    #[cfg(not(target_os = "linux"))]
    let _ = parent_death_signal;
    lifecycle::mark_fds_close_on_exec(max_fd)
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

pub(crate) fn status_code(status: std::process::ExitStatus) -> i32 {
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
    use super::{StdChildSetup, join_capture, spawn_std_command_with};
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

    #[cfg(unix)]
    #[test]
    #[allow(unsafe_code)] // getsid/getpgid are safe read-only probes of our own child.
    fn a_new_session_child_leads_its_own_session_and_process_group() {
        let mut command = std::process::Command::new("/bin/sh");
        command.arg("-c").arg("sleep 30");
        let mut child = spawn_std_command_with(
            &mut command,
            StdChildSetup {
                parent_death_signal: false,
                new_session: true,
            },
        )
        .expect("starts");
        let pid = i32::try_from(child.id()).expect("pid fits i32");
        // SAFETY: getsid/getpgid only read kernel process state for our child.
        let session = unsafe { libc::getsid(pid) };
        // SAFETY: same as above.
        let group = unsafe { libc::getpgid(pid) };
        assert_eq!(session, pid, "setsid makes the child a session leader");
        assert_eq!(
            group, pid,
            "the session leader also leads its process group"
        );
        let _ = child.kill();
        let _ = child.wait();
    }

    #[cfg(unix)]
    #[test]
    #[allow(unsafe_code)] // getpgid is a safe read-only probe of our own child.
    fn the_default_child_setup_keeps_the_existing_process_group_shape() {
        let mut command = std::process::Command::new("/bin/sh");
        command.arg("-c").arg("sleep 30");
        let mut child =
            spawn_std_command_with(&mut command, StdChildSetup::DEFAULT).expect("starts");
        let pid = i32::try_from(child.id()).expect("pid fits i32");
        // SAFETY: getpgid only reads kernel process state for our child.
        let group = unsafe { libc::getpgid(pid) };
        assert_eq!(group, pid, "setpgid(0, 0) keeps the group leader shape");
        let _ = child.kill();
        let _ = child.wait();
    }
}
