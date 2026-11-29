//! Spawning one child process, enforcing its deadline, and bounding both
//! streams (spec 52 §4.5-4.6, shared with spec 53).
//!
//! The caller owns policy: it builds the command, sets the working directory,
//! environment, and stdio, then hands the command here. This module owns the
//! mechanics that must not diverge between callers: the process group, the
//! SIGTERM-then-SIGKILL sequence, and the bounded tail capture.

use std::time::{Duration, Instant};

use rsia_extension::CancelToken;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};

use super::capture::{CapturedStream, StreamCapture};

/// Grace period between SIGTERM and SIGKILL, in milliseconds.
pub const SIGTERM_GRACE_MS: u64 = 2_000;

/// Read buffer for one stream.
const READ_BUFFER_BYTES: usize = 64 * 1024;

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
    Cancelled,
}

/// Sets the mechanics this module owns, then runs `command`.
///
/// `command` must already carry the caller's working directory, environment,
/// and stdio. Piped stdout and stderr are required.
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
    let started = Instant::now();
    command.kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);

    let mut child = command.spawn().map_err(|error| ProcessError::Spawn {
        detail: error.to_string(),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| ProcessError::Io {
        detail: "stdout pipe was not created".to_owned(),
    })?;
    let stderr = child.stderr.take().ok_or_else(|| ProcessError::Io {
        detail: "stderr pipe was not created".to_owned(),
    })?;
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
    let deadline = tokio::time::sleep(Duration::from_millis(timeout_ms));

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
            Ok(ProcessCapture {
                status: status_code(status),
                timed_out: false,
                duration_ms: elapsed_ms(started),
                stdout: join_capture(out),
                stderr: join_capture(err),
            })
        }
        Err(StopReason::Timeout) => {
            let (out, err) =
                terminate_and_collect(&mut child, &mut stdout_task, &mut stderr_task, grace_ms)
                    .await;
            Ok(ProcessCapture {
                status: 124,
                timed_out: true,
                duration_ms: elapsed_ms(started),
                stdout: out,
                stderr: err,
            })
        }
        Err(StopReason::Cancelled) => {
            let _ = terminate_and_collect(&mut child, &mut stdout_task, &mut stderr_task, grace_ms)
                .await;
            Err(ProcessError::Cancelled)
        }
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
) -> (CapturedStream, CapturedStream) {
    send_term(child);
    let drain = async {
        let (out, err, _status) = tokio::join!(&mut *stdout, &mut *stderr, child.wait());
        (out, err)
    };
    match tokio::time::timeout(Duration::from_millis(grace_ms), drain).await {
        Ok((out, err)) => (join_capture(out), join_capture(err)),
        Err(_) => {
            send_kill(child);
            let final_drain = async {
                let (out, err, _status) = tokio::join!(&mut *stdout, &mut *stderr, child.wait());
                (out, err)
            };
            match tokio::time::timeout(Duration::from_secs(5), final_drain).await {
                Ok((out, err)) => (join_capture(out), join_capture(err)),
                Err(_) => (CapturedStream::unobserved(), CapturedStream::unobserved()),
            }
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

fn send_term(child: &Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id()
        && let Some(pid) = rustix::process::Pid::from_raw(pid as i32)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
    }
    #[cfg(not(unix))]
    let _ = &child;
}

fn send_kill(child: &mut Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id()
        && let Some(pid) = rustix::process::Pid::from_raw(pid as i32)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
    #[cfg(not(unix))]
    {
        let _ = child.start_kill();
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
