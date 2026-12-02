//! External effects used by the service layer: manager commands, the socket
//! probe, and the SIGTERM fallback for an unmanaged daemon.
//!
//! Each seam is a trait so the orchestration in [`super::control`] can be
//! tested without touching a real launchd or systemd.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use rsia_client::{Client, ConnectOptions, Transport};

use super::error::ServiceError;

/// What one manager command printed and whether it succeeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Runs one external program.
pub trait CommandRunner: Send + Sync {
    /// Run `program` with `args` and capture both streams.
    ///
    /// A missing program is [`ServiceError::ManagerUnavailable`]; a non-zero
    /// exit is a successful call with `success == false`.
    fn run(&self, program: &str, args: &[String]) -> Result<RunOutput, ServiceError>;
}

/// The production runner: `std::process::Command`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<RunOutput, ServiceError> {
        let output = std::process::Command::new(program)
            .args(args)
            .output()
            .map_err(|error| ServiceError::ManagerUnavailable {
                program: program.to_string(),
                message: error.to_string(),
            })?;
        Ok(RunOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// A boxed probe future, so [`Reachable`] stays object safe.
pub type ReachFuture<'a> = Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

/// Whether a daemon answers on its socket right now.
pub trait Reachable: Send + Sync {
    /// Connect with a short budget; any failure means "not reachable".
    fn reachable(&self) -> ReachFuture<'_>;
}

/// The production probe: one client handshake against the Unix socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketProbe {
    pub socket: PathBuf,
}

impl Reachable for SocketProbe {
    fn reachable(&self) -> ReachFuture<'_> {
        Box::pin(async move {
            let options = ConnectOptions {
                connect_timeout: Duration::from_millis(500),
                ..ConnectOptions::default()
            };
            match Client::connect(Transport::Unix(self.socket.clone()), options).await {
                Ok(client) => {
                    let _ = client.close().await;
                    true
                }
                Err(_) => false,
            }
        })
    }
}

/// Sends a termination signal to a process the caller identified.
pub trait Signaller: Send + Sync {
    /// Send SIGTERM; a process that is already gone is a success.
    fn terminate(&self, pid: u32) -> Result<(), ServiceError>;
}

/// On unix, the production signaller uses `rustix` SIGTERM; other platforms
/// return [`ServiceError::Unsupported`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemSignaller;

#[cfg(unix)]
impl Signaller for SystemSignaller {
    fn terminate(&self, pid: u32) -> Result<(), ServiceError> {
        let Some(pid) = rustix::process::Pid::from_raw(pid.cast_signed()) else {
            return Ok(());
        };
        match rustix::process::kill_process(pid, rustix::process::Signal::TERM) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
            Err(error) => Err(ServiceError::Io {
                path: PathBuf::from(format!("pid {pid}")),
                message: error.to_string(),
            }),
        }
    }
}

#[cfg(not(unix))]
impl Signaller for SystemSignaller {
    fn terminate(&self, _pid: u32) -> Result<(), ServiceError> {
        Err(ServiceError::Unsupported)
    }
}
