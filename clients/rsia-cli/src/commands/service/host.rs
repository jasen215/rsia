//! External effects used by the service layer: manager commands, the socket
//! probe, and the SIGTERM fallback for an unmanaged daemon.
//!
//! Each seam is a trait so the orchestration in [`super::control`] can be
//! tested without touching a real launchd or systemd.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use rsia_client::{Client, ClientError, ConnectOptions, Transport};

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

/// What one probe of the daemon socket found.
#[derive(Debug)]
pub enum SocketState {
    /// Nothing usable is listening: missing, refused, timed out, or transport.
    Unreachable,
    /// A compatible daemon answered the handshake.
    Reachable,
    /// Something holds the socket, but the client must not start a service:
    /// a version mismatch, a failed handshake, or a permission refusal.
    Incompatible(ClientError),
}

impl SocketState {
    /// Whether a daemon or something else occupies the socket.
    #[must_use]
    pub const fn is_occupied(&self) -> bool {
        !matches!(self, Self::Unreachable)
    }
}

/// A boxed probe future, so [`SocketStateProbe`] stays object safe.
pub type StateFuture<'a> = Pin<Box<dyn Future<Output = SocketState> + Send + 'a>>;

/// What one probe of the daemon socket reports.
pub trait SocketStateProbe: Send + Sync {
    /// Connect with a short budget and classify the result.
    fn state(&self) -> StateFuture<'_>;
}

/// The production probe: one client handshake against the Unix socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketProbe {
    pub socket: PathBuf,
}

impl SocketStateProbe for SocketProbe {
    fn state(&self) -> StateFuture<'_> {
        Box::pin(async move {
            let options = ConnectOptions {
                connect_timeout: Duration::from_millis(500),
                ..ConnectOptions::default()
            };
            match Client::connect(Transport::Unix(self.socket.clone()), options).await {
                Ok(client) => {
                    let _ = client.close().await;
                    SocketState::Reachable
                }
                Err(error) => classify(error),
            }
        })
    }
}

/// Classify one connect failure.
///
/// Only a peer that answered but cannot be used is `Incompatible`; a missing
/// socket, a refused connection, a timeout, and a transport failure are
/// `Unreachable`, which is the only state that permits starting a service.
fn classify(error: ClientError) -> SocketState {
    match &error {
        ClientError::VersionMismatch { .. }
        | ClientError::HandshakeFailed { .. }
        | ClientError::PermissionDenied { .. } => SocketState::Incompatible(error),
        _ => SocketState::Unreachable,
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

#[cfg(test)]
mod tests {
    use rsia_protocol::{ProtocolVersion, V1};

    use super::{ClientError, SocketState, classify};

    fn version_mismatch() -> ClientError {
        ClientError::VersionMismatch {
            client: ProtocolVersion { major: 2, minor: 0 },
            server: Some(ProtocolVersion { major: 1, minor: 0 }),
            supported: V1,
        }
    }

    #[test]
    fn only_protocol_and_permission_failures_are_incompatible() {
        assert!(SocketState::Reachable.is_occupied());
        assert!(SocketState::Incompatible(version_mismatch()).is_occupied());
        assert!(!SocketState::Unreachable.is_occupied());
    }

    #[test]
    fn a_connect_failure_classifies_as_unreachable() {
        let error = ClientError::DaemonUnavailable {
            path: "/tmp/rsia.sock".into(),
            source: std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
        };
        assert!(matches!(classify(error), SocketState::Unreachable));
    }

    #[test]
    fn a_version_mismatch_classifies_as_incompatible() {
        assert!(matches!(
            classify(version_mismatch()),
            SocketState::Incompatible(ClientError::VersionMismatch { .. })
        ));
    }

    #[test]
    fn a_permission_failure_classifies_as_incompatible() {
        let error = ClientError::PermissionDenied {
            path: "/tmp/rsia.sock".into(),
        };
        assert!(matches!(
            classify(error),
            SocketState::Incompatible(ClientError::PermissionDenied { .. })
        ));
    }
}
