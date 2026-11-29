//! The startup error surface.
//!
//! Every failure that stops the daemon before it reaches its accept loop is
//! one [`StartupError`], so the binary has exactly one place that decides an
//! exit code and exactly one place that formats what the user reads.

use std::path::PathBuf;

use rsia_core::StorageError;
use rsia_core::config::ConfigError;
use rsia_storage::LayoutError;
use rsia_storage::paths::LockError;
use thiserror::Error;

/// Why the daemon could not start.
///
/// The variants follow the startup order in the feature spec: paths, then the
/// lock, then the schema and recovery, then the socket, then the bind. A
/// startup that reaches the accept loop has no `StartupError` left to report.
#[derive(Debug, Error)]
pub enum StartupError {
    /// `config.toml` could not be loaded or failed provider validation.
    #[error(transparent)]
    Config(ConfigError),
    /// The data root could not be resolved or has the wrong shape.
    #[error(transparent)]
    Layout(LayoutError),
    /// The single-instance lock could not be acquired or read.
    #[error(transparent)]
    Lock(LockError),
    /// The database was written by a newer binary than this one.
    #[error(
        "database schema version {found} is newer than the supported version {supported}; upgrade rsia"
    )]
    SchemaTooNew {
        /// Version recorded in the database.
        found: u32,
        /// Version this binary understands.
        supported: u32,
    },
    /// A startup storage step failed before recovery began.
    #[error("storage step {step} failed: {source}")]
    Storage {
        /// Name of the startup step that failed.
        step: &'static str,
        /// The underlying failure.
        source: StorageError,
    },
    /// A recovery step failed.
    #[error("recovery step {step} failed: {source}")]
    Recovery {
        /// Name of the recovery step that failed.
        step: &'static str,
        /// The underlying failure.
        source: StorageError,
    },
    /// The socket path does not fit the platform limit.
    #[error("socket path is {len} bytes, the maximum is {max}; pass a shorter path with --socket")]
    SocketTooLong {
        /// Length of the requested path in bytes.
        len: usize,
        /// Platform maximum in bytes.
        max: usize,
    },
    /// Another daemon is listening on the socket path.
    #[error("another daemon is already listening on {}", path.display())]
    SocketLive {
        /// The path that is already live.
        path: PathBuf,
    },
    /// The socket path names a non-socket file.
    #[error("socket path is occupied by a non-socket file: {}", path.display())]
    SocketOccupied {
        /// The occupied path.
        path: PathBuf,
    },
    /// The listener could not be bound.
    #[error("cannot bind {}: {detail}", path.display())]
    Bind {
        /// The path the bind was attempted at.
        path: PathBuf,
        /// The system error.
        detail: String,
    },
    /// The socket or its directory could not be given the daemon's permissions.
    #[error("permission denied at {}: {detail}", path.display())]
    Permission {
        /// The path whose permissions were rejected.
        path: PathBuf,
        /// The system error.
        detail: String,
    },
}

impl StartupError {
    /// The process exit code for this error.
    ///
    /// `2` is a usage or path-shape error, `6` is "a daemon already owns this
    /// root", and every other failure is generic.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Config(_) => 5,
            Self::Layout(error) => error.exit_code(),
            Self::Lock(error) => error.exit_code(),
            Self::SocketTooLong { .. } => 2,
            Self::SocketLive { .. } => 6,
            Self::SchemaTooNew { .. }
            | Self::Storage { .. }
            | Self::Recovery { .. }
            | Self::SocketOccupied { .. }
            | Self::Bind { .. }
            | Self::Permission { .. } => 1,
        }
    }

    /// The lines the binary prints to stderr before exiting.
    ///
    /// The first line always names what failed; later lines add the detail a
    /// user needs to act. A held lock reports the holder instead of the lock
    /// path, because that is the fact worth knowing.
    pub fn report(&self) -> Vec<String> {
        match self {
            Self::Config(error) => vec![error.to_string()],
            Self::Layout(error) => vec![error.to_string()],
            Self::Lock(LockError::Held {
                info: Some(info), ..
            }) => vec![format!(
                "daemon already running pid={} version={} started_at={} socket={}",
                info.pid,
                info.version,
                info.started_at,
                info.socket.display()
            )],
            Self::Lock(error) => vec![error.to_string()],
            Self::SchemaTooNew { found, supported } => vec![
                format!("database schema version {found} is newer than {supported}"),
                "upgrade rsia to a build that understands this database".to_owned(),
            ],
            Self::Storage { step, source } => {
                vec![format!("storage step failed: {step}"), source.to_string()]
            }
            Self::Recovery { step, source } => {
                vec![format!("recovery step failed: {step}"), source.to_string()]
            }
            Self::SocketTooLong { len, max } => vec![
                format!("socket path is {len} bytes, the maximum is {max}"),
                "pass a shorter path with --socket".to_owned(),
            ],
            Self::SocketLive { path } => vec![format!(
                "another daemon is already listening on {}",
                path.display()
            )],
            Self::SocketOccupied { path } => vec![format!(
                "socket path is occupied by a non-socket file: {}",
                path.display()
            )],
            Self::Bind { path, detail } => {
                vec![format!("cannot bind {}: {detail}", path.display())]
            }
            Self::Permission { path, detail } => {
                vec![format!("permission denied at {}: {detail}", path.display())]
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_follow_the_spec_table() {
        assert_eq!(
            StartupError::SocketTooLong { len: 120, max: 103 }.exit_code(),
            2
        );
        assert_eq!(
            StartupError::SocketLive { path: "/s".into() }.exit_code(),
            6
        );
        assert_eq!(
            StartupError::SocketOccupied { path: "/s".into() }.exit_code(),
            1
        );
        assert_eq!(
            StartupError::SchemaTooNew {
                found: 9,
                supported: 1
            }
            .exit_code(),
            1
        );
        let layout = StartupError::Layout(LayoutError::RelativePath { path: "x".into() });
        assert_eq!(layout.exit_code(), 2);
    }

    #[test]
    fn schema_too_new_reports_both_versions() {
        let lines = StartupError::SchemaTooNew {
            found: 9,
            supported: 1,
        }
        .report()
        .join("\n");
        assert!(lines.contains('9') && lines.contains('1'));
    }
}
