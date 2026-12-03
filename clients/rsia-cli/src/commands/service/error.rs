//! Service installation failures and their documented exit codes (spec 42).

use std::fmt;
use std::path::PathBuf;

/// One user-service failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    /// The service manager program could not be started at all.
    ManagerUnavailable { program: String, message: String },
    /// The service manager started but rejected the command.
    ManagerFailed {
        command: String,
        stderr: String,
        logs: PathBuf,
    },
    /// No unit file is installed, so `start`, `stop`, and `uninstall` have
    /// nothing to delegate to.
    NotInstalled,
    /// A different unit file already exists.
    UnitConflict { path: PathBuf },
    /// The installed unit could not be read.
    UnitUnreadable { path: PathBuf, message: String },
    /// The installed unit declares a different data root.
    UnitTargetsOtherRoot { path: PathBuf, root: PathBuf },
    /// A same-label system unit exists, so the user service must not start.
    SystemUnitPresent { path: PathBuf },
    /// The unit directory or file could not be written.
    PermissionDenied { path: PathBuf, message: String },
    /// The unit was written and loaded, but the daemon never answered.
    StartFailed { stderr: String, logs: PathBuf },
    /// A daemon is still listening after the stop budget.
    AlreadyRunning { pid: Option<u32> },
    /// A local filesystem error.
    Io { path: PathBuf, message: String },
    /// `HOME` is unset, so the user service directory cannot be located.
    HomeUnavailable,
    /// The host has no supported user service manager.
    Unsupported,
}

impl ServiceError {
    /// The process exit code (spec 42 §5; spec 41 §3.1 for the classes).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::ManagerUnavailable { .. }
            | Self::NotInstalled
            | Self::StartFailed { .. }
            | Self::UnitUnreadable { .. }
            | Self::UnitTargetsOtherRoot { .. }
            | Self::SystemUnitPresent { .. } => 3,
            Self::UnitConflict { .. } => 6,
            Self::PermissionDenied { .. } => 4,
            Self::ManagerFailed { .. }
            | Self::AlreadyRunning { .. }
            | Self::Io { .. }
            | Self::HomeUnavailable
            | Self::Unsupported => 1,
        }
    }
}

impl fmt::Display for ServiceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ManagerUnavailable { program, message } => write!(
                formatter,
                "{program} is not available: {message}; start the daemon with `rsia daemon run --foreground`"
            ),
            Self::ManagerFailed {
                command,
                stderr,
                logs,
            } => {
                write!(formatter, "{command} failed")?;
                if !stderr.trim().is_empty() {
                    write!(formatter, ": {}", stderr.trim())?;
                }
                write!(formatter, "; logs: {}", logs.display())
            }
            Self::NotInstalled => {
                formatter.write_str("no rsia service unit is installed; run `rsia service install`")
            }
            Self::UnitConflict { path } => write!(
                formatter,
                "unit file {} already exists with different contents; pass --force to overwrite",
                path.display()
            ),
            Self::UnitUnreadable { path, message } => write!(
                formatter,
                "cannot read the service unit at {}: {message}; run `rsia service install --force` to rewrite it",
                path.display()
            ),
            Self::UnitTargetsOtherRoot { path, root } => write!(
                formatter,
                "the service unit at {} declares a different RSIA_HOME than {}; run `rsia service install --force` to rewrite it",
                path.display(),
                root.display()
            ),
            Self::SystemUnitPresent { path } => write!(
                formatter,
                "a system service unit exists at {}; manage that service directly instead of the user service",
                path.display()
            ),
            Self::PermissionDenied { path, message } => write!(
                formatter,
                "do not install user services with sudo: {}: {message}",
                path.display()
            ),
            Self::StartFailed { stderr, logs } => {
                formatter.write_str("the service was installed but the daemon did not answer")?;
                if !stderr.trim().is_empty() {
                    write!(formatter, ": {stderr}")?;
                }
                write!(formatter, "; logs: {}", logs.display())
            }
            Self::AlreadyRunning { pid: Some(pid) } => write!(
                formatter,
                "a daemon is still running (pid {pid}); stop it and retry"
            ),
            Self::AlreadyRunning { pid: None } => formatter
                .write_str("a daemon is still listening but its pid is unknown; stop it and retry"),
            Self::Io { path, message } => {
                write!(formatter, "{}: {message}", path.display())
            }
            Self::HomeUnavailable => {
                formatter.write_str("HOME is not set; cannot locate the user service directory")
            }
            Self::Unsupported => {
                formatter.write_str("service management is not supported on this platform")
            }
        }
    }
}

impl std::error::Error for ServiceError {}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::ServiceError;

    fn failed(stderr: &str) -> ServiceError {
        ServiceError::ManagerFailed {
            command: "launchctl bootstrap gui/501 com.rsia.daemon".to_string(),
            stderr: stderr.to_string(),
            logs: PathBuf::from("/tmp/root/logs"),
        }
    }

    #[test]
    fn a_manager_failure_without_stderr_still_names_the_logs() {
        assert_eq!(
            failed("").to_string(),
            "launchctl bootstrap gui/501 com.rsia.daemon failed; logs: /tmp/root/logs"
        );
    }

    #[test]
    fn a_manager_failure_keeps_its_stderr_inline() {
        assert_eq!(
            failed("manager says no\n").to_string(),
            "launchctl bootstrap gui/501 com.rsia.daemon failed: manager says no; logs: /tmp/root/logs"
        );
    }
}
