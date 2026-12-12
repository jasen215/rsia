//! Shared host Git/SSH execution facts (spec 259 §7).

use serde::{Deserialize, Serialize};

/// The terminal status of one host execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostExecutionStatus {
    /// The operation completed successfully.
    Succeeded,
    /// The operation failed.
    Failed,
    /// The caller cancelled the operation.
    Cancelled,
    /// The deadline stopped the operation.
    TimedOut,
    /// Policy or approval refused the operation.
    Denied,
}

impl HostExecutionStatus {
    /// The frozen wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::Denied => "denied",
        }
    }
}

/// Where an operation ran. SSH is host-only in v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionTarget {
    /// The daemon's host boundary.
    Host,
}

impl ExecutionTarget {
    /// The frozen wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
        }
    }
}

/// The transport a host operation used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    /// Git or a bare command over SSH.
    Ssh,
    /// Git over HTTPS, owned by the sandbox path.
    Https,
}

impl Transport {
    /// The frozen wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Https => "https",
        }
    }
}

/// The stable error categories shared by every host execution tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostErrorCategory {
    /// The request shape is invalid.
    InvalidRequest,
    /// Policy refused the request.
    PolicyDenied,
    /// A human approval is required.
    ApprovalRequired,
    /// The platform or backend is unsupported.
    Unsupported,
    /// The identity, passphrase, or credential is unavailable.
    AuthenticationRequired,
    /// The host key is unknown or changed.
    HostKeyRejected,
    /// The network destination is denied or unreachable.
    NetworkDenied,
    /// The local deadline stopped the process.
    ProcessTimeout,
    /// The caller cancelled the process.
    ProcessCancelled,
    /// The remote command exited non-zero.
    RemoteCommandFailed,
    /// A Git operation failed after the transport succeeded.
    GitOperationFailed,
    /// Temporary resources could not be removed.
    CleanupFailed,
}

impl HostErrorCategory {
    /// The frozen wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::PolicyDenied => "policy_denied",
            Self::ApprovalRequired => "approval_required",
            Self::Unsupported => "unsupported",
            Self::AuthenticationRequired => "authentication_required",
            Self::HostKeyRejected => "host_key_rejected",
            Self::NetworkDenied => "network_denied",
            Self::ProcessTimeout => "process_timeout",
            Self::ProcessCancelled => "process_cancelled",
            Self::RemoteCommandFailed => "remote_command_failed",
            Self::GitOperationFailed => "git_operation_failed",
            Self::CleanupFailed => "cleanup_failed",
        }
    }
}

/// Classify an OpenSSH-level failure.
///
/// A tool that has a finer subcode maps it onto one of these categories; this
/// function only separates the failures OpenSSH itself reports.
#[must_use]
pub fn classify_ssh_failure(exit_code: i32, stderr: &str) -> HostErrorCategory {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("host key verification failed") {
        return HostErrorCategory::HostKeyRejected;
    }
    if lower.contains("permission denied")
        || lower.contains("no such identity")
        || lower.contains("load key")
        || lower.contains("incorrect passphrase")
        || lower.contains("too many authentication failures")
    {
        return HostErrorCategory::AuthenticationRequired;
    }
    if lower.contains("could not resolve hostname")
        || lower.contains("connection refused")
        || lower.contains("connection timed out")
        || lower.contains("network is unreachable")
        || lower.contains("no route to host")
    {
        return HostErrorCategory::NetworkDenied;
    }
    if exit_code == 255 {
        return HostErrorCategory::NetworkDenied;
    }
    HostErrorCategory::RemoteCommandFailed
}

/// The shared result every host execution tool returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostExecutionResult {
    /// The terminal status.
    pub status: HostExecutionStatus,
    /// The wire tool name (`git_fetch`, `git_push`, `ssh_exec`).
    pub tool: String,
    /// The operation name (`fetch`, `push`, `exec`, ...).
    pub operation: String,
    /// Where the operation ran.
    pub execution_target: ExecutionTarget,
    /// The transport used.
    pub transport: Transport,
    /// The exit code when a process ran.
    pub exit_code: Option<i32>,
    /// Bounded, redacted stdout.
    pub stdout: String,
    /// Bounded, redacted stderr.
    pub stderr: String,
    /// Wall-clock duration.
    pub duration_ms: u64,
    /// The redaction kinds that fired.
    pub redactions: Vec<String>,
    /// Whether a cancelled SSH operation may still be running remotely.
    pub remote_outcome_unknown: bool,
}

/// A shared request validation failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{field}: {detail}")]
pub struct HostRequestError {
    /// The request field that failed.
    pub field: String,
    /// A secret-free explanation.
    pub detail: String,
}

impl HostRequestError {
    /// Build one invalid-request error.
    #[must_use]
    pub fn new(field: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            detail: detail.into(),
        }
    }

    /// The shared category for every request-shape failure.
    #[must_use]
    pub const fn category(&self) -> HostErrorCategory {
        HostErrorCategory::InvalidRequest
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ExecutionTarget, HostErrorCategory, HostExecutionResult, HostExecutionStatus, Transport,
        classify_ssh_failure,
    };

    #[test]
    fn the_twelve_error_categories_have_frozen_wire_names() {
        let cases = [
            (HostErrorCategory::InvalidRequest, "invalid_request"),
            (HostErrorCategory::PolicyDenied, "policy_denied"),
            (HostErrorCategory::ApprovalRequired, "approval_required"),
            (HostErrorCategory::Unsupported, "unsupported"),
            (
                HostErrorCategory::AuthenticationRequired,
                "authentication_required",
            ),
            (HostErrorCategory::HostKeyRejected, "host_key_rejected"),
            (HostErrorCategory::NetworkDenied, "network_denied"),
            (HostErrorCategory::ProcessTimeout, "process_timeout"),
            (HostErrorCategory::ProcessCancelled, "process_cancelled"),
            (
                HostErrorCategory::RemoteCommandFailed,
                "remote_command_failed",
            ),
            (
                HostErrorCategory::GitOperationFailed,
                "git_operation_failed",
            ),
            (HostErrorCategory::CleanupFailed, "cleanup_failed"),
        ];
        for (category, wire) in cases {
            assert_eq!(category.as_str(), wire);
        }
    }

    #[test]
    fn the_status_and_transport_wire_names_are_frozen() {
        let statuses = [
            (HostExecutionStatus::Succeeded, "succeeded"),
            (HostExecutionStatus::Failed, "failed"),
            (HostExecutionStatus::Cancelled, "cancelled"),
            (HostExecutionStatus::TimedOut, "timed_out"),
            (HostExecutionStatus::Denied, "denied"),
        ];
        for (status, wire) in statuses {
            assert_eq!(status.as_str(), wire);
        }
        assert_eq!(ExecutionTarget::Host.as_str(), "host");
        assert_eq!(Transport::Ssh.as_str(), "ssh");
        assert_eq!(Transport::Https.as_str(), "https");
    }

    #[test]
    fn a_result_serializes_the_shared_field_names() {
        let result = HostExecutionResult {
            status: HostExecutionStatus::Succeeded,
            tool: "ssh_exec".into(),
            operation: "exec".into(),
            execution_target: ExecutionTarget::Host,
            transport: Transport::Ssh,
            exit_code: Some(0),
            stdout: "ok".into(),
            stderr: String::new(),
            duration_ms: 12,
            redactions: vec![],
            remote_outcome_unknown: false,
        };
        let value = serde_json::to_value(&result).unwrap();
        let keys: std::collections::BTreeSet<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "duration_ms",
                "execution_target",
                "exit_code",
                "operation",
                "redactions",
                "remote_outcome_unknown",
                "status",
                "stderr",
                "stdout",
                "tool",
                "transport",
            ]
            .into_iter()
            .collect()
        );
        assert_eq!(value["execution_target"], "host");
        assert_eq!(value["remote_outcome_unknown"], false);
    }

    #[test]
    fn an_ssh_failure_is_classified_by_stderr_and_exit_code() {
        assert_eq!(
            classify_ssh_failure(255, "Host key verification failed."),
            HostErrorCategory::HostKeyRejected
        );
        assert_eq!(
            classify_ssh_failure(255, "Permission denied (publickey)."),
            HostErrorCategory::AuthenticationRequired
        );
        assert_eq!(
            classify_ssh_failure(255, "Load key: incorrect passphrase supplied"),
            HostErrorCategory::AuthenticationRequired
        );
        assert_eq!(
            classify_ssh_failure(255, "ssh: Could not resolve hostname bad"),
            HostErrorCategory::NetworkDenied
        );
        assert_eq!(
            classify_ssh_failure(7, "remote failed"),
            HostErrorCategory::RemoteCommandFailed
        );
        assert_eq!(
            classify_ssh_failure(255, "some unknown ssh failure"),
            HostErrorCategory::NetworkDenied
        );
    }
}
