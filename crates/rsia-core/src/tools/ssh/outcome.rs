//! The model-visible `ssh.exec` result and the pure exit mapping (spec 263 §3.3).

use serde::Serialize;

use crate::host_ssh::result::{
    HostErrorCategory, HostExecutionResult, HostExecutionStatus, classify_ssh_failure,
};

use super::remote::RemoteStatus;

/// The `ssh.exec` result: the shared host result plus the stable error category
/// on failure. A successful result omits `error` and therefore carries exactly
/// the shared field set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SshExecOutcome {
    /// The shared host execution result.
    #[serde(flatten)]
    pub result: HostExecutionResult,
    /// The stable failure category; absent on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<HostErrorCategory>,
}

/// The facts one finished local `ssh` process produced.
#[derive(Debug, Clone, Copy)]
pub struct ExitFacts<'a> {
    /// The local `ssh` exit code.
    pub local_exit: i32,
    /// Whether the local deadline stopped the process.
    pub timed_out: bool,
    /// Whether the caller cancelled the process.
    pub cancelled: bool,
    /// The remote marker outcome.
    pub remote: RemoteStatus,
    /// The local stderr used to classify a transport failure.
    pub stderr: &'a str,
}

/// The status, error category, and remote-unknown flag for one exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitDecision {
    /// The terminal status.
    pub status: HostExecutionStatus,
    /// The stable category, absent only on success.
    pub error: Option<HostErrorCategory>,
    /// Whether the remote command may still be running.
    pub remote_outcome_unknown: bool,
}

/// Map one local exit and remote marker to the shared result facts.
#[must_use]
pub fn map_exit(facts: ExitFacts<'_>) -> ExitDecision {
    if facts.timed_out {
        return ExitDecision {
            status: HostExecutionStatus::TimedOut,
            error: Some(HostErrorCategory::ProcessTimeout),
            remote_outcome_unknown: true,
        };
    }
    if facts.cancelled {
        return ExitDecision {
            status: HostExecutionStatus::Cancelled,
            error: Some(HostErrorCategory::ProcessCancelled),
            remote_outcome_unknown: true,
        };
    }
    match facts.remote {
        RemoteStatus::Complete(status) if status == facts.local_exit => {
            if status == 0 {
                ExitDecision {
                    status: HostExecutionStatus::Succeeded,
                    error: None,
                    remote_outcome_unknown: false,
                }
            } else {
                ExitDecision {
                    status: HostExecutionStatus::Failed,
                    error: Some(HostErrorCategory::RemoteCommandFailed),
                    remote_outcome_unknown: false,
                }
            }
        }
        RemoteStatus::Complete(_) => ExitDecision {
            status: HostExecutionStatus::Failed,
            error: Some(HostErrorCategory::RemoteCommandFailed),
            remote_outcome_unknown: true,
        },
        RemoteStatus::Missing | RemoteStatus::Invalid if facts.local_exit == 255 => {
            let category = classify_ssh_failure(facts.local_exit, facts.stderr);
            ExitDecision {
                status: HostExecutionStatus::Failed,
                error: Some(category),
                remote_outcome_unknown: false,
            }
        }
        RemoteStatus::Missing | RemoteStatus::Invalid => ExitDecision {
            status: HostExecutionStatus::Failed,
            error: Some(HostErrorCategory::RemoteCommandFailed),
            remote_outcome_unknown: true,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{ExitDecision, ExitFacts, map_exit};
    use crate::host_ssh::result::{HostErrorCategory, HostExecutionStatus};
    use crate::tools::ssh::remote::RemoteStatus;

    fn facts(remote: RemoteStatus, local_exit: i32) -> ExitFacts<'static> {
        ExitFacts {
            local_exit,
            timed_out: false,
            cancelled: false,
            remote,
            stderr: "",
        }
    }

    #[test]
    fn a_matching_zero_marker_succeeds() {
        assert_eq!(
            map_exit(facts(RemoteStatus::Complete(0), 0)),
            ExitDecision {
                status: HostExecutionStatus::Succeeded,
                error: None,
                remote_outcome_unknown: false,
            }
        );
    }

    #[test]
    fn a_matching_nonzero_marker_is_a_remote_command_failure() {
        assert_eq!(
            map_exit(facts(RemoteStatus::Complete(7), 7)),
            ExitDecision {
                status: HostExecutionStatus::Failed,
                error: Some(HostErrorCategory::RemoteCommandFailed),
                remote_outcome_unknown: false,
            }
        );
    }

    #[test]
    fn a_remote_exit_255_is_not_a_transport_failure() {
        assert_eq!(
            map_exit(facts(RemoteStatus::Complete(255), 255)).error,
            Some(HostErrorCategory::RemoteCommandFailed)
        );
    }

    #[test]
    fn a_mismatched_marker_is_unknown() {
        let decision = map_exit(facts(RemoteStatus::Complete(0), 7));
        assert_eq!(decision.status, HostExecutionStatus::Failed);
        assert!(decision.remote_outcome_unknown);
    }

    #[test]
    fn a_missing_marker_with_255_is_classified_from_stderr() {
        let decision = map_exit(ExitFacts {
            stderr: "Host key verification failed.",
            ..facts(RemoteStatus::Missing, 255)
        });
        assert_eq!(decision.error, Some(HostErrorCategory::HostKeyRejected));
        assert!(!decision.remote_outcome_unknown);
    }

    #[test]
    fn a_missing_marker_without_255_is_unknown() {
        let decision = map_exit(facts(RemoteStatus::Missing, 0));
        assert_eq!(decision.status, HostExecutionStatus::Failed);
        assert!(decision.remote_outcome_unknown);
    }

    #[test]
    fn timeout_and_cancel_are_unknown() {
        let timeout = map_exit(ExitFacts {
            timed_out: true,
            ..facts(RemoteStatus::Missing, 124)
        });
        assert_eq!(timeout.status, HostExecutionStatus::TimedOut);
        assert_eq!(timeout.error, Some(HostErrorCategory::ProcessTimeout));
        assert!(timeout.remote_outcome_unknown);

        let cancel = map_exit(ExitFacts {
            cancelled: true,
            ..facts(RemoteStatus::Missing, 1)
        });
        assert_eq!(cancel.status, HostExecutionStatus::Cancelled);
        assert_eq!(cancel.error, Some(HostErrorCategory::ProcessCancelled));
        assert!(cancel.remote_outcome_unknown);
    }
}
