//! Secret-free audit facts for one `ssh.exec` call (spec 263 §4.6, 259 §8).

use crate::host_ssh::audit::HostAuditRecord;
use crate::host_ssh::result::{ExecutionTarget, HostErrorCategory, HostExecutionStatus, Transport};

use super::spec::SSH_EXEC_NAME;

/// The sink the daemon binds to its log.
pub trait SshAuditSink: Send + Sync {
    /// Record one finished call.
    fn record(&self, record: &HostAuditRecord);
}

/// The facts one `ssh.exec` audit line records.
pub struct AuditFacts<'a> {
    /// The request or tool-call identifier.
    pub request_id: &'a str,
    /// The session the call belongs to.
    pub session_id: &'a str,
    /// The turn, when the call is inside one.
    pub turn_id: Option<&'a str>,
    /// The operator host id, never the identity path.
    pub host: &'a str,
    /// The start time in Unix milliseconds.
    pub started_at: u64,
    /// The end time in Unix milliseconds.
    pub ended_at: u64,
    /// The wall-clock duration.
    pub duration_ms: u64,
    /// The terminal status.
    pub status: HostExecutionStatus,
    /// The stable failure category, when the call failed.
    pub error: Option<HostErrorCategory>,
    /// Whether the remote command may still be running.
    pub remote_outcome_unknown: bool,
}

/// Build one audit record.
#[must_use]
pub fn audit_record(facts: AuditFacts<'_>) -> HostAuditRecord {
    HostAuditRecord {
        request_id: facts.request_id.to_owned(),
        session_id: facts.session_id.to_owned(),
        turn_id: facts.turn_id.map(str::to_owned),
        tool_id: SSH_EXEC_NAME.to_owned(),
        operation: "exec".to_owned(),
        execution_target: ExecutionTarget::Host,
        transport: Transport::Ssh,
        target: facts.host.to_owned(),
        branch: None,
        approval: "granted".to_owned(),
        credential_ref: "host_identity_file".to_owned(),
        started_at: facts.started_at,
        ended_at: facts.ended_at,
        duration_ms: facts.duration_ms,
        status: facts.status,
        error: facts.error,
        remote_outcome_unknown: facts.remote_outcome_unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::{AuditFacts, audit_record};
    use crate::host_ssh::result::{HostErrorCategory, HostExecutionStatus};

    #[test]
    fn the_record_has_the_fixed_host_and_credential_facts() {
        let record = audit_record(AuditFacts {
            request_id: "call",
            session_id: "session",
            turn_id: Some("turn"),
            host: "build",
            started_at: 1,
            ended_at: 2,
            duration_ms: 1,
            status: HostExecutionStatus::Succeeded,
            error: None,
            remote_outcome_unknown: false,
        });
        assert_eq!(record.tool_id, "ssh_exec");
        assert_eq!(record.operation, "exec");
        assert_eq!(record.execution_target.as_str(), "host");
        assert_eq!(record.transport.as_str(), "ssh");
        assert_eq!(record.target, "build");
        assert_eq!(record.credential_ref, "host_identity_file");
        assert!(!record.line().contains("/home/"));
    }

    #[test]
    fn a_failed_record_carries_the_category() {
        let record = audit_record(AuditFacts {
            request_id: "call",
            session_id: "session",
            turn_id: None,
            host: "build",
            started_at: 1,
            ended_at: 2,
            duration_ms: 1,
            status: HostExecutionStatus::Failed,
            error: Some(HostErrorCategory::HostKeyRejected),
            remote_outcome_unknown: false,
        });
        assert!(record.line().contains("error=host_key_rejected"));
    }
}
