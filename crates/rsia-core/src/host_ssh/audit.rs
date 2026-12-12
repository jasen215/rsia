//! The secret-free audit facts one host execution records (spec 259 §8).

use super::result::{ExecutionTarget, HostErrorCategory, HostExecutionStatus, Transport};

/// One host execution audit line.
///
/// The record intentionally has no stdout/stderr field: remote output is
/// bounded and redacted elsewhere, and the audit only needs to correlate the
/// request, approval, process lifetime, and final status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAuditRecord {
    /// The request identifier.
    pub request_id: String,
    /// The session the request belongs to.
    pub session_id: String,
    /// The turn that issued the request, when there is one.
    pub turn_id: Option<String>,
    /// The wire tool name.
    pub tool_id: String,
    /// The operation name.
    pub operation: String,
    /// Where the operation ran.
    pub execution_target: ExecutionTarget,
    /// The transport used.
    pub transport: Transport,
    /// The host or repository the operation targeted.
    pub target: String,
    /// The branch, when the operation names one.
    pub branch: Option<String>,
    /// The approval state.
    pub approval: String,
    /// The credential reference type, never the value.
    pub credential_ref: String,
    /// The start time in Unix milliseconds.
    pub started_at: u64,
    /// The end time in Unix milliseconds.
    pub ended_at: u64,
    /// The wall-clock duration.
    pub duration_ms: u64,
    /// The terminal status.
    pub status: HostExecutionStatus,
    /// The error category, when the operation failed.
    pub error: Option<HostErrorCategory>,
    /// Whether a cancelled SSH operation may still be running remotely.
    pub remote_outcome_unknown: bool,
}

impl HostAuditRecord {
    /// Render the audit line.
    ///
    /// Values with whitespace use their JSON string form so one line stays
    /// parseable. Secret values are never fields on this type.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "request_id={} session={} turn={} tool={} operation={} execution_target={} transport={} target={} branch={} approval={} credential={} start={} end={} duration_ms={} status={} error={} remote_outcome_unknown={}",
            value(&self.request_id),
            value(&self.session_id),
            option(self.turn_id.as_deref()),
            value(&self.tool_id),
            value(&self.operation),
            self.execution_target.as_str(),
            self.transport.as_str(),
            value(&self.target),
            option(self.branch.as_deref()),
            value(&self.approval),
            value(&self.credential_ref),
            self.started_at,
            self.ended_at,
            self.duration_ms,
            self.status.as_str(),
            self.error.map_or("-", HostErrorCategory::as_str),
            self.remote_outcome_unknown,
        )
    }
}

fn option(text: Option<&str>) -> String {
    text.map_or_else(|| "-".to_owned(), str::to_owned)
}

fn value(text: &str) -> String {
    if text
        .chars()
        .any(|ch| ch.is_whitespace() || matches!(ch, '"' | '\''))
    {
        serde_json::to_string(text).unwrap_or_else(|_| "-".to_owned())
    } else {
        text.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::HostAuditRecord;
    use crate::host_ssh::result::{
        ExecutionTarget, HostErrorCategory, HostExecutionStatus, Transport,
    };

    fn record() -> HostAuditRecord {
        HostAuditRecord {
            request_id: "req".into(),
            session_id: "sess".into(),
            turn_id: Some("turn".into()),
            tool_id: "ssh_exec".into(),
            operation: "exec".into(),
            execution_target: ExecutionTarget::Host,
            transport: Transport::Ssh,
            target: "build-host".into(),
            branch: Some("main".into()),
            approval: "approved".into(),
            credential_ref: "host_identity_file".into(),
            started_at: 1,
            ended_at: 2,
            duration_ms: 1,
            status: HostExecutionStatus::Succeeded,
            error: None,
            remote_outcome_unknown: false,
        }
    }

    #[test]
    fn the_audit_line_carries_every_required_field() {
        let line = record().line();
        for field in [
            "request_id=",
            "session=",
            "turn=",
            "tool=",
            "operation=",
            "execution_target=host",
            "transport=ssh",
            "target=",
            "branch=",
            "approval=",
            "credential=host_identity_file",
            "start=",
            "end=",
            "duration_ms=",
            "status=succeeded",
            "error=-",
            "remote_outcome_unknown=false",
        ] {
            assert!(line.contains(field), "{field} missing from {line}");
        }
    }

    #[test]
    fn the_audit_line_never_carries_output_or_a_secret() {
        let mut record = record();
        record.error = Some(HostErrorCategory::HostKeyRejected);
        let line = record.line();
        assert!(line.contains("host_key_rejected"), "{line}");
        assert!(!line.contains("stdout="), "{line}");
        assert!(!line.contains("stderr="), "{line}");
        assert!(!line.contains("PRIVATE KEY"), "{line}");
        assert!(!line.contains("ghp_"), "{line}");
    }
}
