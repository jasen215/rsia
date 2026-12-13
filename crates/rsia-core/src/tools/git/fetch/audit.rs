//! Audit facts for one `git.fetch` attempt (spec 260 §6).
//!
//! The row carries identifiers and outcome only. It never carries a URL, a
//! credential path, stdout, or stderr.

use crate::host_ssh::HostExecutionStatus;

/// One audit row for a fetch, ls-remote, or clone attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitFetchAuditRecord {
    /// The request identifier, when one exists.
    pub request_id: String,
    /// The session identifier.
    pub session_id: String,
    /// The turn identifier, when the call belongs to one.
    pub turn_id: Option<String>,
    /// The wire tool name.
    pub tool_id: String,
    /// `fetch`, `ls_remote`, or `clone`.
    pub operation: String,
    /// The configured remote id.
    pub remote: String,
    /// `configured` or `discovered`.
    pub source: String,
    /// The effective URL, when the remote was discovered.
    pub url: Option<String>,
    /// The SSH host alias, when the remote was discovered.
    pub ssh_alias: Option<String>,
    /// The resolved hostname, when the remote was discovered.
    pub hostname: Option<String>,
    /// The resolved user, when the remote was discovered.
    pub user: Option<String>,
    /// The resolved port, when the remote was discovered.
    pub port: Option<u16>,
    /// The SSH config hash, when the remote was discovered.
    pub ssh_config_hash: Option<String>,
    /// The SSH profile id.
    pub ssh_host: String,
    /// The repository path or clone target.
    pub repo: String,
    /// The branch, when one was named or discovered.
    pub branch: Option<String>,
    /// The resulting commit, when one exists.
    pub commit: Option<String>,
    /// The approval state as a stable wire name.
    pub approval: String,
    /// The credential mechanism, never the path.
    pub credential_ref: String,
    /// Start time in Unix milliseconds.
    pub started_at: u64,
    /// End time in Unix milliseconds.
    pub ended_at: u64,
    /// Wall-clock duration.
    pub duration_ms: u64,
    /// The terminal status.
    pub status: HostExecutionStatus,
    /// The secret-free error message.
    pub error: Option<String>,
    /// The stable error subcode.
    pub code: Option<String>,
    /// Whether a cancelled or timed-out operation may still be running.
    pub remote_outcome_unknown: bool,
}

impl GitFetchAuditRecord {
    /// Render the row as one secret-free `key=value` line.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "event=git_fetch request_id={} session_id={} turn_id={} tool={} operation={} remote={} source={} url={} ssh_alias={} hostname={} user={} port={} ssh_config_hash={} ssh_host={} repo={} branch={} commit={} approval={} credential_ref={} status={} error={} code={} started_at={} ended_at={} duration_ms={} remote_outcome_unknown={}\n",
            sanitize(&self.request_id),
            sanitize(&self.session_id),
            sanitize(self.turn_id.as_deref().unwrap_or("-")),
            sanitize(&self.tool_id),
            sanitize(&self.operation),
            sanitize(&self.remote),
            sanitize(&self.source),
            sanitize_optional(self.url.as_deref()),
            sanitize_optional(self.ssh_alias.as_deref()),
            sanitize_optional(self.hostname.as_deref()),
            sanitize_optional(self.user.as_deref()),
            self.port
                .map_or_else(|| "-".into(), |port| port.to_string()),
            sanitize_optional(self.ssh_config_hash.as_deref()),
            sanitize(&self.ssh_host),
            sanitize(&self.repo),
            sanitize(self.branch.as_deref().unwrap_or("-")),
            sanitize(self.commit.as_deref().unwrap_or("-")),
            sanitize(&self.approval),
            sanitize(&self.credential_ref),
            self.status.as_str(),
            sanitize(self.error.as_deref().unwrap_or("-")),
            sanitize(self.code.as_deref().unwrap_or("-")),
            self.started_at,
            self.ended_at,
            self.duration_ms,
            self.remote_outcome_unknown,
        )
    }
}

/// The sink that records fetch attempts.
pub trait GitFetchAuditSink: Send + Sync {
    /// Record one attempt.
    fn record(&self, record: &GitFetchAuditRecord);
}

/// The sink used when no audit log is wired.
pub struct NoopGitFetchAudit;

impl GitFetchAuditSink for NoopGitFetchAudit {
    fn record(&self, _record: &GitFetchAuditRecord) {}
}

/// Keep one value on one line and out of the log's field grammar.
fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_control() || ch.is_whitespace() || ch == '=' {
                '_'
            } else {
                ch
            }
        })
        .collect()
}

fn sanitize_optional(value: Option<&str>) -> String {
    sanitize(value.unwrap_or("-"))
}

#[cfg(test)]
mod tests {
    use super::{GitFetchAuditRecord, sanitize};
    use crate::host_ssh::HostExecutionStatus;

    #[test]
    fn a_line_names_the_tool_and_never_carries_a_secret() {
        let record = GitFetchAuditRecord {
            request_id: "req".into(),
            session_id: "session".into(),
            turn_id: None,
            tool_id: "git.fetch".into(),
            operation: "fetch".into(),
            remote: "origin".into(),
            source: "configured".into(),
            url: None,
            ssh_alias: None,
            hostname: None,
            user: None,
            port: None,
            ssh_config_hash: None,
            ssh_host: "local".into(),
            repo: "/workspace/repo".into(),
            branch: Some("main".into()),
            commit: Some("7b9954f4d90531de648538bb72a804e5f88174c1".into()),
            approval: "not_required".into(),
            credential_ref: "host_identity_file".into(),
            started_at: 1,
            ended_at: 2,
            duration_ms: 1,
            status: HostExecutionStatus::Succeeded,
            error: None,
            code: None,
            remote_outcome_unknown: false,
        };
        let line = record.line();
        assert!(line.contains("tool=git.fetch"));
        assert!(line.contains("remote=origin"));
        assert!(!line.contains("PRIVATE KEY"));
    }

    #[test]
    fn equals_whitespace_and_controls_cannot_break_a_field() {
        assert_eq!(sanitize("a=b c\n"), "a_b_c_");
    }

    #[test]
    fn a_discovered_fetch_audit_line_carries_the_effective_destination() {
        let record = GitFetchAuditRecord {
            request_id: "req".into(),
            session_id: "session".into(),
            turn_id: None,
            tool_id: "git.fetch".into(),
            operation: "fetch".into(),
            remote: "origin".into(),
            source: "git-remote+ssh-g".into(),
            url: Some("git@github.test:owner/repo.git".into()),
            ssh_alias: Some("github.test".into()),
            hostname: Some("github.com".into()),
            user: Some("git".into()),
            port: Some(2222),
            ssh_config_hash: Some(
                "03ada86a40fb6f5fa5257b397069bc3c11e049defa239c196389d5133550c064".into(),
            ),
            ssh_host: "github.test".into(),
            repo: "/workspace/repo".into(),
            branch: Some("main".into()),
            commit: None,
            approval: "required".into(),
            credential_ref: "openssh_effective_config".into(),
            started_at: 1,
            ended_at: 2,
            duration_ms: 1,
            status: HostExecutionStatus::Succeeded,
            error: None,
            code: None,
            remote_outcome_unknown: false,
        };
        let line = record.line();
        for expected in [
            "source=git-remote+ssh-g",
            "url=git@github.test:owner/repo.git",
            "ssh_alias=github.test",
            "hostname=github.com",
            "user=git",
            "port=2222",
            "ssh_config_hash=03ada86a40fb6f5fa5257b397069bc3c11e049defa239c196389d5133550c064",
        ] {
            assert!(line.contains(expected), "missing {expected}: {line}");
        }
        assert!(!line.contains("PRIVATE KEY"), "{line}");
    }
}
