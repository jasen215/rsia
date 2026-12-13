//! Daemon wiring for `git.fetch` (spec 260 §6).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::tools::git::{
    GitFetchAuditRecord, GitFetchAuditSink, GitFetchFreeze, GitFetchPolicyHook,
    GitFetchPreExecution, GitFetchTool, GitFetchToolConfig, HostGitRemote,
};
use rsia_protocol::{RootMode, SessionId};

use crate::log::DaemonLog;

use super::ToolingDeps;

/// The `git.fetch` pieces one turn keeps alive.
pub(super) struct GitFetchWiring {
    /// The tool the dispatcher invokes.
    pub(super) tool: Arc<GitFetchTool>,
    /// The approval and path hook.
    pub(super) hook: GitFetchPolicyHook,
    /// The precondition that refuses an unsafe call before Git starts.
    pub(super) pre: GitFetchPreExecution,
}

/// Build the fetch config, tool, hook, and precondition.
pub(super) fn build(
    deps: &ToolingDeps<'_>,
    remotes: &BTreeMap<String, HostGitRemote>,
    cwd: &Path,
    roots: &[WorkspaceRoot],
    session_id: SessionId,
) -> GitFetchWiring {
    let config = Arc::new(GitFetchToolConfig {
        remotes: Arc::new(remotes.clone()),
        cwd: cwd.to_path_buf(),
        git: rsia_core::tools::git::host_git(deps.client_env.as_ref()),
        ssh: rsia_core::host_ssh::resolve_ssh(),
        platform_supported: cfg!(unix),
        write_roots: roots
            .iter()
            .filter(|root| root.mode == RootMode::Rw)
            .map(|root| root.path.clone())
            .collect(),
        session_id,
        audit: Arc::new(DaemonGitFetchAudit {
            log: Arc::clone(deps.log),
        }),
    });
    let tool = Arc::new(GitFetchTool::new(
        Arc::clone(&config),
        Arc::new(GitFetchFreeze::default()),
    ));
    let hook = GitFetchPolicyHook::new(Arc::clone(&config), Arc::clone(&tool));
    let pre = GitFetchPreExecution::from_config(config);
    GitFetchWiring { tool, hook, pre }
}

/// Appends one secret-free `git.fetch` line per attempt.
pub(crate) struct DaemonGitFetchAudit {
    pub(crate) log: Arc<DaemonLog>,
}

impl GitFetchAuditSink for DaemonGitFetchAudit {
    fn record(&self, record: &GitFetchAuditRecord) {
        self.log
            .info(&format!("git.fetch {}", record.line().trim_end()));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rsia_core::host_ssh::HostExecutionStatus;
    use rsia_core::tools::git::{GitFetchAuditRecord, GitFetchAuditSink};

    use super::DaemonGitFetchAudit;
    use crate::log::DaemonLog;

    #[test]
    fn the_daemon_audit_line_is_secret_free() {
        let dir = tempfile::tempdir().expect("a temporary log directory");
        let log = Arc::new(DaemonLog::open(dir.path()).expect("the daemon log opens"));
        let audit = DaemonGitFetchAudit {
            log: Arc::clone(&log),
        };
        audit.record(&GitFetchAuditRecord {
            request_id: "req".into(),
            session_id: "session".into(),
            turn_id: Some("turn".into()),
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
        });
        log.flush();
        let text = std::fs::read_to_string(log.path()).expect("the daemon log is readable");
        assert!(text.contains("git.fetch"), "{text}");
        assert!(text.contains("operation=fetch"), "{text}");
        assert!(text.contains("remote=origin"), "{text}");
        for secret in ["PRIVATE KEY", "/keys/id_ed25519", "stdout=", "stderr="] {
            assert!(!text.contains(secret), "the audit leaked {secret}: {text}");
        }
    }
}
