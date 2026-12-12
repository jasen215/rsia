//! The daemon's approval and audit wiring for `git.push` (spec 258 §3.6).

use std::path::Path;
use std::sync::Arc;

use rsia_core::config::{ConfigError, DeploymentConfig};
use rsia_core::permissions::EffectiveRoots;
use rsia_core::tools::git::{
    GitPushArgs, GitPushAuditRecord, GitPushAuditSink, GitPushDecision, GitPushFreeze, GitPushTool,
};
use rsia_core::tools::policy::{Access, ApprovalContext, ApprovalNeed, ApprovalReason, PathCheck};
use rsia_extension::{ClientEnv, GitAuthor, ToolCall};
use rsia_protocol::AgentId;

use crate::log::DaemonLog;

/// The git identity configured for one agent, if any.
pub(crate) fn agent_git_author(deployment: &DeploymentConfig, agent: AgentId) -> Option<GitAuthor> {
    deployment
        .agents
        .get(&agent)
        .and_then(|config| config.git_author.clone())
}

/// The approval reason code every `git.push` prompt carries.
const GIT_PUSH_APPROVAL_CODE: &str = "git_push";

/// The push tool and its policy hook for one turn.
pub(crate) struct GitTooling {
    pub(crate) tool: Arc<GitPushTool>,
    pub(crate) hook: GitPolicyHook,
}

impl GitTooling {
    /// Resolve the deployment's remotes and build both halves.
    pub(crate) fn build(
        deployment: &DeploymentConfig,
        cwd: &Path,
        client_env: Option<ClientEnv>,
        log: &Arc<DaemonLog>,
    ) -> Result<Self, ConfigError> {
        let tool = Arc::new(GitPushTool::new(
            deployment.git_remotes()?,
            cwd.to_path_buf(),
            client_env,
            Arc::new(GitPushFreeze::default()),
            Arc::new(DaemonGitPushAudit {
                log: Arc::clone(log),
            }),
        ));
        let hook = GitPolicyHook::new(Arc::clone(&tool));
        Ok(Self { tool, hook })
    }
}

/// Routes `git.push` approval and path checks to the push tool.
///
/// The approval hook is synchronous, so the commit is frozen here, before the
/// operator is asked. A refused freeze produces no prompt: the executor
/// reports the frozen refusal instead.
pub(crate) struct GitPolicyHook {
    tool: Arc<GitPushTool>,
}

impl GitPolicyHook {
    /// Pairs the hook with the turn's push tool.
    pub(crate) fn new(tool: Arc<GitPushTool>) -> Self {
        Self { tool }
    }

    /// The unconditional approval need of a push.
    ///
    /// A push can never be remembered or resolved by a stored rule; the gate
    /// reads the frozen decision through [`Self::approval_context`].
    pub(crate) fn approval_need(&self) -> ApprovalNeed {
        required("push a configured remote branch").need
    }

    /// Freeze the call and describe the prompt the operator sees.
    ///
    /// A malformed call or a refused freeze needs no prompt: the frozen
    /// refusal is what the executor reports.
    pub(crate) fn approval_context(
        &self,
        call: &ToolCall,
        roots: &EffectiveRoots,
    ) -> ApprovalContext {
        let Ok(args) = serde_json::from_value::<GitPushArgs>(call.args.clone()) else {
            return ApprovalContext::not_required();
        };
        match self.tool.freeze(call.id, &args, roots) {
            GitPushDecision::Planned(plan) => required(&plan.approval_summary()),
            GitPushDecision::Refused(_) => ApprovalContext::not_required(),
        }
    }

    /// The repository path a push call names.
    ///
    /// The check is a read: a push reads the checkout and its object store,
    /// while the approval prompt is the write gate.
    pub(crate) fn path_checks(&self, call: &ToolCall) -> Vec<PathCheck> {
        match serde_json::from_value::<GitPushArgs>(call.args.clone()) {
            Ok(args) => vec![PathCheck {
                path: args.repo,
                access: Access::Read,
                escalated: false,
            }],
            Err(_) => Vec::new(),
        }
    }
}

/// An unrememberable approval whose prompt carries `summary`.
fn required(summary: &str) -> ApprovalContext {
    ApprovalContext {
        need: ApprovalNeed::Required {
            reason: ApprovalReason {
                code: GIT_PUSH_APPROVAL_CODE.to_owned(),
                summary: summary.to_owned(),
            },
            rememberable: false,
        },
        ..ApprovalContext::not_required()
    }
}

/// Records every push attempt as one secret-free daemon log line.
pub(crate) struct DaemonGitPushAudit {
    /// The daemon log the attempt is appended to.
    pub(crate) log: Arc<DaemonLog>,
}

impl GitPushAuditSink for DaemonGitPushAudit {
    fn record(&self, record: &GitPushAuditRecord) {
        let mut line = format!(
            "git.push remote={} ssh_host={} branch={} commit={} status={}",
            record.remote,
            record.ssh_host,
            record.branch,
            record.short_commit(),
            record.status
        );
        if let Some(code) = record.code {
            line.push_str(" code=");
            line.push_str(code);
        }
        self.log.info(&line);
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;

    use rsia_core::config::{GitUrl, ResolvedGitRemote, ResolvedSshHost};
    use rsia_core::domain::WorkspaceRoot;
    use rsia_core::permissions::EffectiveRoots;
    use rsia_core::sandbox::HostTools;
    use rsia_core::tools::git::{
        GIT_INVALID_BRANCH, GitPushAuditRecord, GitPushAuditSink, GitPushDecision, GitPushFreeze,
        NoopGitPushAudit,
    };
    use rsia_core::tools::policy::{Access, ApprovalNeed, PathCheck};
    use rsia_extension::{ToolCall, ToolId};
    use rsia_protocol::{RootMode, ToolCallId};

    use super::{DaemonGitPushAudit, GitPolicyHook};
    use crate::log::DaemonLog;

    /// A real checkout with one commit and the hook built over it.
    struct Fixture {
        _temp: tempfile::TempDir,
        repo: PathBuf,
        head: String,
        hook: GitPolicyHook,
        freeze: Arc<GitPushFreeze>,
        roots: EffectiveRoots,
    }

    fn git() -> PathBuf {
        HostTools::from_process_env().0.git.expect("git is on PATH")
    }

    fn run_git(dir: &Path, args: &[&str]) {
        let status = Command::new(git())
            .current_dir(dir)
            .args(args)
            .status()
            .expect("git runs");
        assert!(status.success(), "git {args:?} failed");
    }

    fn fixture() -> Fixture {
        let temp = tempfile::tempdir().expect("a temporary directory");
        let base = std::fs::canonicalize(temp.path()).expect("the temporary path resolves");
        let repo = base.join("repo");
        std::fs::create_dir(&repo).expect("the repository directory");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(
            &repo,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "init",
            ],
        );
        let head = String::from_utf8(
            Command::new(git())
                .current_dir(&repo)
                .args(["rev-parse", "HEAD"])
                .output()
                .expect("rev-parse runs")
                .stdout,
        )
        .expect("the commit id is UTF-8")
        .trim()
        .to_owned();

        let remotes = std::collections::BTreeMap::from([(
            "origin".to_owned(),
            ResolvedGitRemote {
                id: "origin".into(),
                url: GitUrl {
                    text: "git@github.com:owner/repo.git".into(),
                    host: "github.com".into(),
                    port: 22,
                    user: "git".into(),
                    path: "owner/repo.git".into(),
                },
                ssh_host: ResolvedSshHost {
                    id: "github".into(),
                    address: "github.com".into(),
                    user: "git".into(),
                    port: 22,
                    identity_file: PathBuf::from("/keys/id_ed25519"),
                    known_hosts: PathBuf::from("/keys/known_hosts"),
                    timeout_ms: 30_000,
                },
            },
        )]);
        let freeze = Arc::new(GitPushFreeze::default());
        let tool = Arc::new(rsia_core::tools::git::GitPushTool::new(
            remotes,
            base.clone(),
            None,
            Arc::clone(&freeze),
            Arc::new(NoopGitPushAudit),
        ));
        let roots = EffectiveRoots {
            workspace: vec![WorkspaceRoot {
                path: base,
                mode: RootMode::Rw,
                primary: true,
            }],
            external: Vec::new(),
            one_shot: Vec::new(),
        };
        Fixture {
            _temp: temp,
            repo,
            head,
            hook: GitPolicyHook::new(tool),
            freeze,
            roots,
        }
    }

    fn push_call(repo: &str, remote: &str, branch: &str) -> ToolCall {
        ToolCall::new(
            ToolCallId::new(),
            ToolId::new("git.push").expect("a static tool id"),
            serde_json::json!({ "repo": repo, "remote": remote, "branch": branch }),
        )
    }

    #[test]
    fn a_valid_push_requires_an_unrememberable_approval_and_freezes_the_commit() {
        let fixture = fixture();
        let call = push_call("repo", "origin", "agent/fix");
        let context = fixture.hook.approval_context(&call, &fixture.roots);

        let ApprovalNeed::Required {
            reason,
            rememberable,
        } = context.need
        else {
            panic!("a valid push must require approval");
        };
        assert_eq!(reason.code, "git_push");
        assert!(!rememberable);
        assert_eq!(
            reason.summary,
            format!(
                "push git@github.com:owner/repo.git {} to refs/heads/agent/fix ({}, ssh_host=github)",
                &fixture.head[..12],
                fixture.repo.display()
            )
        );
        assert!(context.command.is_none());
        assert!(context.command_display.is_none());

        match fixture.freeze.take(call.id) {
            Some(GitPushDecision::Planned(plan)) => {
                assert_eq!(plan.commit, fixture.head);
                assert_eq!(plan.branch, "agent/fix");
                assert_eq!(plan.repo, fixture.repo);
            }
            other => panic!("expected a frozen plan, got {other:?}"),
        }
    }

    #[test]
    fn approval_need_for_a_push_is_always_required() {
        let fixture = fixture();
        assert!(matches!(
            fixture.hook.approval_need(),
            ApprovalNeed::Required {
                rememberable: false,
                ..
            }
        ));
    }

    #[test]
    fn an_invalid_branch_does_not_prompt() {
        let fixture = fixture();
        let call = push_call("repo", "origin", "-x");
        let context = fixture.hook.approval_context(&call, &fixture.roots);
        assert_eq!(context.need, ApprovalNeed::NotRequired);
        match fixture.freeze.take(call.id) {
            Some(GitPushDecision::Refused(error)) => {
                assert_eq!(error.code, GIT_INVALID_BRANCH);
            }
            other => panic!("expected a refused decision, got {other:?}"),
        }
    }

    #[test]
    fn the_path_check_reads_the_repository() {
        let fixture = fixture();
        assert_eq!(
            fixture
                .hook
                .path_checks(&push_call("repo", "origin", "agent/fix")),
            vec![PathCheck {
                path: "repo".into(),
                access: Access::Read,
                escalated: false,
            }]
        );
    }

    #[test]
    fn the_daemon_audit_line_is_secret_free() {
        let dir = tempfile::tempdir().expect("a temporary log directory");
        let log = Arc::new(DaemonLog::open(dir.path()).expect("the daemon log opens"));
        let audit = DaemonGitPushAudit {
            log: Arc::clone(&log),
        };
        audit.record(&GitPushAuditRecord {
            remote: "origin".into(),
            ssh_host: "github".into(),
            branch: "agent/fix".into(),
            commit: "7b9954f4d90531de648538bb72a804e5f88174c1".into(),
            status: "pushed",
            code: None,
        });
        log.flush();
        let text = std::fs::read_to_string(log.path()).expect("the daemon log is readable");
        assert!(
            text.contains(
                "git.push remote=origin ssh_host=github branch=agent/fix commit=7b9954f4d905 status=pushed"
            ),
            "{text}"
        );
        for secret in [
            "/keys/id_ed25519",
            "known_hosts",
            "identity_file",
            "?access_token",
        ] {
            assert!(!text.contains(secret), "the audit leaked {secret}: {text}");
        }
    }
}
