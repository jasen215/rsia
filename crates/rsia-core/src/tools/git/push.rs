//! The `git.push` executor (spec 258 §3.4-§3.7).
//!
//! Approval freezes the repository, object store, remote, branch, and commit.
//! Execution re-checks the frozen paths, builds a temporary bare gitdir whose
//! only object source is that frozen store, and pushes the frozen commit. The
//! user's repository is never the process working directory and never sees a
//! git command.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use rsia_extension::{CallCtx, ClientEnv, ToolCall, ToolError, ToolResult};
use rsia_protocol::ToolCallId;

use crate::host_ssh::resolve_ssh;
use crate::permissions::EffectiveRoots;
use crate::process::exec::ProcessError;
use crate::sandbox::HostTools;

use super::exec;
use super::plan::{
    GIT_CREDENTIAL_MISSING, GIT_NOT_A_REPOSITORY, GIT_NOT_CONFIGURED, GIT_PUSH_FAILED,
    GIT_PUSH_REJECTED, GitPushAuditRecord, GitPushAuditSink, GitPushDecision, GitPushError,
    GitPushFreeze, GitPushPlan, verify_repo, writable_roots,
};
use super::remote::HostGitRemote;
use super::spec::{GIT_PUSH_MAX_OUTPUT_BYTES, GitPushArgs};

/// The floor for the local `git init` step, independent of the SSH timeout.
const LOCAL_INIT_TIMEOUT_MS: u64 = 30_000;

/// The host-side `git.push` tool (spec 258 §3.2-§3.7).
pub struct GitPushTool {
    remotes: Arc<BTreeMap<String, HostGitRemote>>,
    cwd: PathBuf,
    freeze: Arc<GitPushFreeze>,
    audit: Arc<dyn GitPushAuditSink>,
    git: Option<PathBuf>,
    ssh: Option<PathBuf>,
    allowed_protocols: String,
    temp_base: Option<PathBuf>,
}

impl GitPushTool {
    /// Build the tool from the resolved remotes and the session context.
    #[must_use]
    pub fn new(
        remotes: BTreeMap<String, HostGitRemote>,
        cwd: PathBuf,
        client_env: Option<ClientEnv>,
        freeze: Arc<GitPushFreeze>,
        audit: Arc<dyn GitPushAuditSink>,
    ) -> Self {
        let git = HostTools::from_process_env().0.git.or_else(|| {
            let path = client_env.as_ref()?.path.as_deref()?;
            HostTools::resolve(Some(OsStr::new(path))).0.git
        });
        let ssh = resolve_ssh();
        Self {
            remotes: Arc::new(remotes),
            cwd,
            freeze,
            audit,
            git,
            ssh,
            allowed_protocols: "ssh".to_owned(),
            temp_base: None,
        }
    }

    /// Replace the resolved programs. Test-only seam.
    #[doc(hidden)]
    #[must_use]
    pub fn with_programs(mut self, git: PathBuf, ssh: PathBuf) -> Self {
        self.git = Some(git);
        self.ssh = Some(ssh);
        self
    }

    /// Replace the protocol allowlist. Test-only seam.
    #[doc(hidden)]
    #[must_use]
    pub fn with_allowed_protocols(mut self, protocols: &str) -> Self {
        self.allowed_protocols = protocols.to_owned();
        self
    }

    /// Place temporary gitdirs under `base`. Test-only seam.
    #[doc(hidden)]
    #[must_use]
    pub fn with_temp_base(mut self, base: PathBuf) -> Self {
        self.temp_base = Some(base);
        self
    }

    /// Resolve and freeze the push decision at approval time.
    #[must_use]
    pub fn freeze(
        &self,
        call_id: ToolCallId,
        args: &GitPushArgs,
        roots: &EffectiveRoots,
    ) -> GitPushDecision {
        let decision = self.resolve_decision(args, roots);
        self.freeze.store(call_id, decision.clone());
        decision
    }

    fn resolve_decision(&self, args: &GitPushArgs, roots: &EffectiveRoots) -> GitPushDecision {
        let Some(git) = self.git.as_deref() else {
            return GitPushDecision::Refused(GitPushError::new(
                GIT_PUSH_FAILED,
                "git was not found on the host",
            ));
        };
        let Some(remote) = self.remotes.get(&args.remote) else {
            return GitPushDecision::Refused(
                GitPushError::new(
                    GIT_NOT_CONFIGURED,
                    format!("remote id {:?} is not configured", args.remote),
                )
                .field("remote"),
            );
        };
        match GitPushPlan::resolve(git, &self.cwd, roots, remote, &args.branch, &args.repo) {
            Ok(plan) => GitPushDecision::Planned(plan),
            Err(error) => GitPushDecision::Refused(error),
        }
    }

    /// Execute the decision stored by the approval hook.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::Cancelled`] when the call is cancelled while the
    /// push process runs.
    pub async fn execute(
        &self,
        call: ToolCall,
        ctx: &CallCtx<'_>,
        roots: &EffectiveRoots,
    ) -> Result<ToolResult, ToolError> {
        let Some(decision) = self.freeze.take(call.id) else {
            return Ok(error_result(
                call.id,
                GitPushError::new(
                    GIT_PUSH_FAILED,
                    "the push was not approved; no frozen decision exists for this call",
                ),
            ));
        };
        match decision {
            GitPushDecision::Refused(error) => Ok(error_result(call.id, error)),
            GitPushDecision::Planned(plan) => self.run_plan(call.id, plan, ctx, roots).await,
        }
    }

    async fn run_plan(
        &self,
        call_id: ToolCallId,
        plan: GitPushPlan,
        ctx: &CallCtx<'_>,
        roots: &EffectiveRoots,
    ) -> Result<ToolResult, ToolError> {
        let canonical = match fs::canonicalize(&plan.repo) {
            Ok(canonical) => canonical,
            Err(_) => {
                return Ok(self.fail(
                    call_id,
                    &plan,
                    GitPushError::new(
                        GIT_NOT_A_REPOSITORY,
                        "the frozen repository path no longer resolves",
                    ),
                ));
            }
        };
        if let Err(error) = verify_repo(&canonical, roots) {
            return Ok(self.fail(call_id, &plan, error));
        }
        if canonical != plan.repo {
            return Ok(self.fail(
                call_id,
                &plan,
                GitPushError::new(
                    GIT_NOT_A_REPOSITORY,
                    "the repository path changed after approval",
                ),
            ));
        }
        if !plan.git_dir.is_dir() || !plan.objects.is_dir() {
            return Ok(self.fail(
                call_id,
                &plan,
                GitPushError::new(
                    GIT_NOT_A_REPOSITORY,
                    "the frozen git directory no longer exists",
                )
                .field("repo"),
            ));
        }
        let write_roots = writable_roots(roots);
        if let Err(error) = plan.endpoint.validate_credentials(&write_roots) {
            return Ok(self.fail(
                call_id,
                &plan,
                GitPushError::new(GIT_CREDENTIAL_MISSING, error).field("ssh_host"),
            ));
        }
        let Some(git) = self.git.as_deref() else {
            return Ok(self.fail(
                call_id,
                &plan,
                GitPushError::new(GIT_PUSH_FAILED, "git was not found on the host"),
            ));
        };
        let Some(ssh) = self.ssh.as_deref() else {
            return Ok(self.fail(
                call_id,
                &plan,
                GitPushError::new(GIT_PUSH_FAILED, "the host SSH client was not found"),
            ));
        };
        let Some(ssh_command) = plan.endpoint.ssh_command(ssh) else {
            return Ok(self.fail(
                call_id,
                &plan,
                GitPushError::new(
                    GIT_PUSH_FAILED,
                    "the SSH command cannot be represented for this profile",
                ),
            ));
        };

        let mut builder = tempfile::Builder::new();
        builder.prefix("rsia-git-push-");
        let tmp = match match &self.temp_base {
            Some(base) => builder.tempdir_in(base),
            None => builder.tempdir(),
        } {
            Ok(tmp) => tmp,
            Err(error) => {
                return Ok(self.fail(
                    call_id,
                    &plan,
                    GitPushError::new(
                        GIT_PUSH_FAILED,
                        format!("the temporary gitdir could not be created: {error}"),
                    ),
                ));
            }
        };
        let init_timeout = local_init_timeout(plan.endpoint.timeout_ms());
        if let Err(error) = exec::init_temp_gitdir(git, tmp.path(), init_timeout, ctx.cancel).await
        {
            if ctx.cancel.is_cancelled() {
                // A cancellation during local setup is still a cancelled call,
                // not a git failure; the audit row carries no error code.
                self.audit.record(&audit_record(&plan, "failed", None));
                return Err(ToolError::Cancelled);
            }
            return Ok(self.fail(call_id, &plan, error));
        }
        let host_path = std::env::var_os("PATH");
        let environment = match exec::push_environment(
            &plan,
            &ssh_command,
            tmp.path(),
            plan.endpoint.execution_home(tmp.path()),
            host_path.as_deref(),
            &self.allowed_protocols,
        ) {
            Ok(environment) => environment,
            Err(error) => return Ok(self.fail(call_id, &plan, error)),
        };
        let capture = match exec::run_push(
            git,
            &plan,
            tmp.path(),
            &environment,
            plan.endpoint.timeout_ms(),
            ctx.cancel.clone(),
        )
        .await
        {
            Ok(capture) => capture,
            Err(ProcessError::Cancelled { .. }) => {
                // A cancellation is not a git failure, so the audit row carries
                // no error code.
                self.audit.record(&audit_record(&plan, "failed", None));
                return Err(ToolError::Cancelled);
            }
            Err(error) => {
                return Ok(self.fail(
                    call_id,
                    &plan,
                    GitPushError::new(
                        GIT_PUSH_FAILED,
                        format!("the push process could not be run: {error}"),
                    ),
                ));
            }
        };

        let ceiling = ctx.limits.max_output_bytes.min(GIT_PUSH_MAX_OUTPUT_BYTES);
        let per_stream = (ceiling / 2).clamp(1, 32 * 1024);
        let stdout_text = exec::bounded_text(&capture.stdout, per_stream);
        let stderr_text = exec::bounded_text(&capture.stderr, per_stream);

        if capture.timed_out {
            let error = exec::classify_failure(&capture, &plan.branch);
            return Ok(self.fail(call_id, &plan, error));
        }
        if capture.status != 0 {
            let error = exec::classify_failure(&capture, &plan.branch);
            if error.code == GIT_PUSH_REJECTED {
                self.audit
                    .record(&audit_record(&plan, "rejected", Some(error.code)));
                return Ok(ToolResult::new(
                    call_id,
                    push_output(
                        &plan,
                        "rejected",
                        &stdout_text,
                        &stderr_text,
                        Some(error.code),
                    ),
                    true,
                ));
            }
            return Ok(self.fail(call_id, &plan, error));
        }

        let raw_stdout = String::from_utf8_lossy(&capture.stdout.tail);
        let Some(status) = exec::push_status_from_porcelain(&raw_stdout, &plan.branch) else {
            return Ok(self.fail(
                call_id,
                &plan,
                GitPushError::new(
                    GIT_PUSH_FAILED,
                    "the push output did not name the pushed branch",
                )
                .with_stderr(stderr_text),
            ));
        };
        self.audit.record(&audit_record(&plan, status, None));
        let output = push_output(&plan, status, &stdout_text, &stderr_text, None);
        Ok(ToolResult::new(call_id, output, status == "rejected"))
    }

    fn fail(&self, call_id: ToolCallId, plan: &GitPushPlan, error: GitPushError) -> ToolResult {
        self.audit
            .record(&audit_record(plan, "failed", Some(error.code)));
        error_result(call_id, error)
    }
}

/// The floor for the local `git init` step, independent of the SSH timeout.
///
/// The temporary bare repository is created before any network work; an
/// aggressive profile timeout must not make local setup fail.
fn local_init_timeout(profile_timeout_ms: u64) -> u64 {
    profile_timeout_ms.max(LOCAL_INIT_TIMEOUT_MS)
}

/// Build one audit row for a frozen plan.
fn audit_record(
    plan: &GitPushPlan,
    status: &'static str,
    code: Option<&'static str>,
) -> GitPushAuditRecord {
    GitPushAuditRecord {
        remote: plan.remote_id.clone(),
        ssh_host: plan.endpoint.ssh_host_label().to_owned(),
        source: plan.source.as_str(),
        url: plan
            .endpoint
            .discovery_facts()
            .map(|_| plan.endpoint.url.text.clone()),
        discovery: plan.endpoint.discovery_facts().cloned(),
        branch: plan.branch.clone(),
        commit: plan.commit.clone(),
        status,
        code,
    }
}

/// Render a refusal or execution failure as the tool's error result.
fn error_result(call_id: ToolCallId, error: GitPushError) -> ToolResult {
    ToolResult::new(call_id, error.to_tool_output(), true)
}

/// Render the fixed push result shape.
fn push_output(
    plan: &GitPushPlan,
    status: &str,
    stdout: &str,
    stderr: &str,
    code: Option<&'static str>,
) -> String {
    let mut output = serde_json::Map::new();
    output.insert("remote".into(), plan.remote_id.clone().into());
    output.insert("url".into(), plan.endpoint.url.text.clone().into());
    output.insert("branch".into(), plan.branch.clone().into());
    output.insert("commit".into(), plan.commit.clone().into());
    output.insert("status".into(), status.into());
    output.insert("stdout".into(), stdout.into());
    output.insert("stderr".into(), stderr.into());
    if let Some(code) = code {
        output.insert("code".into(), code.into());
    }
    serde_json::Value::Object(output).to_string()
}

#[cfg(test)]
mod tests {
    use super::super::remote::GitDirection;
    use super::*;

    #[test]
    fn the_local_init_budget_has_a_thirty_second_floor() {
        assert_eq!(local_init_timeout(200), 30_000);
        assert_eq!(local_init_timeout(60_000), 60_000);
    }

    #[test]
    fn a_push_result_names_every_contract_field() {
        let remote = HostGitRemote::configured(crate::config::ResolvedGitRemote {
            id: "origin".into(),
            url: crate::config::GitUrl {
                text: "git@github.com:owner/repo.git".into(),
                host: "github.com".into(),
                port: 22,
                user: "git".into(),
                path: "owner/repo.git".into(),
            },
            ssh_host: crate::config::ResolvedSshHost {
                id: "github".into(),
                address: "github.com".into(),
                user: "git".into(),
                port: 22,
                identity_file: PathBuf::from("/keys/id"),
                known_hosts: PathBuf::from("/keys/known"),
                timeout_ms: 30_000,
            },
        });
        let plan = GitPushPlan {
            repo: PathBuf::from("/workspace/repo"),
            git_dir: PathBuf::from("/workspace/repo/.git"),
            objects: PathBuf::from("/workspace/repo/.git/objects"),
            remote_id: "origin".into(),
            source: remote.source,
            endpoint: remote
                .endpoint(GitDirection::Push)
                .expect("the explicit endpoint is ready")
                .clone(),
            branch: "agent/fix".into(),
            commit: "7b9954f4d90531de648538bb72a804e5f88174c1".into(),
        };
        let value: serde_json::Value =
            serde_json::from_str(&push_output(&plan, "rejected", "out", "err", Some("x")))
                .expect("the output is JSON");
        for key in [
            "remote", "url", "branch", "commit", "status", "stdout", "stderr",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert_eq!(value["code"], "x");
    }

    #[test]
    fn args_without_a_matching_remote_are_refused() {
        let freeze = Arc::new(GitPushFreeze::default());
        let tool = GitPushTool::new(
            BTreeMap::new(),
            PathBuf::from("/workspace"),
            None,
            freeze,
            Arc::new(super::super::plan::NoopGitPushAudit),
        );
        let call = ToolCallId::new();
        let decision = tool.freeze(
            call,
            &GitPushArgs {
                repo: "repo".into(),
                remote: "origin".into(),
                branch: "main".into(),
            },
            &EffectiveRoots::default(),
        );
        assert!(matches!(
            decision,
            GitPushDecision::Refused(error) if error.code == GIT_NOT_CONFIGURED
        ));
    }
}
