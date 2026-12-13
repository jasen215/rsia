//! The `git.fetch` executor (spec 260 §3-§4).
//!
//! Fetch and ls-remote run against a temporary bare repository; clone runs
//! beside its target and is renamed into place. The workspace repository is
//! never the working directory of a network-facing Git process.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use rsia_extension::{CallCtx, ToolCall, ToolError, ToolResult};
use rsia_protocol::ToolCallId;

use crate::host_ssh::{HostErrorCategory, HostExecutionStatus};
use crate::permissions::EffectiveRoots;
use crate::tools::git::plan::writable_roots;
use crate::tools::git::remote::{GitDirection, GitEndpoint, HostGitRemote, RemoteRefusal};

use super::audit::{GitFetchAuditRecord, GitFetchAuditSink};
use super::exec::{RunError, fetch_environment, init_temp_gitdir, prepare_temp_layout};
use super::plan::{
    GIT_FETCH_FAILED, GIT_NOT_A_REPOSITORY, GIT_NOT_CONFIGURED, GIT_TARGET_EXISTS, GIT_UNSUPPORTED,
    GitFetchDecision, GitFetchError, GitFetchFreeze, GitFetchPlan, RepoAccess, parse_operation,
    resolve_clone_target, resolve_existing_repo, resolve_timeout, validate_branch_syntax,
};
use super::run::{
    Meta, Outcome, duration_ms, duration_ms_from, git_storage, now_ms, render, run_clone,
    run_fetch, run_ls_remote,
};
use super::spec::{GIT_FETCH_ID, GitFetchArgs, GitFetchOperation};

/// Everything the tool needs from the daemon and session.
pub struct GitFetchToolConfig {
    /// The configured and discovered remotes, keyed by id.
    pub remotes: Arc<std::collections::BTreeMap<String, HostGitRemote>>,
    /// The session working directory.
    pub cwd: PathBuf,
    /// The resolved Git program, when one was found.
    pub git: Option<PathBuf>,
    /// The resolved SSH program, when one was found.
    pub ssh: Option<PathBuf>,
    /// Whether the platform supports the host execution path.
    pub platform_supported: bool,
    /// The effective write roots, used to keep credentials outside them.
    pub write_roots: Vec<PathBuf>,
    /// The session that owns the call.
    pub session_id: rsia_protocol::SessionId,
    /// The audit sink.
    pub audit: Arc<dyn GitFetchAuditSink>,
}

/// The host-side `git.fetch` tool.
pub struct GitFetchTool {
    config: Arc<GitFetchToolConfig>,
    freeze: Arc<GitFetchFreeze>,
    allowed_protocols: String,
    temp_base: Option<PathBuf>,
}

impl GitFetchTool {
    /// Build the tool from the daemon config and approval slot.
    #[must_use]
    pub fn new(config: Arc<GitFetchToolConfig>, freeze: Arc<GitFetchFreeze>) -> Self {
        Self {
            config,
            freeze,
            allowed_protocols: "ssh".into(),
            temp_base: None,
        }
    }

    /// Replace the resolved programs. Test-only seam.
    #[doc(hidden)]
    #[must_use]
    pub fn with_programs(mut self, git: PathBuf, ssh: PathBuf) -> Self {
        self.config = Arc::new(GitFetchToolConfig {
            remotes: Arc::clone(&self.config.remotes),
            cwd: self.config.cwd.clone(),
            git: Some(git),
            ssh: Some(ssh),
            platform_supported: self.config.platform_supported,
            write_roots: self.config.write_roots.clone(),
            session_id: self.config.session_id,
            audit: Arc::clone(&self.config.audit),
        });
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

    /// Resolve and freeze a clone decision at approval time.
    ///
    /// Fetch and ls-remote need no approval and return
    /// [`GitFetchDecision::NotRequired`]; they resolve their request when the
    /// executor runs.
    #[must_use]
    pub fn freeze(
        &self,
        call_id: ToolCallId,
        args: &GitFetchArgs,
        roots: &EffectiveRoots,
    ) -> GitFetchDecision {
        let decision = match parse_operation(&args.operation) {
            Err(error) => GitFetchDecision::Refused(error),
            Ok(GitFetchOperation::Clone) => self.resolve_clone(args, roots),
            Ok(GitFetchOperation::Fetch | GitFetchOperation::LsRemote) => {
                GitFetchDecision::NotRequired
            }
        };
        if !matches!(decision, GitFetchDecision::NotRequired) {
            self.freeze.store(call_id, decision.clone());
        }
        decision
    }

    fn resolve_clone(&self, args: &GitFetchArgs, roots: &EffectiveRoots) -> GitFetchDecision {
        let Some(remote) = self.config.remotes.get(&args.remote) else {
            return GitFetchDecision::Refused(
                GitFetchError::new(
                    GIT_NOT_CONFIGURED,
                    HostErrorCategory::InvalidRequest,
                    format!("remote id {:?} is not configured", args.remote),
                )
                .field("remote"),
            );
        };
        if let Some(branch) = &args.branch
            && let Err(error) = validate_branch_syntax(branch)
        {
            return GitFetchDecision::Refused(error);
        }
        let endpoint = match remote.endpoint(GitDirection::Fetch) {
            Ok(endpoint) => endpoint.clone(),
            Err(refusal) => return GitFetchDecision::Refused(refusal_error(refusal)),
        };
        let timeout_ms = match resolve_timeout(args.timeout_ms, endpoint.timeout_ms()) {
            Ok(timeout) => timeout,
            Err(error) => return GitFetchDecision::Refused(error),
        };
        match resolve_clone_target(&self.config.cwd, roots, &args.repo) {
            Ok(repo) => GitFetchDecision::Planned(GitFetchPlan {
                remote_id: remote.id.clone(),
                source: remote.source,
                endpoint,
                repo,
                branch: args.branch.clone(),
                timeout_ms,
            }),
            Err(error) => GitFetchDecision::Refused(error),
        }
    }

    /// Execute one call.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::Cancelled`] when the call is cancelled while a Git
    /// process runs.
    pub async fn execute(
        &self,
        call: ToolCall,
        ctx: &CallCtx<'_>,
        roots: &EffectiveRoots,
    ) -> Result<ToolResult, ToolError> {
        let started = Instant::now();
        let started_at = now_ms();
        let args: GitFetchArgs = match serde_json::from_value(call.args.clone()) {
            Ok(args) => args,
            Err(error) => {
                let error = GitFetchError::new(
                    "invalid_request",
                    HostErrorCategory::InvalidRequest,
                    format!("invalid git.fetch arguments: {error}"),
                );
                return Ok(error_result(call.id, error, started.elapsed()));
            }
        };
        let operation = match parse_operation(&args.operation) {
            Ok(operation) => operation,
            Err(error) => return Ok(error_result(call.id, error, started.elapsed())),
        };
        match operation {
            GitFetchOperation::Clone => {
                self.execute_clone(call.id, ctx, roots, args, started, started_at)
                    .await
            }
            GitFetchOperation::Fetch | GitFetchOperation::LsRemote => {
                self.execute_read(call.id, ctx, roots, args, operation, started, started_at)
                    .await
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the call identity and frozen request fields travel together"
    )]
    async fn execute_read(
        &self,
        call_id: ToolCallId,
        ctx: &CallCtx<'_>,
        roots: &EffectiveRoots,
        args: GitFetchArgs,
        operation: GitFetchOperation,
        started: Instant,
        started_at: u64,
    ) -> Result<ToolResult, ToolError> {
        let Some(remote) = self.config.remotes.get(&args.remote) else {
            let meta = Meta {
                operation: operation.as_str().into(),
                remote: args.remote.clone(),
                ssh_host: "-".into(),
                repo: args.repo.clone(),
                approval: "not_required",
                source: "configured",
                url: None,
                discovery: None,
            };
            return Ok(self.finish_error(
                call_id,
                ctx,
                meta,
                GitFetchError::new(
                    GIT_NOT_CONFIGURED,
                    HostErrorCategory::InvalidRequest,
                    format!("remote id {:?} is not configured", args.remote),
                )
                .field("remote"),
                started,
                started_at,
            ));
        };
        let endpoint = match remote.endpoint(GitDirection::Fetch) {
            Ok(endpoint) => endpoint,
            Err(refusal) => {
                let meta = Meta {
                    operation: operation.as_str().into(),
                    remote: remote.id.clone(),
                    ssh_host: "-".into(),
                    repo: args.repo.clone(),
                    approval: "not_required",
                    source: remote.source.as_str(),
                    url: None,
                    discovery: None,
                };
                return Ok(self.finish_error(
                    call_id,
                    ctx,
                    meta,
                    refusal_error(refusal),
                    started,
                    started_at,
                ));
            }
        };
        let meta = Meta {
            operation: operation.as_str().into(),
            remote: remote.id.clone(),
            ssh_host: endpoint.ssh_host_label().into(),
            repo: args.repo.clone(),
            approval: if remote.is_discovered() {
                "required"
            } else {
                "not_required"
            },
            source: remote.source.as_str(),
            url: endpoint
                .discovery_facts()
                .map(|_| endpoint.url.text.clone()),
            discovery: endpoint.discovery_facts().cloned(),
        };
        if !self.config.platform_supported {
            return Ok(self.finish_error(
                call_id,
                ctx,
                meta,
                GitFetchError::new(
                    GIT_FETCH_FAILED,
                    HostErrorCategory::Unsupported,
                    "this platform has no supported host Git path",
                ),
                started,
                started_at,
            ));
        }
        let branch = match &args.branch {
            Some(branch) => match validate_branch_syntax(branch) {
                Ok(()) => Some(branch.clone()),
                Err(error) => {
                    return Ok(self.finish_error(call_id, ctx, meta, error, started, started_at));
                }
            },
            None => None,
        };
        let access = if operation == GitFetchOperation::Fetch {
            RepoAccess::Write
        } else {
            RepoAccess::Read
        };
        let repo = match resolve_existing_repo(&self.config.cwd, roots, &args.repo, access) {
            Ok(repo) => repo,
            Err(error) => {
                return Ok(self.finish_error(call_id, ctx, meta, error, started, started_at));
            }
        };
        let (_git_dir, objects) = match git_storage(&repo) {
            Ok(storage) => storage,
            Err(error) => {
                return Ok(self.finish_error(call_id, ctx, meta, error, started, started_at));
            }
        };
        let timeout_ms = match resolve_timeout(args.timeout_ms, endpoint.timeout_ms()) {
            Ok(timeout) => timeout,
            Err(error) => {
                return Ok(self.finish_error(call_id, ctx, meta, error, started, started_at));
            }
        };
        let timeout_ms = timeout_ms.min(ctx.limits.timeout_ms.max(1));
        let write_roots = writable_roots(roots);
        if let Some(error) = self.credential_error(endpoint, &write_roots) {
            return Ok(self.finish_error(call_id, ctx, meta, error, started, started_at));
        }
        let (Some(git), Some(ssh)) = (self.config.git.as_deref(), self.config.ssh.as_deref())
        else {
            return Ok(self.finish_error(
                call_id,
                ctx,
                meta,
                GitFetchError::new(
                    GIT_FETCH_FAILED,
                    HostErrorCategory::Unsupported,
                    "git or the host SSH client was not found",
                ),
                started,
                started_at,
            ));
        };
        let Some(ssh_command) = endpoint.ssh_command(ssh) else {
            return Ok(self.finish_error(
                call_id,
                ctx,
                meta,
                GitFetchError::new(
                    GIT_FETCH_FAILED,
                    HostErrorCategory::Unsupported,
                    "the SSH command cannot be represented for this profile",
                ),
                started,
                started_at,
            ));
        };
        let tmp = match self.tempdir() {
            Ok(tmp) => tmp,
            Err(error) => {
                return Ok(self.finish_error(call_id, ctx, meta, error, started, started_at));
            }
        };
        let host_path = std::env::var_os("PATH");
        let run = match operation {
            GitFetchOperation::Fetch => {
                if let Err(error) = init_temp_gitdir(git, tmp.path(), timeout_ms, ctx.cancel).await
                {
                    return self.handle_run_error(call_id, ctx, meta, error, started, started_at);
                }
                match fetch_environment(
                    tmp.path(),
                    &ssh_command,
                    endpoint.execution_home(tmp.path()),
                    host_path.as_deref(),
                    &self.allowed_protocols,
                    Some(&objects),
                ) {
                    Ok(environment) => {
                        run_fetch(
                            git,
                            &endpoint.url.text,
                            &remote.id,
                            &repo,
                            branch,
                            tmp.path(),
                            &environment,
                            timeout_ms,
                            ctx,
                        )
                        .await
                    }
                    Err(error) => Err(RunError::Failed(error)),
                }
            }
            GitFetchOperation::LsRemote => match prepare_temp_layout(tmp.path()) {
                Ok(()) => match fetch_environment(
                    tmp.path(),
                    &ssh_command,
                    endpoint.execution_home(tmp.path()),
                    host_path.as_deref(),
                    &self.allowed_protocols,
                    None,
                ) {
                    Ok(environment) => {
                        run_ls_remote(
                            git,
                            &endpoint.url.text,
                            branch,
                            tmp.path(),
                            &environment,
                            timeout_ms,
                            ctx,
                        )
                        .await
                    }
                    Err(error) => Err(RunError::Failed(error)),
                },
                Err(error) => Err(RunError::Failed(error)),
            },
            GitFetchOperation::Clone => unreachable!("clone is dispatched separately"),
        };
        match run {
            Ok(outcome) => {
                Ok(self.finish_success(call_id, ctx, meta, outcome, started, started_at))
            }
            Err(error) => self.handle_run_error(call_id, ctx, meta, error, started, started_at),
        }
    }

    async fn execute_clone(
        &self,
        call_id: ToolCallId,
        ctx: &CallCtx<'_>,
        roots: &EffectiveRoots,
        args: GitFetchArgs,
        started: Instant,
        started_at: u64,
    ) -> Result<ToolResult, ToolError> {
        let remote = self.config.remotes.get(&args.remote);
        let mut meta = Meta {
            operation: "clone".into(),
            remote: args.remote.clone(),
            ssh_host: remote
                .and_then(|remote| remote.endpoint(GitDirection::Fetch).ok())
                .map_or_else(|| "-".into(), |endpoint| endpoint.ssh_host_label().into()),
            repo: args.repo.clone(),
            approval: "required",
            source: remote.map_or("configured", |remote| remote.source.as_str()),
            url: None,
            discovery: None,
        };
        let Some(decision) = self.freeze.take(call_id) else {
            return Ok(self.finish_error(
                call_id,
                ctx,
                meta,
                GitFetchError::new(
                    GIT_FETCH_FAILED,
                    HostErrorCategory::ApprovalRequired,
                    "the clone was not approved; no frozen decision exists for this call",
                ),
                started,
                started_at,
            ));
        };
        let plan = match decision {
            GitFetchDecision::Planned(plan) => plan,
            GitFetchDecision::Refused(error) => {
                return Ok(self.finish_error(call_id, ctx, meta, error, started, started_at));
            }
            GitFetchDecision::NotRequired => {
                return Ok(self.finish_error(
                    call_id,
                    ctx,
                    meta,
                    GitFetchError::new(
                        GIT_FETCH_FAILED,
                        HostErrorCategory::ApprovalRequired,
                        "the clone was not approved",
                    ),
                    started,
                    started_at,
                ));
            }
        };
        meta.remote = plan.remote_id.clone();
        meta.ssh_host = plan.endpoint.ssh_host_label().into();
        meta.source = plan.source.as_str();
        meta.url = plan
            .endpoint
            .discovery_facts()
            .map(|_| plan.endpoint.url.text.clone());
        meta.discovery = plan.endpoint.discovery_facts().cloned();
        meta.repo = plan.repo.display().to_string();
        if !self.config.platform_supported {
            return Ok(self.finish_error(
                call_id,
                ctx,
                meta,
                GitFetchError::new(
                    GIT_FETCH_FAILED,
                    HostErrorCategory::Unsupported,
                    "this platform has no supported host Git path",
                ),
                started,
                started_at,
            ));
        }
        let Some(parent) = plan.repo.parent() else {
            return Ok(self.finish_error(
                call_id,
                ctx,
                meta,
                GitFetchError::new(
                    GIT_NOT_A_REPOSITORY,
                    HostErrorCategory::InvalidRequest,
                    "the clone target has no parent",
                ),
                started,
                started_at,
            ));
        };
        let parent = match fs::canonicalize(parent) {
            Ok(parent) => parent,
            Err(error) => {
                return Ok(self.finish_error(
                    call_id,
                    ctx,
                    meta,
                    GitFetchError::new(
                        GIT_NOT_A_REPOSITORY,
                        HostErrorCategory::InvalidRequest,
                        format!("the clone target parent no longer resolves: {error}"),
                    ),
                    started,
                    started_at,
                ));
            }
        };
        let write_roots = writable_roots(roots);
        if !write_roots
            .iter()
            .any(|root| parent.starts_with(fs::canonicalize(root).unwrap_or_else(|_| root.clone())))
        {
            return Ok(self.finish_error(
                call_id,
                ctx,
                meta,
                GitFetchError::new(
                    "git_path_outside_workspace",
                    HostErrorCategory::PolicyDenied,
                    "the clone target parent is outside every writable root",
                ),
                started,
                started_at,
            ));
        }
        if plan.repo.exists() {
            return Ok(self.finish_error(
                call_id,
                ctx,
                meta,
                GitFetchError::new(
                    GIT_TARGET_EXISTS,
                    HostErrorCategory::InvalidRequest,
                    "clone target already exists",
                ),
                started,
                started_at,
            ));
        }
        if let Some(error) = self.credential_error(&plan.endpoint, &write_roots) {
            return Ok(self.finish_error(call_id, ctx, meta, error, started, started_at));
        }
        let (Some(git), Some(ssh)) = (self.config.git.as_deref(), self.config.ssh.as_deref())
        else {
            return Ok(self.finish_error(
                call_id,
                ctx,
                meta,
                GitFetchError::new(
                    GIT_FETCH_FAILED,
                    HostErrorCategory::Unsupported,
                    "git or the host SSH client was not found",
                ),
                started,
                started_at,
            ));
        };
        let Some(ssh_command) = plan.endpoint.ssh_command(ssh) else {
            return Ok(self.finish_error(
                call_id,
                ctx,
                meta,
                GitFetchError::new(
                    GIT_FETCH_FAILED,
                    HostErrorCategory::Unsupported,
                    "the SSH command cannot be represented for this profile",
                ),
                started,
                started_at,
            ));
        };
        let timeout_ms = plan.timeout_ms.min(ctx.limits.timeout_ms.max(1));
        let tmp = match tempfile::Builder::new()
            .prefix("rsia-git-clone-")
            .tempdir_in(&parent)
        {
            Ok(tmp) => tmp,
            Err(error) => {
                return Ok(self.finish_error(
                    call_id,
                    ctx,
                    meta,
                    GitFetchError::new(
                        GIT_FETCH_FAILED,
                        HostErrorCategory::GitOperationFailed,
                        format!("the temporary clone directory could not be created: {error}"),
                    ),
                    started,
                    started_at,
                ));
            }
        };
        let run = match prepare_temp_layout(tmp.path()) {
            Ok(()) => match fetch_environment(
                tmp.path(),
                &ssh_command,
                plan.endpoint.execution_home(tmp.path()),
                std::env::var_os("PATH").as_deref(),
                &self.allowed_protocols,
                None,
            ) {
                Ok(environment) => {
                    run_clone(git, &plan, tmp.path(), &environment, timeout_ms, ctx).await
                }
                Err(error) => Err(RunError::Failed(error)),
            },
            Err(error) => Err(RunError::Failed(error)),
        };
        match run {
            Ok(outcome) => {
                let target = tmp.path().join("checkout");
                let renamed = match fs::rename(&target, &plan.repo) {
                    Ok(()) => Ok(()),
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::AlreadyExists
                                | std::io::ErrorKind::DirectoryNotEmpty
                        ) =>
                    {
                        Err(GitFetchError::new(
                            GIT_TARGET_EXISTS,
                            HostErrorCategory::InvalidRequest,
                            "clone target already exists",
                        ))
                    }
                    Err(error) => Err(GitFetchError::new(
                        GIT_FETCH_FAILED,
                        HostErrorCategory::GitOperationFailed,
                        format!("the clone target could not be put in place: {error}"),
                    )),
                };
                match renamed {
                    Ok(()) => {
                        Ok(self.finish_success(call_id, ctx, meta, outcome, started, started_at))
                    }
                    Err(error) => {
                        Ok(self.finish_error(call_id, ctx, meta, error, started, started_at))
                    }
                }
            }
            Err(error) => self.handle_run_error(call_id, ctx, meta, error, started, started_at),
        }
    }

    fn credential_error(
        &self,
        endpoint: &GitEndpoint,
        write_roots: &[PathBuf],
    ) -> Option<GitFetchError> {
        endpoint
            .validate_credentials(write_roots)
            .err()
            .map(|error| {
                GitFetchError::new(
                    super::plan::GIT_CREDENTIAL_MISSING,
                    HostErrorCategory::AuthenticationRequired,
                    error,
                )
                .field("ssh_host")
            })
    }

    fn tempdir(&self) -> Result<tempfile::TempDir, GitFetchError> {
        let mut builder = tempfile::Builder::new();
        builder.prefix("rsia-git-fetch-");
        match &self.temp_base {
            Some(base) => {
                fs::create_dir_all(base).map_err(|error| {
                    GitFetchError::new(
                        GIT_FETCH_FAILED,
                        HostErrorCategory::GitOperationFailed,
                        format!("the temporary directory base could not be created: {error}"),
                    )
                })?;
                builder.tempdir_in(base).map_err(|error| {
                    GitFetchError::new(
                        GIT_FETCH_FAILED,
                        HostErrorCategory::GitOperationFailed,
                        format!("the temporary directory could not be created: {error}"),
                    )
                })
            }
            None => builder.tempdir().map_err(|error| {
                GitFetchError::new(
                    GIT_FETCH_FAILED,
                    HostErrorCategory::GitOperationFailed,
                    format!("the temporary directory could not be created: {error}"),
                )
            }),
        }
    }

    fn handle_run_error(
        &self,
        call_id: ToolCallId,
        ctx: &CallCtx<'_>,
        meta: Meta,
        error: RunError,
        started: Instant,
        started_at: u64,
    ) -> Result<ToolResult, ToolError> {
        match error {
            RunError::Cancelled => {
                let outcome = Outcome::cancelled(duration_ms(started));
                self.record_audit(ctx, &meta, &outcome, started_at);
                Err(ToolError::Cancelled)
            }
            RunError::Failed(error) => {
                Ok(self.finish_error(call_id, ctx, meta, error, started, started_at))
            }
        }
    }

    fn finish_error(
        &self,
        call_id: ToolCallId,
        ctx: &CallCtx<'_>,
        meta: Meta,
        error: GitFetchError,
        started: Instant,
        started_at: u64,
    ) -> ToolResult {
        let outcome = Outcome::from_error(error, duration_ms(started));
        self.finish(call_id, ctx, meta, outcome, started_at)
    }

    fn finish_success(
        &self,
        call_id: ToolCallId,
        ctx: &CallCtx<'_>,
        meta: Meta,
        outcome: Outcome,
        started: Instant,
        started_at: u64,
    ) -> ToolResult {
        let _ = started;
        self.finish(call_id, ctx, meta, outcome, started_at)
    }

    fn finish(
        &self,
        call_id: ToolCallId,
        ctx: &CallCtx<'_>,
        meta: Meta,
        mut outcome: Outcome,
        started_at: u64,
    ) -> ToolResult {
        outcome.duration_ms = outcome.duration_ms.max(1);
        self.record_audit(ctx, &meta, &outcome, started_at);
        let output = render(&meta, &outcome);
        ToolResult::new(
            call_id,
            output,
            outcome.status != HostExecutionStatus::Succeeded,
        )
    }

    fn record_audit(&self, ctx: &CallCtx<'_>, meta: &Meta, outcome: &Outcome, started_at: u64) {
        let ended_at = now_ms();
        let discovery = meta.discovery.as_ref();
        self.config.audit.record(&GitFetchAuditRecord {
            request_id: ctx
                .tool_call_id
                .map(|id| id.to_string())
                .unwrap_or_default(),
            session_id: self.config.session_id.to_string(),
            turn_id: ctx.turn_id.map(|id| id.to_string()),
            tool_id: GIT_FETCH_ID.into(),
            operation: meta.operation.clone(),
            remote: meta.remote.clone(),
            source: meta.source.into(),
            url: meta.url.clone(),
            ssh_alias: discovery.map(|facts| facts.alias.clone()),
            hostname: discovery.map(|facts| facts.hostname.clone()),
            user: discovery.map(|facts| facts.user.clone()),
            port: discovery.map(|facts| facts.port),
            ssh_config_hash: discovery.map(|facts| facts.config_hash.clone()),
            ssh_host: meta.ssh_host.clone(),
            repo: meta.repo.clone(),
            branch: outcome.branch.clone(),
            commit: outcome.commit.clone(),
            approval: meta.approval.into(),
            credential_ref: if discovery.is_some() {
                "openssh_effective_config".into()
            } else {
                "host_identity_file".into()
            },
            started_at,
            ended_at,
            duration_ms: outcome.duration_ms,
            status: outcome.status,
            error: outcome.error.clone(),
            code: outcome.code.map(std::string::ToString::to_string),
            remote_outcome_unknown: outcome.remote_outcome_unknown,
        });
    }
}

fn refusal_error(refusal: &RemoteRefusal) -> GitFetchError {
    let category = if refusal.code == GIT_UNSUPPORTED {
        HostErrorCategory::Unsupported
    } else {
        HostErrorCategory::InvalidRequest
    };
    GitFetchError::new(refusal.code, category, refusal.message.clone()).field("remote")
}

fn error_result(
    call_id: ToolCallId,
    error: GitFetchError,
    elapsed: std::time::Duration,
) -> ToolResult {
    let outcome = Outcome::from_error(error, duration_ms_from(elapsed));
    let meta = Meta {
        operation: "fetch".into(),
        remote: "-".into(),
        ssh_host: "-".into(),
        repo: "-".into(),
        approval: "not_required",
        source: "configured",
        url: None,
        discovery: None,
    };
    ToolResult::new(call_id, render(&meta, &outcome), true)
}
