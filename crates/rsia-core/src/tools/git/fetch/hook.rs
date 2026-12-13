//! Daemon-facing approval and precondition hooks for `git.fetch`
//! (spec 260 §5-§6).
//!
//! An explicit remote prompts only for clone. A discovered remote prompts for
//! fetch, ls-remote, and clone, and no prompt can be remembered. The
//! precondition refuses an unsafe request before the tool can spawn Git or
//! create a directory.

use std::sync::Arc;

use rsia_extension::{ToolCall, ToolSpec};
use rsia_protocol::{ErrorCode, WorkspaceTrust};

use crate::config::SecurityProfile;
use crate::context::turn_context::TurnContext;
use crate::permissions::EffectiveRoots;
use crate::tools::git::plan::GIT_UNSUPPORTED;
use crate::tools::git::remote::{
    GitDestination, GitDirection, GitEndpoint, HostGitRemote, RemoteRefusal, RemoteSource,
};
use crate::tools::policy::{
    Access, ApprovalContext, ApprovalNeed, ApprovalReason, PathCheck, PolicyError,
    PreExecutionPolicy, ToolPolicyHook,
};

use super::plan::{
    GIT_INVALID_BRANCH, GIT_INVALID_OPERATION, GIT_NOT_A_REPOSITORY, GIT_NOT_CONFIGURED,
    GIT_TARGET_EXISTS, GitFetchError, RepoAccess, parse_operation, resolve_clone_target,
    resolve_existing_repo, resolve_timeout, validate_branch_syntax,
};
use super::spec::{GIT_FETCH_ID, GitFetchArgs, GitFetchOperation};
use super::tool::{GitFetchTool, GitFetchToolConfig};

/// The approval reason code an explicit clone prompt carries.
pub const GIT_FETCH_CLONE_APPROVAL_CODE: &str = "git_fetch_clone";
/// The approval reason code a discovered fetch or ls-remote prompt carries.
pub const GIT_FETCH_DISCOVERED_APPROVAL_CODE: &str = "git_fetch_discovered";

/// Routes `git.fetch` approval and path checks to the fetch tool.
pub struct GitFetchPolicyHook {
    config: Arc<GitFetchToolConfig>,
    tool: Arc<GitFetchTool>,
}

impl GitFetchPolicyHook {
    /// Pair the hook with the turn's fetch tool.
    #[must_use]
    pub fn new(config: Arc<GitFetchToolConfig>, tool: Arc<GitFetchTool>) -> Self {
        Self { config, tool }
    }

    /// The approval need without a frozen root view.
    #[must_use]
    pub fn approval_need_for(&self, call: &ToolCall) -> ApprovalNeed {
        let Some(args) = parse_args(call) else {
            return ApprovalNeed::NotRequired;
        };
        let Ok(operation) = parse_operation(&args.operation) else {
            return ApprovalNeed::NotRequired;
        };
        let Some(remote) = self.config.remotes.get(&args.remote) else {
            return ApprovalNeed::NotRequired;
        };
        if remote.is_discovered() {
            let Ok(endpoint) = remote.endpoint(GitDirection::Fetch) else {
                return ApprovalNeed::NotRequired;
            };
            return required_with_code(
                GIT_FETCH_DISCOVERED_APPROVAL_CODE,
                &discovered_summary(operation, &args.repo, remote, endpoint),
            )
            .need;
        }
        if operation != GitFetchOperation::Clone {
            return ApprovalNeed::NotRequired;
        }
        let Ok(endpoint) = remote.endpoint(GitDirection::Fetch) else {
            return ApprovalNeed::NotRequired;
        };
        let GitDestination::Profile(profile) = &endpoint.destination else {
            return ApprovalNeed::NotRequired;
        };
        required(&format!(
            "clone {} into {} from {} (ssh_host={})",
            endpoint.url.text, args.repo, remote.id, profile.id
        ))
        .need
    }

    /// The approval context without a frozen root view.
    ///
    /// It never writes the freeze slot; only the roots-aware entry can freeze a
    /// clone target.
    #[must_use]
    pub fn approval_context_for(&self, call: &ToolCall) -> ApprovalContext {
        ApprovalContext {
            need: self.approval_need_for(call),
            ..ApprovalContext::not_required()
        }
    }

    /// Freeze a clone and describe the prompt the operator sees.
    #[must_use]
    pub fn approval_context_with_roots_for(
        &self,
        call: &ToolCall,
        roots: &EffectiveRoots,
    ) -> ApprovalContext {
        let Some(args) = parse_args(call) else {
            return ApprovalContext::not_required();
        };
        let Ok(operation) = parse_operation(&args.operation) else {
            return ApprovalContext::not_required();
        };
        let Some(remote) = self.config.remotes.get(&args.remote) else {
            return ApprovalContext::not_required();
        };
        if remote.is_discovered() && operation != GitFetchOperation::Clone {
            let Ok(endpoint) = remote.endpoint(GitDirection::Fetch) else {
                return ApprovalContext::not_required();
            };
            return required_with_code(
                GIT_FETCH_DISCOVERED_APPROVAL_CODE,
                &discovered_summary(operation, &args.repo, remote, endpoint),
            );
        }
        if operation != GitFetchOperation::Clone {
            return ApprovalContext::not_required();
        }
        match self.tool.freeze(call.id, &args, roots) {
            super::plan::GitFetchDecision::Planned(plan) => required(&plan.approval_summary()),
            super::plan::GitFetchDecision::Refused(_)
            | super::plan::GitFetchDecision::NotRequired => ApprovalContext::not_required(),
        }
    }

    /// The path one call names.
    #[must_use]
    pub fn path_checks_for(&self, call: &ToolCall) -> Vec<PathCheck> {
        let Some(args) = parse_args(call) else {
            return Vec::new();
        };
        let Ok(operation) = parse_operation(&args.operation) else {
            return Vec::new();
        };
        vec![PathCheck {
            path: args.repo,
            access: if operation == GitFetchOperation::Clone {
                Access::Write
            } else {
                Access::Read
            },
            escalated: false,
        }]
    }
}

impl ToolPolicyHook for GitFetchPolicyHook {
    fn approval_need(&self, call: &ToolCall, _ctx: &TurnContext) -> ApprovalNeed {
        self.approval_need_for(call)
    }

    fn approval_context(&self, call: &ToolCall, _ctx: &TurnContext) -> ApprovalContext {
        self.approval_context_for(call)
    }

    fn approval_context_with_roots(
        &self,
        call: &ToolCall,
        _ctx: &TurnContext,
        roots: &EffectiveRoots,
    ) -> ApprovalContext {
        self.approval_context_with_roots_for(call, roots)
    }

    fn path_checks(&self, call: &ToolCall, _ctx: &TurnContext) -> Vec<PathCheck> {
        self.path_checks_for(call)
    }

    fn always_exempt(&self, _call: &ToolCall, _ctx: &TurnContext) -> bool {
        false
    }
}

/// The pre-execution refusal for `git.fetch`.
pub struct GitFetchPreExecution {
    config: Arc<GitFetchToolConfig>,
}

impl GitFetchPreExecution {
    /// Freeze the daemon config the checks read.
    #[must_use]
    pub fn from_config(config: Arc<GitFetchToolConfig>) -> Self {
        Self { config }
    }

    /// Refuse one call before the gate asks for approval.
    ///
    /// # Errors
    ///
    /// Returns a [`PolicyError`] for a platform, argument, remote, credential,
    /// trust, profile, or root failure. It never runs Git or creates a path.
    pub fn check_call(
        &self,
        call: &ToolCall,
        _spec: &ToolSpec,
        ctx: &TurnContext,
        roots: Option<&EffectiveRoots>,
    ) -> Result<(), PolicyError> {
        if call.tool_id.as_str() != GIT_FETCH_ID {
            return Ok(());
        }
        if !self.config.platform_supported || self.config.git.is_none() || self.config.ssh.is_none()
        {
            return Err(PolicyError::pre_execution(
                ErrorCode::ToolFailed,
                "this platform has no supported host Git path".into(),
                serde_json::json!({ "category": "unsupported" }),
            ));
        }
        let args = parse_args(call).ok_or_else(|| PolicyError::InvalidParams {
            field: "args".into(),
        })?;
        self.check_request(&args, ctx.workspace_trust(), ctx.permission_preset(), roots)
    }

    /// The policy decision over explicit frozen facts.
    fn check_request(
        &self,
        args: &GitFetchArgs,
        trust: WorkspaceTrust,
        preset: &str,
        roots: Option<&EffectiveRoots>,
    ) -> Result<(), PolicyError> {
        let operation = parse_operation(&args.operation).map_err(|error| {
            PolicyError::pre_execution(
                ErrorCode::InvalidParams,
                error.message,
                serde_json::json!({
                    "category": "invalid_request",
                    "field": "operation",
                    "code": error.code,
                }),
            )
        })?;
        let Some(remote) = self.config.remotes.get(&args.remote) else {
            return Err(PolicyError::pre_execution(
                ErrorCode::Forbidden,
                format!("remote id {:?} is not configured", args.remote),
                serde_json::json!({
                    "category": "policy_denied",
                    "field": "remote",
                    "code": GIT_NOT_CONFIGURED,
                }),
            ));
        };
        let endpoint = remote
            .endpoint(GitDirection::Fetch)
            .map_err(refusal_error)?;
        if let Some(branch) = &args.branch {
            validate_branch_syntax(branch).map_err(map_fetch_error)?;
        }
        resolve_timeout(args.timeout_ms, endpoint.timeout_ms()).map_err(map_fetch_error)?;
        if let GitDestination::Profile(profile) = &endpoint.destination {
            profile
                .validate_outside(&self.config.write_roots)
                .map_err(|error| {
                    PolicyError::pre_execution(
                        ErrorCode::Forbidden,
                        error.to_string(),
                        serde_json::json!({
                            "category": "policy_denied",
                            "field": "ssh_host",
                        }),
                    )
                })?;
            profile.validate_files().map_err(|error| {
                PolicyError::pre_execution(
                    ErrorCode::ToolFailed,
                    error.to_string(),
                    serde_json::json!({
                        "category": "git_credential_missing",
                        "field": "ssh_host",
                    }),
                )
            })?;
        }
        if operation != GitFetchOperation::LsRemote {
            if trust != WorkspaceTrust::Trusted {
                return Err(PolicyError::pre_execution(
                    ErrorCode::Forbidden,
                    "a fetch or clone requires a trusted workspace".into(),
                    serde_json::json!({ "category": "policy_denied" }),
                ));
            }
            if !SecurityProfile::parse(preset)
                .is_some_and(|profile| profile >= SecurityProfile::WorkspaceWrite)
            {
                return Err(PolicyError::pre_execution(
                    ErrorCode::Forbidden,
                    "a fetch or clone requires workspace write".into(),
                    serde_json::json!({ "category": "policy_denied" }),
                ));
            }
        }
        if let Some(roots) = roots {
            match operation {
                GitFetchOperation::Fetch => {
                    resolve_existing_repo(&self.config.cwd, roots, &args.repo, RepoAccess::Write)
                        .map_err(map_fetch_error)?;
                }
                GitFetchOperation::LsRemote => {
                    resolve_existing_repo(&self.config.cwd, roots, &args.repo, RepoAccess::Read)
                        .map_err(map_fetch_error)?;
                }
                GitFetchOperation::Clone => {
                    resolve_clone_target(&self.config.cwd, roots, &args.repo)
                        .map_err(map_fetch_error)?;
                }
            }
        }
        Ok(())
    }
}

impl PreExecutionPolicy for GitFetchPreExecution {
    fn check(
        &self,
        call: &ToolCall,
        spec: &ToolSpec,
        ctx: &TurnContext,
    ) -> Result<(), PolicyError> {
        self.check_call(call, spec, ctx, None)
    }

    fn check_with_roots(
        &self,
        call: &ToolCall,
        spec: &ToolSpec,
        ctx: &TurnContext,
        roots: &EffectiveRoots,
    ) -> Result<(), PolicyError> {
        self.check_call(call, spec, ctx, Some(roots))
    }
}

fn parse_args(call: &ToolCall) -> Option<GitFetchArgs> {
    serde_json::from_value(call.args.clone()).ok()
}

fn required(summary: &str) -> ApprovalContext {
    required_with_code(GIT_FETCH_CLONE_APPROVAL_CODE, summary)
}

fn required_with_code(code: &str, summary: &str) -> ApprovalContext {
    ApprovalContext {
        need: ApprovalNeed::Required {
            reason: ApprovalReason {
                code: code.into(),
                summary: summary.into(),
            },
            rememberable: false,
        },
        ..ApprovalContext::not_required()
    }
}

fn discovered_summary(
    operation: GitFetchOperation,
    repo: &str,
    remote: &HostGitRemote,
    endpoint: &GitEndpoint,
) -> String {
    let Some(destination) = endpoint.discovery_facts() else {
        return format!("{} remote {}", operation.as_str(), remote.id);
    };
    let prefix = if operation == GitFetchOperation::Clone {
        format!("clone into {repo}")
    } else {
        operation.as_str().to_owned()
    };
    format!(
        "{prefix} remote {} url {} ssh {} -> {}:{} user {} source {}",
        remote.id,
        endpoint.url.text,
        destination.alias,
        destination.hostname,
        destination.port,
        destination.user,
        RemoteSource::Discovered.as_str()
    )
}

fn refusal_error(refusal: &RemoteRefusal) -> PolicyError {
    let (code, category) = if refusal.code == GIT_UNSUPPORTED {
        (ErrorCode::ToolFailed, "unsupported")
    } else {
        (ErrorCode::Forbidden, "invalid_request")
    };
    PolicyError::pre_execution(
        code,
        refusal.message.clone(),
        serde_json::json!({
            "category": category,
            "field": "remote",
            "code": refusal.code,
        }),
    )
}

fn map_fetch_error(error: GitFetchError) -> PolicyError {
    let invalid = matches!(
        error.code,
        GIT_INVALID_BRANCH | GIT_INVALID_OPERATION | GIT_NOT_A_REPOSITORY | GIT_TARGET_EXISTS
    );
    let code = if invalid {
        ErrorCode::InvalidParams
    } else {
        ErrorCode::Forbidden
    };
    PolicyError::pre_execution(
        code,
        error.message,
        serde_json::json!({
            "category": error.category.as_str(),
            "code": error.code,
            "field": error.field,
        }),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use crate::config::{GitUrl, ResolvedGitRemote, ResolvedSshHost};
    use crate::domain::WorkspaceRoot;
    use crate::permissions::EffectiveRoots;
    use crate::tools::git::remote::{
        EndpointState, GitDestination, GitEndpoint, HostGitRemote, SshDestination,
    };
    use crate::tools::git::{GitFetchFreeze, GitFetchTool, GitFetchToolConfig, NoopGitFetchAudit};
    use crate::tools::policy::{ApprovalNeed, PolicyError};
    use rsia_extension::{ToolCall, ToolId};
    use rsia_protocol::{ErrorCode, RootMode, SessionId, ToolCallId, WorkspaceTrust};

    use super::{GitFetchPolicyHook, GitFetchPreExecution};

    struct Fixture {
        _temp: tempfile::TempDir,
        root: PathBuf,
        hook: GitFetchPolicyHook,
        pre: GitFetchPreExecution,
    }

    fn credentials(root: &Path) -> (PathBuf, PathBuf) {
        let directory = root
            .parent()
            .expect("a parent")
            .join("fetch-hook-credentials");
        std::fs::create_dir_all(&directory).expect("credential directory");
        let identity = directory.join("id_ed25519");
        let known = directory.join("known_hosts");
        std::fs::write(&identity, b"PRIVATE KEY\n").expect("identity");
        std::fs::write(&known, b"host ssh-ed25519 AAAA\n").expect("known hosts");
        (identity, known)
    }

    fn fixture() -> Fixture {
        let temp = tempfile::tempdir().expect("a temporary directory");
        let root = std::fs::canonicalize(temp.path()).expect("a canonical path");
        let (identity, known) = credentials(&root);
        let remote = ResolvedGitRemote {
            id: "origin".into(),
            url: GitUrl {
                text: "git@example.invalid:owner/repo.git".into(),
                host: "example.invalid".into(),
                port: 22,
                user: "git".into(),
                path: "owner/repo.git".into(),
            },
            ssh_host: ResolvedSshHost {
                id: "local".into(),
                address: "example.invalid".into(),
                user: "git".into(),
                port: 22,
                identity_file: identity,
                known_hosts: known,
                timeout_ms: 30_000,
            },
        };
        fixture_with(
            temp,
            root,
            BTreeMap::from([("origin".into(), HostGitRemote::configured(remote))]),
        )
    }

    fn discovered_fixture() -> Fixture {
        let temp = tempfile::tempdir().expect("a temporary directory");
        let root = std::fs::canonicalize(temp.path()).expect("a canonical path");
        let endpoint = GitEndpoint {
            url: GitUrl {
                text: "git@github.test:owner/repo.git".into(),
                host: "github.test".into(),
                port: 22,
                user: "git".into(),
                path: "owner/repo.git".into(),
            },
            destination: GitDestination::Effective(SshDestination {
                alias: "github.test".into(),
                hostname: "github.com".into(),
                user: "git".into(),
                port: 2222,
                config_hash: "03ada86a".into(),
                home: root.clone(),
            }),
        };
        fixture_with(
            temp,
            root,
            BTreeMap::from([(
                "origin".into(),
                HostGitRemote::discovered(
                    "origin".into(),
                    EndpointState::Ready(endpoint.clone()),
                    EndpointState::Ready(endpoint),
                ),
            )]),
        )
    }

    fn fixture_with(
        temp: tempfile::TempDir,
        root: PathBuf,
        remotes: BTreeMap<String, HostGitRemote>,
    ) -> Fixture {
        std::fs::create_dir_all(root.join("repo/.git/objects")).expect("a checkout");
        let config = Arc::new(GitFetchToolConfig {
            remotes: Arc::new(remotes),
            cwd: root.clone(),
            git: Some(PathBuf::from("/usr/bin/git")),
            ssh: Some(PathBuf::from("/usr/bin/ssh")),
            platform_supported: true,
            write_roots: vec![root.clone()],
            session_id: SessionId::new(),
            audit: Arc::new(NoopGitFetchAudit),
        });
        let freeze = Arc::new(GitFetchFreeze::default());
        let tool = Arc::new(GitFetchTool::new(Arc::clone(&config), freeze));
        Fixture {
            _temp: temp,
            root,
            hook: GitFetchPolicyHook::new(Arc::clone(&config), tool),
            pre: GitFetchPreExecution::from_config(config),
        }
    }

    fn roots(root: &Path) -> EffectiveRoots {
        EffectiveRoots {
            workspace: vec![WorkspaceRoot {
                path: root.to_path_buf(),
                mode: RootMode::Rw,
                primary: true,
            }],
            ..EffectiveRoots::default()
        }
    }

    fn call(args: serde_json::Value) -> ToolCall {
        ToolCall::new(
            ToolCallId::new(),
            ToolId::new("git.fetch").expect("a static id"),
            args,
        )
    }

    #[test]
    fn a_clone_requires_an_unrememberable_approval() {
        let fixture = fixture();
        let call = call(serde_json::json!({
            "operation": "clone",
            "repo": "checkout",
            "remote": "origin",
            "branch": "main"
        }));
        let context = fixture
            .hook
            .approval_context_with_roots_for(&call, &roots(&fixture.root));
        let ApprovalNeed::Required {
            reason,
            rememberable,
        } = context.need
        else {
            panic!("a clone must require approval");
        };
        assert_eq!(reason.code, "git_fetch_clone");
        assert!(!rememberable);
        assert!(reason.summary.contains("clone"));
        assert!(reason.summary.contains("origin"));
        assert!(reason.summary.contains("local"));
        assert!(reason.summary.contains("checkout"));
    }

    #[test]
    fn a_fetch_or_ls_remote_does_not_prompt() {
        let fixture = fixture();
        for operation in ["fetch", "ls_remote"] {
            let call = call(serde_json::json!({
                "operation": operation,
                "repo": "repo",
                "remote": "origin"
            }));
            assert_eq!(
                fixture.hook.approval_need_for(&call),
                ApprovalNeed::NotRequired
            );
            assert_eq!(
                fixture.hook.approval_context_for(&call).need,
                ApprovalNeed::NotRequired
            );
        }
    }

    #[test]
    fn a_refused_clone_does_not_prompt() {
        let fixture = fixture();
        std::fs::create_dir_all(fixture.root.join("checkout")).expect("existing target");
        let call = call(serde_json::json!({
            "operation": "clone",
            "repo": "checkout",
            "remote": "origin"
        }));
        let context = fixture
            .hook
            .approval_context_with_roots_for(&call, &roots(&fixture.root));
        assert_eq!(context.need, ApprovalNeed::NotRequired);
    }

    #[test]
    fn every_operation_on_a_discovered_remote_requires_approval() {
        let fixture = discovered_fixture();
        for operation in ["fetch", "ls_remote", "clone"] {
            let call = call(serde_json::json!({
                "operation": operation,
                "repo": "repo",
                "remote": "origin"
            }));
            let context = fixture.hook.approval_context_for(&call);
            assert!(
                matches!(
                    context.need,
                    ApprovalNeed::Required {
                        rememberable: false,
                        ..
                    }
                ),
                "{operation}: {:?}",
                context.need
            );
        }
    }

    #[test]
    fn an_explicit_fetch_still_needs_no_approval() {
        let fixture = fixture();
        for operation in ["fetch", "ls_remote"] {
            let call = call(serde_json::json!({
                "operation": operation,
                "repo": "repo",
                "remote": "origin"
            }));
            assert_eq!(
                fixture.hook.approval_need_for(&call),
                ApprovalNeed::NotRequired
            );
        }
    }

    #[test]
    fn a_discovered_fetch_summary_names_the_effective_destination() {
        let fixture = discovered_fixture();
        let call = call(serde_json::json!({
            "operation": "fetch",
            "repo": "repo",
            "remote": "origin"
        }));
        let ApprovalNeed::Required { reason, .. } = fixture.hook.approval_context_for(&call).need
        else {
            panic!("expected approval");
        };
        assert_eq!(reason.code, "git_fetch_discovered");
        for expected in [
            "remote origin",
            "url git@github.test:owner/repo.git",
            "ssh github.test -> github.com:2222",
            "user git",
            "source git-remote+ssh-g",
        ] {
            assert!(
                reason.summary.contains(expected),
                "missing {expected}: {}",
                reason.summary
            );
        }
    }

    #[test]
    fn a_read_only_or_untrusted_turn_refuses_writes() {
        let fixture = fixture();
        let args = super::GitFetchArgs {
            operation: "fetch".into(),
            repo: "repo".into(),
            remote: "origin".into(),
            branch: Some("main".into()),
            timeout_ms: None,
        };
        let error = fixture
            .pre
            .check_request(&args, WorkspaceTrust::Trusted, "read-only", None)
            .expect_err("read-only must refuse a fetch");
        assert_eq!(error.code(), ErrorCode::Forbidden);
        let error = fixture
            .pre
            .check_request(&args, WorkspaceTrust::Untrusted, "workspace-write", None)
            .expect_err("untrusted must refuse a fetch");
        assert_eq!(error.code(), ErrorCode::Forbidden);
    }

    #[test]
    fn an_unregistered_remote_is_refused_before_approval() {
        let fixture = fixture();
        let args = super::GitFetchArgs {
            operation: "fetch".into(),
            repo: "repo".into(),
            remote: "missing".into(),
            branch: None,
            timeout_ms: None,
        };
        let error = fixture
            .pre
            .check_request(&args, WorkspaceTrust::Trusted, "workspace-write", None)
            .expect_err("an unknown remote must be refused");
        assert_eq!(error.code(), ErrorCode::Forbidden);
        assert_eq!(error.details()["category"], "policy_denied");
    }

    #[test]
    fn push_is_not_a_fetch_operation_before_approval() {
        let fixture = fixture();
        let call = call(serde_json::json!({
            "operation": "push",
            "repo": "repo",
            "remote": "origin"
        }));
        assert_eq!(
            fixture.hook.approval_need_for(&call),
            ApprovalNeed::NotRequired
        );
        let args = super::GitFetchArgs {
            operation: "push".into(),
            repo: "repo".into(),
            remote: "origin".into(),
            branch: None,
            timeout_ms: None,
        };
        let error = fixture
            .pre
            .check_request(&args, WorkspaceTrust::Trusted, "workspace-write", None)
            .expect_err("push must be refused");
        assert!(matches!(
            error,
            PolicyError::PreExecution {
                code: ErrorCode::InvalidParams,
                ..
            }
        ));
    }
}
