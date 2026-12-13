//! Host Git SSH tools: `git.push` (258) and `git.fetch` (260).

pub mod exec;
pub mod fetch;
pub mod plan;
pub mod push;
pub mod remote;
pub mod spec;

pub mod discovery;

pub use discovery::{
    DISCOVERY_COMMAND_TIMEOUT_MS, DiscoveryOptions, SSH_G_STDOUT_LIMIT, discover_remotes,
};
pub use fetch::{GIT_FETCH_CLONE_APPROVAL_CODE, GitFetchPolicyHook, GitFetchPreExecution};
pub use fetch::{
    GIT_FETCH_FAILED, GIT_FETCH_ID, GIT_FETCH_MAX_OUTPUT_BYTES, GIT_FETCH_NAME, GIT_FETCH_TIMEOUT,
    GIT_INVALID_OPERATION, GIT_TARGET_EXISTS, GitFetchArgs, GitFetchAuditRecord, GitFetchAuditSink,
    GitFetchDecision, GitFetchError, GitFetchFreeze, GitFetchOperation, GitFetchPlan, GitFetchTool,
    GitFetchToolConfig, NoopGitFetchAudit, RepoAccess, git_fetch_spec, parse_operation,
    resolve_clone_target, resolve_existing_repo, resolve_timeout, validate_branch_syntax,
};
pub use plan::{
    AUTHENTICATION_REQUIRED, GIT_CREDENTIAL_MISSING, GIT_INVALID_BRANCH, GIT_NOT_A_REPOSITORY,
    GIT_NOT_CONFIGURED, GIT_PATH_OUTSIDE_WORKSPACE, GIT_PUSH_FAILED, GIT_PUSH_REJECTED,
    GIT_PUSH_TIMEOUT, GIT_UNKNOWN_COMMIT, GIT_UNSUPPORTED, GitPushAuditRecord, GitPushAuditSink,
    GitPushDecision, GitPushError, GitPushFreeze, GitPushPlan, HOST_KEY_REJECTED, NoopGitPushAudit,
};
pub use push::GitPushTool;
pub use remote::{
    DISCOVERED_TIMEOUT_MS, EndpointState, GitDestination, GitDirection, GitEndpoint, HostGitRemote,
    RemoteRefusal, RemoteSource, SshDestination, merge_remotes,
};
pub use spec::{GIT_PUSH_ID, GIT_PUSH_MAX_OUTPUT_BYTES, GIT_PUSH_NAME, GitPushArgs, git_push_spec};

/// Resolve the host Git program the same way `git.push` does.
///
/// The process environment wins; the client environment is a fallback because
/// it may carry a PATH the daemon process did not inherit.
#[must_use]
pub fn host_git(client_env: Option<&rsia_extension::ClientEnv>) -> Option<std::path::PathBuf> {
    let from_process = crate::sandbox::HostTools::from_process_env().0.git;
    from_process.or_else(|| {
        let path = client_env?.path.as_deref()?;
        crate::sandbox::HostTools::resolve(Some(std::ffi::OsStr::new(path)))
            .0
            .git
    })
}
