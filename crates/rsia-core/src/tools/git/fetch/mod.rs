//! The `git.fetch` tool (spec 260): host Git SSH reads and clone.
//!
//! The tool spec, request validation, repository and target resolution,
//! isolated execution, policy hooks, and audit facts live in the submodules.

pub mod audit;
pub mod exec;
pub mod hook;
pub mod plan;
pub mod run;
pub mod spec;
pub mod tool;

pub use audit::{GitFetchAuditRecord, GitFetchAuditSink, NoopGitFetchAudit};
pub use hook::{GIT_FETCH_CLONE_APPROVAL_CODE, GitFetchPolicyHook, GitFetchPreExecution};
pub use tool::{GitFetchTool, GitFetchToolConfig};

pub use plan::{
    GIT_FETCH_FAILED, GIT_FETCH_TIMEOUT, GIT_INVALID_OPERATION, GIT_TARGET_EXISTS,
    GitFetchDecision, GitFetchError, GitFetchFreeze, GitFetchPlan, RepoAccess, parse_operation,
    resolve_clone_target, resolve_existing_repo, resolve_timeout, validate_branch_syntax,
};
pub use spec::{
    GIT_FETCH_ID, GIT_FETCH_MAX_OUTPUT_BYTES, GIT_FETCH_NAME, GitFetchArgs, GitFetchOperation,
    git_fetch_spec,
};
