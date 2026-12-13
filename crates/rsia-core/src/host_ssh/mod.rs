//! Shared host Git/SSH execution contract (spec 259).
//!
//! The backend specs (258, 260, 263) build their tools from these types and
//! constructors; this module never decides policy on its own.

pub mod approval;
pub mod audit;
pub mod capability;
pub mod command;
pub mod env;
pub mod request;
pub mod result;

pub use approval::{HostApprovalBinding, canonicalize_args};
pub use audit::HostAuditRecord;
pub use capability::capability_view;
pub use command::{
    discovered_git_ssh_command, git_ssh_command, posix_quote, resolve_ssh, ssh_exec_argv,
    validate_timeout,
};
pub use env::{non_interactive_git_env, non_interactive_git_env_with_home};
pub use request::{validate_remote_argv, validate_remote_cwd};
pub use result::{
    ExecutionTarget, HostErrorCategory, HostExecutionResult, HostExecutionStatus, HostRequestError,
    Transport, classify_ssh_failure,
};
