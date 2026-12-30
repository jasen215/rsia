//! The tool policy layer (spec 44): wire names, the schema subset, and the
//! frozen visible tool set.

pub mod builtin;
pub mod cron;
pub mod fs;
pub mod git;
pub mod goal;
pub mod meta;
pub mod output;
pub mod permission_request;
pub mod policy;
pub mod registry;
pub(crate) mod remediation;
pub mod schema;
pub mod shell;
pub mod ssh;
pub mod task;
pub mod todo;
pub mod turn;
pub mod wire;

pub use builtin::{
    BuiltinToolProvider, builtin_tool_specs, builtin_tool_specs_with_default_handoff,
};
pub use cron::cron_tool_specs;
pub use git::{
    GIT_FETCH_ID, GIT_FETCH_NAME, GIT_PUSH_ID, GIT_PUSH_NAME, GitFetchArgs, GitPushArgs,
    git_fetch_spec, git_push_spec,
};
pub use goal::{
    GOAL_CREATE_ID, GOAL_CREATE_NAME, GOAL_READ_ID, GOAL_READ_NAME, GOAL_TOOL_IDS, GOAL_UPDATE_ID,
    GOAL_UPDATE_NAME, GoalCreateArgs, GoalCreateError, GoalRejected, GoalRejectedReason,
    GoalToolFacts, GoalUpdateArgs, conflict_json, goal_create_spec, goal_read_spec,
    goal_tool_specs, goal_update_spec, rejection_json, validate_create, validate_update,
};
pub use meta::meta_tool_specs;
pub use permission_request::{
    MAX_PERMISSION_REQUEST_ENTRIES, PERMISSION_REQUEST_ID, PERMISSION_REQUEST_NAME,
    PermissionRequestAccess, PermissionRequestArgs, PermissionRequestEntry,
    PermissionRequestOutput, PermissionRequestRoot, entry_suggestion, permission_request_spec,
    render_output, request_summary,
};
pub use registry::{ToolRegistry, ToolView, VisibleTools};
pub use schema::{
    ArgsViolation, SchemaViolation, validate_args, validate_call_args, validate_tool_schema,
};
pub use ssh::{SSH_EXEC_ID, SSH_EXEC_NAME, ssh_exec_spec};
pub use task::{
    TASK_COMPLETE_DESCRIPTION, TASK_COMPLETE_DESCRIPTION_VERSION, TASK_COMPLETE_ID,
    TASK_COMPLETE_NAME, TASK_DELEGATE_DESCRIPTION, TASK_DELEGATE_DESCRIPTION_VERSION,
    TASK_DELEGATE_ID, TASK_DELEGATE_NAME, task_complete_spec, task_delegate_spec, task_tool_specs,
};
pub use turn::{ToolDescription, ToolSummary, TurnToolSet};
pub use wire::*;

/// Decodes one tool's arguments, normalizing a decode failure to
/// `InvalidParams` with the frozen `args` field.
///
/// # Errors
///
/// Returns [`rsia_extension::ToolError::InvalidParams`] when `args` does not
/// match `T`.
pub fn parse_args<T: serde::de::DeserializeOwned>(
    args: serde_json::Value,
) -> Result<T, rsia_extension::ToolError> {
    serde_json::from_value(args).map_err(|error| rsia_extension::ToolError::InvalidParams {
        field: "args".into(),
        message: error.to_string(),
    })
}
