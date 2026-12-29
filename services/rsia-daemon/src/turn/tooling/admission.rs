//! Admission of one tool call into the concurrent segment (spec 44.4 §4.1,
//! spec 52.8 §3 rule 1).
//!
//! Only a whitelisted builtin whose pre-approval says `NotRequired` takes a
//! pool slot. Every other call is a barrier: one outside the whitelist is
//! refused before any evaluation, and a whitelisted call that needs approval
//! is handed to the serial path, which evaluates it once more.
//!
//! `shell.exec` is the one member whose pool slot also depends on the hook's
//! overlap fact: when the criteria do not hold (or the fact is missing) an
//! allowed call becomes `Serial`, which stops filling the segment and keeps
//! the frozen pre-approval for the serial path; a refused call becomes
//! `Refused`, which stops the segment and keeps the refusal, so the
//! pre-approval that ran the shell precondition once is not run a second time
//! (its `Blocked` audit line would be written twice). No other member reads
//! `overlap`, so the `HookFacts` default cannot turn a 44.4 whitelist member
//! into a barrier.

use rsia_core::context::skill_tool::SKILL_MANAGE_ID;
use rsia_core::tools::fs::{FS_LIST_ID, FS_READ_ID};
use rsia_core::tools::goal::GOAL_READ_ID;
use rsia_core::tools::policy::{ApprovalRequirement, OverlapAdmission, PreApproval, ToolFailure};
use rsia_core::tools::shell::SHELL_EXEC_ID;
use rsia_core::tools::task::TASK_DELEGATE_ID;
use rsia_runtime::ToolAdmission;

/// The builtin tools a concurrent segment may run together (spec 44.4 §4.2).
///
/// `skill.manage` has only `read` and `list` today; a v2 write action must be
/// admitted per action instead of by tool id. External and MCP tools stay
/// exclusive barriers, as do `tool.search`, `tool.describe` and
/// `session.search`. `shell.exec` enters admission only: the decision reads
/// the hook's overlap fact, and a call whose criteria do not hold (or whose
/// fact is missing) is a `Serial` barrier (spec 52.8 §3 rule 1).
const CONCURRENT_TOOL_IDS: [&str; 8] = [
    FS_READ_ID,
    FS_LIST_ID,
    SKILL_MANAGE_ID,
    GOAL_READ_ID,
    "cron.list",
    "cron.get",
    TASK_DELEGATE_ID,
    SHELL_EXEC_ID,
];

/// Whether one tool id may share a concurrent segment.
pub(super) fn is_concurrent_safe(tool_id: &str) -> bool {
    CONCURRENT_TOOL_IDS.contains(&tool_id)
}

/// Maps the pre-approval outcome of one whitelisted call to its admission.
pub(super) fn from_pre_approval(
    tool_id: &str,
    pre: Result<PreApproval, ToolFailure>,
) -> ToolAdmission {
    let pre = match pre {
        Ok(pre) => pre,
        Err(failure) if tool_id == SHELL_EXEC_ID => return ToolAdmission::Refused(failure),
        Err(_) => return ToolAdmission::Barrier,
    };
    if !matches!(pre.requirement, ApprovalRequirement::NotRequired { .. }) {
        return ToolAdmission::Barrier;
    }
    if tool_id == SHELL_EXEC_ID {
        return match pre.overlap {
            OverlapAdmission::Allow => ToolAdmission::Concurrent(pre),
            OverlapAdmission::Barrier(_) => ToolAdmission::Serial(pre),
        };
    }
    ToolAdmission::Concurrent(pre)
}
