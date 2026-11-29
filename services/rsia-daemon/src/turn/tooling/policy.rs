//! The daemon's tool-policy hook for one turn (spec 44.1 §3.2).
//!
//! Routes approval and path checks to the owning fs or shell hook, and keeps
//! the always-exempt task and skill tools out of the approval prompt.

use rsia_core::context::skill_tool::SKILL_MANAGE_ID;
use rsia_core::permissions::EffectiveRoots;
use rsia_core::tools::fs::{FS_WRITE_ID, write::FsWritePolicyHook};
use rsia_core::tools::policy::{
    ApprovalContext, ApprovalNeed, ApprovalRequestMeta, HookFacts, PathCheck, ToolPolicyHook,
};
use rsia_core::tools::shell::{SHELL_EXEC_ID, ShellPolicyHook};
use rsia_core::tools::task::{TASK_COMPLETE_ID, TASK_DELEGATE_ID};
use rsia_extension::ToolCall;

use crate::turn::tooling_hooks::fs_path_checks;

/// Routes a call's approval and path checks to the owning tool hook.
pub(crate) struct DaemonPolicyHook {
    fs: FsWritePolicyHook,
    shell: ShellPolicyHook,
}

impl DaemonPolicyHook {
    /// Pairs the fs and shell hooks one turn's gate routes through.
    pub(crate) fn new(fs: FsWritePolicyHook, shell: ShellPolicyHook) -> Self {
        Self { fs, shell }
    }
}

impl ToolPolicyHook for DaemonPolicyHook {
    fn approval_need(
        &self,
        call: &ToolCall,
        ctx: &rsia_core::context::turn_context::TurnContext,
    ) -> ApprovalNeed {
        match call.tool_id.as_str() {
            FS_WRITE_ID => self.fs.approval_need(call, ctx),
            SHELL_EXEC_ID => self.shell.approval_need(call, ctx),
            _ => ApprovalNeed::NotRequired,
        }
    }

    fn path_checks(
        &self,
        call: &ToolCall,
        ctx: &rsia_core::context::turn_context::TurnContext,
    ) -> Vec<PathCheck> {
        match call.tool_id.as_str() {
            FS_WRITE_ID => self.fs.path_checks(call, ctx),
            SHELL_EXEC_ID => self.shell.path_checks(call, ctx),
            other => fs_path_checks(other, call).unwrap_or_default(),
        }
    }

    fn approval_context(
        &self,
        call: &ToolCall,
        ctx: &rsia_core::context::turn_context::TurnContext,
    ) -> ApprovalContext {
        match call.tool_id.as_str() {
            FS_WRITE_ID => self.fs.approval_context(call, ctx),
            SHELL_EXEC_ID => self.shell.approval_context(call, ctx),
            _ => ApprovalContext {
                need: ApprovalNeed::NotRequired,
                meta: ApprovalRequestMeta::none(),
                command: None,
                command_display: None,
            },
        }
    }

    fn approval_context_with_roots(
        &self,
        call: &ToolCall,
        ctx: &rsia_core::context::turn_context::TurnContext,
        roots: &EffectiveRoots,
    ) -> ApprovalContext {
        match call.tool_id.as_str() {
            SHELL_EXEC_ID => self.shell.approval_context_with_roots(call, ctx, roots),
            _ => self.approval_context(call, ctx),
        }
    }

    fn hook_facts(
        &self,
        call: &ToolCall,
        ctx: &rsia_core::context::turn_context::TurnContext,
        roots: &EffectiveRoots,
    ) -> HookFacts {
        match call.tool_id.as_str() {
            SHELL_EXEC_ID => self.shell.hook_facts(call, ctx, roots),
            _ => HookFacts {
                context: self.approval_context(call, ctx),
                paths: self.path_checks(call, ctx),
                containment: None,
                rule_ids: Vec::new(),
            },
        }
    }

    fn always_exempt(
        &self,
        call: &ToolCall,
        _ctx: &rsia_core::context::turn_context::TurnContext,
    ) -> bool {
        matches!(
            call.tool_id.as_str(),
            SKILL_MANAGE_ID | TASK_DELEGATE_ID | TASK_COMPLETE_ID
        )
    }
}
