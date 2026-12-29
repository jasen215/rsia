//! The `shell.session` policy and pre-execution hooks (spec 52.1 §3 rule 2, D8,
//! D9).
//!
//! `write` is the only action that needs approval (rule 2: a write is a fresh
//! operation on a target, so it asks every time); `read`, `wait`, `kill`,
//! `close`, and `list` act on this turn's own process sessions and ask
//! nothing. The schema in this slice has no `write` action, so that branch is
//! reached only once the write slice lands. The precondition refuses a malformed
//! argument object before approval is consulted, so a broken call never
//! prompts.

use rsia_extension::{ToolCall, ToolSpec};

use crate::context::turn_context::TurnContext;
use crate::permissions::EffectiveRoots;
use crate::tools::policy::PreExecutionPolicy;
use crate::tools::policy::error::PolicyError;
use crate::tools::policy::hook::{HookFacts, OverlapAdmission, ToolPolicyHook};
use crate::tools::policy::types::{
    ApprovalContext, ApprovalNeed, ApprovalReason, ApprovalRequestMeta,
};

use super::error::SessionError;
use super::spec::{SHELL_SESSION_ID, ShellSessionArgs};

/// Requires approval for `shell.session` `write` and nothing else.
pub struct ShellSessionPolicyHook;

impl ShellSessionPolicyHook {
    /// Whether this call is a `write` action.
    fn is_write(call: &ToolCall) -> bool {
        call.tool_id.as_str() == SHELL_SESSION_ID
            && call.args.get("action").and_then(serde_json::Value::as_str) == Some("write")
    }
}

impl ToolPolicyHook for ShellSessionPolicyHook {
    fn approval_need(&self, call: &ToolCall, _ctx: &TurnContext) -> ApprovalNeed {
        if !Self::is_write(call) {
            return ApprovalNeed::NotRequired;
        }
        let Ok(reason) = ApprovalReason::new(
            "shell_session_write",
            "send input to a process session's stdin",
        ) else {
            return ApprovalNeed::NotRequired;
        };
        ApprovalNeed::Required {
            reason,
            rememberable: false,
        }
    }

    fn approval_context(&self, call: &ToolCall, ctx: &TurnContext) -> ApprovalContext {
        ApprovalContext {
            need: self.approval_need(call, ctx),
            meta: ApprovalRequestMeta::none(),
            command: None,
            command_display: None,
        }
    }

    fn hook_facts(&self, call: &ToolCall, ctx: &TurnContext, _roots: &EffectiveRoots) -> HookFacts {
        HookFacts {
            context: self.approval_context(call, ctx),
            paths: Vec::new(),
            containment: None,
            rule_ids: Vec::new(),
            overlap: OverlapAdmission::default(),
        }
    }
}

/// Refuses a malformed `shell.session` argument object before approval.
pub struct ShellSessionPreExecution;

impl PreExecutionPolicy for ShellSessionPreExecution {
    fn check(
        &self,
        call: &ToolCall,
        _spec: &ToolSpec,
        _ctx: &TurnContext,
    ) -> Result<(), PolicyError> {
        if call.tool_id.as_str() != SHELL_SESSION_ID {
            return Ok(());
        }
        let Ok(args) = serde_json::from_value::<ShellSessionArgs>(call.args.clone()) else {
            // The provider reports the same serde failure with its message;
            // the gate only needs the field to refuse without prompting.
            return Err(PolicyError::InvalidParams {
                field: "args".to_owned(),
            });
        };
        match args.validate() {
            Ok(_) => Ok(()),
            Err(SessionError::InvalidParams { field, .. }) => {
                Err(PolicyError::InvalidParams { field })
            }
            Err(_) => Ok(()),
        }
    }
}
