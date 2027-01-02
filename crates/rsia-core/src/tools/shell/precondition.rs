//! The `shell.exec` pre-approval refusal (spec 52 rules 10-11).
//!
//! `Deny` must never prompt, so it is a `PreExecutionPolicy`, which the gate
//! runs before `approval_need`.

use std::path::PathBuf;
use std::sync::Arc;

use rsia_extension::{ToolCall, ToolSpec};
use serde_json::json;

use crate::context::turn_context::TurnContext;
use crate::permissions::EffectiveRoots;
use crate::tools::policy::PreExecutionPolicy;
use crate::tools::policy::error::PolicyError;
use crate::tools::remediation::HARDLINE_REMEDIATION;
use rsia_protocol::ErrorCode;

use super::audit::{ShellAuditEvent, ShellAuditKind, ShellAuditSink, fingerprint, posture_fields};
use super::containment::is_hardline;
use super::error::ShellError;
use super::policy::evaluate;
use super::provider::SHELL_EXEC_ID;
use super::tool::ShellToolConfig;
use super::types::{RULESET_CURRENT, ShellRequest};

/// Refuses a `Deny` verdict before approval is consulted.
///
/// `check` runs the frozen workspace-only policy. `check_with_roots` runs the
/// same evaluation under the invocation's effective roots, so a command whose
/// target lives under an external `Allow` rule is judged from the one root view
/// the gate computed (spec 142 §3.2).
pub struct ShellPreExecution {
    policy: super::types::CommandPolicy,
    cwd: PathBuf,
    audit: Arc<dyn ShellAuditSink>,
}

impl ShellPreExecution {
    /// Copies the frozen policy and cwd out of a tool configuration.
    #[must_use]
    pub fn from_config(config: &ShellToolConfig) -> Self {
        Self {
            policy: config.policy.clone(),
            cwd: config.cwd.clone(),
            audit: Arc::clone(&config.audit),
        }
    }

    /// Runs the refusal against one policy view of the command.
    fn check_policy(
        &self,
        policy: &super::types::CommandPolicy,
        call: &ToolCall,
    ) -> Result<(), PolicyError> {
        if call.tool_id.as_str() != SHELL_EXEC_ID {
            return Ok(());
        }
        let Ok(request) = serde_json::from_value::<ShellRequest>(call.args.clone()) else {
            return Ok(());
        };
        let policy = policy.for_call(Some(&call.id));
        match evaluate(&request, &policy, &self.cwd, None) {
            Err(ShellError::Blocked { verdict }) => {
                let (isolation, authorization, roots_fingerprint, generation) =
                    posture_fields(&policy);
                self.audit.record(ShellAuditEvent {
                    kind: ShellAuditKind::Blocked,
                    origin: policy.origin,
                    backend: policy.execution,
                    isolation,
                    approval: super::audit::ApprovalDisclosure::NotRequired,
                    started: false,
                    group_kill: crate::process::lifecycle::GroupKill::Unobserved,
                    policy_writes: Vec::new(),
                    run_id: None,
                    authorization,
                    roots_fingerprint,
                    generation,
                    policy_baseline_gen: None,
                    level: verdict.level,
                    ruleset: verdict.ruleset.clone(),
                    rule_ids: verdict.rule_ids(),
                    fingerprint: fingerprint(
                        &request,
                        &self.cwd,
                        RULESET_CURRENT,
                        &policy.writable_fingerprint(),
                    ),
                    spill: None,
                    session_write: None,
                    session_lifecycle: None,
                });
                let message = verdict.findings.first().map_or_else(
                    || "command blocked".to_owned(),
                    |finding| format!("command blocked: {}", finding.reason),
                );
                let rule_ids = verdict.rule_ids();
                // The gate refuses before dispatch, so a hardline verdict has
                // to carry its own next step here too (spec 52.12 §2.1).
                let hardline = rule_ids.iter().any(|id| is_hardline(id));
                let details = json!({
                    "ruleset": verdict.ruleset,
                    "level": verdict.level.as_str(),
                    "rule_ids": rule_ids,
                });
                let error = if hardline {
                    PolicyError::pre_execution_with_remediation(
                        ErrorCode::CommandBlocked,
                        message,
                        details,
                        HARDLINE_REMEDIATION,
                    )
                } else {
                    PolicyError::pre_execution(ErrorCode::CommandBlocked, message, details)
                };
                Err(error)
            }
            _ => Ok(()),
        }
    }
}

impl PreExecutionPolicy for ShellPreExecution {
    fn check(
        &self,
        call: &ToolCall,
        _spec: &ToolSpec,
        _ctx: &TurnContext,
    ) -> Result<(), PolicyError> {
        self.check_policy(&self.policy, call)
    }

    fn check_with_roots(
        &self,
        call: &ToolCall,
        _spec: &ToolSpec,
        _ctx: &TurnContext,
        roots: &EffectiveRoots,
    ) -> Result<(), PolicyError> {
        self.check_policy(
            &self
                .policy
                .for_invocation(roots, self.policy.writable.clone()),
            call,
        )
    }
}
