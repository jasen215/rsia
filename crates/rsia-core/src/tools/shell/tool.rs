//! `shell.exec` execution: evaluate, execute, merge, process, and render
//! (spec 52 §4).

use std::path::PathBuf;
use std::sync::Arc;

use rsia_extension::tool::output::{
    DEFAULT_MAX_LINES, OutputLimits, RedactionPolicy, Retention, SourceKind,
};
use rsia_extension::{CallCtx, GitAuthor, SeamFuture, ToolError, ToolResult};
use rsia_protocol::ToolCallId;
use serde::Serialize;

use crate::domain::WorkspaceRoot;
use crate::sandbox::classify::denied_path_hint;
use crate::tools::output::{effective_max_bytes, process};

use super::audit::{
    ApprovalDisclosure, ShellAuditEvent, ShellAuditKind, ShellAuditSink, fingerprint,
    posture_fields,
};
use super::capture::merge_captures;
use super::containment::bounded;
use super::error::ShellError;
use super::exec::{CommandExecutor, ExecRequest, SandboxRebinder};
use super::policy::evaluate;
use super::policy_paths::{PolicyIntegrity, PolicyIntegrityState};
use super::provider::SHELL_MAX_OUTPUT_BYTES;
use super::types::{
    CommandPolicy, ExecutionBackend, MAX_CAPTURE_BYTES_PER_STREAM, MAX_MERGED_CAPTURE_BYTES,
    RULESET_V2, RiskLevel, ShellOrigin, ShellRequest,
};

/// Everything one `shell.exec` call needs.
#[derive(Clone)]
pub struct ShellToolConfig {
    /// The frozen command policy.
    pub policy: CommandPolicy,
    /// The session cwd used when the request omits one.
    pub cwd: PathBuf,
    /// The execution port supplied by spec 53 or the reference executor.
    pub executor: Arc<dyn CommandExecutor>,
    /// The audit sink spec 47 implements.
    pub audit: Arc<dyn ShellAuditSink>,
    /// The redaction policy applied to terminal output.
    pub redaction: RedactionPolicy,
    /// The frozen workspace roots.
    pub roots: Vec<WorkspaceRoot>,
    /// Rebuilds the sandbox when an invocation mounts external roots.
    pub rebind: Arc<dyn SandboxRebinder>,
    /// The agent identity this turn's shell commands must use.
    pub git_author: Option<GitAuthor>,
    /// The client environment of the session this tool serves.
    pub client_env: Option<rsia_extension::ClientEnv>,
    /// Where this tool's calls originate.
    pub origin: ShellOrigin,
    /// Which backend runs this tool's calls.
    pub execution: ExecutionBackend,
    /// The policy baseline the daemon checked before execution.
    pub policy_integrity: Option<Arc<dyn PolicyIntegrity>>,
}

/// The fixed model-facing copy for a sandbox denial (spec 53 §4.5 item 24).
///
/// A denied command and a failing command look alike in `exit_code` and the raw
/// stderr, so the model is told explicitly what happened and what it may do
/// next. The text must not suggest `danger-full-access` or any other bypass.
pub const SANDBOX_DENIAL_NOTICE: &str = "The sandbox denied this operation. This is a sandbox policy \
denial, not a command failure: the command reached the sandbox and the policy \
refused it. Choose a different command that stays inside the allowed paths, or \
tell the user what you need and why. Do not try to bypass the sandbox.";

/// The fixed model-facing copy for a proxy allowlist denial.
pub const PROXY_DENIAL_NOTICE: &str = "The connection was blocked by the network policy (host not \
in the allowlist). This is a policy denial, not a command error. Do not attempt \
to bypass the sandbox.";

/// The fixed retry hint appended to a sandbox denial when the sandbox bounds
/// both axes (spec 45.9 §4.1; spec 45.7 §3.1). It names the parameter shape,
/// never a target.
pub const ESCALATE_GUIDANCE: &str = "To retry with the narrowest wider access, resend this exact \
command with escalate {\"root\": \"<abs path>\", \"access\": \"read|write\"}; otherwise stop and explain.";

/// The stderr-derived path is a diagnostic hint, not verified authorization.
pub(crate) const DENIED_PATH_HINT_PREFIX: &str = "Suspected denied path from stderr (unverified): ";

/// The successful outcome rendered to the model.
#[derive(Debug, Clone, Serialize)]
pub struct ShellOutcome {
    /// Exit code, or `128 + signal` on Unix.
    pub exit_code: i32,
    /// Whether the command was stopped by its deadline.
    pub timed_out: bool,
    /// Wall-clock duration.
    pub duration_ms: u64,
    /// Whether the sandbox refused an operation the command attempted.
    pub denied: bool,
    /// The fixed explanation a denial carries; absent for ordinary failures.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denial: Option<String>,
    /// The frozen denial reason; absent when the command was not denied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denial_reason: Option<String>,
    /// The hosts the proxy refused, deduplicated and capped at eight.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub denied_hosts: Vec<String>,
    /// The processed merged output.
    pub output: String,
    /// Which backend ran the command.
    pub backend: &'static str,
    /// The backend's isolation label.
    pub isolation: &'static str,
    /// The verdict summary.
    pub risk: RiskSummary,
}

/// The model-visible risk summary.
#[derive(Debug, Clone, Serialize)]
pub struct RiskSummary {
    /// The level name.
    pub level: String,
    /// The rule set identifier.
    pub ruleset: String,
    /// Every contributing rule.
    pub rule_ids: Vec<String>,
}

/// Returns the changed policy paths, if the baseline moved or is unusable.
///
/// An unreadable baseline is treated as a change: a check that cannot prove
/// the policy is unchanged must fail closed.
pub fn changed_policy_paths(integrity: Option<&dyn PolicyIntegrity>) -> Option<Vec<String>> {
    match integrity?.check() {
        PolicyIntegrityState::Unchanged => None,
        PolicyIntegrityState::Changed(paths) => Some(
            paths
                .into_iter()
                .map(|path| path.path.to_string_lossy().into_owned())
                .collect(),
        ),
        PolicyIntegrityState::Unavailable(_) => Some(Vec::new()),
    }
}

/// Runs one `shell.exec` call.
pub fn execute_shell<'a>(
    config: &'a ShellToolConfig,
    call_id: ToolCallId,
    args: ShellRequest,
    ctx: &'a CallCtx<'_>,
) -> SeamFuture<'a, Result<ToolResult, ToolError>> {
    Box::pin(async move {
        let policy = config.policy.for_call(Some(&call_id));
        let writable = policy.writable_fingerprint();
        let (isolation, authorization, roots_fingerprint, generation) = posture_fields(&policy);
        if let Some(changed) = changed_policy_paths(config.policy_integrity.as_deref()) {
            config.audit.record(ShellAuditEvent {
                kind: ShellAuditKind::PolicyChanged,
                origin: config.origin,
                backend: config.execution,
                isolation: isolation.clone(),
                approval: ApprovalDisclosure::NotRequired,
                started: false,
                group_kill: crate::process::lifecycle::GroupKill::Unobserved,
                policy_writes: changed,
                run_id: None,
                authorization: authorization.clone(),
                roots_fingerprint: roots_fingerprint.clone(),
                generation,
                level: RiskLevel::Deny,
                ruleset: RULESET_V2.to_owned(),
                rule_ids: vec!["shell.policy.changed".to_owned()],
                fingerprint: fingerprint(&args, &config.cwd, RULESET_V2, &writable),
            });
            return Ok(ShellError::PolicyChanged.into_tool_result(call_id));
        }
        let deadline = (ctx.limits.timeout_ms != u64::MAX).then_some(ctx.limits.timeout_ms);
        let plan = match evaluate(&args, &policy, &config.cwd, deadline) {
            Ok(plan) => plan,
            Err(ShellError::Blocked { verdict }) => {
                config.audit.record(ShellAuditEvent {
                    kind: ShellAuditKind::Blocked,
                    origin: config.origin,
                    backend: config.execution,
                    isolation: isolation.clone(),
                    approval: ApprovalDisclosure::NotRequired,
                    started: false,
                    group_kill: crate::process::lifecycle::GroupKill::Unobserved,
                    policy_writes: Vec::new(),
                    run_id: None,
                    authorization: authorization.clone(),
                    roots_fingerprint: roots_fingerprint.clone(),
                    generation,
                    level: verdict.level,
                    ruleset: verdict.ruleset.clone(),
                    rule_ids: verdict.rule_ids(),
                    fingerprint: fingerprint(&args, &config.cwd, RULESET_V2, &writable),
                });
                return Ok(ShellError::Blocked { verdict }.into_tool_result(call_id));
            }
            Err(ShellError::Cancelled) => return Err(ToolError::Cancelled),
            Err(error) => return Ok(error.into_tool_result(call_id)),
        };

        let protected_write = if let Some(posture) = policy.workspace_bound.as_ref()
            && config.execution == ExecutionBackend::Process
            && cfg!(target_os = "linux")
        {
            // An approval target that cannot resolve is dropped (fail closed:
            // the mask stays in force), but never silently — the operator
            // approved something this call could not reopen.
            let mut approved: Vec<rsia_extension::ApprovedPath> = Vec::new();
            for target in &plan.verdict.protected_targets {
                match crate::sandbox::protected_fs::policy::resolve_target(&target.path) {
                    Ok(resolved) => approved.push(rsia_extension::ApprovedPath {
                        path: resolved.to_string_lossy().into_owned(),
                        subtree: target.subtree,
                    }),
                    Err(error) => tracing::warn!(
                        stage = "policy",
                        path = %target.path.display(),
                        error = ?error,
                        "approved protected target could not be resolved; keeping its mask"
                    ),
                }
            }
            match crate::sandbox::protected_fs::policy::freeze(
                posture,
                &policy.writable,
                &call_id,
                &approved,
            ) {
                Ok(frozen) => Some(frozen),
                Err(error) => {
                    tracing::warn!(
                        stage = "policy",
                        error = ?error,
                        "protected write freeze failed before execution"
                    );
                    config.audit.record(ShellAuditEvent {
                        kind: ShellAuditKind::Blocked,
                        origin: config.origin,
                        backend: config.execution,
                        isolation: isolation.clone(),
                        approval: ApprovalDisclosure::NotRequired,
                        started: false,
                        group_kill: crate::process::lifecycle::GroupKill::Unobserved,
                        policy_writes: Vec::new(),
                        run_id: None,
                        authorization: authorization.clone(),
                        roots_fingerprint: roots_fingerprint.clone(),
                        generation,
                        level: RiskLevel::Deny,
                        ruleset: RULESET_V2.to_owned(),
                        rule_ids: vec!["shell.protected.freeze".to_owned()],
                        fingerprint: fingerprint(&args, &config.cwd, RULESET_V2, &writable),
                    });
                    return Ok(ShellError::SandboxUnavailable {
                        diagnosis: crate::sandbox::SandboxUnavailableDiagnosis {
                            class: crate::sandbox::DiagnosisClass::GateRefused,
                            reasons: vec!["protected_write_freeze_failed".to_owned()],
                            missing: Vec::new(),
                        },
                    }
                    .into_tool_result(call_id));
                }
            }
        } else {
            None
        };

        let approval =
            if policy.workspace_bound.is_some() && plan.verdict.level == RiskLevel::Contained {
                ApprovalDisclosure::Contained
            } else {
                ApprovalDisclosure::NotRequired
            };
        config.audit.record(ShellAuditEvent {
            kind: ShellAuditKind::Executed,
            origin: config.origin,
            backend: config.execution,
            isolation,
            approval,
            started: true,
            group_kill: crate::process::lifecycle::GroupKill::Ok,
            policy_writes: plan.policy_writes.clone(),
            run_id: None,
            authorization,
            roots_fingerprint,
            generation,
            level: plan.verdict.level,
            ruleset: plan.verdict.ruleset.clone(),
            rule_ids: plan.verdict.rule_ids(),
            fingerprint: fingerprint(&args, &config.cwd, RULESET_V2, &writable),
        });
        let risk = RiskSummary {
            level: plan.verdict.level.as_str().to_owned(),
            ruleset: plan.verdict.ruleset.clone(),
            rule_ids: plan.verdict.rule_ids(),
        };

        let capture = match config
            .executor
            .execute(
                ExecRequest {
                    plan,
                    capture_max_bytes: MAX_CAPTURE_BYTES_PER_STREAM,
                    git_author: config.git_author.clone(),
                    client_env: config.client_env.clone(),
                    grace_ms: super::exec::SIGTERM_GRACE_MS,
                    identity_registry: None,
                    call_id: Some(call_id),
                    protected_write,
                },
                ctx.cancel.clone(),
            )
            .await
        {
            Ok(capture) => capture,
            Err(ShellError::ToolTimeout { .. }) => return Err(ToolError::ToolTimeout),
            Err(ShellError::Cancelled) => return Err(ToolError::Cancelled),
            Err(error) => return Ok(error.into_tool_result(call_id)),
        };

        let path_hint = if capture.denied
            && bounded(&policy.capabilities)
            && capture.denial_reason != Some(super::exec::DenialReason::ProxyDenied)
        {
            denied_path_hint(&capture.stderr.tail)
        } else {
            None
        };
        let merged = merge_captures(capture.stdout, capture.stderr);
        let limits = OutputLimits {
            max_bytes: effective_max_bytes(SHELL_MAX_OUTPUT_BYTES, ctx.limits.max_output_bytes),
            max_capture_bytes: MAX_MERGED_CAPTURE_BYTES,
            max_lines: Some(DEFAULT_MAX_LINES),
            retention: Retention::Tail,
            lines: None,
        };
        let mut redaction = config.redaction.clone();
        redaction.source = SourceKind::Terminal;
        let processed = process(&merged.raw, &merged.facts, &limits, &redaction)
            .map_err(|_| ToolError::InternalError)?;

        let outcome = ShellOutcome {
            exit_code: capture.status,
            timed_out: capture.timed_out,
            duration_ms: capture.duration_ms,
            backend: capture.backend.as_str(),
            isolation: capture.backend.isolation(),
            denied: capture.denied,
            denial: capture.denied.then(|| {
                let base = if capture.denial_reason == Some(super::exec::DenialReason::ProxyDenied)
                {
                    PROXY_DENIAL_NOTICE.to_owned()
                } else {
                    SANDBOX_DENIAL_NOTICE.to_owned()
                };
                // The hint is only actionable when `escalate` would be
                // accepted, which is the same predicate (spec 45.9 §3.7).
                if bounded(&policy.capabilities)
                    && capture.denial_reason != Some(super::exec::DenialReason::ProxyDenied)
                {
                    let hint = path_hint
                        .as_ref()
                        .map(|path| format!("{DENIED_PATH_HINT_PREFIX}{path}"));
                    let mut parts = vec![base.as_str()];
                    if let Some(hint) = hint.as_deref() {
                        parts.push(hint);
                    }
                    parts.push(ESCALATE_GUIDANCE);
                    parts.join(" ")
                } else {
                    base
                }
            }),
            denial_reason: capture
                .denial_reason
                .map(|reason| reason.as_str().to_owned()),
            denied_hosts: capture.denied_hosts,
            output: processed.text,
            risk,
        };
        let is_error = outcome.exit_code != 0 || outcome.timed_out;
        let output = serde_json::to_string(&outcome).map_err(|_| ToolError::InternalError)?;
        Ok(ToolResult::new(call_id, output, is_error).with_output_meta(processed.meta))
    })
}
