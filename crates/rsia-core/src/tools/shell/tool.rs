//! `shell.exec` execution: evaluate, execute, merge, process, and render
//! (spec 52 §4).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use rsia_extension::tool::output::{
    DEFAULT_MAX_LINES, OutputLimits, RedactionPolicy, Retention, SourceKind,
};
use rsia_extension::{CallCtx, GitAuthor, SeamFuture, ToolError, ToolResult};
use rsia_protocol::ToolCallId;
use serde::Serialize;

use crate::config::{FOREGROUND_BUDGET_MAX_MS, FOREGROUND_BUDGET_MIN_MS};
use crate::domain::WorkspaceRoot;
use crate::process::lifecycle::GroupKill;
use crate::sandbox::classify::denied_path_hint;
use crate::tools::output::{effective_max_bytes, process, process_with_window};
use crate::tools::remediation::{CANNOT_WIDEN_REMEDIATION, SESSION_ESCALATE_REMEDIATION};

use super::audit::{
    ApprovalDisclosure, ShellAuditEvent, ShellAuditKind, ShellAuditSink, SpillAudit, SpillFailure,
    fingerprint, posture_fields,
};
use super::capture::{CapturedStream, merge_captures};
use super::containment::bounded;
use super::error::ShellError;
use super::exec::{CommandExecutor, DenialReason, ExecRequest, SIGTERM_GRACE_MS, SandboxRebinder};
use super::policy::evaluate;
use super::policy_paths::{PolicyIntegrity, PolicyIntegrityState};
use super::provider::SHELL_MAX_OUTPUT_BYTES;
use super::render;
use super::session::{
    SessionHandle, SessionManager, SessionSpawn, SessionStatus, TerminationReason,
};
use super::sticky::{BindingView, StickyExec, StickyOutcome, StickyShells, sticky_eligible};
use super::types::{
    CommandPolicy, ExecutionBackend, MAX_CAPTURE_BYTES_PER_STREAM, MAX_MERGED_CAPTURE_BYTES,
    OutputSpill, Plan, RULESET_CURRENT, RiskLevel, SandboxCapabilities, ShellOrigin, ShellRequest,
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
    /// Whether `git fetch` / `git pull` may be remembered for the session
    /// (spec 314.1 C5). `[shell.git] remember` resolves it; absent means on.
    pub remember_git_session: bool,
    /// Which backend runs this tool's calls.
    pub execution: ExecutionBackend,
    /// The policy baseline the daemon checked before execution.
    pub policy_integrity: Option<Arc<dyn PolicyIntegrity>>,
    /// The per-turn directory truncated output is spilled into (spec 52.3).
    pub spill_dir: Option<PathBuf>,
    /// The turn's process session manager; `None` means sessions are
    /// unavailable to this call (spec 52.1 D2).
    pub sessions: Option<Arc<SessionManager>>,
    /// The effective default foreground budget in milliseconds for an
    /// unparameterized call, or `None` when the default handoff is off
    /// (spec 52.4 §2.1 item 1). The daemon resolves it once per turn from the
    /// operator config and the three enable conditions.
    pub foreground_budget_ms: Option<u64>,
    /// The turn-level command policy a new process session records as its
    /// start snapshot (spec 52.14 §3 rules 1 and 2). `None` means `policy` is
    /// still the turn-level policy: an invocation that mounts external roots
    /// replaces `policy` and keeps the pre-mount value here.
    pub session_policy: Option<Arc<CommandPolicy>>,
    /// The turn's sticky shell state; `None` means sticky reuse is off
    /// (spec 52.6 §2.1, D1).
    pub sticky: Option<Arc<StickyShells>>,
}

impl ShellToolConfig {
    /// The turn-level policy a new process session or resident sticky shell
    /// records as its start snapshot (spec 52.14 §3 rule 4).
    ///
    /// `session_policy` is `None` while an invocation has not mounted external
    /// roots: `policy` is then still the turn-level policy.
    #[must_use]
    pub fn start_policy(&self) -> Arc<CommandPolicy> {
        self.session_policy
            .clone()
            .unwrap_or_else(|| Arc::new(self.policy.clone()))
    }
}

/// The fixed model-facing copy for a sandbox denial (spec 53 §4.5 item 24,
/// narrowed to the cause and the one constraint by spec 52.12 §2.1).
///
/// A denied command and a failing command look alike in `exit_code` and the raw
/// stderr, so the model is told explicitly what happened; the next step comes
/// from one `next` sentence. The text must not suggest `danger-full-access` or
/// any other bypass.
pub const SANDBOX_DENIAL_NOTICE: &str =
    "The sandbox denied this operation. Do not try to bypass the sandbox.";

/// The fixed model-facing copy for a proxy allowlist denial.
pub const PROXY_DENIAL_NOTICE: &str = "The connection was blocked by the network policy (host not \
in the allowlist). This is a policy denial, not a command error. Do not attempt \
to bypass the sandbox.";

/// The fixed retry hint appended to a sandbox denial when the sandbox bounds
/// both axes (spec 45.9 §4.1; spec 45.7 §3.1; spec 52.12 §2.1 sentence A). It
/// names the parameter shape, never a target, and says the retry asks the
/// user for approval.
pub const ESCALATE_GUIDANCE: &str = "To retry with the narrowest wider access, resend this exact \
command with escalate {\"root\": \"<abs path>\", \"access\": \"read|write\"}; the retry asks the user \
for approval. Otherwise stop and explain.";

/// The stderr-derived path is a diagnostic hint, not verified authorization.
pub(crate) const DENIED_PATH_HINT_PREFIX: &str = "Suspected denied path from stderr (unverified): ";

/// The structured outcome of one executed call (spec 46.2 §3).
///
/// `render_model_visible` derives the model-visible text from it; the
/// structured fields stay process-internal for audit and approval.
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
    /// The proxy-refused targets as `host:port`, deduplicated and capped at
    /// eight (spec 309.3 §3.2).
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
    /// The saved full output when the visible output was truncated (spec 52.3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_spill: Option<OutputSpill>,
    /// The process session handle once the command became a session
    /// (spec 52.1 §3 rule 14); absent on the one-shot path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionHandle>,
}

/// The verdict summary kept in the outcome (spec 46.2 §3 rule 5).
#[derive(Debug, Clone, Serialize)]
pub struct RiskSummary {
    /// The level name.
    pub level: String,
    /// The rule set identifier.
    pub ruleset: String,
    /// Every contributing rule.
    pub rule_ids: Vec<String>,
}

/// The result of one policy baseline check, as the shell layer reports it.
///
/// A baseline that could not be checked is kept apart from a change: the two
/// carry different details, rule ids, messages and next steps (spec 325 §3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyBaselineChange {
    /// The baseline moved: these paths changed, were added or were removed.
    Changed {
        /// The changed paths, sorted.
        paths: Vec<String>,
    },
    /// The baseline could not be checked.
    Unavailable {
        /// Why the check could not run.
        reason: String,
    },
}

/// Returns the changed policy paths, or why the baseline could not be checked.
///
/// A baseline that cannot be proved unchanged must fail closed, and it is
/// reported as unavailable rather than as a change with no paths (spec 325
/// §3.2).
pub fn changed_policy_paths(
    integrity: Option<&dyn PolicyIntegrity>,
    writable_roots: &[std::path::PathBuf],
) -> Option<PolicyBaselineChange> {
    match integrity?.check(writable_roots) {
        PolicyIntegrityState::Unchanged => None,
        PolicyIntegrityState::Changed(paths) => Some(PolicyBaselineChange::Changed {
            paths: paths
                .into_iter()
                .map(|path| path.path.to_string_lossy().into_owned())
                .collect(),
        }),
        PolicyIntegrityState::Unavailable(reason) => {
            Some(PolicyBaselineChange::Unavailable { reason })
        }
    }
}

/// The non-stream capture fields the outcome carries (spec 46.2 §4).
///
/// The merged output consumes the two streams, so the outcome keeps the
/// remaining capture facts in one value.
struct OutcomeInput {
    status: i32,
    timed_out: bool,
    duration_ms: u64,
    denied: bool,
    denial_reason: Option<DenialReason>,
    denied_hosts: Vec<String>,
    backend: ExecutionBackend,
}

/// Which path reached a denial block (spec 52.12 §2.1, spec 52.14 D8).
///
/// The two paths differ only in the `next` sentence a bounded, non-proxy
/// denial teaches: sentence A for a one-shot call, sentence J for a process
/// session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DenialPath {
    /// A one-shot `shell.exec` call.
    OneShot,
    /// A finished `shell.session` read or wait.
    Session,
}

impl DenialPath {
    /// The `next` sentence this path teaches for a bounded, non-proxy denial.
    fn next(self) -> &'static str {
        match self {
            Self::OneShot => ESCALATE_GUIDANCE,
            Self::Session => SESSION_ESCALATE_REMEDIATION,
        }
    }
}

/// Builds the one-line model-visible denial block shared by `shell.exec` and
/// `shell.session` (spec 52.12 §2.1, spec 52.14 §3 rule 3, D8).
///
/// The block is the cause notice (sandbox or proxy), the unverified path hint
/// when the sandbox is bounded and the denial is not a proxy denial, and one
/// `next` sentence, joined with single spaces. An unbounded sandbox or a
/// proxy denial always gets `CANNOT_WIDEN_REMEDIATION` and no path hint.
pub(crate) fn denial_line(
    denied: bool,
    reason: Option<DenialReason>,
    path_hint: Option<&str>,
    capabilities: &SandboxCapabilities,
    path: DenialPath,
) -> Option<String> {
    if !denied {
        return None;
    }
    let widenable = bounded(capabilities);
    let proxy_denied = reason == Some(DenialReason::ProxyDenied);
    let notice = if proxy_denied {
        PROXY_DENIAL_NOTICE
    } else {
        SANDBOX_DENIAL_NOTICE
    };
    // The hint is only actionable when `escalate` would be accepted, which
    // is the same predicate (spec 45.9 §3.7).
    let hint = if widenable && !proxy_denied {
        path_hint.map(|path| format!("{DENIED_PATH_HINT_PREFIX}{path}"))
    } else {
        None
    };
    // One next step per denial (spec 52.12 §2.1): a bounded sandbox denial
    // teaches the widening route; a proxy denial or an unbounded sandbox
    // cannot be widened.
    let next = if !widenable || proxy_denied {
        CANNOT_WIDEN_REMEDIATION
    } else {
        path.next()
    };
    let mut parts = vec![notice];
    if let Some(hint) = hint.as_deref() {
        parts.push(hint);
    }
    parts.push(next);
    Some(parts.join(" "))
}

/// Builds the structured outcome for one executed call (spec 46.2 §4).
///
/// `render_model_visible` is the only model-visible reader; audit and approval
/// keep reading these fields.
fn assemble_outcome(
    capture: OutcomeInput,
    output: String,
    path_hint: Option<&str>,
    capabilities: &SandboxCapabilities,
    risk: RiskSummary,
    output_spill: Option<OutputSpill>,
) -> ShellOutcome {
    let denial = denial_line(
        capture.denied,
        capture.denial_reason,
        path_hint,
        capabilities,
        DenialPath::OneShot,
    );
    ShellOutcome {
        exit_code: capture.status,
        timed_out: capture.timed_out,
        duration_ms: capture.duration_ms,
        backend: capture.backend.as_str(),
        isolation: capture.backend.isolation(),
        denied: capture.denied,
        denial,
        denial_reason: capture
            .denial_reason
            .map(|reason| reason.as_str().to_owned()),
        denied_hosts: capture.denied_hosts,
        output,
        risk,
        output_spill,
        session: None,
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
        // Sticky reuse (spec 52.6): only a plain `command` call reuses the
        // resident shell, and its classification baseline follows the shell's
        // current cwd (rules 4 and 7).
        let sticky = config.sticky.as_ref().filter(|_| sticky_eligible(&args));
        let base_cwd = sticky
            .and_then(|sticky| sticky.default_cwd(&policy, &args))
            .unwrap_or_else(|| config.cwd.clone());
        let (isolation, authorization, roots_fingerprint, generation) = posture_fields(&policy);
        let policy_baseline_gen = config
            .policy_integrity
            .as_ref()
            .and_then(|integrity| integrity.baseline_generation());
        if let Some(change) = changed_policy_paths(
            config.policy_integrity.as_deref(),
            &super::policy_paths::evaluable_writable_roots(&policy),
        ) {
            let (paths, rule_id, error) = match change {
                PolicyBaselineChange::Changed { paths } => (
                    paths.clone(),
                    "shell.policy.changed",
                    ShellError::PolicyChanged {
                        paths,
                        unavailable: None,
                    },
                ),
                PolicyBaselineChange::Unavailable { reason } => (
                    Vec::new(),
                    "shell.policy.unavailable",
                    ShellError::PolicyChanged {
                        paths: Vec::new(),
                        unavailable: Some(reason),
                    },
                ),
            };
            config.audit.record(ShellAuditEvent {
                kind: ShellAuditKind::PolicyChanged,
                origin: config.origin,
                backend: config.execution,
                isolation: isolation.clone(),
                approval: ApprovalDisclosure::NotRequired,
                started: false,
                group_kill: crate::process::lifecycle::GroupKill::Unobserved,
                policy_writes: paths,
                run_id: None,
                authorization: authorization.clone(),
                roots_fingerprint: roots_fingerprint.clone(),
                generation,
                policy_baseline_gen,
                level: RiskLevel::Deny,
                ruleset: RULESET_CURRENT.to_owned(),
                rule_ids: vec![rule_id.to_owned()],
                fingerprint: fingerprint(&args, &base_cwd, RULESET_CURRENT, &writable),
                spill: None,
                session_write: None,
                session_lifecycle: None,
            });
            return Ok(error.into_tool_result(call_id));
        }
        // A persist session has no stdin and cannot run behind a PTY; the
        // combination is refused before any evaluation or process start
        // (spec 52.10 §3 rule 1).
        if args.persist == Some(true) && args.pty == Some(true) {
            return Ok(ShellError::InvalidParams {
                field: "persist".to_owned(),
                message: "persist cannot be combined with pty".to_owned(),
            }
            .into_tool_result(call_id));
        }
        // An explicit `yield_ms`, `pty: true`, or `persist: true` picks the
        // window; otherwise the default foreground budget applies when the turn
        // enabled it (spec 52.4 §3 rule 1, §4 rule 2; spec 52.10 §3 rule 1).
        // `pty: false` and `persist: false` are the same as unset.
        let explicit = session_window(args.yield_ms, args.pty, args.persist);
        // A sticky call takes no default foreground budget window (spec 52.6
        // §3 rule 8): only `timeout_ms` applies, so `deadline` falls back to
        // the call budget just as rule 3 states.
        let window = if sticky.is_some() {
            None
        } else {
            explicit.or_else(|| {
                config
                    .foreground_budget_ms
                    .filter(|_| config.sessions.is_some())
            })
        };
        let default_handoff = explicit.is_none() && window.is_some();
        // Session mode only honours an explicit timeout_ms (spec 52.1 §3
        // rule 8): the manager owns the deadline, so the evaluator sees none.
        // A default-budget call starts without the 120_000 default deadline for
        // the same reason (spec 52.4 §4 rule 1).
        let deadline = (window.is_none() && ctx.limits.timeout_ms != u64::MAX)
            .then_some(ctx.limits.timeout_ms);
        let plan = match evaluate(&args, &policy, &base_cwd, deadline) {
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
                    policy_baseline_gen,
                    level: verdict.level,
                    ruleset: verdict.ruleset.clone(),
                    rule_ids: verdict.rule_ids(),
                    fingerprint: fingerprint(&args, &base_cwd, RULESET_CURRENT, &writable),
                    spill: None,
                    session_write: None,
                    session_lifecycle: None,
                });
                return Ok(ShellError::Blocked { verdict }.into_tool_result(call_id));
            }
            Err(ShellError::Cancelled) => return Err(ToolError::Cancelled),
            Err(error) => return Ok(error.into_tool_result(call_id)),
        };

        let protected_write = if let Some(posture) = policy.workspace_bound.as_ref()
            && config.execution == ExecutionBackend::Process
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
                        policy_baseline_gen,
                        level: RiskLevel::Deny,
                        ruleset: RULESET_CURRENT.to_owned(),
                        rule_ids: vec!["shell.protected.freeze".to_owned()],
                        fingerprint: fingerprint(&args, &base_cwd, RULESET_CURRENT, &writable),
                        spill: None,
                        session_write: None,
                        session_lifecycle: None,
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
        let risk = RiskSummary {
            level: plan.verdict.level.as_str().to_owned(),
            ruleset: plan.verdict.ruleset.clone(),
            rule_ids: plan.verdict.rule_ids(),
        };
        let executed = ShellAuditEvent {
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
            policy_baseline_gen,
            level: plan.verdict.level,
            ruleset: plan.verdict.ruleset.clone(),
            rule_ids: plan.verdict.rule_ids(),
            fingerprint: fingerprint(&args, &base_cwd, RULESET_CURRENT, &writable),
            spill: None,
            session_write: None,
            session_lifecycle: None,
        };
        config.audit.record(executed.clone());

        if let Some(sticky) = sticky {
            let guide_in_place_edit = super::misuse::detects_in_place_file_edit(&args);
            return run_sticky(
                config,
                call_id,
                ctx,
                &policy,
                sticky,
                StickyInvocation {
                    plan,
                    args,
                    protected_write,
                    risk,
                    executed,
                    guide_in_place_edit,
                },
            )
            .await;
        }

        if let Some(window_ms) = window {
            let guide_in_place_edit = super::misuse::detects_in_place_file_edit(&args);
            return run_session(
                config,
                call_id,
                &policy,
                SessionRun {
                    plan,
                    pty: args.pty == Some(true),
                    persist: args.persist == Some(true),
                    window_ms,
                    timeout_ms: args.timeout_ms,
                    protected_write,
                    risk,
                    default_handoff,
                    guide_in_place_edit,
                    executed,
                },
                ctx,
            )
            .await;
        }

        let capture = match config
            .executor
            .execute(
                exec_request(config, call_id, plan, protected_write),
                ctx.cancel.clone(),
            )
            .await
        {
            Ok(capture) => capture,
            Err(error) => return exec_failure(call_id, error),
        };

        finish_outcome(
            config,
            call_id,
            ctx,
            &policy,
            FinishedCommand {
                capture: OutcomeInput {
                    status: capture.status,
                    timed_out: capture.timed_out,
                    duration_ms: capture.duration_ms,
                    denied: capture.denied,
                    denial_reason: capture.denial_reason,
                    denied_hosts: capture.denied_hosts,
                    backend: capture.backend,
                },
                group_kill: capture.group_kill,
                stdout: capture.stdout,
                stderr: capture.stderr,
                executed: &executed,
            },
            risk,
            super::misuse::detects_in_place_file_edit(&args),
        )
    })
}

/// One finished command, ready to be rendered as its one-shot result
/// (spec 52.4 §3 rule 9).
struct FinishedCommand<'a> {
    /// The non-stream capture facts.
    capture: OutcomeInput,
    /// The bounded stdout window.
    stdout: CapturedStream,
    /// The bounded stderr window.
    stderr: CapturedStream,
    /// What the termination attempt observed; the default (no attempt) is the
    /// right value for a session that exited on its own inside its window.
    group_kill: GroupKill,
    /// The `Executed` audit event this call already recorded; a spill event
    /// copies its facts (spec 52.3).
    executed: &'a ShellAuditEvent,
}

/// Builds the one-shot result of one finished command (spec 52.4 §3 rule 9,
/// D27).
///
/// The one-shot path, the default-budget window exit, and the sticky shell
/// exit all come here, so a short command's text, denial copy, path hint,
/// misuse guidance, spill, and output meta are assembled in one place and
/// cannot drift apart.
fn finish_outcome(
    config: &ShellToolConfig,
    call_id: ToolCallId,
    ctx: &CallCtx<'_>,
    policy: &CommandPolicy,
    finished: FinishedCommand<'_>,
    risk: RiskSummary,
    guide_in_place_edit: bool,
) -> Result<ToolResult, ToolError> {
    let FinishedCommand {
        capture,
        stdout,
        stderr,
        group_kill,
        executed,
    } = finished;
    let path_hint = if capture.denied
        && bounded(&policy.capabilities)
        && capture.denial_reason != Some(DenialReason::ProxyDenied)
    {
        denied_path_hint(&stderr.tail)
    } else {
        None
    };
    let merged = merge_captures(stdout, stderr);
    let limits = OutputLimits {
        max_bytes: effective_max_bytes(SHELL_MAX_OUTPUT_BYTES, ctx.limits.max_output_bytes),
        max_capture_bytes: MAX_MERGED_CAPTURE_BYTES,
        max_lines: Some(DEFAULT_MAX_LINES),
        retention: Retention::Tail,
        lines: None,
    };
    let mut redaction = config.redaction.clone();
    redaction.source = SourceKind::Terminal;
    let can_spill = config.spill_dir.is_some() && ctx.turn_id.is_some();
    let (processed, window) = if can_spill {
        process_with_window(&merged.raw, &merged.facts, &limits, &redaction)
            .map_err(|_| ToolError::InternalError)?
    } else {
        (
            process(&merged.raw, &merged.facts, &limits, &redaction)
                .map_err(|_| ToolError::InternalError)?,
            None,
        )
    };
    let (output_spill, spill_audit) = if let Some(text) = window {
        match super::spill::write_capture(config.spill_dir.as_deref(), &text) {
            Ok(saved) => (Some(saved.clone()), Some(SpillAudit::Saved(saved))),
            Err(kind) => (None, Some(SpillAudit::Failed { kind })),
        }
    } else if processed.meta.truncated && !processed.meta.capture_truncated {
        (
            None,
            Some(SpillAudit::Failed {
                kind: SpillFailure::NoTurn,
            }),
        )
    } else {
        (None, None)
    };
    if let Some(spill) = spill_audit {
        config.audit.record(ShellAuditEvent {
            kind: ShellAuditKind::OutputSpill,
            group_kill,
            spill: Some(spill),
            ..executed.clone()
        });
    }
    let outcome = assemble_outcome(
        capture,
        processed.text,
        path_hint.as_deref(),
        &policy.capabilities,
        risk,
        output_spill,
    );
    let is_error = outcome.exit_code != 0 || outcome.timed_out;
    // 52.1 background handles and handed-off sessions must pass `None` here;
    // only one-shot Agent calls receive the misuse guidance.
    let guidance = (config.origin == ShellOrigin::Agent && !outcome.denied && guide_in_place_edit)
        .then_some(super::misuse::IN_PLACE_EDIT_GUIDANCE);
    let output = render::render_model_visible(&outcome, guidance);
    Ok(ToolResult::new(call_id, output, is_error).with_output_meta(processed.meta))
}

/// Everything one sticky execution needs after classification and audit.
struct StickyInvocation {
    /// The evaluated plan of this call; its cwd seeds the resident shell.
    plan: Plan,
    /// The request being executed.
    args: ShellRequest,
    /// The frozen protected-write plan of this call.
    protected_write: Option<rsia_extension::ProtectedWritePlan>,
    /// The verdict summary kept in the outcome.
    risk: RiskSummary,
    /// The `Executed` audit event this call already recorded.
    executed: ShellAuditEvent,
    /// Whether the command is the in-place file edit 52.11 guides about.
    guide_in_place_edit: bool,
}

/// Maps one executor failure onto the tool error the gate owns (spec 52 §5).
fn exec_failure(call_id: ToolCallId, error: ShellError) -> Result<ToolResult, ToolError> {
    match error {
        ShellError::ToolTimeout { .. } => Err(ToolError::ToolTimeout),
        ShellError::Cancelled => Err(ToolError::Cancelled),
        error => Ok(error.into_tool_result(call_id)),
    }
}

/// Runs one call through the turn's sticky shell (spec 52.6 §4).
///
/// The result is assembled by the same [`finish_outcome`] the one-shot path
/// uses, so truncation, spill, denial copy, and output meta cannot drift.
async fn run_sticky(
    config: &ShellToolConfig,
    call_id: ToolCallId,
    ctx: &CallCtx<'_>,
    policy: &CommandPolicy,
    sticky: &Arc<StickyShells>,
    call: StickyInvocation,
) -> Result<ToolResult, ToolError> {
    let StickyInvocation {
        plan,
        args,
        protected_write,
        risk,
        executed,
        guide_in_place_edit,
    } = call;
    let command = args.command.as_deref().unwrap_or_default();
    let view = BindingView::new(policy, args.cwd.is_some());
    let request = exec_request(config, call_id, plan, protected_write);
    let outcome = sticky
        .execute(StickyExec {
            executor: &config.executor,
            request,
            view,
            command,
            start_policy: config.start_policy(),
            cancel: ctx.cancel,
        })
        .await;
    let captured = |status: i32, timed_out: bool, duration_ms: u64| OutcomeInput {
        status,
        timed_out,
        duration_ms,
        denied: false,
        denial_reason: None,
        denied_hosts: Vec::new(),
        backend: config.execution,
    };
    let (capture, stdout, stderr, group_kill) = match outcome {
        StickyOutcome::Complete {
            exit_code,
            stdout,
            stderr,
            duration_ms,
        } => (
            captured(exit_code, false, duration_ms),
            stdout,
            stderr,
            GroupKill::Unobserved,
        ),
        StickyOutcome::Exited {
            exit_code,
            stdout,
            stderr,
            duration_ms,
        } => (
            captured(exit_code, false, duration_ms),
            stdout,
            stderr,
            GroupKill::Unobserved,
        ),
        StickyOutcome::Timeout {
            stdout,
            stderr,
            duration_ms,
            group_kill,
        } => {
            // The timeout result keeps the shape the executor reports for a
            // one-shot call (spec 52.6 §3 rule 3; spec 52.4 §3 rule 9).
            if config.executor.timeout_is_error() {
                return Err(ToolError::ToolTimeout);
            }
            (captured(124, true, duration_ms), stdout, stderr, group_kill)
        }
        StickyOutcome::Uncertain => {
            return Ok(ShellError::StickyShellUncertain.into_tool_result(call_id));
        }
        StickyOutcome::Cancelled => return Err(ToolError::Cancelled),
        StickyOutcome::Failed(error) => return exec_failure(call_id, error),
    };
    finish_outcome(
        config,
        call_id,
        ctx,
        policy,
        FinishedCommand {
            capture,
            stdout,
            stderr,
            group_kill,
            executed: &executed,
        },
        risk,
        guide_in_place_edit,
    )
}

/// The wait window in milliseconds when a call enters session mode
/// (spec 52.1 §3 rule 6).
///
/// `yield_ms = 0` hands off at once and is never clamped. A non-zero value is
/// clamped to `250..=30_000`. `pty: true` without `yield_ms` uses the fixed
/// 10-second window. `None` keeps the one-shot path.
#[must_use]
pub fn session_window(
    yield_ms: Option<u64>,
    pty: Option<bool>,
    persist: Option<bool>,
) -> Option<u64> {
    match (yield_ms, pty, persist) {
        (Some(0), _, _) => Some(0),
        (Some(milliseconds), _, _) => {
            Some(milliseconds.clamp(FOREGROUND_BUDGET_MIN_MS, FOREGROUND_BUDGET_MAX_MS))
        }
        (None, _, Some(true)) | (None, Some(true), _) => Some(10_000),
        (None, _, _) => None,
    }
}

/// The one-shot `(timed_out, exit_code)` shape of a final session status
/// (spec 52.1 §3 rule 14).
fn status_outcome(status: &SessionStatus) -> (bool, i32) {
    match status {
        SessionStatus::Exited { exit_code } => (false, *exit_code),
        SessionStatus::Terminated {
            reason: TerminationReason::Timeout,
        } => (true, 124),
        SessionStatus::Terminated { .. } | SessionStatus::Running => (false, -1),
    }
}

/// Everything the session handoff of one `shell.exec` call needs.
struct SessionRun {
    plan: Plan,
    pty: bool,
    /// Whether this call declared `persist: true` (spec 52.10 §3 rule 1).
    persist: bool,
    window_ms: u64,
    timeout_ms: Option<u64>,
    protected_write: Option<rsia_extension::ProtectedWritePlan>,
    risk: RiskSummary,
    /// Whether this call was started on the default foreground budget rather
    /// than an explicit `yield_ms`/`pty` (spec 52.4 §3 rule 1). A default
    /// budget call that exits inside the window is projected back to the
    /// one-shot result; an explicit session call always returns a handle.
    default_handoff: bool,
    /// Whether the command is the in-place file edit 52.11 guides about.
    guide_in_place_edit: bool,
    /// The `Executed` audit event this call already recorded; a window exit
    /// projects to the one-shot result and copies it for a spill event.
    executed: ShellAuditEvent,
}

/// The execution request one call sends to its executor, shared by the
/// one-shot path and the session path.
fn exec_request(
    config: &ShellToolConfig,
    call_id: ToolCallId,
    plan: Plan,
    protected_write: Option<rsia_extension::ProtectedWritePlan>,
) -> ExecRequest {
    ExecRequest {
        plan,
        capture_max_bytes: MAX_CAPTURE_BYTES_PER_STREAM,
        git_author: config.git_author.clone(),
        client_env: config.client_env.clone(),
        grace_ms: SIGTERM_GRACE_MS,
        identity_registry: None,
        call_id: Some(call_id),
        protected_write,
    }
}

/// Starts the command as a process session and hands off or returns its end.
async fn run_session(
    config: &ShellToolConfig,
    call_id: ToolCallId,
    policy: &CommandPolicy,
    run: SessionRun,
    ctx: &CallCtx<'_>,
) -> Result<ToolResult, ToolError> {
    let Some(manager) = config.sessions.as_ref() else {
        let field = if run.persist {
            "persist"
        } else if run.pty {
            "pty"
        } else {
            "yield_ms"
        };
        let error = ShellError::InvalidParams {
            field: field.to_owned(),
            message: "process sessions are available only to an agent turn".to_owned(),
        };
        return Ok(error.into_tool_result(call_id));
    };
    let SessionRun {
        mut plan,
        pty,
        persist,
        window_ms,
        timeout_ms,
        protected_write,
        risk,
        default_handoff,
        guide_in_place_edit,
        executed,
    } = run;
    // A session has no hard deadline unless the model set one (rule 8).
    plan.timeout_ms = timeout_ms.unwrap_or(u64::MAX);
    let started = Instant::now();
    let handle = match manager
        .open(
            SessionSpawn {
                executor: Arc::clone(&config.executor),
                request: exec_request(config, call_id, plan, protected_write),
                pty,
                persist,
                settle_ms: window_ms,
                policy: Some(config.start_policy().as_ref().clone()),
            },
            ctx,
        )
        .await
    {
        Ok(handle) => handle,
        Err(error) => return error.into_result(call_id),
    };
    // The settle wait `open` already spent is part of the same window: the
    // handoff happens `yield_ms` after the start, not after the settle.
    let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let remaining_window = window_ms.saturating_sub(elapsed);
    let remaining_timeout = timeout_ms.map(|timeout| timeout.saturating_sub(elapsed));
    let handle = match manager
        .await_exit_or_yield(
            &handle.id,
            remaining_window,
            remaining_timeout,
            ctx.cancel.clone(),
        )
        .await
    {
        Ok(handle) => handle,
        Err(error) => return error.into_result(call_id),
    };
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    // A default-budget call that exited inside its window is the one-shot call
    // it would have been without the budget (spec 52.4 §3 rule 9): build the
    // one-shot result and release the record the model never saw.
    if default_handoff && !matches!(handle.status, SessionStatus::Running) {
        let view = match manager.one_shot_view(&handle.id).await {
            Ok(view) => view,
            Err(error) => return error.into_result(call_id),
        };
        let (timed_out, exit_code) = status_outcome(&view.status);
        // A timeout-terminated call reports the same shape the one-shot path
        // reports for this executor (spec 52.4 §3 rule 9): the sandbox seam
        // raises a timeout error where a host process returns its 124 capture.
        let timed_out_error = timed_out && config.executor.timeout_is_error();
        let result = if timed_out_error {
            None
        } else {
            Some(finish_outcome(
                config,
                call_id,
                ctx,
                policy,
                FinishedCommand {
                    capture: OutcomeInput {
                        status: exit_code,
                        timed_out,
                        duration_ms: view.duration_ms,
                        denied: view.denials.denied,
                        denial_reason: view.denials.denial_reason,
                        denied_hosts: view.denials.denied_hosts,
                        backend: config.execution,
                    },
                    stdout: view.stdout,
                    stderr: view.stderr,
                    group_kill: GroupKill::default(),
                    executed: &executed,
                },
                risk,
                guide_in_place_edit,
            ))
        };
        if let Err(error) = manager.close(&handle.id).await {
            tracing::warn!(
                stage = "session",
                session_id = %handle.id,
                error = ?error,
                "releasing a session record after a window exit failed; the turn will reap it"
            );
        }
        return match result {
            Some(result) => result,
            None => Err(ToolError::ToolTimeout),
        };
    }
    // The handoff output is the processed buffer at the handoff watermark; the
    // read also moves the default cursor past it, so a later `shell.session
    // read` or `wait` without `offset` returns only new output (spec 52.1 §3
    // rules 7 and 9).
    let output = match manager.read_handoff(&handle.id, ctx.limits.max_output_bytes) {
        Ok((_, slice)) => slice.output,
        Err(error) => return error.into_result(call_id),
    };
    let (timed_out, exit_code) = status_outcome(&handle.status);
    let mut outcome = assemble_outcome(
        OutcomeInput {
            status: exit_code,
            timed_out,
            duration_ms,
            denied: false,
            denial_reason: None,
            denied_hosts: Vec::new(),
            backend: config.execution,
        },
        output,
        None,
        &config.policy.capabilities,
        risk,
        None,
    );
    let is_error = match handle.status {
        SessionStatus::Running => false,
        _ => exit_code != 0 || timed_out,
    };
    outcome.session = Some(handle);
    let text = render::render_model_visible(&outcome, None);
    Ok(ToolResult::new(call_id, text, is_error))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture(denied: bool, reason: Option<DenialReason>) -> OutcomeInput {
        OutcomeInput {
            status: 1,
            timed_out: false,
            duration_ms: 42,
            denied,
            denial_reason: reason,
            denied_hosts: Vec::new(),
            backend: ExecutionBackend::Process,
        }
    }

    fn risk() -> RiskSummary {
        RiskSummary {
            level: "risky-token".to_owned(),
            ruleset: "ruleset-token".to_owned(),
            rule_ids: vec!["rule-token".to_owned()],
        }
    }

    #[test]
    fn the_two_denial_paths_share_one_builder_and_differ_only_in_the_next() {
        let bounded = SandboxCapabilities::enforced();
        let one_shot = denial_line(
            true,
            Some(DenialReason::Sandbox),
            Some("/secret"),
            &bounded,
            DenialPath::OneShot,
        )
        .expect("a denial line");
        let session = denial_line(
            true,
            Some(DenialReason::Sandbox),
            Some("/secret"),
            &bounded,
            DenialPath::Session,
        )
        .expect("a denial line");
        assert_eq!(
            one_shot.strip_suffix(ESCALATE_GUIDANCE),
            session.strip_suffix(SESSION_ESCALATE_REMEDIATION)
        );
        assert!(one_shot.starts_with(SANDBOX_DENIAL_NOTICE), "{one_shot}");

        // An unbounded sandbox and a proxy denial ignore the path, so both
        // paths produce the same line there.
        for (capabilities, reason) in [
            (
                SandboxCapabilities::unavailable(),
                Some(DenialReason::Sandbox),
            ),
            (bounded, Some(DenialReason::ProxyDenied)),
        ] {
            assert_eq!(
                denial_line(
                    true,
                    reason,
                    Some("/secret"),
                    &capabilities,
                    DenialPath::OneShot
                ),
                denial_line(
                    true,
                    reason,
                    Some("/secret"),
                    &capabilities,
                    DenialPath::Session
                )
            );
        }
        assert_eq!(
            denial_line(
                false,
                Some(DenialReason::Sandbox),
                Some("/secret"),
                &bounded,
                DenialPath::OneShot
            ),
            None
        );
        let unbounded = denial_line(
            true,
            Some(DenialReason::Sandbox),
            Some("/secret"),
            &SandboxCapabilities::unavailable(),
            DenialPath::OneShot,
        )
        .expect("a denial line");
        assert_eq!(
            unbounded,
            format!("{SANDBOX_DENIAL_NOTICE} {CANNOT_WIDEN_REMEDIATION}")
        );
    }

    #[test]
    fn a_sandbox_denial_is_assembled_with_the_fixed_copy_and_hint() {
        let mut capture = capture(true, Some(DenialReason::Sandbox));
        capture.denied_hosts = vec!["a.example".to_owned(), "b.example".to_owned()];
        let outcome = assemble_outcome(
            capture,
            "body".to_owned(),
            Some("/secret"),
            &SandboxCapabilities::files_only_proxy(),
            risk(),
            None,
        );
        assert!(outcome.denied);
        assert_eq!(outcome.denial_reason.as_deref(), Some("sandbox"));
        let denial = outcome.denial.as_deref().expect("a denial copy");
        assert!(denial.starts_with(SANDBOX_DENIAL_NOTICE), "{denial}");
        assert!(denial.contains(DENIED_PATH_HINT_PREFIX), "{denial}");
        assert!(denial.contains("/secret"), "{denial}");
        assert!(denial.ends_with(ESCALATE_GUIDANCE), "{denial}");
        assert_eq!(outcome.denied_hosts, vec!["a.example", "b.example"]);
        assert_eq!(outcome.output, "body");
    }

    #[test]
    fn a_proxy_denial_uses_the_proxy_copy_without_escalate() {
        let outcome = assemble_outcome(
            capture(true, Some(DenialReason::ProxyDenied)),
            "body".to_owned(),
            Some("/secret"),
            &SandboxCapabilities::files_only_proxy(),
            risk(),
            None,
        );
        let expected = format!("{PROXY_DENIAL_NOTICE} {CANNOT_WIDEN_REMEDIATION}");
        assert_eq!(outcome.denial.as_deref(), Some(expected.as_str()));
        assert_eq!(outcome.denial_reason.as_deref(), Some("proxy_denied"));
        let denial = outcome.denial.as_deref().expect("a denial copy");
        assert!(!denial.contains(ESCALATE_GUIDANCE), "{denial}");
        assert!(!denial.contains("(unverified)"), "{denial}");
    }

    #[test]
    fn unbounded_and_files_allow_denials_drop_the_hint() {
        for capabilities in [
            SandboxCapabilities::files_only_allow(),
            SandboxCapabilities {
                files: false,
                ..SandboxCapabilities::files_only_proxy()
            },
        ] {
            let outcome = assemble_outcome(
                capture(true, Some(DenialReason::Sandbox)),
                "body".to_owned(),
                Some("/secret"),
                &capabilities,
                risk(),
                None,
            );
            let expected = format!("{SANDBOX_DENIAL_NOTICE} {CANNOT_WIDEN_REMEDIATION}");
            assert_eq!(outcome.denial.as_deref(), Some(expected.as_str()));
        }
    }

    #[test]
    fn capture_fields_and_the_risk_summary_are_copied_verbatim() {
        let mut capture = capture(false, None);
        capture.status = 9;
        capture.timed_out = true;
        capture.duration_ms = 1234;
        capture.backend = ExecutionBackend::Host;
        capture.denied_hosts = vec!["a.example".to_owned(), "b.example".to_owned()];
        let outcome = assemble_outcome(
            capture,
            "body".to_owned(),
            None,
            &SandboxCapabilities::files_only_proxy(),
            risk(),
            None,
        );
        assert_eq!(outcome.exit_code, 9);
        assert!(outcome.timed_out);
        assert_eq!(outcome.duration_ms, 1234);
        assert_eq!(outcome.backend, "host");
        assert_eq!(outcome.isolation, ExecutionBackend::Host.isolation());
        assert!(!outcome.denied);
        assert_eq!(outcome.denied_hosts, vec!["a.example", "b.example"]);
        assert_eq!(outcome.risk.level, "risky-token");
        assert_eq!(outcome.risk.ruleset, "ruleset-token");
        assert_eq!(outcome.risk.rule_ids, vec!["rule-token"]);
        assert_eq!(outcome.output, "body");
    }

    #[test]
    fn an_ordinary_capture_has_no_denial_fields() {
        let outcome = assemble_outcome(
            capture(false, None),
            "body".to_owned(),
            None,
            &SandboxCapabilities::files_only_proxy(),
            risk(),
            None,
        );
        assert!(outcome.denial.is_none());
        assert!(outcome.denial_reason.is_none());
        assert!(!outcome.denied);
    }

    #[test]
    fn an_assembled_outcome_renders_without_its_structured_fields() {
        let outcome = assemble_outcome(
            capture(true, Some(DenialReason::Sandbox)),
            "body".to_owned(),
            Some("/secret"),
            &SandboxCapabilities::files_only_proxy(),
            risk(),
            None,
        );
        let rendered = super::super::render::render_model_visible(&outcome, None);
        assert!(rendered.contains(SANDBOX_DENIAL_NOTICE), "{rendered}");
        assert!(rendered.contains("Exit code: 1"), "{rendered}");
        for token in ["host", "process", "ruleset-token", "rule-token", "42"] {
            assert!(!rendered.contains(token), "{token} in {rendered:?}");
        }
    }
}
