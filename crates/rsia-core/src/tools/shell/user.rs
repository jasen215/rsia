//! The user-originated shell kernel (spec 147 §4.4).
//!
//! A `!` command runs the same evaluate, executor, merge, and process
//! pipeline as `shell.exec`, but it belongs to no turn: the caller supplies a
//! cancel token and receives plain data for the local UI card.

use std::time::Instant;

use rsia_extension::tool::output::{DEFAULT_MAX_LINES, OutputLimits, Retention};
use rsia_protocol::SandboxMode;

use super::audit::{ShellAuditEvent, ShellAuditKind, fingerprint};
use super::capture::{STDERR_HEADER, STDOUT_HEADER, merge_captures};
use super::error::ShellError;
use super::exec::ExecRequest;
use super::policy::evaluate;
use super::provider::SHELL_MAX_OUTPUT_BYTES;
use super::tool::ShellToolConfig;
use super::types::{
    ExecutionBackend, MAX_CAPTURE_BYTES_PER_STREAM, MAX_MERGED_CAPTURE_BYTES, RULESET_CURRENT,
    ShellRequest,
};
use crate::process::lifecycle::GroupKill;
use crate::tools::output::process;

/// The short denial sentence a user shell card shows.
pub const SANDBOX_DENIED_NOTICE: &str = "the sandbox denied this operation";

/// The placeholder shown instead of output that contains a NUL byte.
pub const BINARY_OUTPUT_PLACEHOLDER: &str = "[binary output omitted]";

/// What one user shell run reports back to the local UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserShellOutcome {
    /// Exit code, or `128 + signal` on Unix; `None` when nothing ran.
    pub exit_code: Option<i32>,
    /// Wall-clock duration of the execution attempt.
    pub duration_ms: u64,
    /// The session working directory the command started in.
    pub cwd: String,
    /// The sandbox mode the run inherited from the session preset.
    pub sandbox: SandboxMode,
    /// The bounded, header-free output tail.
    pub output_tail: String,
    /// Whether the output tail was cut by the p46 limits.
    pub truncated: bool,
    /// Whether the caller's cancel token stopped the run.
    pub cancelled: bool,
    /// The short denial reason, when policy refused or the sandbox blocked.
    pub denial: Option<String>,
    /// The frozen error code spelling, when the run failed.
    pub error: Option<&'static str>,
    /// Which backend ran or would have run the command.
    pub backend: ExecutionBackend,
    /// The backend's isolation label.
    pub isolation: &'static str,
    /// What the termination attempt observed.
    pub group_kill: GroupKill,
    /// Whether a process was actually started.
    pub started: bool,
}

impl UserShellOutcome {
    /// A minimal failure outcome for callers that fail before execution.
    #[must_use]
    pub fn failed(
        mode: SandboxMode,
        cwd: impl Into<String>,
        backend: ExecutionBackend,
        error: &'static str,
    ) -> Self {
        Self {
            exit_code: None,
            duration_ms: 0,
            cwd: cwd.into(),
            sandbox: mode,
            output_tail: String::new(),
            truncated: false,
            cancelled: false,
            denial: None,
            error: Some(error),
            backend,
            isolation: backend.isolation(),
            group_kill: GroupKill::Unobserved,
            started: false,
        }
    }
}

/// Runs one user-originated shell command outside any turn.
pub async fn execute_user_shell(
    config: &ShellToolConfig,
    mode: SandboxMode,
    command: &str,
    cancel: rsia_extension::CancelToken,
) -> UserShellOutcome {
    let request = ShellRequest {
        yield_ms: None,
        persist: None,
        pty: None,
        argv: None,
        command: Some(command.to_owned()),
        cwd: None,
        timeout_ms: None,
        escalate: None,
        wait_for_previous: false,
    };
    let policy = config.policy.for_call(None);
    let writable = policy.writable_fingerprint();
    let cwd = config.cwd.display().to_string();
    // A user shell is the operator's own action: a moved baseline is recorded,
    // not turned into a refusal. The next agent call fails closed on the same
    // change.
    if let Some(change) = super::tool::changed_policy_paths(
        config.policy_integrity.as_deref(),
        &super::policy_paths::evaluable_writable_roots(&policy),
    ) {
        let (paths, rule_id) = match change {
            super::tool::PolicyBaselineChange::Changed { paths } => (paths, "shell.policy.changed"),
            super::tool::PolicyBaselineChange::Unavailable { .. } => {
                (Vec::new(), "shell.policy.unavailable")
            }
        };
        config.audit.record(ShellAuditEvent {
            kind: ShellAuditKind::PolicyChanged,
            origin: config.origin,
            backend: config.execution,
            isolation: config.execution.isolation().to_owned(),
            approval: super::audit::ApprovalDisclosure::NotRequired,
            started: false,
            group_kill: crate::process::lifecycle::GroupKill::Unobserved,
            policy_writes: paths,
            run_id: None,
            authorization: None,
            roots_fingerprint: None,
            generation: None,
            policy_baseline_gen: config
                .policy_integrity
                .as_ref()
                .and_then(|integrity| integrity.baseline_generation()),
            level: super::types::RiskLevel::Deny,
            ruleset: RULESET_CURRENT.to_owned(),
            rule_ids: vec![rule_id.to_owned()],
            fingerprint: fingerprint(&request, &config.cwd, RULESET_CURRENT, &writable),
            spill: None,
            session_write: None,
            session_lifecycle: None,
        });
    }
    let plan = match evaluate(&request, &policy, &config.cwd, None).map_err(unwrap_escalation) {
        Ok(plan) => plan,
        Err(ShellError::Blocked { verdict }) => {
            config.audit.record(ShellAuditEvent {
                kind: ShellAuditKind::Blocked,
                origin: config.origin,
                backend: config.execution,
                isolation: config.execution.isolation().to_owned(),
                approval: super::audit::ApprovalDisclosure::NotRequired,
                started: false,
                group_kill: crate::process::lifecycle::GroupKill::Unobserved,
                policy_writes: Vec::new(),
                run_id: None,
                authorization: None,
                roots_fingerprint: None,
                generation: None,
                policy_baseline_gen: None,
                level: verdict.level,
                ruleset: verdict.ruleset.clone(),
                rule_ids: verdict.rule_ids(),
                fingerprint: fingerprint(&request, &config.cwd, RULESET_CURRENT, &writable),
                spill: None,
                session_write: None,
                session_lifecycle: None,
            });
            let denial = verdict.findings.first().map_or_else(
                || "command blocked".to_owned(),
                |finding| finding.reason.clone(),
            );
            return UserShellOutcome {
                denial: Some(denial),
                error: Some("command_blocked"),
                ..UserShellOutcome::failed(mode, cwd, config.execution, "command_blocked")
            };
        }
        Err(ShellError::Forbidden { message }) => {
            return UserShellOutcome {
                denial: Some(message),
                error: Some("forbidden"),
                ..UserShellOutcome::failed(mode, cwd, config.execution, "forbidden")
            };
        }
        Err(_) => {
            return UserShellOutcome::failed(mode, cwd, config.execution, "internal_error");
        }
    };

    config.audit.record(ShellAuditEvent {
        kind: ShellAuditKind::Executed,
        origin: config.origin,
        backend: config.execution,
        isolation: config.execution.isolation().to_owned(),
        approval: super::audit::ApprovalDisclosure::NotRequired,
        started: true,
        group_kill: crate::process::lifecycle::GroupKill::Ok,
        policy_writes: plan.policy_writes.clone(),
        run_id: None,
        authorization: None,
        roots_fingerprint: None,
        generation: None,
        policy_baseline_gen: config
            .policy_integrity
            .as_ref()
            .and_then(|integrity| integrity.baseline_generation()),
        level: plan.verdict.level,
        ruleset: plan.verdict.ruleset.clone(),
        rule_ids: plan.verdict.rule_ids(),
        fingerprint: fingerprint(&request, &config.cwd, RULESET_CURRENT, &writable),
        spill: None,
        session_write: None,
        session_lifecycle: None,
    });

    let started = Instant::now();
    let capture = match config
        .executor
        .execute(
            ExecRequest {
                plan,
                capture_max_bytes: MAX_CAPTURE_BYTES_PER_STREAM,
                // A `!` command belongs to the human: agent identity never applies.
                git_author: None,
                client_env: config.client_env.clone(),
                grace_ms: super::exec::SIGTERM_GRACE_MS,
                identity_registry: None,
                call_id: None,
                protected_write: None,
            },
            cancel,
        )
        .await
    {
        Ok(capture) => capture,
        Err(error) => {
            let mut outcome =
                UserShellOutcome::failed(mode, cwd, config.execution, map_exec_error(&error));
            outcome.duration_ms = elapsed_ms(started);
            if error == ShellError::Cancelled {
                outcome.cancelled = true;
                outcome.error = None;
            }
            return outcome;
        }
    };
    let duration_ms = elapsed_ms(started);

    let merged = merge_captures(capture.stdout, capture.stderr);
    let mut outcome = UserShellOutcome {
        exit_code: Some(capture.status),
        duration_ms,
        cwd,
        sandbox: mode,
        output_tail: String::new(),
        truncated: merged.facts.capture_truncated,
        cancelled: false,
        denial: None,
        error: None,
        backend: capture.backend,
        isolation: capture.backend.isolation(),
        group_kill: capture.group_kill,
        started: capture.started,
    };

    if merged.raw.contains(&0) {
        outcome.output_tail = BINARY_OUTPUT_PLACEHOLDER.to_owned();
    } else {
        let limits = OutputLimits {
            max_bytes: SHELL_MAX_OUTPUT_BYTES,
            max_capture_bytes: MAX_MERGED_CAPTURE_BYTES,
            max_lines: Some(DEFAULT_MAX_LINES),
            retention: Retention::Tail,
            lines: None,
        };
        match process(&merged.raw, &merged.facts, &limits, &config.redaction) {
            Ok(processed) => {
                outcome.output_tail = strip_merge_headers(&processed.text);
                outcome.truncated = processed.meta.truncated;
            }
            Err(_) => {
                outcome.error = Some("internal_error");
            }
        }
    }

    if capture.timed_out {
        outcome.error = Some("timeout");
    }
    if capture.denied {
        outcome.denial = Some(SANDBOX_DENIED_NOTICE.to_owned());
    }
    outcome
}

/// Maps an executor failure onto the frozen user-shell error spelling.
fn map_exec_error(error: &ShellError) -> &'static str {
    match error {
        ShellError::EscalationUnavailable(inner) => map_exec_error(inner),
        ShellError::ToolTimeout { .. } => "timeout",
        ShellError::SandboxUnavailable { .. }
        | ShellError::ExecutionBackendUnavailable { .. }
        | ShellError::SandboxProxyUnavailable
        | ShellError::SandboxProxyFailure => "sandbox_unavailable",
        ShellError::Spawn { .. } => "spawn_failed",
        ShellError::Io { .. } | ShellError::Internal { .. } => "internal_error",
        ShellError::Forbidden { .. } => "forbidden",
        ShellError::PolicyChanged { .. } => "policy_changed",
        ShellError::InvalidParams { .. }
        | ShellError::Blocked { .. }
        | ShellError::ApprovalDenied
        | ShellError::Cancelled
        | ShellError::StickyShellUncertain => "internal_error",
    }
}

/// Unwraps an escalation refusal to the refusal itself: the user shell never
/// carries the agent-facing `next` sentence (spec 52.12 §5).
fn unwrap_escalation(error: ShellError) -> ShellError {
    match error {
        ShellError::EscalationUnavailable(inner) => *inner,
        other => other,
    }
}

/// Removes the fixed stdout/stderr merge frames and the blank edges they leave.
fn strip_merge_headers(text: &str) -> String {
    text.replacen(STDOUT_HEADER, "", 1)
        .replacen(STDERR_HEADER, "", 1)
        .trim_matches('\n')
        .to_owned()
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::{map_exec_error, unwrap_escalation};
    use crate::tools::shell::error::ShellError;
    use crate::tools::shell::types::{RiskLevel, RiskVerdict};

    #[test]
    fn an_escalation_refusal_maps_to_its_inner_user_error() {
        let forbidden = ShellError::Forbidden {
            message: "x".to_owned(),
        };
        let wrapped = ShellError::EscalationUnavailable(Box::new(forbidden.clone()));
        assert_eq!(map_exec_error(&wrapped), "forbidden");
        let invalid = ShellError::EscalationUnavailable(Box::new(ShellError::InvalidParams {
            field: "escalate".to_owned(),
            message: "x".to_owned(),
        }));
        assert_eq!(map_exec_error(&invalid), "internal_error");
        assert_eq!(unwrap_escalation(wrapped), forbidden);
        let blocked = ShellError::Blocked {
            verdict: RiskVerdict::new(RiskLevel::Deny),
        };
        assert_eq!(unwrap_escalation(blocked.clone()), blocked);
    }
}
