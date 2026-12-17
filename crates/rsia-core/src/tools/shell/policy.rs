//! Request evaluation: parsing, risk composition, path checks, and launch
//! planning (spec 52 §4).

use std::path::{Path, PathBuf};

use rsia_protocol::SandboxMode;

use crate::command_profile::strip_assignment_prefix;
use crate::permissions::RiskKind;

use super::containment::{bounded, containable, containable_interpreter, leading_kind};
use super::env::build_env;
use super::error::ShellError;
use super::parse::{ParsedScript, Segment, literal_argv, parse_command};
use super::paths::{PathChecker, canonical_roots, resolve_candidate, under_any_root};
use super::policy_paths::PolicyPathKind;
use super::rules::{
    OPAQUE_RULE_ID, PathArg, classify_program_at, classify_redirect, hardline_script_with,
    is_recursive_destructive, path_args, pipeline_findings_with,
};
use super::safe_set;
use super::types::{
    Access, CommandPolicy, DEFAULT_TIMEOUT_MS, ExecutionBackend, Launch, MAX_PAYLOAD_DEPTH, Plan,
    ProtectedTarget, RiskLevel, RiskVerdict, SAFE_SINKS, ShellRequest, WriteApproval,
};
use super::unwrap::{ProcessUnwrapEnv, UnwrapEnv, Unwrapped, UnwrappedKind, unwrap_segment_in};

/// Evaluates one request into a launchable plan and a frozen verdict.
///
/// # Errors
///
/// Returns [`ShellError::InvalidParams`] for a malformed request and
/// [`ShellError::Blocked`] when the verdict is `Deny`.
pub fn evaluate(
    request: &ShellRequest,
    policy: &CommandPolicy,
    default_cwd: &Path,
    call_deadline_ms: Option<u64>,
) -> Result<Plan, ShellError> {
    request.validate_shape(policy.max_command_bytes)?;
    if request.timeout_ms == Some(0) {
        return Err(ShellError::InvalidParams {
            field: "timeout_ms".to_owned(),
            message: "must be greater than zero".to_owned(),
        });
    }

    let raw_cwd = request.cwd.as_deref().map_or_else(
        || default_cwd.to_path_buf(),
        |cwd| {
            let path = Path::new(cwd);
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                default_cwd.join(path)
            }
        },
    );
    let checker = PathChecker::new(policy);
    let cwd = checker
        .check_cwd(&raw_cwd)
        .map_err(|finding| ShellError::Blocked {
            verdict: RiskVerdict::new(RiskLevel::Deny).with(
                RiskLevel::Deny,
                finding.rule_id,
                finding.reason,
            ),
        })?;
    let (script, command_text) = match (&request.argv, &request.command) {
        (Some(argv), None) => (
            literal_argv(argv, policy.max_command_bytes).map_err(parse_error)?,
            None,
        ),
        (None, Some(command)) => (
            parse_command(command, policy.max_command_bytes).map_err(parse_error)?,
            Some(command.clone()),
        ),
        _ => unreachable!("shape validation rejects both or neither"),
    };
    let process_env = ProcessUnwrapEnv::for_policy(&cwd, policy, command_text.is_some());
    let unwrap_env = process_env.borrow();

    if script.had_operator && !policy.allow_shell_operators {
        return Err(blocked(
            RiskLevel::Deny,
            "shell.risk.shell_operator",
            "shell operators are not permitted",
        ));
    }

    let mut verdict = RiskVerdict::new(RiskLevel::Safe);
    let mut paths = Vec::new();
    let mut destructive = Vec::new();
    let unwrapped = classify_script(
        &script,
        ClassifyContext {
            policy,
            checker: &checker,
            cwd: &cwd,
            env: &unwrap_env,
        },
        &mut verdict,
        &mut paths,
        &mut destructive,
        0,
    );

    if has_risk_operator(&script) {
        verdict.add_kind(
            RiskLevel::Confirm,
            RiskKind::Operator,
            "shell.risk.shell_operator",
            "shell syntax was used",
        );
    }
    for substitution in &script.substitutions {
        verdict.add_kind(
            RiskLevel::Confirm,
            RiskKind::Operator,
            "shell.risk.substitution",
            format!("command substitution: {substitution}"),
        );
    }
    // Resolve write/delete targets and canonicalize write/temp roots at most
    // once per command evaluation so the posture checks, bounded safe-set, and
    // write-approval-all check share the same resolved paths.
    let has_workspace_bound = policy.workspace_bound.is_some();
    let canonical_write_roots =
        if has_workspace_bound || policy.write_approval == WriteApproval::All {
            Some(canonical_roots(&policy.write_roots))
        } else {
            None
        };
    let write_targets: Vec<(&PathArg, Option<PathBuf>)> =
        if has_workspace_bound || policy.write_approval == WriteApproval::All {
            paths
                .iter()
                .filter(|arg| matches!(arg.access, Access::Write | Access::Both))
                .map(|arg| (arg, resolve_candidate(&cwd, &arg.value)))
                .collect()
        } else {
            Vec::new()
        };
    let resolved_destructive: Vec<(&str, bool, Option<PathBuf>)> = if has_workspace_bound {
        destructive
            .iter()
            .map(|(target, recursive)| {
                (target.as_str(), *recursive, resolve_candidate(&cwd, target))
            })
            .collect()
    } else {
        Vec::new()
    };
    let destructive_names: Vec<String> = destructive
        .iter()
        .map(|(target, _)| target.clone())
        .collect();
    if let Some(posture) = policy.workspace_bound.as_ref() {
        let temp_roots = canonical_roots(&policy.temp_roots);
        let write_roots_slice = canonical_write_roots.as_deref().unwrap_or(&[]);
        let mut protected_targets = Vec::new();
        let mut protected_write = false;
        for (arg, resolved) in &write_targets {
            if !arg.escalated
                && !resolved
                    .as_deref()
                    .is_some_and(|path| under_any_root(path, &temp_roots))
                && resolved
                    .as_deref()
                    .is_none_or(|path| posture.protects_canonical(path, write_roots_slice))
            {
                protected_write = true;
                if let Some(path) = resolved
                    && path.is_absolute()
                {
                    let target = ProtectedTarget {
                        path: path.clone(),
                        subtree: path.is_dir(),
                    };
                    if !protected_targets.contains(&target) {
                        protected_targets.push(target);
                    }
                }
            }
        }
        let mut protected_delete = false;
        for (_, recursive, resolved) in &resolved_destructive {
            if !resolved
                .as_deref()
                .is_some_and(|path| under_any_root(path, &temp_roots))
                && resolved
                    .as_deref()
                    .is_none_or(|path| posture.protects_canonical(path, write_roots_slice))
            {
                protected_delete = true;
                if let Some(path) = resolved
                    && path.is_absolute()
                {
                    let target = ProtectedTarget {
                        path: path.clone(),
                        subtree: path.is_dir() || *recursive,
                    };
                    if !protected_targets.contains(&target) {
                        protected_targets.push(target);
                    }
                }
            }
        }
        if protected_write || protected_delete {
            verdict.add(
                RiskLevel::Confirm,
                "shell.path.protected",
                "the command writes or deletes a protected path",
            );
            verdict.protected_targets = protected_targets;
        }
    }
    if verdict.level == RiskLevel::Confirm
        && (containable(&verdict, &policy.capabilities)
            || containable_interpreter(&verdict, &policy.capabilities))
    {
        let kind = leading_kind(&verdict);
        verdict.contain(kind);
    }
    if verdict.level == RiskLevel::Confirm
        && !verdict
            .findings
            .iter()
            .any(|finding| finding.rule_id == "shell.path.protected")
    {
        let base_scope = safe_set::SafeScope {
            cwd: &cwd,
            write_roots: &policy.write_roots,
            temp_roots: &policy.temp_roots,
        };
        let exempt_unbounded =
            bounded(&policy.capabilities) && safe_set::exempts(&destructive_names, &base_scope);
        let exempt_bounded = !exempt_unbounded
            && policy.capabilities.files
            && policy.workspace_bound.as_ref().is_some_and(|posture| {
                safe_set::exempts_bounded(
                    &destructive_names,
                    &safe_set::BoundedScope {
                        scope: base_scope,
                        posture,
                        private_temp: policy.private_temp.as_deref(),
                    },
                )
            });
        if exempt_unbounded || exempt_bounded {
            verdict.contain(RiskKind::Destructive);
        }
    }
    if policy.write_approval == WriteApproval::All
        && matches!(verdict.level, RiskLevel::Low | RiskLevel::Contained)
    {
        let bounded_inside_roots = policy.workspace_bound.is_some()
            && policy.capabilities.files
            && !verdict
                .findings
                .iter()
                .any(|f| f.rule_id == "shell.path.protected")
            && all_write_paths_inside_roots(
                &write_targets,
                canonical_write_roots.as_deref().unwrap_or(&[]),
            );
        if !bounded_inside_roots {
            verdict.add(
                RiskLevel::Confirm,
                "shell.risk.write_approval_all",
                "every write asks for approval",
            );
        }
    }
    let policy_writes: Vec<String> = paths
        .iter()
        .filter(|arg| {
            policy
                .policy_paths
                .classifies(Path::new(&arg.value), arg.access)
                == PolicyPathKind::WritePolicyPath
        })
        .map(|arg| arg.value.clone())
        .collect();
    if !policy_writes.is_empty() {
        match policy.origin {
            super::types::ShellOrigin::Agent => {
                if !matches!(verdict.level, RiskLevel::Deny) {
                    verdict.add(
                        RiskLevel::Confirm,
                        "shell.policy_path.write",
                        "the command writes a policy-carrying path",
                    );
                }
            }
            super::types::ShellOrigin::Cron => {
                return Err(ShellError::Forbidden {
                    message: "cron may not write a policy path".to_owned(),
                });
            }
            super::types::ShellOrigin::UserShell => {}
        }
    }
    let verdict = verdict.finish();
    if verdict.level == RiskLevel::Deny {
        return Err(ShellError::Blocked { verdict });
    }

    let launch = match command_text {
        Some(command) if script.had_operator => Launch::Shell {
            shell: PathBuf::from("/bin/sh"),
            command,
        },
        // A command text may start with `NAME=value` words. They are
        // transparent wrappers for classification (spec 138 §4.1 step 1), and
        // the sandbox rebuilds the child environment from its passthrough
        // list, so the launch argv must be the words after them: otherwise the
        // launcher tries to execute a program literally named `NAME=value`.
        Some(_) => Launch::Argv(strip_assignment_prefix(&script.segments[0].words).to_vec()),
        None => Launch::Argv(script.segments[0].words.clone()),
    };
    let expanded_argv = match &launch {
        Launch::Argv(_) => unwrapped
            .first()
            .filter(|unwrapped| !unwrapped.grant.is_empty())
            .map(|unwrapped| unwrapped.grant.clone()),
        Launch::Shell { .. } => None,
    };
    let timeout_ms = request
        .timeout_ms
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .min(call_deadline_ms.unwrap_or(u64::MAX));
    // A safe sink (`/dev/null` and friends) is never a boundary target: the
    // rule layer and the mounts must not treat a redirect that discards output
    // as an external path.
    paths.retain(|arg| !SAFE_SINKS.iter().any(|sink| arg.value == *sink));
    if let Some(escalation) = &request.escalate {
        // Escalation widens the sandbox's path roots. The host backend has no
        // roots to widen: its filesystem access is the daemon user's own, so
        // the field would silently mean nothing while looking like a grant.
        if policy.execution == ExecutionBackend::Host {
            return Err(ShellError::Forbidden {
                message: "there is no sandbox to escalate".to_owned(),
            });
        }
        if !bounded(&policy.capabilities) {
            return Err(ShellError::InvalidParams {
                field: "escalate".to_owned(),
                message: "requires a file-enforcing sandbox with bounded network and sockets"
                    .to_owned(),
            });
        }
        if escalation.access == Access::Both {
            return Err(ShellError::InvalidParams {
                field: "escalate.access".to_owned(),
                message: "must be read or write".to_owned(),
            });
        }
        let access = escalation.access;
        if access == Access::Write && policy.sandbox_mode == SandboxMode::ReadOnly {
            return Err(ShellError::Forbidden {
                message:
                    "the current security profile is read-only, so a write root cannot be escalated"
                        .to_owned(),
            });
        }
        let checked = if access == Access::Write {
            checker.check_write(&escalation.root, &cwd)
        } else {
            checker.check_read(&escalation.root, &cwd)
        };
        let canonical = match checked {
            Ok(canonical) => canonical,
            // A root that cannot be resolved is a malformed request, not a
            // boundary refusal (spec 45.7 §5).
            Err(finding)
                if matches!(
                    finding.rule_id.as_str(),
                    "shell.path.unresolvable_write" | "shell.path.unresolvable_read"
                ) =>
            {
                return Err(ShellError::InvalidParams {
                    field: "escalate.root".to_owned(),
                    message: "cannot be resolved".to_owned(),
                });
            }
            Err(finding) => {
                return Err(ShellError::Blocked {
                    verdict: RiskVerdict::new(RiskLevel::Deny).with(
                        RiskLevel::Deny,
                        finding.rule_id,
                        finding.reason,
                    ),
                });
            }
        };
        let value = canonical.to_string_lossy().into_owned();
        match paths
            .iter_mut()
            .find(|arg| arg.value == value && arg.access == access)
        {
            Some(existing) => existing.escalated = true,
            None => paths.push(PathArg {
                value,
                access,
                escalated: true,
            }),
        }
    }
    Ok(Plan {
        launch,
        cwd,
        env: build_env(policy, |key| std::env::var(key).ok()),
        timeout_ms,
        verdict,
        expanded_argv,
        unwrapped: unwrapped.first().cloned(),
        paths,
        destructive_targets: destructive_names,
        policy_writes,
    })
}

/// Unwraps each segment once, adds hardline and pipeline findings, and
/// classifies every segment. Returns the unwrapped list for the caller's
/// grant projection.
fn classify_script(
    script: &ParsedScript,
    context: ClassifyContext<'_>,
    verdict: &mut RiskVerdict,
    paths: &mut Vec<PathArg>,
    destructive: &mut Vec<(String, bool)>,
    depth: usize,
) -> Vec<Unwrapped> {
    let ClassifyContext { policy, env, .. } = context;
    let unwrapped: Vec<Unwrapped> = script
        .segments
        .iter()
        .map(|segment| unwrap_segment_in(segment, policy, env))
        .collect();
    for (level, finding) in hardline_script_with(script, &unwrapped, policy, env) {
        verdict.add_kind(level, finding.kind, finding.rule_id, finding.reason);
    }
    for (level, finding) in pipeline_findings_with(script, &unwrapped) {
        verdict.add_kind(level, finding.kind, finding.rule_id, finding.reason);
    }
    for (segment, unwrapped) in script.segments.iter().zip(&unwrapped) {
        classify_unwrapped_with(
            unwrapped,
            segment,
            context,
            verdict,
            paths,
            destructive,
            depth,
        );
    }
    unwrapped
}

/// The frozen inputs one classification pass shares.
#[derive(Debug, Clone, Copy)]
pub struct ClassifyContext<'a> {
    /// The frozen policy.
    pub policy: &'a CommandPolicy,
    /// The path checker built from the policy.
    pub checker: &'a PathChecker<'a>,
    /// The canonical working directory.
    pub cwd: &'a Path,
    /// The frozen unwrap environment.
    pub env: &'a UnwrapEnv<'a>,
}

/// Classifies one already-unwrapped segment.
///
/// Public for payload recursion and tests that already hold an `Unwrapped`;
/// a top-level caller passes `depth = 0` (spec 138 §4.1, §4.2, §4.4).
pub fn classify_unwrapped(
    unwrapped: &Unwrapped,
    segment: &Segment,
    context: ClassifyContext<'_>,
    verdict: &mut RiskVerdict,
    depth: usize,
) {
    let mut paths = Vec::new();
    classify_unwrapped_with(
        unwrapped,
        segment,
        context,
        verdict,
        &mut paths,
        &mut Vec::new(),
        depth,
    );
}

/// Classifies one already-unwrapped segment and records every path target
/// whose check succeeds.
fn classify_unwrapped_with(
    unwrapped: &Unwrapped,
    segment: &Segment,
    context: ClassifyContext<'_>,
    verdict: &mut RiskVerdict,
    paths: &mut Vec<PathArg>,
    destructive: &mut Vec<(String, bool)>,
    depth: usize,
) {
    let ClassifyContext {
        policy,
        checker,
        cwd,
        env,
    } = context;
    if !unwrapped.raw_program.is_empty()
        && unwrapped.raw_program.contains('/')
        && !Path::new(&unwrapped.raw_program).is_absolute()
    {
        verdict.add(
            RiskLevel::Deny,
            "shell.path.relative_executable",
            "the program must be absolute or a PATH name",
        );
    }
    if let Some(level) = unwrapped.forced {
        verdict.add_kind(
            level,
            RiskKind::Operator,
            "shell.risk.wrapper",
            "a wrapper forced the risk level",
        );
    }
    for finding in &unwrapped.findings {
        let level = if finding.rule_id.starts_with("shell.hardline") {
            RiskLevel::Deny
        } else {
            RiskLevel::Confirm
        };
        verdict.add_kind(level, finding.kind, &finding.rule_id, &finding.reason);
    }

    apply_command_policy(unwrapped, policy, verdict);
    check_redirects(segment, checker, cwd, verdict, paths);

    if unwrapped.kind == UnwrappedKind::Unknown
        && crate::command_profile::profile_for_basename(&unwrapped.program).is_some()
    {
        verdict.add(
            RiskLevel::Confirm,
            "shell.risk.wrapper_unverified",
            "the wrapper name matches a built-in profile but its install path did not",
        );
    }

    if verdict.level != RiskLevel::Deny
        && depth < MAX_PAYLOAD_DEPTH
        && let Some(inner_script) = try_unwrap_posix_shell_payload(unwrapped, policy)
    {
        let inner_env = UnwrapEnv {
            strip_assignments: true,
            ..*env
        };
        let inner_context = ClassifyContext {
            env: &inner_env,
            ..context
        };
        let mut inner_verdict = RiskVerdict::new(RiskLevel::Safe);
        let mut inner_paths = Vec::new();
        let mut inner_destructive = Vec::new();
        classify_script(
            &inner_script,
            inner_context,
            &mut inner_verdict,
            &mut inner_paths,
            &mut inner_destructive,
            depth + 1,
        );
        let should_commit = inner_verdict.level == RiskLevel::Deny
            || (inner_verdict.level == RiskLevel::Safe
                && !inner_verdict
                    .findings
                    .iter()
                    .any(|finding| finding.kind == RiskKind::Network));
        if should_commit {
            verdict.level = verdict.level.max(inner_verdict.level);
            verdict.findings.extend(inner_verdict.findings);
            for target in inner_verdict.protected_targets {
                if !verdict.protected_targets.contains(&target) {
                    verdict.protected_targets.push(target);
                }
            }
            paths.extend(inner_paths);
            destructive.extend(inner_destructive);
            return;
        }
    }

    match unwrapped.kind {
        UnwrappedKind::ExecVehicle => {
            verdict.add_kind(
                RiskLevel::Confirm,
                RiskKind::ExecVehicle,
                "shell.risk.exec_vehicle",
                "the payload is a command",
            );
            let payload = unwrapped.payload();
            if !payload.is_empty() {
                classify_payload(payload, context, verdict, paths, destructive, depth);
            }
            return;
        }
        UnwrappedKind::Opaque => {
            verdict.add(
                RiskLevel::Confirm,
                OPAQUE_RULE_ID,
                "the command executes or transforms state",
            );
            return;
        }
        UnwrappedKind::Probe => {
            verdict.add(
                RiskLevel::Safe,
                "shell.risk.probe",
                "a version or help probe",
            );
            return;
        }
        UnwrappedKind::Passthrough => {
            verdict.add(
                RiskLevel::Safe,
                "shell.risk.passthrough",
                "a wrapper profile passed through to the program",
            );
        }
        UnwrappedKind::Unknown => {}
    }

    let (level, findings) = classify_program_at(&unwrapped.program, &unwrapped.args, Some(cwd));
    verdict.level = verdict.level.max(level);
    let destructive_segment = findings
        .iter()
        .any(|finding| finding.kind == RiskKind::Destructive);
    for finding in findings {
        verdict.add_kind(level, finding.kind, finding.rule_id, finding.reason);
    }

    let recursive = is_recursive_destructive(&unwrapped.program, &unwrapped.args);
    for path in path_args(&unwrapped.program, &unwrapped.args) {
        if destructive_segment && path.access == Access::Write {
            destructive.push((path.value.clone(), recursive));
        }
        match path.access {
            Access::Read | Access::Both => match checker.check_read(&path.value, cwd) {
                Ok(canonical) => paths.push(PathArg {
                    value: canonical.to_string_lossy().into_owned(),
                    access: path.access,
                    escalated: false,
                }),
                Err(finding) => {
                    verdict.add(RiskLevel::Deny, finding.rule_id, finding.reason);
                }
            },
            Access::Write => match checker.check_write(&path.value, cwd) {
                Ok(canonical) => {
                    verdict.add(RiskLevel::Low, "shell.risk.write_target", "write target");
                    paths.push(PathArg {
                        value: canonical.to_string_lossy().into_owned(),
                        access: Access::Write,
                        escalated: false,
                    });
                }
                Err(finding) => verdict.add(RiskLevel::Deny, finding.rule_id, finding.reason),
            },
        }
    }
}

/// Classifies every redirection on a segment, including one whose program
/// returns early as an exec vehicle, opaque, or probe.
fn check_redirects(
    segment: &Segment,
    checker: &PathChecker<'_>,
    cwd: &Path,
    verdict: &mut RiskVerdict,
    paths: &mut Vec<PathArg>,
) {
    for redirect in &segment.redirects {
        let (level, findings) = classify_redirect(redirect);
        for finding in findings {
            verdict.add_kind(level, finding.kind, finding.rule_id, finding.reason);
        }
        match redirect.kind {
            super::parse::RedirectKind::Write | super::parse::RedirectKind::Append => {
                match checker.check_write(&redirect.target, cwd) {
                    Ok(canonical) => paths.push(PathArg {
                        value: canonical.to_string_lossy().into_owned(),
                        access: Access::Write,
                        escalated: false,
                    }),
                    Err(finding) => {
                        verdict.add(RiskLevel::Deny, finding.rule_id, finding.reason);
                    }
                }
            }
            super::parse::RedirectKind::Read => match checker.check_read(&redirect.target, cwd) {
                Ok(canonical) => paths.push(PathArg {
                    value: canonical.to_string_lossy().into_owned(),
                    access: Access::Read,
                    escalated: false,
                }),
                Err(finding) => {
                    verdict.add(RiskLevel::Deny, finding.rule_id, finding.reason);
                }
            },
            super::parse::RedirectKind::Duplicate => {}
        }
    }
}

/// Applies the forbidden list and the allowlist to the outer and effective
/// program names before any kind-specific early return.
fn apply_command_policy(unwrapped: &Unwrapped, policy: &CommandPolicy, verdict: &mut RiskVerdict) {
    let names = std::iter::once(unwrapped.program.as_str())
        .chain(unwrapped.chain.iter().map(String::as_str));
    let names: Vec<&str> = names.collect();
    if names.iter().any(|name| {
        policy
            .forbidden_commands
            .iter()
            .any(|forbidden| basename_matches(name, forbidden))
    }) {
        verdict.add(
            RiskLevel::Deny,
            "shell.risk.forbidden_command",
            "the command is forbidden",
        );
    }
    if !policy.allowed_commands.is_empty()
        && !names.iter().any(|name| {
            policy
                .allowed_commands
                .iter()
                .any(|allowed| basename_matches(name, allowed))
        })
    {
        let level = if policy.require_approval_for_unknown {
            RiskLevel::Confirm
        } else {
            RiskLevel::Deny
        };
        verdict.add(
            level,
            "shell.risk.not_allowed",
            "the command is not in the allowlist",
        );
    }
}

/// Classifies an exec-vehicle payload a second time (spec 138 §4.4).
fn classify_payload(
    payload: &[String],
    context: ClassifyContext<'_>,
    verdict: &mut RiskVerdict,
    paths: &mut Vec<PathArg>,
    destructive: &mut Vec<(String, bool)>,
    depth: usize,
) {
    let ClassifyContext {
        policy,
        env,
        checker: _,
        cwd: _,
    } = context;
    if depth >= MAX_PAYLOAD_DEPTH {
        verdict.add(
            RiskLevel::Confirm,
            "shell.risk.payload_depth",
            "the payload nests deeper than the classifier follows",
        );
        return;
    }
    let parsed = if payload.len() == 1 {
        parse_command(&payload[0], policy.max_command_bytes)
    } else {
        literal_argv(payload, policy.max_command_bytes)
    };
    let Ok(script) = parsed else {
        verdict.add(
            RiskLevel::Confirm,
            "shell.risk.payload_unparsed",
            "the payload could not be classified",
        );
        return;
    };
    if script.had_operator && !policy.allow_shell_operators {
        verdict.add_kind(
            RiskLevel::Deny,
            RiskKind::Operator,
            "shell.risk.shell_operator",
            "the payload uses shell operators",
        );
        return;
    }
    // A single-word payload is the `sh -c` form, so `NAME=value` prefixes are
    // assignments. The argv form keeps them literal (spec 138 §4.4).
    let payload_env = UnwrapEnv {
        strip_assignments: payload.len() == 1,
        ..*env
    };
    let context = ClassifyContext {
        env: &payload_env,
        ..context
    };
    classify_script(&script, context, verdict, paths, destructive, depth + 1);
}

fn has_risk_operator(script: &super::parse::ParsedScript) -> bool {
    !script.operators.is_empty()
}

fn all_write_paths_inside_roots(
    write_targets: &[(&PathArg, Option<PathBuf>)],
    canonical_write_roots: &[PathBuf],
) -> bool {
    if canonical_write_roots.is_empty() {
        return false;
    }
    if write_targets.is_empty() {
        return false;
    }
    for (arg, resolved) in write_targets {
        if safe_set::has_glob(&arg.value) {
            return false;
        }
        let Some(resolved) = resolved.as_deref() else {
            return false;
        };
        if !under_any_root(resolved, canonical_write_roots) {
            return false;
        }
    }
    true
}

fn basename_matches(program: &str, expected: &str) -> bool {
    Path::new(program)
        .file_name()
        .is_some_and(|name| name == Path::new(expected).as_os_str())
        || program == expected
}

fn blocked(level: RiskLevel, rule_id: &str, reason: &str) -> ShellError {
    ShellError::Blocked {
        verdict: RiskVerdict::new(level).with(level, rule_id, reason),
    }
}

fn parse_error(error: super::parse::ParseError) -> ShellError {
    match error {
        super::parse::ParseError::Nul => ShellError::InvalidParams {
            field: "command".to_owned(),
            message: "must not contain NUL".to_owned(),
        },
        other => blocked(
            RiskLevel::Deny,
            "shell.parse.failed",
            &format!("command could not be parsed: {other:?}"),
        ),
    }
}

/// Classifies a request without executing it; used by the p45 hooks.
pub fn classify_request(
    request: &ShellRequest,
    policy: &CommandPolicy,
    cwd: &Path,
) -> Result<Plan, ShellError> {
    evaluate(request, policy, cwd, None)
}

const POSIX_SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh"];

/// Attempts to unwrap a transparent single-command POSIX shell payload.
fn try_unwrap_posix_shell_payload(
    unwrapped: &Unwrapped,
    policy: &CommandPolicy,
) -> Option<ParsedScript> {
    if unwrapped.kind != UnwrappedKind::Unknown
        || !unwrapped.chain.is_empty()
        || unwrapped.forced.is_some()
        || !unwrapped.findings.is_empty()
    {
        return None;
    }
    let [flag, payload] = unwrapped.args.as_slice() else {
        return None;
    };
    if !matches!(flag.as_str(), "-c" | "-lc")
        || payload.is_empty()
        || has_dynamic_shell_syntax(payload)
    {
        return None;
    }
    let basename = Path::new(&unwrapped.program).file_name()?;
    if !POSIX_SHELLS
        .iter()
        .any(|shell| basename == Path::new(shell).as_os_str())
    {
        return None;
    }
    let script = parse_command(payload, policy.max_command_bytes).ok()?;
    if script.segments.len() != 1
        || !script.operators.is_empty()
        || !script.substitutions.is_empty()
        || !script.segments[0].redirects.is_empty()
        || script.had_operator
    {
        return None;
    }
    Some(script)
}

/// Returns true when a shell payload contains dynamic expansion or unquoted glob metacharacters.
fn has_dynamic_shell_syntax(payload: &str) -> bool {
    let mut in_single_quotes = false;
    let mut in_double_quotes = false;
    for &byte in payload.as_bytes() {
        match byte {
            b'\'' if !in_double_quotes => in_single_quotes = !in_single_quotes,
            b'"' if !in_single_quotes => in_double_quotes = !in_double_quotes,
            b'$' | b'`' => return true,
            b'*' | b'?' | b'[' | b'{' | b'\\' if !in_single_quotes => return true,
            _ => {}
        }
    }
    false
}
