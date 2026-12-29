//! Request evaluation: parsing, risk composition, path checks, and launch
//! planning (spec 52 §4).

use std::path::{Path, PathBuf};

use rsia_protocol::SandboxMode;

use crate::permissions::RiskKind;

use super::containment::{
    bounded, containable, containable_single_axis, is_hardline, leading_kind,
};
use super::env::build_env;
use super::error::ShellError;
use super::parse::{ParseError, ParsedScript, Segment, literal_argv, parse_command};
use super::paths::{PathChecker, canonical_roots, resolve_candidate, under_any_root};
use super::policy_paths::PolicyPathKind;
use super::rules::{
    OPAQUE_RULE_ID, OPAQUE_SCRIPT_RULE_ID, POSIX_SHELLS, PathArg, classify_program_at,
    classify_redirect, hardline_script_with, is_recursive_destructive, is_shell_c_flag, path_args,
    pipeline_findings_with,
};
use super::safe_set;
use super::types::{
    Access, CommandPolicy, DEFAULT_TIMEOUT_MS, ExecutionBackend, Launch, MAX_PAYLOAD_DEPTH, Plan,
    ProtectedTarget, RiskLevel, RiskVerdict, SAFE_SINKS, ShellRequest, WriteApproval,
};
use super::unwrap::{ProcessUnwrapEnv, UnwrapEnv, Unwrapped, UnwrappedKind, unwrap_segment_in};

/// Rule id for a Host-mode git ssh remote approval note (spec 313.3 §3.6).
pub(super) const HOST_GIT_OVER_SSH_RULE: &str = "shell.risk.host_git_over_ssh";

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

    // The assignment scan precedes parsing and classification (spec 52.2
    // §4 step 2, R7): it does not depend on the lexer being right.
    let assignment_findings = assignment_findings_for(request);
    if !assignment_findings.is_empty() {
        let mut verdict = RiskVerdict::new(RiskLevel::Deny);
        for finding in assignment_findings {
            verdict.add_kind(
                RiskLevel::Deny,
                finding.kind,
                finding.rule_id,
                finding.reason,
            );
        }
        return Err(ShellError::Blocked { verdict });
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
    // A declared escalation is a proposed scope, not a mount. Let the
    // approval classifier recognize its CWD without changing the frozen
    // policy or the writable snapshot used by the executor.
    let cwd_policy = request.escalate.as_ref().map(|escalation| {
        let declared = Path::new(&escalation.root);
        let declared = if declared.is_absolute() {
            declared.to_path_buf()
        } else {
            raw_cwd.join(declared)
        };
        let mut policy = policy.clone();
        policy.read_roots.push(declared);
        policy
    });
    let checker = PathChecker::new(policy);
    let cwd_checker = cwd_policy.as_ref().map(PathChecker::new);
    let cwd = cwd_checker
        .as_ref()
        .unwrap_or(&checker)
        .check_cwd(&raw_cwd)
        .map_err(|finding| ShellError::Blocked {
            verdict: RiskVerdict::new(RiskLevel::Deny).with(
                RiskLevel::Deny,
                finding.rule_id,
                finding.reason,
            ),
        })?;
    let (script, command_text, parse_failure) = match (&request.argv, &request.command) {
        (Some(argv), None) => (
            Some(
                literal_argv(argv, policy.max_command_bytes)
                    .map_err(|error| parse_error("argv", error))?,
            ),
            None,
            None,
        ),
        (None, Some(command)) => match parse_command(command, policy.max_command_bytes) {
            Ok(script) => (Some(script), Some(command.clone()), None),
            Err(ParseError::Nul) => return Err(parse_error("command", ParseError::Nul)),
            Err(error) => (None, Some(command.clone()), Some(error)),
        },
        _ => unreachable!("shape validation rejects both or neither"),
    };
    let process_env = ProcessUnwrapEnv::for_policy(&cwd, policy, command_text.is_some());
    let unwrap_env = process_env.borrow();

    let mut verdict = RiskVerdict::new(RiskLevel::Safe);
    let mut paths = Vec::new();
    let mut destructive = Vec::new();
    let mut unwrapped = Vec::new();
    let mut opaque = false;
    if let Some(error) = &parse_failure {
        // An unparseable command is no longer an absolute refusal: it is an
        // opaque script, graded by R11 to R14 (spec 52.2 §3.3 R15, D3, D7).
        verdict.add_kind(
            RiskLevel::Confirm,
            RiskKind::Interpreter,
            "shell.risk.payload_unparsed",
            format!("command could not be parsed: {error:?}"),
        );
    } else if let Some(script) = &script {
        if opaque_script(script, command_text.as_deref()) {
            opaque = true;
            add_opaque_script_findings(&mut verdict, script, policy, &unwrap_env);
        } else {
            unwrapped = classify_script(
                script,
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
            if has_risk_operator(script) {
                verdict.add_kind(
                    RiskLevel::Confirm,
                    RiskKind::Operator,
                    "shell.risk.shell_operator",
                    "shell syntax was used",
                );
            }
        }
    }
    // The parse-independent hardline scan runs whatever the lexer concluded
    // (spec 52.2 §3.3 R16): anchor words, assignment words, redirect targets.
    let scan_findings = match (&request.argv, command_text.as_deref()) {
        (Some(argv), None) => super::hardline_scan::scan_words(argv, policy, &unwrap_env, 0),
        (None, Some(text)) => super::hardline_scan::scan_text(text, policy, &unwrap_env, 0),
        _ => Vec::new(),
    };
    verdict.extend_findings(scan_findings);

    // Resolve write/delete targets and canonicalize roots once per command for
    // bounded posture and safe-set checks.
    let has_workspace_bound = policy.workspace_bound.is_some();
    let canonical_write_roots = if has_workspace_bound {
        Some(canonical_roots(&policy.write_roots))
    } else {
        None
    };
    let write_targets: Vec<(&PathArg, Option<PathBuf>)> = if has_workspace_bound {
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
            || containable_single_axis(&verdict, &policy.capabilities))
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
        verdict.add(
            RiskLevel::Confirm,
            "shell.risk.write_approval_all",
            "every write asks for approval",
        );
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

    let launch = match command_text.as_deref() {
        // Every `command` runs through the fixed non-interactive shell
        // (spec 52.2 §3.2 R4, R5). `argv` stays a literal direct execution.
        Some(command) => Launch::Shell {
            shell: super::shell_path::default_shell(),
            command: command.to_owned(),
        },
        None => Launch::Argv(
            script
                .as_ref()
                .and_then(|script| script.segments.first())
                .map(|segment| segment.words.clone())
                .unwrap_or_default(),
        ),
    };
    let expanded_argv = match &launch {
        // The grant projection for a shell-launched command (spec 52.2 §3.4
        // R18): a single segment keeps the first segment's grant; multi-segment
        // commands, a subshell head, and a dynamically expanded head publish
        // no projection so a stored prefix rule cannot match them.
        Launch::Shell { .. } => {
            if opaque {
                None
            } else {
                shell_grant_projection(script.as_ref(), &unwrapped)
            }
        }
        Launch::Argv(_) => first_grant(&unwrapped),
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
            return Err(ShellError::EscalationUnavailable(Box::new(
                ShellError::Forbidden {
                    message: "there is no sandbox to escalate".to_owned(),
                },
            )));
        }
        if !bounded(&policy.capabilities) {
            return Err(ShellError::EscalationUnavailable(Box::new(
                ShellError::InvalidParams {
                    field: "escalate".to_owned(),
                    message: "requires a file-enforcing sandbox with bounded network and sockets"
                        .to_owned(),
                },
            )));
        }
        if escalation.access == Access::Both {
            return Err(ShellError::InvalidParams {
                field: "escalate.access".to_owned(),
                message: "must be read or write".to_owned(),
            });
        }
        let access = escalation.access;
        if access == Access::Write && policy.sandbox_mode == SandboxMode::ReadOnly {
            return Err(ShellError::EscalationUnavailable(Box::new(
                ShellError::Forbidden {
                    message:
                        "the current security profile is read-only, so a write root cannot be escalated"
                            .to_owned(),
                },
            )));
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

/// The grant projection for a `command` launched through the shell
/// (spec 52.2 §3.4 R18). Reuses the unwrapped first-segment grant; an opaque
/// script, a multi-segment command, a keyword or subshell head, and a
/// dynamically expanded head publish no projection.
fn shell_grant_projection(
    script: Option<&ParsedScript>,
    unwrapped: &[Unwrapped],
) -> Option<Vec<String>> {
    let script = script?;
    if script.segments.len() != 1 || !script.operators.is_empty() {
        return None;
    }
    let head = script.segments.first()?.words.first()?;
    if head.contains('$') || head.contains('`') {
        return None;
    }
    first_grant(unwrapped)
}

fn first_grant(unwrapped: &[Unwrapped]) -> Option<Vec<String>> {
    unwrapped
        .first()
        .filter(|unwrapped| !unwrapped.grant.is_empty())
        .map(|unwrapped| unwrapped.grant.clone())
}

/// Shell control keywords that make a script opaque until spec 52.13 strips
/// them (spec 52.2 §3.3 R15, D5).
const CONTROL_KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac",
    "function", "in", "select", "{", "}", "!", "[[", "]]",
];

/// Whether `word` is one of the shell control keywords (spec 52.2 D5).
fn is_control_keyword(word: &str) -> bool {
    CONTROL_KEYWORDS.contains(&word)
}

/// Whether the command is an opaque shell script (spec 52.2 §3.3 R15, D5):
/// a keyword-led script, a heredoc, a subshell, or a command substitution.
/// The lexer cannot prove such a script read-only, so it is quarantined until
/// spec 52.13 recognizes the syntax.
fn opaque_script(script: &ParsedScript, text: Option<&str>) -> bool {
    if !script.substitutions.is_empty() || text.is_some_and(has_unquoted_heredoc) {
        return true;
    }
    script.segments.iter().any(|segment| {
        segment
            .words
            .first()
            .is_some_and(|head| is_control_keyword(head) || head.starts_with('('))
    })
}

/// Whether the raw text contains `<<` outside single and double quotes.
fn has_unquoted_heredoc(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut in_single = false;
    let mut in_double = false;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' if !in_single => index += 2,
            b'\'' if !in_double => {
                in_single = !in_single;
                index += 1;
            }
            b'"' if !in_single => {
                in_double = !in_double;
                index += 1;
            }
            b'<' if !in_single && !in_double && bytes.get(index + 1) == Some(&b'<') => {
                return true;
            }
            _ => index += 1,
        }
    }
    false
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
    add_script_findings(verdict, script, &unwrapped, policy, env);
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
        let level = if is_hardline(&finding.rule_id) {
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
    if policy.execution == ExecutionBackend::Host
        && basename_matches(&unwrapped.program, "git")
        && super::git_args::ssh_remote_present(&unwrapped.args)
    {
        verdict.add_kind(
            RiskLevel::Confirm,
            RiskKind::Network,
            HOST_GIT_OVER_SSH_RULE,
            "git over ssh uses the host private key",
        );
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
    let scan_findings = if payload.len() == 1 {
        super::hardline_scan::scan_text(&payload[0], policy, env, depth)
    } else {
        super::hardline_scan::scan_words(payload, policy, env, depth)
    };
    verdict.extend_findings(scan_findings);
    let parsed = if payload.len() == 1 {
        parse_command(&payload[0], policy.max_command_bytes)
    } else {
        literal_argv(payload, policy.max_command_bytes)
    };
    let Ok(script) = parsed else {
        verdict.add_kind(
            RiskLevel::Confirm,
            RiskKind::Interpreter,
            "shell.risk.payload_unparsed",
            "the payload could not be classified",
        );
        return;
    };
    let payload_text = (payload.len() == 1).then(|| payload[0].as_str());
    if opaque_script(&script, payload_text) {
        add_opaque_script_findings(verdict, &script, policy, env);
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

fn assignment_findings_for(request: &ShellRequest) -> Vec<super::types::RiskFinding> {
    match (&request.argv, &request.command) {
        (Some(argv), None) => super::env_scan::scan_assignments(argv),
        (None, Some(command)) => super::env_scan::scan_assignments(std::slice::from_ref(command)),
        _ => Vec::new(),
    }
}

fn add_script_findings(
    verdict: &mut RiskVerdict,
    script: &ParsedScript,
    unwrapped: &[Unwrapped],
    policy: &CommandPolicy,
    env: &UnwrapEnv<'_>,
) {
    verdict.extend_findings(hardline_script_with(script, unwrapped, policy, env));
    verdict.extend_findings(pipeline_findings_with(script, unwrapped));
}

fn add_opaque_script_findings(
    verdict: &mut RiskVerdict,
    script: &ParsedScript,
    policy: &CommandPolicy,
    env: &UnwrapEnv<'_>,
) {
    verdict.add_kind(
        RiskLevel::Confirm,
        RiskKind::Interpreter,
        OPAQUE_SCRIPT_RULE_ID,
        "opaque shell script",
    );
    let segments: Vec<Unwrapped> = script
        .segments
        .iter()
        .map(|segment| unwrap_segment_in(segment, policy, env))
        .collect();
    add_script_findings(verdict, script, &segments, policy, env);
}

fn has_risk_operator(script: &super::parse::ParsedScript) -> bool {
    !script.operators.is_empty()
}

fn basename_matches(program: &str, expected: &str) -> bool {
    Path::new(program)
        .file_name()
        .is_some_and(|name| name == Path::new(expected).as_os_str())
        || program == expected
}

fn parse_error(field: &str, error: ParseError) -> ShellError {
    let message = match error {
        ParseError::Nul => "must not contain NUL".to_owned(),
        other => format!("could not be parsed: {other:?}"),
    };
    ShellError::InvalidParams {
        field: field.to_owned(),
        message,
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
    if !is_shell_c_flag(flag) || payload.is_empty() || has_dynamic_shell_syntax(payload) {
        return None;
    }
    let program = crate::command_profile::basename(&unwrapped.program);
    if !POSIX_SHELLS.contains(&program) {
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
