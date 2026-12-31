//! Request evaluation: parsing, risk composition, path checks, and launch
//! planning (spec 52 §4).

use std::path::{Path, PathBuf};

use rsia_protocol::SandboxMode;

use crate::command_profile::{is_assignment, strip_assignment_prefix};
use crate::permissions::RiskKind;

use super::containment::{
    bounded, containable, containable_single_axis, is_hardline, leading_kind,
};
use super::env::build_env;
use super::error::ShellError;
use super::parse::{
    Operator, ParseError, ParsedScript, Segment, has_unquoted_heredoc, literal_argv, parse_command,
    split_heredocs, split_pipeline_ranges,
};
use super::paths::{PathChecker, canonical_roots, resolve_candidate, under_any_root};
use super::policy_paths::PolicyPathKind;
use super::rules::{
    KeywordDisposition, OPAQUE_RULE_ID, OPAQUE_SCRIPT_RULE_ID, POSIX_SHELLS, PathArg, changes_cwd,
    classify_program_at, classify_redirect, hardline_script_with, is_anchored_path,
    is_recursive_destructive, is_shell_c_flag, keyword_disposition, navigation_target, path_args,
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
    let (mut script, command_text, mut parse_failure) = match (&request.argv, &request.command) {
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
    // A heredoc body is data for classification unless an executor owns it
    // (spec 52.13 §3.2 R2); the hardline scan below still reads the raw text.
    let mut classification_text = command_text.as_deref();
    let mut lifted = None;
    let mut body_substitutions: Vec<String> = Vec::new();
    match classification_text.map(|text| lift_heredoc(text, policy, &unwrap_env)) {
        None | Some(HeredocLift::None) => {}
        Some(HeredocLift::Opaque) => lifted = Some(PreparedScript::Opaque),
        Some(HeredocLift::Lifted(view)) => {
            script = Some(view.script);
            lifted = Some(PreparedScript::Segments(view.prepared));
            body_substitutions = view.body_substitutions;
            classification_text = None;
            // The stripped text parses; the raw body's own parse failure no
            // longer applies (spec 52.13 §3.2 R2).
            parse_failure = None;
        }
    }

    let mut verdict = RiskVerdict::new(RiskLevel::Safe);
    let mut paths = Vec::new();
    let mut destructive = Vec::new();
    let mut classified = ClassifiedScript::default();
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
        let prepared = match lifted {
            Some(prepared) => prepared,
            None => prepare_script(script, classification_text),
        };
        match prepared {
            PreparedScript::Opaque => {
                opaque = true;
                add_opaque_script_findings(&mut verdict, script, policy, &unwrap_env);
            }
            PreparedScript::Segments(prepared) => {
                let context = ClassifyContext {
                    policy,
                    checker: &checker,
                    cwd: &cwd,
                    env: &unwrap_env,
                };
                classified = classify_script(
                    script,
                    &prepared,
                    context,
                    true,
                    command_text.is_some(),
                    &mut verdict,
                    &mut paths,
                    &mut destructive,
                    0,
                );
                for payload in &body_substitutions {
                    classify_payload(
                        std::slice::from_ref(payload),
                        context,
                        true,
                        &mut verdict,
                        &mut paths,
                        &mut destructive,
                        0,
                    );
                }
                if has_background_operator(script) {
                    verdict.add_kind(
                        RiskLevel::Confirm,
                        RiskKind::Operator,
                        "shell.risk.shell_operator",
                        "background operator",
                    );
                }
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
                    .is_none_or(|path| posture.protects_write_canonical(path, write_roots_slice))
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
        // R18, spec 338 C4): a script with exactly one program segment publishes
        // that segment's grant; a second program segment, a background `&`, or
        // an opaque script publishes none, so a stored prefix rule cannot match.
        Launch::Shell { .. } => {
            if opaque {
                None
            } else {
                shell_grant_projection(script.as_ref(), &classified)
            }
        }
        Launch::Argv(_) => first_grant(&classified.unwrapped),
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
        // `bounded()` is false for host capabilities (`danger_full_access()`),
        // so the host backend is exempt: its declared root still enters the
        // path checks and the approval path, where an approval grants path
        // policy only and adds no isolation (spec 305.2 §3.1, §3.3).
        if policy.execution != ExecutionBackend::Host && !bounded(&policy.capabilities) {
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
        unwrapped: classified.unwrapped.first().cloned(),
        paths,
        destructive_targets: destructive_names,
        policy_writes,
    })
}

/// The grant projection for a `command` launched through the shell
/// (spec 52.2 §3.4 R18, revised by spec 338 C4). A script with exactly one
/// program segment publishes that segment's grant; navigation segments and
/// `NoClassify` segments do not count, so `cd repo && gh pr list` publishes
/// `gh pr list`. A script with more than one program segment, a background
/// `&`, or no grant publishes no projection.
fn shell_grant_projection(
    script: Option<&ParsedScript>,
    classified: &ClassifiedScript,
) -> Option<Vec<String>> {
    let script = script?;
    if classified.program.len() != 1 || script.has_background() {
        return None;
    }
    first_grant(&classified.program)
}

/// The prefixes that open a command substitution, which the lexer lifts out of
/// the word list (spec 52.13 §3.3 R3, §2.2).
const HEAD_SUBSTITUTION_PREFIXES: &[&str] = &["$(", "`", "\"$(", "\"`", "'$(", "'`"];

/// Whether the command text itself starts with a command substitution.
fn starts_with_head_substitution(text: &str) -> bool {
    let mut rest = text.trim_start();
    loop {
        if HEAD_SUBSTITUTION_PREFIXES
            .iter()
            .any(|prefix| rest.starts_with(prefix))
        {
            return true;
        }
        let Some(end) = rest.find(|ch: char| ch.is_whitespace() || matches!(ch, ';' | '|' | '&'))
        else {
            return false;
        };
        if !is_assignment(&rest[..end]) {
            return false;
        }
        rest = rest[end..].trim_start();
    }
}

fn first_grant(unwrapped: &[Unwrapped]) -> Option<Vec<String>> {
    unwrapped
        .first()
        .filter(|unwrapped| !unwrapped.grant.is_empty())
        .map(|unwrapped| unwrapped.grant.clone())
}

/// What classification does with one stripped segment (spec 52.13 §3.1 R1,
/// §3.3 R3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentAction {
    /// Classify the stripped words.
    Classify,
    /// The segment is a loop header, condition, or builtin word: only its
    /// redirects are checked (spec 52.13 §3.1 R1).
    NoClassify,
}

/// One segment after stripping its leading keywords and subshell parentheses
/// (spec 52.13 §3.1 R1, §3.3 R3).
struct StrippedSegment {
    /// The segment as the classifier reads it: the stripped words with the
    /// original redirects.
    effective: Segment,
    /// What classification does with the segment.
    action: SegmentAction,
}

/// The classification view of a parsed script (spec 52.13 §3, §4).
enum PreparedScript {
    /// The whole command falls back to the opaque script finding.
    Opaque,
    /// One stripped view per segment, in the original order.
    Segments(Vec<StrippedSegment>),
}

/// Strips leading keywords and subshell parentheses from every segment and
/// detects the structures that stay opaque (spec 52.13 §3.1 R1, §3.3 R3).
///
/// A heredoc text never reaches this function: the heredoc lift already
/// decided whether the command is opaque or has a stripped parse.
fn prepare_script(script: &ParsedScript, text: Option<&str>) -> PreparedScript {
    if text.is_some_and(starts_with_head_substitution) {
        return PreparedScript::Opaque;
    }
    let mut segments = Vec::with_capacity(script.segments.len());
    let mut open_parens = 0usize;
    let mut close_parens = 0usize;
    for segment in &script.segments {
        let mut words = segment.words.clone();
        let mut action = SegmentAction::Classify;
        loop {
            let mut changed = false;
            while let Some(disposition) = words.first().and_then(|head| keyword_disposition(head)) {
                match disposition {
                    KeywordDisposition::Strip => {
                        words.remove(0);
                        changed = true;
                    }
                    KeywordDisposition::Opaque => return PreparedScript::Opaque,
                    KeywordDisposition::NoClassify => {
                        action = SegmentAction::NoClassify;
                        break;
                    }
                }
            }
            if words.first().map(String::as_str) == Some("(") {
                words.remove(0);
                open_parens += 1;
                changed = true;
            } else if words.last().map(String::as_str) == Some(")") {
                words.pop();
                close_parens += 1;
                changed = true;
            }
            if !changed {
                break;
            }
        }
        if has_isolated_paren(&words) {
            return PreparedScript::Opaque;
        }
        if action == SegmentAction::Classify && head_is_dynamic(&words, script) {
            return PreparedScript::Opaque;
        }
        segments.push(StrippedSegment {
            effective: Segment {
                words,
                redirects: segment.redirects.clone(),
            },
            action,
        });
    }
    if open_parens != close_parens {
        return PreparedScript::Opaque;
    }
    PreparedScript::Segments(segments)
}

/// Whether one word is a parenthesis word or opens a subshell (spec 52.13
/// §3.3 R3): `(ls)` and `((x))` stay attached to the word they lead.
fn is_isolated_paren(word: &str) -> bool {
    word == "(" || word == ")" || word.starts_with('(')
}

/// Whether a stripped segment still carries a parenthesis word that was not
/// stripped as a whole word (spec 52.13 §3.3 R3).
fn has_isolated_paren(words: &[String]) -> bool {
    words.iter().any(|word| is_isolated_paren(word))
}

/// Whether a leading program word is a dynamic expansion (spec 52.13 §3.3
/// R3): the lexer keeps `$VAR` in the word list and lifts `$(...)` and
/// backticks out of the word, so an empty word beside a substitution came
/// from one of them.
fn dynamic_head(word: &str, script: &ParsedScript) -> bool {
    word.contains('$')
        || word.contains('`')
        || (word.is_empty() && !script.substitutions.is_empty())
}

/// Whether the segment's leading program word, after `NAME=value` prefixes, is
/// a dynamic expansion (spec 52.13 §3.3 R3).
fn head_is_dynamic(words: &[String], script: &ParsedScript) -> bool {
    strip_assignment_prefix(words)
        .first()
        .is_some_and(|head| dynamic_head(head, script))
}

/// The classification view of a `command` text after lifting a heredoc body
/// out (spec 52.13 §3.2 R2).
struct HeredocView {
    /// The parse of the stripped text.
    script: ParsedScript,
    /// The stripped view of `script`, ready for classification.
    prepared: Vec<StrippedSegment>,
    /// Substitution payloads from an unquoted body.
    body_substitutions: Vec<String>,
}

/// What the heredoc lift decides for a `command` text (spec 52.13 §3.2 R2).
enum HeredocLift {
    /// The text carries no heredoc: the caller parses and prepares it itself.
    None,
    /// The body was lifted out; classify the stripped parse instead.
    Lifted(HeredocView),
    /// The text carries a heredoc the classifier will not lift: the command
    /// stays opaque.
    Opaque,
}

/// Lifts the heredoc body out of a `command` text for classification
/// (spec 52.13 §3.2 R2).
fn lift_heredoc(text: &str, policy: &CommandPolicy, env: &UnwrapEnv<'_>) -> HeredocLift {
    if !has_unquoted_heredoc(text) {
        return HeredocLift::None;
    }
    match heredoc_view(text, policy, env) {
        Some(view) => HeredocLift::Lifted(view),
        None => HeredocLift::Opaque,
    }
}

/// The stripped view of a heredoc text, or `None` when the heredoc stays
/// opaque: an unrecognized or unclosed delimiter, an owner prefix or stripped
/// text that does not parse, or an executor that owns the body (spec 52.13
/// §3.2 R2).
fn heredoc_view(text: &str, policy: &CommandPolicy, env: &UnwrapEnv<'_>) -> Option<HeredocView> {
    let split = split_heredocs(text, policy.max_command_bytes)
        .ok()
        .flatten()?;
    let script = parse_command(&split.stripped, policy.max_command_bytes).ok()?;
    let prepared = match prepare_script(&script, None) {
        PreparedScript::Segments(prepared) => prepared,
        PreparedScript::Opaque => return None,
    };
    // The owner is the last segment of the text before the heredoc operator.
    let prefix = parse_command(&split.owner_prefix, policy.max_command_bytes).ok()?;
    let owner = prefix.segments.len().checked_sub(1)?;
    if owner >= script.segments.len() {
        return None;
    }
    let end = split_pipeline_ranges(&script)
        .into_iter()
        .find(|(start, end)| *start <= owner && owner <= *end)
        .map(|(_, end)| end)?;
    for stripped in prepared.iter().skip(owner).take(end - owner + 1) {
        let unwrapped = unwrap_segment_in(&stripped.effective, policy, env);
        if body_reaches_executor(&unwrapped) {
            return None;
        }
    }
    let body_substitutions = split
        .unquoted_body
        .as_deref()
        .map(super::hardline_scan::naive_substitutions)
        .unwrap_or_default();
    Some(HeredocView {
        script,
        prepared,
        body_substitutions,
    })
}

/// Whether a segment's effective program executes its input (spec 52.13 §3.2
/// R2): an interpreter class or an exec vehicle.
fn body_reaches_executor(unwrapped: &Unwrapped) -> bool {
    unwrapped.kind == UnwrappedKind::ExecVehicle
        || matches!(
            super::rules::class_of(&unwrapped.program),
            super::rules::CommandClass::Interpreter
        )
}

/// What one classification pass hands back to the caller (spec 338 C4).
#[derive(Debug, Default)]
struct ClassifiedScript {
    /// Every segment except a pinned navigation segment, in order:
    /// `plan.unwrapped` reads the first entry.
    unwrapped: Vec<Unwrapped>,
    /// The program segments: `Classify` segments with words that are not
    /// navigation segments.
    program: Vec<Unwrapped>,
}

/// Classifies one prepared script: builds the stripped view the script-wide
/// findings read, classifies every segment, tracks the effective working
/// directory across literal `cd` navigation segments (spec 338 C3), recurses
/// command substitutions, and returns the segments the caller's grant
/// projection and `plan.unwrapped` read (spec 52.13 §3.1 R1, §3.3 R3).
///
/// `shell_text` says whether the text is shell syntax the classifier may read
/// navigation segments out of: an `argv` launch and a literal payload are not.
/// `cwd_pinned` is the caller's working-directory state; a navigation segment
/// that meets the C3 pinning predicate updates it for the following segments,
/// and one that does not leaves it unpinned.
#[expect(
    clippy::too_many_arguments,
    reason = "one classification pass threads the verdict, paths, and recursion depth"
)]
fn classify_script(
    script: &ParsedScript,
    prepared: &[StrippedSegment],
    context: ClassifyContext<'_>,
    cwd_pinned: bool,
    shell_text: bool,
    verdict: &mut RiskVerdict,
    paths: &mut Vec<PathArg>,
    destructive: &mut Vec<(String, bool)>,
    depth: usize,
) -> ClassifiedScript {
    let ClassifyContext { policy, env, .. } = context;
    // The script-wide findings read the stripped words: a keyword head must not
    // hide `eval "$(curl x)"` from the remote-eval check or a fork bomb from
    // the fork-bomb check (spec 52.13 §3.1 R1).
    let view = ParsedScript {
        segments: prepared
            .iter()
            .map(|stripped| stripped.effective.clone())
            .collect(),
        operators: script.operators.clone(),
        substitutions: script.substitutions.clone(),
        had_operator: script.had_operator,
        trailing_background: script.trailing_background,
    };
    let view_unwrapped: Vec<Unwrapped> = view
        .segments
        .iter()
        .map(|segment| unwrap_segment_in(segment, policy, env))
        .collect();
    add_script_findings(verdict, &view, &view_unwrapped, policy, env);
    let pipeline_groups = split_pipeline_ranges(script);
    let mut effective_cwd: PathBuf = context.cwd.to_path_buf();
    let mut pinned = cwd_pinned;
    let mut classified = ClassifiedScript::default();
    for (index, (segment, (stripped, unwrapped_segment))) in view
        .segments
        .iter()
        .zip(prepared.iter().zip(&view_unwrapped))
        .enumerate()
    {
        if stripped.action == SegmentAction::NoClassify || segment.words.is_empty() {
            check_redirects(
                segment,
                context.checker,
                &effective_cwd,
                pinned,
                verdict,
                paths,
            );
            classified.unwrapped.push(unwrapped_segment.clone());
            continue;
        }
        if shell_text
            && segment.redirects.is_empty()
            && let Some(target) = navigation_target(&segment.words)
            && let Some(expanded) = expand_home(target, env.home)
            && let Ok(canonical) = context.checker.check_read(&expanded, &effective_cwd)
        {
            // The target is a read path like any other (spec 338 §4.3 rule 3).
            paths.push(PathArg {
                value: canonical.to_string_lossy().into_owned(),
                access: Access::Read,
                escalated: false,
            });
            if position_pins_cwd(script, &pipeline_groups, index)
                && canonical.is_dir()
                && context.checker.within_read_roots(&canonical)
            {
                effective_cwd = canonical;
                continue;
            }
            pinned = false;
        } else if strip_assignment_prefix(&segment.words)
            .first()
            .is_some_and(|head| changes_cwd(head))
        {
            pinned = false;
        }
        classified.program.push(unwrapped_segment.clone());
        classified.unwrapped.push(unwrapped_segment.clone());
        let segment_context = ClassifyContext {
            cwd: &effective_cwd,
            ..context
        };
        classify_unwrapped_with(
            unwrapped_segment,
            segment,
            segment_context,
            pinned,
            verdict,
            paths,
            destructive,
            depth,
        );
    }
    // Command substitutions keep the context the pass started with
    // (spec 338 §4.3 rule 1).
    for substitution in &script.substitutions {
        classify_payload(
            std::slice::from_ref(substitution),
            context,
            cwd_pinned,
            verdict,
            paths,
            destructive,
            depth,
        );
    }
    classified
}

/// The C3 position predicate: the segment sits alone in its pipeline group,
/// neither adjacent operator is `|` or `||`, and the script carries no
/// background `&` (spec 338 C3 pinning conditions 3 to 5 and 6).
fn position_pins_cwd(
    script: &ParsedScript,
    pipeline_groups: &[(usize, usize)],
    index: usize,
) -> bool {
    let alone = pipeline_groups
        .iter()
        .any(|(start, end)| *start == index && *end == index);
    let previous = index
        .checked_sub(1)
        .and_then(|previous| script.operators.get(previous));
    let next = script.operators.get(index);
    alone && keeps_cwd_pinned(previous) && keeps_cwd_pinned(next) && !script.has_background()
}

/// Whether an adjacent operator lets the pinned working directory carry across
/// a navigation segment: absent, `&&`, and `;` do, while `|` and `||` do not
/// (spec 338 C3 pinning conditions 4 and 5). The pipeline-group check already
/// excludes `|`, so the two conditions agree.
fn keeps_cwd_pinned(operator: Option<&Operator>) -> bool {
    !matches!(operator, Some(Operator::Pipe | Operator::Or))
}

/// Expands a leading `~` or `~/...` with `home` (spec 338 C3). Any other
/// target is returned unchanged; `None` means the target needs `home` and the
/// environment has none, so the segment is not a navigation segment.
fn expand_home(target: &str, home: Option<&Path>) -> Option<String> {
    if target == "~" {
        return home.map(|home| home.to_string_lossy().into_owned());
    }
    if let Some(rest) = target.strip_prefix("~/") {
        return home.map(|home| home.join(rest).to_string_lossy().into_owned());
    }
    Some(target.to_owned())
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
        true,
        verdict,
        &mut paths,
        &mut Vec::new(),
        depth,
    );
}

/// Classifies one already-unwrapped segment and records every path target
/// whose check succeeds.
#[expect(
    clippy::too_many_arguments,
    reason = "one segment pass threads the verdict, paths, and recursion depth"
)]
fn classify_unwrapped_with(
    unwrapped: &Unwrapped,
    segment: &Segment,
    context: ClassifyContext<'_>,
    cwd_pinned: bool,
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
    check_redirects(segment, checker, cwd, cwd_pinned, verdict, paths);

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
        && let Some((inner_script, inner_prepared)) =
            try_unwrap_posix_shell_payload(unwrapped, policy)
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
            &inner_prepared,
            inner_context,
            cwd_pinned,
            true,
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
                classify_payload(
                    payload,
                    context,
                    cwd_pinned,
                    verdict,
                    paths,
                    destructive,
                    depth,
                );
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
        // A quoted command substitution leaves an empty word (spec 52.13
        // §3.3 R3); an empty argument names no path.
        if path.value.is_empty() {
            continue;
        }
        if destructive_segment && path.access == Access::Write {
            destructive.push((path.value.clone(), recursive));
        }
        if !cwd_pinned && !is_anchored_path(&path.value) {
            // The working directory is no longer known: a relative operand
            // cannot be resolved against it (spec 338 C3).
            let (rule_id, reason) = unpinned_finding(path.access);
            verdict.add(RiskLevel::Confirm, rule_id, reason);
            continue;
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

/// The Confirm finding for a relative operand or redirect target whose working
/// directory is no longer pinned (spec 338 C3). The rule ids are the existing
/// `shell.path.unresolvable_*` ones (plan P-5), reused with this reason.
fn unpinned_finding(access: Access) -> (&'static str, &'static str) {
    match access {
        Access::Write => (
            "shell.path.unresolvable_write",
            "the working directory is not pinned",
        ),
        Access::Read | Access::Both => (
            "shell.path.unresolvable_read",
            "the working directory is not pinned",
        ),
    }
}

/// Classifies every redirection on a segment, including one whose program
/// returns early as an exec vehicle, opaque, or probe.
fn check_redirects(
    segment: &Segment,
    checker: &PathChecker<'_>,
    cwd: &Path,
    cwd_pinned: bool,
    verdict: &mut RiskVerdict,
    paths: &mut Vec<PathArg>,
) {
    for redirect in &segment.redirects {
        let (level, findings) = classify_redirect(redirect);
        for finding in findings {
            verdict.add_kind(level, finding.kind, finding.rule_id, finding.reason);
        }
        if !cwd_pinned && !is_anchored_path(&redirect.target) {
            let access = match redirect.kind {
                super::parse::RedirectKind::Write | super::parse::RedirectKind::Append => {
                    Access::Write
                }
                super::parse::RedirectKind::Read => Access::Read,
                super::parse::RedirectKind::Duplicate => continue,
            };
            let (rule_id, reason) = unpinned_finding(access);
            verdict.add(RiskLevel::Confirm, rule_id, reason);
            continue;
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
    cwd_pinned: bool,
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
    // A single-word payload is the `sh -c` form: shell text, with `NAME=value`
    // prefixes as assignments. The argv form is literal (spec 138 §4.4).
    let shell_text = payload.len() == 1;
    let scan_findings = if shell_text {
        super::hardline_scan::scan_text(&payload[0], policy, env, depth)
    } else {
        super::hardline_scan::scan_words(payload, policy, env, depth)
    };
    verdict.extend_findings(scan_findings);
    let payload_text = shell_text.then(|| payload[0].as_str());
    let payload_env = UnwrapEnv {
        strip_assignments: shell_text,
        ..*env
    };
    // A heredoc body is data for classification unless an executor owns it
    // (spec 52.13 §3.2 R2); the scan above already read the raw payload.
    let mut classification_text = payload_text;
    let mut lifted_script = None;
    let mut lifted = None;
    let mut body_substitutions: Vec<String> = Vec::new();
    match classification_text.map(|text| lift_heredoc(text, policy, &payload_env)) {
        None | Some(HeredocLift::None) => {}
        Some(HeredocLift::Opaque) => lifted = Some(PreparedScript::Opaque),
        Some(HeredocLift::Lifted(view)) => {
            lifted_script = Some(view.script);
            lifted = Some(PreparedScript::Segments(view.prepared));
            body_substitutions = view.body_substitutions;
            classification_text = None;
        }
    }
    let parsed = match lifted_script {
        Some(script) => Ok(script),
        None if shell_text => parse_command(&payload[0], policy.max_command_bytes),
        None => literal_argv(payload, policy.max_command_bytes),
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
    let prepared = match lifted {
        Some(prepared) => prepared,
        None => prepare_script(&script, classification_text),
    };
    let PreparedScript::Segments(prepared) = prepared else {
        add_opaque_script_findings(verdict, &script, policy, env);
        return;
    };
    let context = ClassifyContext {
        env: &payload_env,
        ..context
    };
    classify_script(
        &script,
        &prepared,
        context,
        cwd_pinned,
        shell_text,
        verdict,
        paths,
        destructive,
        depth + 1,
    );
    for payload in &body_substitutions {
        classify_payload(
            std::slice::from_ref(payload),
            context,
            cwd_pinned,
            verdict,
            paths,
            destructive,
            depth,
        );
    }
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

/// Whether the script contains an operator that still carries its own finding
/// (spec 338 C1): a background `&` escapes the call and can hide a second
/// segment, so it keeps `shell.risk.shell_operator`. The modeled operators
/// (`&&`, `||`, `;`, newline, `|`) compose from the per-segment findings.
fn has_background_operator(script: &super::parse::ParsedScript) -> bool {
    script.has_background()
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
) -> Option<(ParsedScript, Vec<StrippedSegment>)> {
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
    let PreparedScript::Segments(prepared) = prepare_script(&script, None) else {
        return None;
    };
    Some((script, prepared))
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
