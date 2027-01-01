//! The fixed command table, hardline rules, and redirection classification
//! (spec 52 rules 6-13). Wrapper expansion lives in [`super::unwrap`].
//! Generic argv helpers live in `super::args`; the git argv grammar lives in
//! `super::git_args`.

use std::path::Path;

use crate::command_profile::{basename, strip_assignment_prefix};
use crate::permissions::RiskKind;

use super::args::{
    attached_value, has_flag, has_prefix, has_short, value_after_flag, values, values_after,
};
use super::parse::{ParsedScript, Redirect, RedirectKind, Segment, parse_command};
use super::paths::is_device;
use super::types::{
    Access, CommandPolicy, RiskFinding, RiskLevel, SAFE_SINKS, SYSTEM_WRITE_PREFIXES,
};
use super::unwrap::{UnwrapEnv, Unwrapped, process_env, unwrap_segment_in};

/// The finding id that marks an opaque profile or wrapper resolution.
pub const OPAQUE_RULE_ID: &str = "shell.risk.opaque";

/// The rule id for elevation wrappers at any position (spec 52.2 §3.3 R16).
pub(crate) const ELEVATION_RULE_ID: &str = "shell.hardline.elevation";

/// The shared elevation hardline finding.
#[must_use]
pub(crate) fn elevation_finding() -> RiskFinding {
    finding_kind(
        RiskKind::Operator,
        ELEVATION_RULE_ID,
        "elevation is not permitted",
    )
}

/// The POSIX shells whose `-c` payloads are scanned and unwrapped (spec 52.2
/// §3.3 R16).
pub(crate) const POSIX_SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh"];

/// Fixed argument windows for the anchored hardline predicates (spec 52.2
/// §3.3 R16, D4). Constants are part of the contract and are not configurable.
pub const RM_WINDOW: usize = 8;
/// Fixed argument window for the anchored `dd` predicate.
pub const DD_WINDOW: usize = 4;
/// Fixed argument window for the anchored `chmod` predicate.
pub const CHMOD_WINDOW: usize = 8;
/// Fixed argument window for the anchored `chown` predicate.
pub const CHOWN_WINDOW: usize = 8;

/// The anchored scan's action for one program word (spec 52.2 §3.3 R16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HardlineAnchor {
    /// Classify the program with this many following argument words.
    Window(usize),
    /// An elevation wrapper: the rule name alone denies.
    Elevation,
}

/// Whether one shell option word is a `-c` flag or a combined flag list
/// containing `c` (spec 52.2 §3.2 R5, §3.3 R16).
#[must_use]
pub(crate) fn is_shell_c_flag(arg: &str) -> bool {
    arg == "-c"
        || (arg.starts_with('-')
            && arg.len() > 1
            && arg[1..].chars().all(|c| c.is_ascii_alphabetic())
            && arg[1..].contains('c'))
}

/// The `-c` (or combined `-lc`) payload in a shell program's arguments, at
/// any position after the program (spec 52.2 §3.2 R5, §3.3 R16).
#[must_use]
pub(crate) fn shell_c_payload(args: &[String]) -> Option<&str> {
    let mut index = 0;
    while index < args.len() {
        if is_shell_c_flag(&args[index]) {
            return args.get(index + 1).map(String::as_str);
        }
        index += 1;
    }
    None
}

/// The hardline anchor for one program basename and its class.
#[must_use]
pub(crate) fn hardline_anchor(program: &str, class: CommandClass) -> Option<HardlineAnchor> {
    match program {
        "rm" => Some(HardlineAnchor::Window(RM_WINDOW)),
        "dd" => Some(HardlineAnchor::Window(DD_WINDOW)),
        "chmod" => Some(HardlineAnchor::Window(CHMOD_WINDOW)),
        "chown" => Some(HardlineAnchor::Window(CHOWN_WINDOW)),
        program if is_system_command(program) => Some(HardlineAnchor::Window(0)),
        _ if class == CommandClass::Elevation => Some(HardlineAnchor::Elevation),
        _ => None,
    }
}

/// The finding id for an opaque shell script (spec 52.2 §3.3 R15, D1).
///
/// The kind is [`RiskKind::Interpreter`], but unlike a program interpreter the
/// finding is never rememberable and never rule-resolvable.
pub const OPAQUE_SCRIPT_RULE_ID: &str = "shell.risk.opaque_script";

/// How a leading shell keyword word is treated by classification (spec 52.13
/// §3.1 R1, D3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeywordDisposition {
    /// A prefix or closing keyword: strip it from the segment head and
    /// classify the remaining words.
    Strip,
    /// A loop header, conditional expression, or builtin word: the segment is
    /// not a program and carries no segment-level program finding.
    NoClassify,
    /// A structure this classifier does not recognize: the whole command
    /// falls back to the opaque script finding.
    Opaque,
}

/// The frozen shell keyword table and each word's disposition (spec 52.13
/// §3.1 R1, D3).
///
/// Every word has exactly one disposition: 13 strip words, 12 no-classify
/// words (the loop and conditional heads plus the builtins that carry no
/// program), and 4 opaque words. The table is frozen by a golden test and only
/// grows by review; a word outside the table keeps the existing
/// `shell.risk.unknown` path.
pub const SHELL_KEYWORDS: &[(&str, KeywordDisposition)] = &[
    ("then", KeywordDisposition::Strip),
    ("do", KeywordDisposition::Strip),
    ("else", KeywordDisposition::Strip),
    ("elif", KeywordDisposition::Strip),
    ("if", KeywordDisposition::Strip),
    ("while", KeywordDisposition::Strip),
    ("until", KeywordDisposition::Strip),
    ("{", KeywordDisposition::Strip),
    ("!", KeywordDisposition::Strip),
    ("fi", KeywordDisposition::Strip),
    ("done", KeywordDisposition::Strip),
    ("}", KeywordDisposition::Strip),
    ("]]", KeywordDisposition::Strip),
    ("for", KeywordDisposition::NoClassify),
    ("select", KeywordDisposition::NoClassify),
    ("[[", KeywordDisposition::NoClassify),
    ("[", KeywordDisposition::NoClassify),
    ("test", KeywordDisposition::NoClassify),
    ("true", KeywordDisposition::NoClassify),
    ("false", KeywordDisposition::NoClassify),
    (":", KeywordDisposition::NoClassify),
    ("exit", KeywordDisposition::NoClassify),
    ("return", KeywordDisposition::NoClassify),
    ("break", KeywordDisposition::NoClassify),
    ("continue", KeywordDisposition::NoClassify),
    ("case", KeywordDisposition::Opaque),
    ("esac", KeywordDisposition::Opaque),
    ("in", KeywordDisposition::Opaque),
    ("function", KeywordDisposition::Opaque),
];

/// The disposition of a segment's leading shell keyword word (spec 52.13 §3.1
/// R1).
#[must_use]
pub fn keyword_disposition(word: &str) -> Option<KeywordDisposition> {
    SHELL_KEYWORDS
        .iter()
        .find(|(keyword, _)| *keyword == word)
        .map(|(_, disposition)| *disposition)
}

/// The literal single-argument target of a `cd` segment, or `None` when the
/// segment is not a navigation candidate (spec 338 C3).
///
/// A candidate is `cd` (after any `NAME=value` prefixes) with exactly one
/// remaining word once an optional `--` is dropped. The word must be literal:
/// `cd -` (the previous directory), a dynamic expansion (`$`, backtick, glob),
/// or a `~user` form is not a candidate. The caller also requires the segment
/// to carry no redirection.
#[must_use]
pub(crate) fn navigation_target(words: &[String]) -> Option<&str> {
    let stripped = strip_assignment_prefix(words);
    if stripped.first().map(String::as_str) != Some("cd") {
        return None;
    }
    let rest = match stripped.get(1).map(String::as_str) {
        Some("--") => stripped.get(2..)?,
        _ => stripped.get(1..)?,
    };
    let [target] = rest else {
        return None;
    };
    if target.is_empty()
        || target == "-"
        || target.contains(['$', '`', '*', '?', '['])
        || (target.starts_with('~') && !is_anchored_path(target))
    {
        return None;
    }
    Some(target.as_str())
}

/// Whether a path operand does not depend on the working directory
/// (spec 338 C3, D7): absolute, `~`, or `~/...`.
#[must_use]
pub(crate) fn is_anchored_path(value: &str) -> bool {
    Path::new(value).is_absolute() || value == "~" || value.starts_with("~/")
}

/// Whether a segment's leading program word changes the working directory
/// (spec 338 C3): a `cd` that did not pin, and every `pushd` / `popd`.
#[must_use]
pub(crate) fn changes_cwd(head: &str) -> bool {
    matches!(head, "cd" | "pushd" | "popd")
}

/// The coarse family a program belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandClass {
    /// Provably read-only.
    ReadOnly,
    /// Bounded writes.
    LowWrite,
    /// Destructive writes.
    Destructive,
    /// Permission or metadata changes.
    Permission,
    /// Package or environment changes.
    Package,
    /// Interpreter or script runner.
    Interpreter,
    /// Elevation wrapper.
    Elevation,
    /// Network fetch.
    RemoteFetch,
    /// Unknown program.
    Unknown,
}

/// A path argument and how the command uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathArg {
    /// The path text.
    pub value: String,
    /// Whether it is read or written.
    pub access: Access,
    /// True when the model declared this root through `escalate` (spec 45.7).
    pub escalated: bool,
}

/// The coarse class of a program basename.
#[must_use]
pub fn class_of(program: &str) -> CommandClass {
    match basename(program) {
        "ls" | "cat" | "head" | "tail" | "wc" | "grep" | "rg" | "find" | "pwd" | "echo"
        | "printf" | "which" | "whereis" | "stat" | "file" | "du" | "df" | "tree" | "diff"
        | "cmp" | "sort" | "uniq" | "cut" | "tr" | "sed" | "printenv" | "git" => {
            CommandClass::ReadOnly
        }
        "touch" | "mkdir" | "cp" | "mv" | "ln" | "tee" => CommandClass::LowWrite,
        "rm" | "rmdir" | "shred" | "truncate" => CommandClass::Destructive,
        "chmod" | "chown" | "setfacl" | "xattr" => CommandClass::Permission,
        "npm" | "pnpm" | "yarn" | "cargo" | "pip" | "pip3" | "apt" | "apt-get" | "brew" | "dnf"
        | "uv" | "bun" | "deno" => CommandClass::Package,
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "pwsh" | "cmd" | "python" | "python3"
        | "node" | "perl" | "ruby" | "php" | "pytest" => CommandClass::Interpreter,
        "sudo" | "doas" | "su" => CommandClass::Elevation,
        "curl" | "wget" | "iwr" => CommandClass::RemoteFetch,
        "mkfs" => CommandClass::Destructive,
        _ => CommandClass::Unknown,
    }
}

/// Classifies one program and its arguments.
#[must_use]
pub fn classify_program(program: &str, args: &[String]) -> (RiskLevel, Vec<RiskFinding>) {
    classify_program_at(program, args, None)
}

/// Classifies one program, using `cwd` for the git operations whose risk
/// depends on the working tree (spec 45.7 §3.5).
#[must_use]
pub fn classify_program_at(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
) -> (RiskLevel, Vec<RiskFinding>) {
    classify_program_in(program, args, cwd, false)
}

/// Classifies one program, using `cwd` for the git operations whose risk
/// depends on the working tree and `script_has_substitutions` for the
/// `git merge` bounded write whose operand the lexer may have rewritten
/// (spec 340 C2). The lexer lifts `$(...)` and backticks out of the words, so
/// the token layer cannot see them.
#[must_use]
pub fn classify_program_in(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    script_has_substitutions: bool,
) -> (RiskLevel, Vec<RiskFinding>) {
    let program = basename(program);
    let mut findings = Vec::new();
    let mut level = RiskLevel::Safe;

    if is_system_command(program) {
        findings.push(finding("shell.hardline.system_command", "system command"));
        return (RiskLevel::Deny, findings);
    }

    match classify_runner(program, args).unwrap_or_else(|| class_of(program)) {
        CommandClass::ReadOnly => {
            if program == "git" {
                return classify_git(args, cwd, script_has_substitutions);
            }
            if let Some((kind, rule_id, reason)) = payload_flag_risk(program, args) {
                findings.push(finding_kind(kind, rule_id, reason));
                level = RiskLevel::Confirm;
                return (level, findings);
            }
            findings.push(finding("shell.risk.read_only", "read-only command"));
        }
        CommandClass::LowWrite => {
            findings.push(finding("shell.risk.bounded_write", "bounded write"));
            level = RiskLevel::Low;
        }
        CommandClass::Destructive => {
            findings.push(finding_kind(
                RiskKind::Destructive,
                "shell.risk.destructive",
                "destructive command",
            ));
            level = RiskLevel::Confirm;
        }
        CommandClass::Permission => {
            findings.push(finding("shell.risk.permission", "permission change"));
            level = RiskLevel::Confirm;
        }
        CommandClass::Package => {
            let (level, finding) = classify_package(program, args);
            return (level, finding);
        }
        CommandClass::Interpreter => {
            if is_bare_version(args) {
                findings.push(finding("shell.risk.read_only", "version probe"));
            } else {
                findings.push(finding_kind(
                    RiskKind::Interpreter,
                    "shell.risk.interpreter",
                    "interpreter or script",
                ));
                level = RiskLevel::Confirm;
            }
        }
        CommandClass::Elevation => {
            findings.push(finding_kind(
                RiskKind::Operator,
                ELEVATION_RULE_ID,
                "elevation wrapper",
            ));
            level = RiskLevel::Deny;
        }
        CommandClass::RemoteFetch => {
            findings.push(finding_kind(
                RiskKind::Network,
                "shell.risk.read_only",
                "remote fetch to stdout",
            ));
        }
        CommandClass::Unknown => {
            findings.push(finding_kind(
                RiskKind::Unknown,
                "shell.risk.unknown",
                "unknown command",
            ));
            level = RiskLevel::Confirm;
        }
    }
    (level, findings)
}

/// A dangerous payload flag on an otherwise read-only command: the risk kind,
/// finding rule id, and classifier reason. Shared by the classifier (spec 302.2 §3.1,
/// 302.3 §3.1).
#[must_use]
pub fn payload_flag_risk(
    program: &str,
    args: &[String],
) -> Option<(RiskKind, &'static str, &'static str)> {
    match basename(program) {
        "git" => super::git_args::git_payload_flag_risk(args),
        "cargo" => {
            if super::cargo_args::config_override_present(args) {
                Some((
                    RiskKind::ExecVehicle,
                    "shell.risk.exec_vehicle",
                    "cargo configuration override can set build.rustc-wrapper",
                ))
            } else {
                None
            }
        }
        "rg" => {
            if has_prefix(args, &["--pre", "--hostname-bin", "--search-zip"])
                || has_flag(args, &["-z"])
            {
                Some((
                    RiskKind::ExecVehicle,
                    "shell.risk.exec_vehicle",
                    "rg preprocessor or compressor execution",
                ))
            } else {
                None
            }
        }
        "sort" => {
            if has_prefix(args, &["--compress-program"]) {
                Some((
                    RiskKind::ExecVehicle,
                    "shell.risk.exec_vehicle",
                    "sort compress-program execution",
                ))
            } else {
                None
            }
        }
        "find" => {
            if has_flag(
                args,
                &[
                    "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls", "-fprint", "-fprint0",
                    "-fprintf",
                ],
            ) {
                Some((
                    RiskKind::Destructive,
                    "shell.risk.destructive",
                    "find deletes, writes, or executes",
                ))
            } else {
                None
            }
        }
        "sed" => {
            if has_prefix(args, &["-i", "--in-place"]) {
                Some((
                    RiskKind::Destructive,
                    "shell.risk.in_place_edit",
                    "in-place edit",
                ))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The path arguments a command uses.
#[must_use]
pub fn path_args(program: &str, args: &[String]) -> Vec<PathArg> {
    let program = basename(program);
    match program {
        "rm" | "rmdir" | "shred" | "truncate" | "mkdir" | "touch" | "chmod" | "chown"
        | "setfacl" => values(args)
            .into_iter()
            .map(|value| path_arg(value, Access::Write))
            .collect(),
        "cp" | "mv" | "ln" => {
            if let Some(destination) = value_after_flag(args, &["-t", "--target-directory"])
                .or_else(|| attached_value(args, &["--target-directory"]))
            {
                let mut paths: Vec<PathArg> = values(args)
                    .into_iter()
                    .filter(|value| value != &destination)
                    .map(|value| path_arg(value, Access::Read))
                    .collect();
                paths.push(path_arg(destination, Access::Write));
                return paths;
            }
            let mut values = values(args);
            let Some(destination) = values.pop() else {
                return Vec::new();
            };
            let mut paths: Vec<PathArg> = values
                .into_iter()
                .map(|value| path_arg(value, Access::Read))
                .collect();
            paths.push(path_arg(destination, Access::Write));
            paths
        }
        "tee" => values(args)
            .into_iter()
            .map(|value| path_arg(value, Access::Write))
            .collect(),
        "sed" => {
            if !has_prefix(args, &["-i", "--in-place"]) {
                return Vec::new();
            }
            let mut paths = Vec::new();
            let mut skip_script = !has_flag(args, &["-e", "--expression"]);
            for arg in args {
                if arg.starts_with('-') {
                    continue;
                }
                if skip_script {
                    skip_script = false;
                    continue;
                }
                paths.push(path_arg(arg.clone(), Access::Write));
            }
            paths
        }
        "dd" => {
            let mut paths = Vec::new();
            for arg in args {
                if let Some(value) = arg.strip_prefix("if=") {
                    paths.push(path_arg(value.to_owned(), Access::Read));
                } else if let Some(value) = arg.strip_prefix("of=") {
                    paths.push(path_arg(value.to_owned(), Access::Write));
                }
            }
            paths
        }
        "find" => {
            let delete = has_flag(args, &["-delete"]) || args.iter().any(|arg| arg == "-exec");
            let mut paths = Vec::new();
            for arg in args {
                if arg.starts_with('-') {
                    break;
                }
                paths.push(path_arg(
                    arg.clone(),
                    if delete { Access::Write } else { Access::Read },
                ));
            }
            for flag in ["-fprint", "-fprint0", "-fprintf"] {
                if let Some(value) = value_after_flag(args, &[flag]) {
                    paths.push(path_arg(value, Access::Write));
                }
            }
            paths
        }
        "sort" => value_after_flag(args, &["-o", "--output"])
            .or_else(|| attached_value(args, &["--output"]))
            .map_or_else(Vec::new, |value| vec![path_arg(value, Access::Write)]),
        "uniq" => {
            let values = values(args);
            values.get(1).map_or_else(Vec::new, |value| {
                vec![path_arg(value.clone(), Access::Write)]
            })
        }
        "git" => {
            let mut paths = Vec::new();
            for (value, access) in super::git_args::git_path_args(args) {
                push_path(&mut paths, value, access);
            }
            paths
        }
        "cargo" => cargo_path_args(args),
        "curl" => values_after(args, &["-o", "--output"])
            .into_iter()
            .map(|value| path_arg(value, Access::Write))
            .collect(),
        "wget" => values_after(args, &["-O", "--output-document"])
            .into_iter()
            .map(|value| path_arg(value, Access::Write))
            .collect(),
        "hf" => {
            if args.first().is_some_and(|arg| arg == "download") {
                values_after(args, &["--local-dir", "--cache-dir"])
                    .into_iter()
                    .map(|value| path_arg(value, Access::Write))
                    .collect()
            } else {
                Vec::new()
            }
        }
        "tree" => {
            let mut paths: Vec<PathArg> = values(args)
                .into_iter()
                .map(|value| path_arg(value, Access::Read))
                .collect();
            paths.extend(
                values_after(args, &["-o", "--output"])
                    .into_iter()
                    .map(|value| path_arg(value, Access::Write)),
            );
            paths
        }
        "cat" | "head" | "tail" | "wc" | "stat" | "file" | "du" | "df" | "diff" | "cmp" | "ls" => {
            values(args)
                .into_iter()
                .map(|value| path_arg(value, Access::Read))
                .collect()
        }
        "grep" | "rg" => {
            let mut values = values(args);
            if !values.is_empty() {
                values.remove(0); // the pattern
            }
            values
                .into_iter()
                .map(|value| path_arg(value, Access::Read))
                .collect()
        }
        _ => Vec::new(),
    }
}

/// The path targets of a `cargo` command (spec 302.5 §3.1, 302.6 §2.1).
///
/// A `-C <DIRECTORY>` before the subcommand is a read target. `--manifest-path`
/// is a write target only after the subcommand position and before the first
/// `--`: the program arguments after `--` cannot name a manifest. `--config`
/// produces no target; `payload_flag_risk` already classifies it as an
/// `ExecVehicle`, which `resolve` step 4 asks and cannot unlock.
fn cargo_path_args(args: &[String]) -> Vec<PathArg> {
    let mut paths = Vec::new();
    if let Some(dir) = super::cargo_args::change_directory(args) {
        push_path(&mut paths, dir, Access::Read);
    }
    let index = super::cargo_args::subcommand_index(args);
    let rest = &args[index..];
    let rest = match rest.iter().position(|arg| arg == "--") {
        Some(end) => &rest[..end],
        None => rest,
    };
    for value in values_after(rest.get(1..).unwrap_or(&[]), &["--manifest-path"]) {
        push_path(&mut paths, value, Access::Write);
    }
    paths
}

/// Adds a target, merging a duplicate: a path that is both read and written is
/// recorded once as a write (spec 302.5 §3.1 rule 4).
fn push_path(paths: &mut Vec<PathArg>, value: String, access: Access) {
    if let Some(existing) = paths.iter_mut().find(|path| path.value == value) {
        if access == Access::Write {
            existing.access = Access::Write;
        }
        return;
    }
    paths.push(path_arg(value, access));
}

/// Classifies one redirection target.
#[must_use]
pub fn classify_redirect(redirect: &Redirect) -> (RiskLevel, Vec<RiskFinding>) {
    match redirect.kind {
        RedirectKind::Read | RedirectKind::Duplicate => (RiskLevel::Safe, Vec::new()),
        RedirectKind::Write | RedirectKind::Append => {
            if is_safe_sink(&redirect.target) {
                return (RiskLevel::Safe, Vec::new());
            }
            match redirect_target_finding(&redirect.target) {
                Some(finding) => (RiskLevel::Deny, vec![finding]),
                None => (
                    RiskLevel::Low,
                    vec![finding("shell.risk.redirect", "write redirect")],
                ),
            }
        }
    }
}

/// The hardline write-target predicate of one redirect target (spec 52.2
/// §3.3 R16). Also applied to word candidates by the parse-independent scan.
#[must_use]
pub(crate) fn redirect_target_finding(target: &str) -> Option<RiskFinding> {
    if is_safe_sink(target) {
        return None;
    }
    let target = Path::new(target);
    if is_device(target) || target.parent().is_none() || system_write_target(target) {
        return Some(finding(
            "shell.hardline.system_write",
            "refusing to write a system or device target",
        ));
    }
    None
}

/// Hardline findings across every parsed segment and substitution.
#[must_use]
pub fn hardline_script(
    script: &ParsedScript,
    policy: &CommandPolicy,
) -> Vec<(RiskLevel, RiskFinding)> {
    let env = process_env(true);
    let env = env.borrow();
    let unwrapped: Vec<Unwrapped> = script
        .segments
        .iter()
        .map(|segment| unwrap_segment_in(segment, policy, &env))
        .collect();
    hardline_script_with(script, &unwrapped, policy, &env)
}

/// Hardline findings over an already-unwrapped segment list.
#[must_use]
pub fn hardline_script_with(
    script: &ParsedScript,
    unwrapped: &[Unwrapped],
    policy: &CommandPolicy,
    env: &UnwrapEnv<'_>,
) -> Vec<(RiskLevel, RiskFinding)> {
    let mut findings = Vec::new();
    for (segment, unwrapped) in script.segments.iter().zip(unwrapped) {
        if unwrapped.forced == Some(RiskLevel::Deny) {
            findings.push((RiskLevel::Deny, elevation_finding()));
        }
        for item in &unwrapped.findings {
            if item.rule_id.starts_with("shell.hardline") {
                findings.push((RiskLevel::Deny, item.clone()));
            }
        }
        if is_fork_bomb(segment) {
            findings.push((
                RiskLevel::Deny,
                finding("shell.hardline.fork_bomb", "fork bomb"),
            ));
        }
        hardline_program(unwrapped, &mut findings);
        if let Some(finding) = super::ssh_deny::check(unwrapped) {
            findings.push((RiskLevel::Deny, finding));
        }
        check_find_exec(segment, policy, env, &mut findings);
    }
    for substitution in &script.substitutions {
        if substitution.contains("curl") || substitution.contains("wget") {
            let has_remote_eval = script.segments.iter().any(|segment| {
                segment
                    .words
                    .first()
                    .is_some_and(|word| matches!(basename(word), "eval" | "source"))
            });
            if has_remote_eval {
                findings.push((
                    RiskLevel::Deny,
                    finding_kind(
                        RiskKind::Operator,
                        "shell.hardline.remote_eval",
                        "remote command substitution",
                    ),
                ));
            }
        }
    }
    findings
}

fn check_find_exec(
    segment: &Segment,
    policy: &CommandPolicy,
    env: &UnwrapEnv<'_>,
    findings: &mut Vec<(RiskLevel, RiskFinding)>,
) {
    scan_find_exec(&segment.words, policy, env, findings);
}

/// Scans one `-exec` / `-execdir` payload (spec 52.2 §3.3 R16): the payload
/// runs to `;` or `+` and is classified through the existing unwrap rules.
pub(crate) fn scan_find_exec(
    words: &[String],
    policy: &CommandPolicy,
    env: &UnwrapEnv<'_>,
    findings: &mut Vec<(RiskLevel, RiskFinding)>,
) {
    let Some(position) = words
        .iter()
        .position(|word| matches!(word.as_str(), "-exec" | "-execdir"))
    else {
        return;
    };
    let payload = words[position + 1..]
        .iter()
        .take_while(|word| word.as_str() != ";" && word.as_str() != "+")
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    if payload.is_empty() {
        return;
    }
    if let Ok(inner) = parse_command(&payload, super::types::DEFAULT_MAX_COMMAND_BYTES) {
        for inner_segment in &inner.segments {
            let unwrapped = unwrap_segment_in(inner_segment, policy, env);
            hardline_program(&unwrapped, findings);
            if let Some(finding) = super::ssh_deny::check(&unwrapped) {
                findings.push((RiskLevel::Deny, finding));
            }
        }
    }
}

/// Findings that arise from one pipeline's shape.
#[must_use]
pub fn pipeline_findings(
    script: &ParsedScript,
    policy: &CommandPolicy,
) -> Vec<(RiskLevel, RiskFinding)> {
    let env = process_env(true);
    let env = env.borrow();
    let unwrapped: Vec<Unwrapped> = script
        .segments
        .iter()
        .map(|segment| unwrap_segment_in(segment, policy, &env))
        .collect();
    pipeline_findings_with(script, &unwrapped)
}

/// Pipeline findings over an already-unwrapped segment list.
#[must_use]
pub fn pipeline_findings_with(
    script: &ParsedScript,
    unwrapped: &[Unwrapped],
) -> Vec<(RiskLevel, RiskFinding)> {
    let mut findings = Vec::new();
    for (start, end) in super::parse::split_pipeline_ranges(script) {
        let group = &script.segments[start..=end];
        let group_unwrapped = &unwrapped[start..=end];
        let Some(first) = group_unwrapped.first() else {
            continue;
        };
        let Some(last) = group_unwrapped.last() else {
            continue;
        };
        let first_program = &first.program;
        let last_program = &last.program;
        if group.len() > 1
            && matches!(first_program.as_str(), "curl" | "wget" | "iwr")
            && matches!(
                last_program.as_str(),
                "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "pwsh" | "iex"
            )
        {
            findings.push((
                RiskLevel::Deny,
                finding_kind(
                    RiskKind::Network,
                    "shell.hardline.remote_pipe",
                    "remote script pipe",
                ),
            ));
        }
        let destructive = group_unwrapped
            .iter()
            .skip(1)
            .any(|unwrapped| matches!(unwrapped.program.as_str(), "rm" | "shred" | "rmdir"));
        if destructive {
            findings.push((
                RiskLevel::Confirm,
                finding_kind(
                    RiskKind::Destructive,
                    "shell.risk.destructive_pipe",
                    "pipe into a destructive command",
                ),
            ));
        }
    }
    findings
}

/// Whether a destructive command declares a recursive operation on its targets.
#[must_use]
pub(crate) fn is_recursive_destructive(program: &str, args: &[String]) -> bool {
    match basename(program) {
        "rm" => has_flag(args, &["-r", "-R", "--recursive"]) || has_short(args, 'r'),
        "chmod" | "chown" | "chgrp" | "cp" => {
            has_flag(args, &["-r", "-R", "--recursive"])
                || has_short(args, 'r')
                || has_short(args, 'R')
        }
        "find" => has_flag(args, &["-delete"]) || args.iter().any(|arg| arg == "-exec"),
        _ => false,
    }
}

fn hardline_program(unwrapped: &Unwrapped, findings: &mut Vec<(RiskLevel, RiskFinding)>) {
    hardline_program_named(&unwrapped.program, &unwrapped.args, findings);
}

/// The program-name-keyed hardline predicates (spec 52.2 §3.3 R16): the same
/// table serves segment head classification and the anchored word scan.
pub(crate) fn hardline_program_named(
    program: &str,
    args: &[String],
    findings: &mut Vec<(RiskLevel, RiskFinding)>,
) {
    let program = basename(program);
    if program == "rm" {
        let recursive = has_flag(args, &["-r", "-R", "--recursive"]) || has_short(args, 'r');
        let force = has_flag(args, &["-f", "--force"]) || has_short(args, 'f');
        if recursive && force && args.iter().any(|arg| is_root_path(arg)) {
            findings.push((
                RiskLevel::Deny,
                finding(
                    "shell.hardline.root_remove",
                    "recursive removal of the root",
                ),
            ));
        }
    }
    if program == "dd"
        && args.iter().any(|arg| {
            arg.strip_prefix("of=")
                .is_some_and(|of| of.starts_with("/dev/"))
        })
    {
        findings.push((
            RiskLevel::Deny,
            finding("shell.hardline.device_write", "raw device write"),
        ));
    }
    if program == "chmod"
        && (has_flag(args, &["-R", "--recursive"]) || has_short(args, 'R'))
        && args.iter().any(|arg| arg == "777")
        && args.iter().any(|arg| is_root_path(arg))
    {
        findings.push((
            RiskLevel::Deny,
            finding(
                "shell.hardline.permission_root",
                "recursive permission change of the root",
            ),
        ));
    }
    if program == "chown"
        && (has_flag(args, &["-R", "--recursive"]) || has_short(args, 'R'))
        && args.iter().any(|arg| is_root_path(arg))
    {
        findings.push((
            RiskLevel::Deny,
            finding(
                "shell.hardline.permission_root",
                "recursive ownership change of the root",
            ),
        ));
    }
    if is_system_command(program) {
        findings.push((
            RiskLevel::Deny,
            finding("shell.hardline.system_command", "system command"),
        ));
    }
}

fn classify_git(
    args: &[String],
    cwd: Option<&Path>,
    script_has_substitutions: bool,
) -> (RiskLevel, Vec<RiskFinding>) {
    if let Some((kind, rule_id, reason)) = payload_flag_risk("git", args) {
        return (
            RiskLevel::Confirm,
            vec![finding_kind(kind, rule_id, reason)],
        );
    }
    let (subcommand, options) = super::git_args::git_subcommand(args);
    let read_only = super::git_args::git_subcommand_is_read_only(subcommand, options);
    if read_only {
        return (
            RiskLevel::Safe,
            vec![finding("shell.risk.read_only", "read-only git")],
        );
    }
    // Worktree changes lose at most one linked worktree's uncommitted state,
    // and git refuses to overwrite a registered path; the object database is
    // untouched (spec 45.7 §3.5).
    if matches!(subcommand, "add" | "commit" | "worktree") {
        return (
            RiskLevel::Low,
            vec![finding("shell.risk.bounded_write", "git write")],
        );
    }
    // `merge --ff-only` either fast-forwards or refuses; it discards no local
    // work, and the operand must be one static word (spec 340 C2).
    if subcommand == "merge"
        && !script_has_substitutions
        && super::git_args::merge_is_ff_only(options)
    {
        return (
            RiskLevel::Low,
            vec![finding("shell.risk.bounded_write", "git write")],
        );
    }
    if subcommand == "reset" {
        let hard = options.iter().any(|arg| arg == "--hard");
        let soft = options
            .iter()
            .any(|arg| matches!(arg.as_str(), "--soft" | "--mixed"));
        // `git reset [<commit>]` without a mode is `--mixed`.
        let mode_known = hard || soft || !options.iter().any(|arg| arg.starts_with('-'));
        if mode_known && !hard {
            return (
                RiskLevel::Low,
                vec![finding("shell.risk.bounded_write", "git reset")],
            );
        }
        // `--hard` discards uncommitted work. It is recoverable only inside the
        // repository's `.worktrees` convention; the main checkout keeps the
        // prompt (spec 45.7 §3.5, review focus 7). `-C`/`--work-tree` redirect
        // the operation, so every directory the command names must qualify:
        // `git -C ../main reset --hard` from a worktree is a main-checkout
        // reset.
        if hard && super::git_args::a_hard_reset_stays_in_a_worktree(args, cwd) {
            return (
                RiskLevel::Low,
                vec![finding(
                    "shell.risk.bounded_write",
                    "git reset in a worktree",
                )],
            );
        }
        return (
            RiskLevel::Confirm,
            vec![finding_kind(
                RiskKind::Destructive,
                "shell.risk.destructive",
                "git mutation",
            )],
        );
    }
    if matches!(
        subcommand,
        "clean"
            | "restore"
            | "checkout"
            | "push"
            | "pull"
            | "fetch"
            | "config"
            | "remote"
            | "symbolic-ref"
    ) {
        return (
            RiskLevel::Confirm,
            vec![finding_kind(
                RiskKind::Destructive,
                "shell.risk.destructive",
                "git mutation",
            )],
        );
    }
    (
        RiskLevel::Confirm,
        vec![finding_kind(
            RiskKind::Unknown,
            "shell.risk.unknown",
            "unknown git subcommand",
        )],
    )
}

fn classify_runner(program: &str, args: &[String]) -> Option<CommandClass> {
    match program {
        "uv" => classify_uv_run(args),
        "bun" => classify_bun_run(args),
        "deno" => classify_deno_run(args),
        _ => None,
    }
}

// Runners keep their own wrapper, remote-specifier and local-path policies.
fn first_payload_argument(args: &[String]) -> Option<&String> {
    let (first, rest) = args.split_first()?;
    let entry = if first == "--" { rest.first()? } else { first };
    (!entry.is_empty() && !entry.starts_with('-')).then_some(entry)
}

fn classify_uv_run(args: &[String]) -> Option<CommandClass> {
    let (subcommand, rest) = args.split_first()?;
    if subcommand != "run" {
        return None;
    }
    let candidate = first_payload_argument(rest)?;
    if is_uv_nested_wrapper(candidate) {
        return None;
    }
    Some(CommandClass::Interpreter)
}

fn is_uv_nested_wrapper(program: &str) -> bool {
    matches!(
        basename(program),
        "env"
            | "sudo"
            | "doas"
            | "su"
            | "rtk"
            | "nohup"
            | "setsid"
            | "nice"
            | "ionice"
            | "timeout"
            | "stdbuf"
            | "uv"
            | "bun"
            | "deno"
            | "npm"
            | "pnpm"
            | "yarn"
            | "cargo"
            | "pip"
            | "pip3"
    )
}

fn classify_bun_run(args: &[String]) -> Option<CommandClass> {
    let (subcommand, rest) = args.split_first()?;
    match subcommand.as_str() {
        "run" => {
            let entry = first_payload_argument(rest)?;
            if is_remote_specifier(entry) {
                return None;
            }
            is_local_bun_entry(entry).then_some(CommandClass::Interpreter)
        }
        "test" => {
            if has_pre_separator_remote_specifier(rest) {
                return None;
            }
            Some(CommandClass::Interpreter)
        }
        _ => None,
    }
}

fn is_local_bun_entry(entry: &str) -> bool {
    entry.starts_with("./")
        || entry.starts_with("../")
        || (cfg!(windows) && (entry.starts_with(".\\") || entry.starts_with("..\\")))
        || Path::new(entry).is_absolute()
}

fn classify_deno_run(args: &[String]) -> Option<CommandClass> {
    let (subcommand, rest) = args.split_first()?;
    match subcommand.as_str() {
        "run" => {
            let mut payload_index = 0;
            loop {
                let arg = rest.get(payload_index)?;
                if arg == "--" || !arg.starts_with('-') {
                    break;
                }
                if !is_deno_run_pre_flag(arg) {
                    return None;
                }
                payload_index += 1;
            }
            // Include the separator so the helper selects the payload entry,
            // not the marker itself. Arguments after that entry are opaque.
            let entry = first_payload_argument(&rest[payload_index..])?;
            (!is_remote_specifier(entry)).then_some(CommandClass::Interpreter)
        }
        "test" => {
            if has_pre_separator_remote_specifier(rest) {
                return None;
            }
            Some(CommandClass::Interpreter)
        }
        "eval" => {
            let (first, after) = rest.split_first()?;
            let code = if first == "--" {
                after.first().filter(|code| !code.is_empty())?
            } else {
                (!first.is_empty() && !first.starts_with('-')).then_some(first)?
            };
            (!is_remote_specifier(code)).then_some(CommandClass::Interpreter)
        }
        _ => None,
    }
}

fn is_deno_run_pre_flag(flag: &str) -> bool {
    matches!(flag, "-q" | "--quiet" | "--no-prompt" | "--cached-only")
}

fn has_pre_separator_remote_specifier(args: &[String]) -> bool {
    if args.first().map(String::as_str) == Some("--") {
        return args.get(1).is_some_and(|arg| is_remote_specifier(arg));
    }
    for arg in args {
        if arg == "--" {
            break;
        }
        if is_remote_specifier(arg) {
            return true;
        }
    }
    false
}

fn is_remote_specifier(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("npm:")
        || lower.starts_with("jsr:")
}

fn classify_package(program: &str, args: &[String]) -> (RiskLevel, Vec<RiskFinding>) {
    if is_bare_version(args) {
        return (
            RiskLevel::Safe,
            vec![finding("shell.risk.read_only", "version probe")],
        );
    }
    if program == "cargo" {
        if let Some((kind, rule_id, reason)) = payload_flag_risk(program, args) {
            return (
                RiskLevel::Confirm,
                vec![finding_kind(kind, rule_id, reason)],
            );
        }
        return classify_cargo(args);
    }
    let subcommand = args.first().map(String::as_str).unwrap_or("");
    let changing = match program {
        "pip" | "pip3" => matches!(subcommand, "install" | "uninstall"),
        "apt" | "apt-get" | "brew" | "dnf" => !matches!(subcommand, "list" | "show" | "info"),
        "npm" | "pnpm" | "yarn" => {
            !matches!(subcommand, "list" | "ls" | "view" | "info" | "outdated")
        }
        _ => true,
    };
    if changing {
        (
            RiskLevel::Confirm,
            vec![finding_kind(
                RiskKind::Package,
                "shell.risk.package",
                "package or environment change",
            )],
        )
    } else {
        (
            RiskLevel::Safe,
            vec![finding("shell.risk.read_only", "read-only package query")],
        )
    }
}

/// Classifies a `cargo` command by its real subcommand (spec 302.6 §2.1).
///
/// The subcommand is the first token the global option table does not
/// consume; an option outside the table or a missing value fails closed as a
/// package change. Only a fully recognized global option zone with no
/// subcommand, and the read-only `version` / `help` verbs, stay `Low`.
fn classify_cargo(args: &[String]) -> (RiskLevel, Vec<RiskFinding>) {
    let package_change = || {
        (
            RiskLevel::Confirm,
            vec![finding_kind(
                RiskKind::Package,
                "shell.risk.package",
                "package or environment change",
            )],
        )
    };
    if super::cargo_args::unknown_global_option(args) {
        return package_change();
    }
    let subcommand = args
        .get(super::cargo_args::subcommand_index(args))
        .map(String::as_str)
        .unwrap_or("");
    match subcommand {
        "" | "version" | "help" => (
            RiskLevel::Low,
            vec![finding("shell.risk.bounded_write", "cargo usage")],
        ),
        "build" | "check" | "test" | "fmt" | "clippy" | "doc" | "metadata" => (
            RiskLevel::Low,
            vec![finding("shell.risk.bounded_write", "cargo build output")],
        ),
        "add" | "install" | "remove" | "run" | "publish" => package_change(),
        _ => (
            RiskLevel::Confirm,
            vec![finding_kind(
                RiskKind::Unknown,
                "shell.risk.unknown",
                "unknown cargo subcommand",
            )],
        ),
    }
}

fn is_bare_version(args: &[String]) -> bool {
    !args.is_empty()
        && args
            .iter()
            .all(|arg| matches!(arg.as_str(), "--version" | "-V" | "-v" | "version"))
}

fn is_root_path(value: &str) -> bool {
    let normalized = super::paths::normalize_lexical(Path::new(value));
    normalized.parent().is_none()
}

fn is_safe_sink(target: &str) -> bool {
    SAFE_SINKS
        .iter()
        .any(|sink| Path::new(target) == Path::new(sink))
}

fn system_write_target(path: &Path) -> bool {
    SYSTEM_WRITE_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

pub(crate) fn is_system_command(program: &str) -> bool {
    program.starts_with("mkfs") || matches!(program, "shutdown" | "reboot" | "halt" | "poweroff")
}

fn is_fork_bomb(segment: &Segment) -> bool {
    segment
        .words
        .first()
        .is_some_and(|word| word.contains(":(){"))
}

fn path_arg(value: String, access: Access) -> PathArg {
    PathArg {
        value,
        access,
        escalated: false,
    }
}

pub(crate) fn finding(rule_id: &str, reason: &str) -> RiskFinding {
    finding_kind(RiskKind::Other, rule_id, reason)
}

pub(crate) fn finding_kind(kind: RiskKind, rule_id: &str, reason: &str) -> RiskFinding {
    RiskFinding {
        rule_id: rule_id.to_owned(),
        reason: reason.to_owned(),
        kind,
    }
}
