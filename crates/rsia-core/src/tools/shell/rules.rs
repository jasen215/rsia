//! The fixed command table, hardline rules, and redirection classification
//! (spec 52 rules 6-13). Wrapper expansion lives in [`super::unwrap`].

use std::path::{Path, PathBuf};

use crate::permissions::RiskKind;

use super::parse::{ParsedScript, Redirect, RedirectKind, Segment, parse_command};
use super::paths::is_device;
use super::types::{
    Access, CommandPolicy, RiskFinding, RiskLevel, SAFE_SINKS, SYSTEM_WRITE_PREFIXES,
};
use super::unwrap::{UnwrapEnv, Unwrapped, basename, process_env, unwrap_segment_in};

/// The finding id that marks an opaque profile or wrapper resolution.
pub const OPAQUE_RULE_ID: &str = "shell.risk.opaque";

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
    match basename(program).as_str() {
        "ls" | "cat" | "head" | "tail" | "wc" | "grep" | "rg" | "find" | "pwd" | "echo"
        | "printf" | "which" | "whereis" | "stat" | "file" | "du" | "df" | "tree" | "diff"
        | "cmp" | "sort" | "uniq" | "cut" | "tr" | "sed" | "git" => CommandClass::ReadOnly,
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
    let program = basename(program);
    let mut findings = Vec::new();
    let mut level = RiskLevel::Safe;

    if is_system_command(&program) {
        findings.push(finding("shell.hardline.system_command", "system command"));
        return (RiskLevel::Deny, findings);
    }

    match classify_runner(&program, args).unwrap_or_else(|| class_of(&program)) {
        CommandClass::ReadOnly => {
            if program == "git" {
                return classify_git(args, cwd);
            }
            if let Some((kind, rule_id, reason)) = payload_flag_risk(&program, args) {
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
            let (level, finding) = classify_package(&program, args);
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
                "shell.hardline.elevation",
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
    match basename(program).as_str() {
        "git" => git_payload_flag_risk(args),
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

fn git_payload_flag_risk(args: &[String]) -> Option<(RiskKind, &'static str, &'static str)> {
    if super::git_args::config_override_present(args) {
        return Some((
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
            "git global configuration override",
        ));
    }
    if super::git_args::exec_vehicle_global(args) {
        return Some((
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
            "git global option runs a helper",
        ));
    }
    if has_prefix(args, &["--upload-pack", "--receive-pack"]) {
        return Some((
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
            "git remote helper override",
        ));
    }
    let (subcommand, options) = git_subcommand(args);
    match subcommand {
        "status" | "diff" | "log" | "show" | "rev-parse" => {
            if has_prefix(options, &["--output"]) {
                return Some((
                    RiskKind::Destructive,
                    "shell.risk.destructive",
                    "git output file write",
                ));
            }
            if has_flag(options, &["--ext-diff", "--textconv"]) {
                return Some((
                    RiskKind::ExecVehicle,
                    "shell.risk.exec_vehicle",
                    "git external diff execution",
                ));
            }
            if has_flag(options, &["--no-index"]) {
                return Some((
                    RiskKind::ExecVehicle,
                    "shell.risk.exec_vehicle",
                    "git diff path outside the repository",
                ));
            }
            None
        }
        "branch" => {
            if branch_mutation(options) {
                Some((
                    RiskKind::Destructive,
                    "shell.risk.destructive",
                    "git branch mutation",
                ))
            } else {
                None
            }
        }
        "worktree" => {
            if options
                .first()
                .is_some_and(|arg| matches!(arg.as_str(), "add" | "remove" | "move" | "prune"))
            {
                Some((
                    RiskKind::Destructive,
                    "shell.risk.destructive",
                    "git worktree mutation",
                ))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Mutating `git branch` long options; git accepts unique abbreviations, so a
/// prefix or an extension of one of these is treated as a mutation too.
const BRANCH_MUTATION_LONG: &[&str] = &[
    "--delete",
    "--delete-merged",
    "--move",
    "--copy",
    "--force",
    "--set-upstream-to",
    "--unset-upstream",
    "--edit-description",
];

fn branch_mutation(args: &[String]) -> bool {
    if ['d', 'D', 'm', 'M', 'c', 'C', 'f', 'u']
        .into_iter()
        .any(|flag| has_short(args, flag))
    {
        return true;
    }
    args.iter().any(|arg| {
        let Some(rest) = arg.strip_prefix("--") else {
            return false;
        };
        let name = format!("--{}", rest.split('=').next().unwrap_or(rest));
        name.len() > 2
            && BRANCH_MUTATION_LONG
                .iter()
                .any(|known| known.starts_with(name.as_str()) || name.starts_with(*known))
    })
}

/// The path arguments a command uses.
#[must_use]
pub fn path_args(program: &str, args: &[String]) -> Vec<PathArg> {
    let program = basename(program);
    match program.as_str() {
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
        "git" => git_path_args(args),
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

/// The path targets of a `git` command (spec 302.5 §3.1).
///
/// Global `-C` / `--git-dir` / `--work-tree` values, the operands after
/// `--no-index` on `diff`, `-O` orderfiles on `diff` / `log` / `show`, the
/// pathspec after `--` on `status` / `diff` / `log` / `show`, and the paths of
/// `add` become targets. Relative values are prefixed with the final `-C`
/// directory, lexically; `policy.rs` still resolves the result against `cwd`.
fn git_path_args(args: &[String]) -> Vec<PathArg> {
    let (subcommand, options) = git_subcommand(args);
    let read_only = !subcommand.is_empty() && git_subcommand_is_read_only(subcommand, options);
    let redirect_access = if read_only && payload_flag_risk("git", args).is_none() {
        Access::Read
    } else {
        Access::Write
    };
    let mut paths = Vec::new();
    let mut git_cwd: Option<PathBuf> = None;
    let mut deferred: Vec<(String, Access)> = Vec::new();
    for retarget in super::git_args::retargets(args) {
        match retarget {
            super::git_args::Retarget::Cwd(dir) => {
                let access = if dir.starts_with('-') {
                    // git cannot change to a dash-prefixed directory; fail closed.
                    Access::Write
                } else {
                    redirect_access
                };
                let joined = match &git_cwd {
                    Some(base) => base.join(dir.as_str()),
                    None => PathBuf::from(dir.as_str()),
                };
                let value = joined.to_string_lossy().into_owned();
                push_path(&mut paths, value, access);
                git_cwd = Some(joined);
            }
            super::git_args::Retarget::GitDir(value) => {
                deferred.push((value, Access::Write));
            }
            super::git_args::Retarget::WorkTree(value) => {
                deferred.push((value, redirect_access));
            }
        }
    }
    let base = git_cwd.as_deref();
    let prefixed = |value: String| -> String {
        match base {
            Some(base) if !Path::new(value.as_str()).is_absolute() => {
                base.join(value.as_str()).to_string_lossy().into_owned()
            }
            _ => value,
        }
    };
    for (value, access) in deferred {
        push_path(&mut paths, prefixed(value), access);
    }
    if subcommand == "diff"
        && let Some(index) = options.iter().position(|arg| arg == "--no-index")
    {
        for value in values(&options[index + 1..]) {
            push_path(&mut paths, prefixed(value), Access::Read);
        }
    }
    if matches!(subcommand, "diff" | "log" | "show") {
        for value in values_after(options, &["-O"]) {
            push_path(&mut paths, prefixed(value), Access::Read);
        }
    }
    if matches!(subcommand, "status" | "diff" | "log" | "show")
        && let Some(index) = options.iter().position(|arg| arg == "--")
    {
        for arg in &options[index + 1..] {
            push_path(&mut paths, prefixed(arg.clone()), Access::Read);
        }
    }
    if subcommand == "add" {
        for value in values(options) {
            push_path(&mut paths, prefixed(value), Access::Write);
        }
    }
    paths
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
            let target = Path::new(&redirect.target);
            if SAFE_SINKS.iter().any(|sink| target == Path::new(sink)) {
                return (RiskLevel::Safe, Vec::new());
            }
            if is_device(target) || target.parent().is_none() || system_write_target(target) {
                return (
                    RiskLevel::Deny,
                    vec![finding(
                        "shell.hardline.system_write",
                        "refusing to write a system or device target",
                    )],
                );
            }
            (
                RiskLevel::Low,
                vec![finding("shell.risk.redirect", "write redirect")],
            )
        }
    }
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
            findings.push((
                RiskLevel::Deny,
                finding_kind(
                    RiskKind::Operator,
                    "shell.hardline.elevation",
                    "elevation is not permitted",
                ),
            ));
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
        if let Some(finding) = super::ssh_deny::check(segment, unwrapped) {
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
                    .is_some_and(|word| matches!(basename(word).as_str(), "eval" | "source"))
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
    let Some(position) = segment
        .words
        .iter()
        .position(|word| matches!(word.as_str(), "-exec" | "-execdir"))
    else {
        return;
    };
    let payload = segment.words[position + 1..]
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
            if let Some(finding) = super::ssh_deny::check(inner_segment, &unwrapped) {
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
        if group.len() > 1 {
            findings.push((
                RiskLevel::Confirm,
                finding_kind(RiskKind::Operator, "shell.risk.pipeline", "pipeline"),
            ));
        }
    }
    findings
}

/// Whether a destructive command declares a recursive operation on its targets.
#[must_use]
pub(crate) fn is_recursive_destructive(program: &str, args: &[String]) -> bool {
    match basename(program).as_str() {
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
    let program = unwrapped.program.as_str();
    let args = &unwrapped.args;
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

/// The `git` subcommand and the options that follow it, after the
/// global-option zone.
fn git_subcommand(args: &[String]) -> (&str, &[String]) {
    let index = super::git_args::subcommand_index(args);
    let rest = &args[index..];
    (
        rest.first().map(String::as_str).unwrap_or(""),
        rest.get(1..).unwrap_or(&[]),
    )
}

/// Whether a `git` subcommand and its options only read repository state
/// (spec 45.7 §3.5). Shared by `classify_git` and `path_args` (spec 302.5 §3.1).
fn git_subcommand_is_read_only(subcommand: &str, options: &[String]) -> bool {
    match subcommand {
        "" | "status" | "diff" | "log" | "show" | "rev-parse" | "branch" => true,
        "worktree" => options.first().is_none_or(|arg| arg == "list"),
        "remote" => options
            .first()
            .is_none_or(|arg| matches!(arg.as_str(), "-v" | "--verbose" | "show" | "get-url")),
        "config" => options.iter().any(|arg| {
            matches!(
                arg.as_str(),
                "--get" | "--get-all" | "--list" | "-l" | "--show-origin"
            )
        }),
        _ => false,
    }
}

fn classify_git(args: &[String], cwd: Option<&Path>) -> (RiskLevel, Vec<RiskFinding>) {
    if let Some((kind, rule_id, reason)) = payload_flag_risk("git", args) {
        return (
            RiskLevel::Confirm,
            vec![finding_kind(kind, rule_id, reason)],
        );
    }
    let (subcommand, options) = git_subcommand(args);
    let read_only = git_subcommand_is_read_only(subcommand, options);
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
        if hard && a_hard_reset_stays_in_a_worktree(args, cwd) {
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
        "clean" | "restore" | "checkout" | "push" | "pull" | "fetch" | "config" | "remote"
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

fn in_linked_worktree(cwd: &Path) -> bool {
    cwd.components()
        .any(|component| component.as_os_str() == ".worktrees")
}

/// Whether a `git reset --hard` only touches a linked worktree.
///
/// `-C` and `--work-tree` change which checkout the command operates on, so
/// the last directory the argv names wins over `cwd`; with neither, there is
/// no recoverable scope and the caller keeps the prompt. A relative value is
/// resolved against `cwd`; with no `cwd` it stays lexical, so a value that does
/// not itself name `.worktrees` fails closed.
fn a_hard_reset_stays_in_a_worktree(args: &[String], cwd: Option<&Path>) -> bool {
    let mut directory: Option<PathBuf> = cwd.map(Path::to_path_buf);
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        let value = match arg {
            "-C" | "--work-tree" => {
                index += 1;
                args.get(index).map(String::as_str)
            }
            _ => match arg
                .strip_prefix("--work-tree=")
                .or_else(|| arg.strip_prefix("-C="))
            {
                Some(value) => Some(value),
                None if arg.starts_with('-') => {
                    index += 1;
                    continue;
                }
                None => break,
            },
        };
        let Some(value) = value else {
            return false;
        };
        let named = Path::new(value);
        directory = Some(match &directory {
            Some(current) => current.join(named),
            None => named.to_path_buf(),
        });
        index += 1;
    }
    directory.as_deref().is_some_and(in_linked_worktree)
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
        basename(program).as_str(),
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

fn values(args: &[String]) -> Vec<String> {
    let mut values = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            values.extend(args[index + 1..].iter().cloned());
            break;
        }
        if arg.starts_with('-') && arg != "-" {
            index += 1;
            continue;
        }
        values.push(arg.clone());
        index += 1;
    }
    values
}

fn values_after(args: &[String], flags: &[&str]) -> Vec<String> {
    let mut values = Vec::new();
    for (index, arg) in args.iter().enumerate() {
        if flags.contains(&arg.as_str()) {
            if let Some(value) = args.get(index + 1) {
                values.push(value.clone());
            }
            continue;
        }
        for flag in flags {
            if let Some(value) = arg.strip_prefix(&format!("{flag}=")) {
                values.push(value.to_owned());
                break;
            }
            if flag.len() == 2 && arg.starts_with(flag) && arg.len() > flag.len() {
                values.push(arg[flag.len()..].to_owned());
                break;
            }
        }
    }
    values
}

fn value_after_flag(args: &[String], flags: &[&str]) -> Option<String> {
    args.iter().enumerate().find_map(|(index, arg)| {
        flags
            .contains(&arg.as_str())
            .then(|| args.get(index + 1).cloned())
            .flatten()
    })
}

fn attached_value(args: &[String], flags: &[&str]) -> Option<String> {
    for arg in args {
        for flag in flags {
            if arg == flag {
                continue;
            }
            if let Some(value) = arg.strip_prefix(&format!("{flag}=")) {
                return Some(value.to_owned());
            }
            if flag.len() == 2 && arg.starts_with(flag) && arg.len() > flag.len() {
                return Some(arg[flag.len()..].to_owned());
            }
        }
    }
    None
}

pub(crate) fn has_flag(args: &[String], flags: &[&str]) -> bool {
    args.iter().any(|arg| flags.contains(&arg.as_str()))
}

pub(crate) fn has_prefix(args: &[String], flags: &[&str]) -> bool {
    args.iter().any(|arg| {
        flags.iter().any(|flag| {
            arg == flag
                || arg.strip_prefix(flag).is_some_and(|rest| {
                    // `-i.bak` is in-place; `--in-place=.bak` is in-place.
                    rest.starts_with('.') || rest.starts_with('=')
                })
        })
    })
}

pub(crate) fn has_short(args: &[String], flag: char) -> bool {
    args.iter().any(|arg| {
        arg.starts_with('-') && !arg.starts_with("--") && arg.chars().skip(1).any(|c| c == flag)
    })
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

fn system_write_target(path: &Path) -> bool {
    SYSTEM_WRITE_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

fn is_system_command(program: &str) -> bool {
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

fn finding(rule_id: &str, reason: &str) -> RiskFinding {
    finding_kind(RiskKind::Other, rule_id, reason)
}

fn finding_kind(kind: RiskKind, rule_id: &str, reason: &str) -> RiskFinding {
    RiskFinding {
        rule_id: rule_id.to_owned(),
        reason: reason.to_owned(),
        kind,
    }
}
