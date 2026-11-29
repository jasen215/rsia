//! Wrapper and profile expansion: the effective program and grant projection
//! (spec 52 rules 6-7, spec 138 §3.2-§3.3).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::command_profile::{
    BUILTIN_PROFILES, WrapperKind, WrapperProfile, resolve_executable, strip_assignment_prefix,
};
use crate::permissions::RiskKind;

use super::parse::Segment;
use super::types::{CommandPolicy, MAX_WRAPPER_DEPTH, RiskFinding, RiskLevel};

/// How a segment resolved against the wrapper tables and profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnwrappedKind {
    /// A profile renamed the program to its subcommand.
    Passthrough,
    /// The payload is a command and must be classified again.
    ExecVehicle,
    /// A profile or wrapper executes something that cannot be restored.
    Opaque,
    /// A profile invocation with no subcommand or with a help/version flag.
    Probe,
    /// No profile renamed the program; classify it under its own name.
    Unknown,
}

/// A segment after wrapper expansion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unwrapped {
    /// Wrapper basenames, outermost first.
    pub chain: Vec<String>,
    /// The effective program basename, or empty when unresolved.
    pub program: String,
    /// The outer program word as invoked, before basename extraction. This is
    /// the grant's first token, so a passthrough segment keeps `rtk` here while
    /// `program` is the effective subcommand (`ls`).
    pub raw_program: String,
    /// Effective arguments, used for classification and path checks.
    pub args: Vec<String>,
    /// The grant projection: transparent wrappers stripped, profile program
    /// and subcommand kept. Used for rule matching and suggestions.
    pub grant: Vec<String>,
    /// How the segment resolved.
    pub kind: UnwrappedKind,
    /// A level forced by a wrapper, if any.
    pub forced: Option<RiskLevel>,
    /// Findings contributed by wrappers.
    pub findings: Vec<RiskFinding>,
}

impl Unwrapped {
    /// The exec-vehicle payload after the subcommand. Empty for every other
    /// kind; a profile keeps `args[0]` as the subcommand (spec 138 §4.4).
    #[must_use]
    pub fn payload(&self) -> &[String] {
        self.args.get(1..).unwrap_or_default()
    }
}

/// The environment one unwrap sees: cwd, PATH, home, and the profile table.
#[derive(Debug, Clone, Copy)]
pub struct UnwrapEnv<'a> {
    /// Working directory for relative program paths.
    pub cwd: &'a Path,
    /// The child's PATH value.
    pub path_var: Option<&'a std::ffi::OsStr>,
    /// The execution user's home, for `~` expansion.
    pub home: Option<&'a Path>,
    /// The profiles to consult.
    pub profiles: &'a [WrapperProfile],
    /// Whether leading `NAME=value` words are shell assignments to strip.
    pub strip_assignments: bool,
}

/// The process environment an unwrap needs, owned so it survives one request.
#[derive(Debug, Clone)]
pub struct ProcessUnwrapEnv {
    cwd: PathBuf,
    path_var: Option<OsString>,
    home: Option<PathBuf>,
    strip_assignments: bool,
}

impl ProcessUnwrapEnv {
    /// Captures the given cwd plus the current `PATH` and `HOME`.
    #[must_use]
    pub fn new(cwd: &Path, strip_assignments: bool) -> Self {
        Self {
            cwd: cwd.to_path_buf(),
            path_var: std::env::var_os("PATH"),
            home: std::env::var_os("HOME").map(PathBuf::from),
            strip_assignments,
        }
    }

    /// Captures the cwd and only the `PATH` the child will actually receive.
    ///
    /// A policy that drops `PATH` from the passthrough list makes every bare
    /// program unresolvable, which is exactly what the child sees.
    #[must_use]
    pub fn for_policy(cwd: &Path, policy: &CommandPolicy, strip_assignments: bool) -> Self {
        let mut env = Self::new(cwd, strip_assignments);
        if !policy
            .shell_env_passthrough
            .iter()
            .any(|key| key.eq_ignore_ascii_case("PATH"))
        {
            env.path_var = None;
        }
        env
    }

    /// Borrows the captured environment for one unwrap.
    #[must_use]
    pub fn borrow(&self) -> UnwrapEnv<'_> {
        UnwrapEnv {
            cwd: &self.cwd,
            path_var: self.path_var.as_deref(),
            home: self.home.as_deref(),
            profiles: BUILTIN_PROFILES,
            strip_assignments: self.strip_assignments,
        }
    }
}

/// The ambient process environment for the convenience wrappers.
pub(super) fn process_env(strip_assignments: bool) -> ProcessUnwrapEnv {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    ProcessUnwrapEnv::new(&cwd, strip_assignments)
}

/// Expands wrapper programs using the process environment.
#[must_use]
pub fn unwrap_segment(segment: &Segment, policy: &CommandPolicy) -> Unwrapped {
    let env = process_env(true);
    unwrap_segment_in(segment, policy, &env.borrow())
}

/// Expands wrapper programs and returns the effective program and grant.
#[must_use]
pub fn unwrap_segment_in(
    segment: &Segment,
    policy: &CommandPolicy,
    env: &UnwrapEnv<'_>,
) -> Unwrapped {
    let mut words = segment.words.clone();
    let mut chain = Vec::new();
    let mut forced = None;
    let mut findings = Vec::new();
    let mut grant: Option<Vec<String>> = None;

    for _ in 0..MAX_WRAPPER_DEPTH {
        if env.strip_assignments {
            let stripped = strip_assignment_prefix(&words);
            if stripped.len() != words.len() {
                words = stripped.to_vec();
            }
        }
        let Some(raw_program) = words.first().cloned() else {
            return unresolved(chain, forced, findings);
        };
        let program = basename(&raw_program);
        if let Some(profile) = env.profiles.iter().find(|entry| entry.program == program)
            && let Some(resolved) = resolve_executable(&raw_program, env.path_var, env.cwd)
            && profile.path_matches(&resolved, env.home)
        {
            let is_probe = words.get(1).is_none_or(|sub| is_probe_flag(sub));
            if is_probe {
                return profile_unwrapped(
                    profile,
                    chain,
                    words,
                    UnwrappedKind::Probe,
                    None,
                    findings,
                );
            }
            let subcommand = words.get(1).map(String::as_str).unwrap_or_default();
            match profile.builtin_kind(subcommand) {
                Some(WrapperKind::ExecVehicle) => {
                    chain.push(profile.program.to_owned());
                    return profile_unwrapped(
                        profile,
                        chain,
                        words,
                        UnwrappedKind::ExecVehicle,
                        forced,
                        findings,
                    );
                }
                Some(WrapperKind::Opaque) => {
                    chain.push(profile.program.to_owned());
                    return profile_unwrapped(
                        profile,
                        chain,
                        words,
                        UnwrappedKind::Opaque,
                        forced,
                        findings,
                    );
                }
                Some(WrapperKind::Passthrough) => {
                    chain.push(profile.program.to_owned());
                    grant = Some(words.clone());
                    words = words.split_off(1);
                    continue;
                }
                None => {
                    if !subcommand.starts_with('-')
                        && resolve_executable(subcommand, env.path_var, env.cwd).is_some()
                    {
                        chain.push(profile.program.to_owned());
                        grant = Some(words.clone());
                        words = words.split_off(1);
                        continue;
                    }
                    chain.push(profile.program.to_owned());
                    return profile_unwrapped(
                        profile,
                        chain,
                        words,
                        UnwrappedKind::Opaque,
                        forced,
                        findings,
                    );
                }
            }
        }
        match program.as_str() {
            "sudo" | "doas" => {
                if !policy.allow_elevation {
                    findings.push(elevation_finding());
                    forced = Some(RiskLevel::Deny);
                }
                chain.push(program);
                words = strip_options(&words[1..], &["-u", "-g", "-C"]);
            }
            "su" => {
                chain.push(program);
                if !policy.allow_elevation {
                    findings.push(elevation_finding());
                    forced = Some(RiskLevel::Deny);
                } else {
                    forced = Some(RiskLevel::Confirm);
                }
                return unresolved(chain, forced, findings);
            }
            "env" => {
                chain.push(program);
                match skip_env(&words[1..]) {
                    Ok(rest) => words = rest,
                    Err(()) => return unresolved(chain, Some(RiskLevel::Confirm), findings),
                }
            }
            "nice" => {
                chain.push(program);
                words = strip_options(&words[1..], &["-n", "--adjustment"]);
            }
            "ionice" => {
                chain.push(program);
                words = strip_options(&words[1..], &["-c", "-n", "-p", "-P", "-u"]);
            }
            "time" | "nohup" | "setsid" | "command" | "builtin" | "exec" => {
                chain.push(program);
                words = strip_options(&words[1..], &[]);
            }
            "stdbuf" => {
                chain.push(program);
                words = strip_options(&words[1..], &["-i", "-o", "-e"]);
            }
            "timeout" => {
                chain.push(program);
                words = strip_options(&words[1..], &["-s", "-k", "--signal", "--kill-after"]);
                if words.is_empty() {
                    return unresolved(chain, Some(RiskLevel::Confirm), findings);
                }
                words.remove(0);
            }
            "xargs" => {
                chain.push(program);
                words = strip_options(
                    &words[1..],
                    &["-I", "-n", "-L", "-P", "-s", "-E", "-d", "-a"],
                );
            }
            "watch" => {
                chain.push(program);
                words = strip_options(&words[1..], &["-n", "-d", "-q"]);
                if words.first().is_some_and(|word| is_duration(word)) {
                    words.remove(0);
                }
                forced = Some(RiskLevel::Confirm);
            }
            "chroot" => {
                chain.push(program);
                words = strip_options(&words[1..], &[]);
                if words.is_empty() {
                    return unresolved(chain, Some(RiskLevel::Confirm), findings);
                }
                words.remove(0);
                forced = Some(RiskLevel::Confirm);
            }
            "eval" => {
                chain.push(program);
                forced = Some(RiskLevel::Confirm);
                let raw_program = words.first().cloned().unwrap_or_default();
                return Unwrapped {
                    chain,
                    program: "eval".to_owned(),
                    raw_program,
                    args: words[1..].to_vec(),
                    grant: words,
                    kind: UnwrappedKind::Opaque,
                    forced,
                    findings,
                };
            }
            _ => {
                let effective_program = program;
                let kind = if grant.is_some() {
                    UnwrappedKind::Passthrough
                } else {
                    UnwrappedKind::Unknown
                };
                let raw_program = grant
                    .as_ref()
                    .and_then(|grant| grant.first())
                    .cloned()
                    .unwrap_or_else(|| words[0].clone());
                let args = words[1..].to_vec();
                return Unwrapped {
                    chain,
                    program: effective_program,
                    raw_program,
                    args,
                    grant: grant.unwrap_or(words),
                    kind,
                    forced,
                    findings,
                };
            }
        }
    }
    unresolved(chain, Some(RiskLevel::Confirm), findings)
}

fn unresolved(
    chain: Vec<String>,
    forced: Option<RiskLevel>,
    mut findings: Vec<RiskFinding>,
) -> Unwrapped {
    findings.push(finding_kind(
        RiskKind::Operator,
        "shell.risk.wrapper_unresolved",
        "wrapper payload cannot be resolved",
    ));
    Unwrapped {
        chain,
        program: String::new(),
        raw_program: String::new(),
        args: Vec::new(),
        grant: Vec::new(),
        kind: UnwrappedKind::Opaque,
        forced: Some(forced.unwrap_or(RiskLevel::Confirm)),
        findings,
    }
}

/// One profile-resolved segment: effective program and grant share the same
/// profile word, and the effective args drop exactly that word.
fn profile_unwrapped(
    profile: &WrapperProfile,
    chain: Vec<String>,
    words: Vec<String>,
    kind: UnwrappedKind,
    forced: Option<RiskLevel>,
    findings: Vec<RiskFinding>,
) -> Unwrapped {
    let args = words.get(1..).unwrap_or_default().to_vec();
    Unwrapped {
        chain,
        program: profile.program.to_owned(),
        raw_program: profile.program.to_owned(),
        args,
        grant: words,
        kind,
        forced,
        findings,
    }
}

fn elevation_finding() -> RiskFinding {
    finding_kind(
        RiskKind::Operator,
        "shell.hardline.elevation",
        "elevation is not permitted",
    )
}

fn finding_kind(kind: RiskKind, rule_id: &str, reason: &str) -> RiskFinding {
    RiskFinding {
        rule_id: rule_id.to_owned(),
        reason: reason.to_owned(),
        kind,
    }
}

/// Whether one word is a help or version probe flag.
fn is_probe_flag(word: &str) -> bool {
    matches!(word, "-h" | "--help" | "-V" | "--version")
}

fn strip_options(args: &[String], value_options: &[&str]) -> Vec<String> {
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            return args[index + 1..].to_vec();
        }
        if arg.starts_with('-') && arg != "-" {
            if value_options.contains(&arg.as_str()) {
                index += 2;
            } else {
                index += 1;
            }
        } else {
            return args[index..].to_vec();
        }
    }
    Vec::new()
}

fn skip_env(args: &[String]) -> Result<Vec<String>, ()> {
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if matches!(arg.as_str(), "-S" | "--split-string") {
            return Err(());
        }
        if arg == "--" {
            return Ok(args[index + 1..].to_vec());
        }
        if arg.starts_with('-') {
            index += if matches!(arg.as_str(), "-u" | "--unset") {
                2
            } else {
                1
            };
            continue;
        }
        if arg.contains('=') {
            index += 1;
            continue;
        }
        return Ok(args[index..].to_vec());
    }
    Err(())
}

fn is_duration(value: &str) -> bool {
    value
        .trim_end_matches(|c: char| c.is_ascii_alphabetic())
        .parse::<f64>()
        .is_ok()
}

/// The final path component of a program token, or the token itself.
pub(super) fn basename(program: &str) -> String {
    crate::command_profile::basename(program).to_owned()
}
