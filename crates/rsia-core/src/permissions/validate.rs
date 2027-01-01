//! Creation-time validation of a new permission rule (spec 45.2 §3.2).
//!
//! Validation is pure and returns a normalized rule: every path is canonical,
//! a `Write` file rule becomes its parent directory, and command tokens are
//! trimmed. A rule that would cover a root no rule may cover is refused
//! outright, because widening it later is not possible.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use crate::command_profile::{WrapperKind, profile_for_basename};

use super::covers_credential_path;
use super::suggest::{payload_takes_argument, prefix_ends_with_payload_runner};
use super::types::{PathAccess, PermissionEffect, PermissionMatcher, PermissionRule};

/// The roots no rule may name or cover.
const SYSTEM_ROOTS: &[&str] = &[
    "/", "/Users", "/etc", "/usr", "/bin", "/sbin", "/boot", "/System", "/Library",
];

/// Workspace files a write rule may not cover.
const PROTECTED_FILES: &[&str] = &["WORKSPACE.md", "AGENT.md", "PERMISSIONS.toml"];

/// First tokens that must be unwrapped before a rule is stored.
const WRAPPER_TOKENS: &[&str] = &["sudo", "doas", "su", "env", "xargs"];

/// The shell characters a command rule may never contain.
const COMMAND_METACHARACTERS: &[char] = &[';', '&', '|', '>', '<', '$', '(', ')', '`'];

/// The most tokens a command-prefix rule may carry.
const MAX_COMMAND_TOKENS: usize = 8;

/// Programs whose bare name is too broad to auto-allow: argument executors,
/// package managers, and destructive tools. A single-token rule for one is
/// refused (spec 138 §4.5 rule 5).
pub(crate) const BARE_ENTRY_DENY: &[&str] = &[
    "sh", "bash", "zsh", "dash", "fish", "python", "node", "ruby", "perl", "php", "pwsh", "cmd",
    "env", "sudo", "git", "rm", "docker", "cargo", "npm", "pnpm", "yarn", "bun", "uv", "deno",
    "pytest", "npx",
];

/// The environment a rule is validated against.
#[derive(Debug, Clone, Copy)]
pub struct RuleEnvironment<'a> {
    /// The Rusty Session In/Agent data directory.
    pub data_root: &'a Path,
    /// The user's home directory, when known.
    pub home: Option<&'a Path>,
    /// Every workspace root the project exposes.
    pub workspace_roots: &'a [PathBuf],
}

/// Why a rule was refused at creation time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleValidationError {
    /// The rule is well-formed but covers something no rule may cover.
    Forbidden { field: String, detail: String },
    /// The rule's shape is wrong: empty token, missing path, bad length.
    Invalid { field: String, detail: String },
}

impl RuleValidationError {
    fn forbidden(field: &str, detail: impl Into<String>) -> Self {
        Self::Forbidden {
            field: field.to_owned(),
            detail: detail.into(),
        }
    }

    fn invalid(field: &str, detail: impl Into<String>) -> Self {
        Self::Invalid {
            field: field.to_owned(),
            detail: detail.into(),
        }
    }
}

impl fmt::Display for RuleValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forbidden { field, detail } => {
                write!(formatter, "{field} is forbidden: {detail}")
            }
            Self::Invalid { field, detail } => write!(formatter, "{field} is invalid: {detail}"),
        }
    }
}

impl std::error::Error for RuleValidationError {}

/// Validates a new rule and returns its normalized form.
///
/// The returned rule keeps the id, effect, scope, timestamps, and author of
/// `rule`; only the matcher is normalized.
///
/// # Errors
///
/// Returns [`RuleValidationError::Forbidden`] when the rule covers a protected
/// root, home credential path, or workspace instruction file, and
/// [`RuleValidationError::Invalid`] when its shape is wrong or a path cannot
/// be canonicalized.
pub fn validate_rule(
    rule: &PermissionRule,
    env: &RuleEnvironment<'_>,
) -> Result<PermissionRule, RuleValidationError> {
    validate_rule_with(rule, env, RuleSource::Stored)
}

/// Validates a rule read from disk without re-applying the 138 command-scope
/// minimums.
///
/// Existing rules are not re-validated against the new minimums; the 138
/// dangerous classes and the payload-flag / script-runner prefixes are dropped
/// individually by [`loaded_rule_rejection`] before this runs (spec 138 §4.5,
/// spec 302.2 §3.2).
///
/// # Errors
///
/// Same as [`validate_rule`], minus the command-scope checks.
pub fn validate_loaded_rule(
    rule: &PermissionRule,
    env: &RuleEnvironment<'_>,
) -> Result<PermissionRule, RuleValidationError> {
    validate_rule_with(rule, env, RuleSource::Loaded)
}

/// Whether a rule is being created or read back from disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleSource {
    Stored,
    Loaded,
}

fn validate_rule_with(
    rule: &PermissionRule,
    env: &RuleEnvironment<'_>,
    source: RuleSource,
) -> Result<PermissionRule, RuleValidationError> {
    let matcher = match &rule.matcher {
        PermissionMatcher::Tool { tool_id } => {
            if rule.effect == PermissionEffect::Allow && is_builtin_sensitive_tool(tool_id.as_str())
            {
                return Err(RuleValidationError::forbidden(
                    "tool_id",
                    format!("{tool_id} must be approved on every call"),
                ));
            }
            if source == RuleSource::Stored
                && rule.effect != PermissionEffect::Deny
                && is_mcp_tool_id(tool_id.as_str())
            {
                return Err(RuleValidationError::forbidden(
                    "tool_id",
                    format!(
                        "{tool_id} is an MCP tool; MCP calls take no human approval (spec 269 §2.2), so an allow or ask rule has no effect: only deny is accepted"
                    ),
                ));
            }
            PermissionMatcher::Tool {
                tool_id: tool_id.clone(),
            }
        }
        PermissionMatcher::CommandPrefix { argv } => PermissionMatcher::CommandPrefix {
            argv: validate_argv(argv, rule.effect, source)?,
        },
        PermissionMatcher::Path { path, access } => PermissionMatcher::Path {
            path: validate_path(path, *access, env)?,
            access: *access,
        },
    };

    Ok(PermissionRule {
        matcher,
        ..rule.clone()
    })
}

/// Whether `tool_id` uses either of the two MCP spellings the daemon emits:
/// `mcp.<server>.<tool>` for the id and `mcp__<server>__<tool>` for the wire
/// name (spec 341 C1). Validation is a pure function with no server list, so
/// this prefix is the whole criterion; the gate's exemption itself keys on
/// `ToolSource::Mcp` instead.
#[must_use]
fn is_mcp_tool_id(tool_id: &str) -> bool {
    tool_id.starts_with("mcp.") || tool_id.starts_with("mcp__")
}

/// Whether a tool id names a built-in whose allow rule would be a blanket
/// grant: `shell.exec`, the `fs.*` family, `git.push`, `git.fetch`, and
/// `permission.request`, which must never be allowed by a tool rule (spec 305
/// §3.3.1).
#[must_use]
pub(crate) fn is_builtin_sensitive_tool(tool_id: &str) -> bool {
    tool_id == "shell.exec"
        || tool_id == crate::tools::shell::session::SHELL_SESSION_ID
        || tool_id.starts_with("fs.")
        || tool_id == crate::tools::git::GIT_PUSH_ID
        || tool_id == crate::tools::git::GIT_FETCH_ID
        || tool_id == crate::tools::PERMISSION_REQUEST_ID
}

/// Whether a command token is free of control bytes and shell metacharacters.
#[must_use]
pub(crate) fn is_safe_command_token(token: &str) -> bool {
    !token.is_empty()
        && !token.chars().any(char::is_control)
        && !token.chars().any(|c| COMMAND_METACHARACTERS.contains(&c))
}

/// Whether `token` is a wrapper that must be stripped before a rule is stored.
#[must_use]
pub(crate) fn is_wrapper_token(token: &str) -> bool {
    WRAPPER_TOKENS.contains(&token)
}

/// Whether `target` names a stateless protected path: a system root or one of
/// their ancestors.
///
/// This is the environment-independent half of path validation. Suggestions
/// use it because they carry no [`RuleEnvironment`]; the environment-dependent
/// checks (data root, home, credentials, workspace files) run in
/// [`validate_rule`] when the rule is stored.
#[must_use]
pub fn statically_forbidden(target: &Path) -> Option<String> {
    for root in SYSTEM_ROOTS {
        let root = canonical_or_raw(Path::new(root));
        if root.starts_with(target) {
            return Some(format!(
                "{} covers protected root {}",
                target.display(),
                root.display()
            ));
        }
    }
    None
}

/// Normalizes a path target and refuses one that covers a protected root.
fn validate_path(
    path: &Path,
    access: PathAccess,
    env: &RuleEnvironment<'_>,
) -> Result<PathBuf, RuleValidationError> {
    let target = normalize_target(path, access)
        .map_err(|detail| RuleValidationError::invalid("path", detail))?;

    if let Some(detail) = statically_forbidden(&target) {
        return Err(RuleValidationError::forbidden("path", detail));
    }

    let data_root = canonical_or_raw(env.data_root);
    if data_root.starts_with(&target) {
        return Err(RuleValidationError::forbidden(
            "path",
            format!("{} covers the data root", target.display()),
        ));
    }
    // Nothing inside the data root may be named by a rule. Credentials, the
    // session log, the rule files, and workspace content all live there. An
    // internal workspace is writable because it is the turn's workspace root,
    // not because a rule names it (spec 26.1 §3 rule 5).
    if target.starts_with(&data_root) {
        return Err(RuleValidationError::forbidden(
            "path",
            format!("{} is inside the data root", target.display()),
        ));
    }

    if let Some(home) = env.home {
        let home = canonical_or_raw(home);
        if home.starts_with(&target) {
            return Err(RuleValidationError::forbidden(
                "path",
                format!("{} covers the home directory", target.display()),
            ));
        }
        // Refuse both a target inside a credential path and one that covers
        // it, so `~/.config` cannot authorize `~/.config/gcloud`.
        if covers_credential_path(&target, &home) {
            return Err(RuleValidationError::forbidden(
                "path",
                format!("{} covers a credential path", target.display()),
            ));
        }
    }

    if access == PathAccess::Write {
        for name in PROTECTED_FILES {
            if target.file_name().is_some_and(|file| file == *name) || target.join(name).exists() {
                return Err(RuleValidationError::forbidden(
                    "path",
                    format!("a write rule may not cover {name}"),
                ));
            }
        }
        for workspace in env.workspace_roots {
            let workspace = canonical_or_raw(workspace);
            for name in PROTECTED_FILES {
                let file = workspace.join(name);
                if file.exists() && file.starts_with(&target) {
                    return Err(RuleValidationError::forbidden(
                        "path",
                        format!("a write rule may not cover {name}"),
                    ));
                }
            }
        }
    }

    Ok(target)
}

/// Canonicalize `path` and, for a write rule on a file, take its parent.
///
/// The error is the detail string [`validate_path`] reports.
fn normalize_target(path: &Path, access: PathAccess) -> Result<PathBuf, String> {
    let canonical = fs::canonicalize(path)
        .map_err(|error| format!("{} cannot be canonicalized: {error}", path.display()))?;
    if access == PathAccess::Write && canonical.is_file() {
        canonical
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| format!("{} has no parent directory", canonical.display()))
    } else {
        Ok(canonical)
    }
}

/// Trims and validates command tokens.
fn validate_argv(
    argv: &[String],
    effect: PermissionEffect,
    source: RuleSource,
) -> Result<Vec<String>, RuleValidationError> {
    if argv.is_empty() {
        return Err(RuleValidationError::invalid(
            "argv",
            "a command prefix needs at least one token",
        ));
    }
    if argv.len() > MAX_COMMAND_TOKENS {
        return Err(RuleValidationError::invalid(
            "argv",
            format!("a command prefix may name at most {MAX_COMMAND_TOKENS} tokens"),
        ));
    }

    let mut normalized = Vec::with_capacity(argv.len());
    for token in argv {
        let token = token.trim();
        if token.is_empty() {
            return Err(RuleValidationError::invalid(
                "argv",
                "tokens must not be empty",
            ));
        }
        if token.chars().any(char::is_control) {
            return Err(RuleValidationError::invalid(
                "argv",
                "tokens must not contain control bytes",
            ));
        }
        if token.chars().any(|c| COMMAND_METACHARACTERS.contains(&c)) {
            return Err(RuleValidationError::invalid(
                "argv",
                "tokens must not contain shell metacharacters",
            ));
        }
        normalized.push(token.to_owned());
    }

    let Some(first) = normalized.first() else {
        // The emptiness check above returns before this point.
        return Err(RuleValidationError::invalid(
            "argv",
            "a command prefix needs a first token",
        ));
    };
    if is_wrapper_token(first) {
        return Err(RuleValidationError::forbidden(
            "argv",
            format!("{first} must be unwrapped before a rule is stored"),
        ));
    }

    if source == RuleSource::Stored && effect == PermissionEffect::Allow {
        command_scope_violation(&normalized, true)?;
    }

    Ok(normalized)
}

/// Whether `token` names a program whose bare name is too broad to auto-allow.
#[must_use]
pub(crate) fn is_bare_entry_denied(token: &str) -> bool {
    let token = crate::command_profile::basename(token);
    BARE_ENTRY_DENY.contains(&token) || is_versioned_interpreter(token)
}

/// The reason a loaded legacy allow rule must be dropped, if any.
///
/// Returns a message for a profile rule with no subcommand, a bare-entry
/// single-token rule, and a prefix that stops at a payload runner.
/// An exec-vehicle rule is kept on disk and refused by the resolver instead
/// (spec 138 §4.5, §4.4).
#[must_use]
pub fn loaded_rule_rejection(rule: &PermissionRule) -> Option<String> {
    let PermissionMatcher::CommandPrefix { argv } = &rule.matcher else {
        return None;
    };
    if rule.effect != PermissionEffect::Allow || argv.is_empty() {
        return None;
    }
    command_scope_violation(argv, false)
        .err()
        .map(|error| format!("dropped legacy allow rule: {error}"))
}

/// The reason a loaded path rule must be dropped for covering a credential
/// path, if any.
///
/// A canonicalizable target is normalized the same way `validate_path` does it:
/// a write rule on a file becomes its parent directory. A target that cannot be
/// canonicalized is compared literally when absolute, which covers a stale rule,
/// and returns `None` when relative. A target at or above the home directory
/// returns `None`, so those stay file-level failures.
#[must_use]
pub fn loaded_credential_rejection(
    rule: &PermissionRule,
    env: &RuleEnvironment<'_>,
) -> Option<String> {
    let PermissionMatcher::Path { path, access } = &rule.matcher else {
        return None;
    };
    let raw_home = env.home?;
    let canonical_home = canonical_or_raw(raw_home);
    let target = match normalize_target(path, *access) {
        Ok(target) => target,
        Err(_) if path.is_absolute() => path.clone(),
        Err(_) => return None,
    };
    if raw_home.starts_with(&target) || canonical_home.starts_with(&target) {
        // The home directory and its ancestors stay file-level failures; only a
        // target below home can be dropped rule by rule (spec 231 §4 rule 7).
        return None;
    }
    // A stale target may be written against the raw home while the credential
    // table is joined to the canonical one, so compare both forms.
    let covers = covers_credential_path(&target, raw_home)
        || (canonical_home != *raw_home && covers_credential_path(&target, &canonical_home));
    covers.then(|| {
        format!(
            "dropped a rule covering credential path {}",
            target.display()
        )
    })
}

/// The 138 minimum-scope violations (spec 45.2 §3.2), shared by creation and
/// load.
///
/// `include_exec_vehicle` is true for a new rule; a loaded exec-vehicle rule is
/// kept on disk and refused by the resolver instead (spec 138 §4.5, §4.4).
fn command_scope_violation(
    argv: &[String],
    include_exec_vehicle: bool,
) -> Result<(), RuleValidationError> {
    let first = argv.first().map(String::as_str).unwrap_or_default();
    let basename = crate::command_profile::basename(first);
    if let Some(profile) = profile_for_basename(basename) {
        if argv.len() < 2 {
            return Err(RuleValidationError::invalid(
                "argv",
                format!("{basename} needs a subcommand"),
            ));
        }
        if include_exec_vehicle
            && profile.builtin_kind(argv[1].as_str()) == Some(WrapperKind::ExecVehicle)
        {
            return Err(RuleValidationError::forbidden(
                "argv",
                format!("{basename} {} executes a payload", argv[1]),
            ));
        }
    }

    // A profile rule is stored against the projected program, so `rtk python3`
    // is judged as `["python3"]` (spec 45.2 §3.2, 142 §3.6).
    let effective = if profile_for_basename(basename).is_some() {
        argv.get(1..).unwrap_or_default()
    } else {
        argv
    };
    if let Some((program, args)) = effective.split_first()
        && payload_takes_argument(program, args)
    {
        return Err(RuleValidationError::forbidden(
            "argv",
            format!("{program} needs a payload argument"),
        ));
    }
    if effective.len() == 1 && is_bare_entry_denied(basename) {
        return Err(RuleValidationError::forbidden(
            "argv",
            format!("{basename} needs a subcommand or argument"),
        ));
    }
    if prefix_ends_with_payload_runner(argv) {
        return Err(RuleValidationError::forbidden(
            "argv",
            format!("{first} needs a payload"),
        ));
    }
    Ok(())
}

/// `python3`, `python3.12`, `node20`, and similar versioned interpreter names.
pub(crate) fn is_versioned_interpreter(token: &str) -> bool {
    token
        .strip_prefix("python")
        .or_else(|| token.strip_prefix("node"))
        .is_some_and(|rest| {
            !rest.is_empty() && rest.chars().all(|ch| ch.is_ascii_digit() || ch == '.')
        })
}

/// The canonical form of `path`, or the literal path when it cannot be
/// resolved. Rule targets must exist; the fallback is only for environment
/// roots a test or a fresh install may not have created yet.
fn canonical_or_raw(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::is_bare_entry_denied;

    #[test]
    fn bare_entry_deny_covers_new_runners() {
        for program in ["pytest", "deno", "bun", "uv"] {
            assert!(is_bare_entry_denied(program), "{program}");
        }
    }
}
