//! Server-side approval suggestions (spec 45.2 §3.6).
//!
//! A suggestion is the narrowest rule that would have let the refused call run
//! without a prompt. Suggestions are derived from server-side facts only; a
//! client never proposes a matcher, and no suggestion names a built-in whose
//! allow rule would be a blanket grant.

use std::fs;
use std::path::{Path, PathBuf};

use rsia_extension::ToolId;

use crate::command_profile::basename;
use crate::tools::policy::{Access, ApprovalSuggestion, PathCheck};
use crate::tools::shell::rules::{has_flag, has_prefix, has_short};
use crate::tools::shell::{CommandClass, UnwrappedKind, class_of};

use super::types::{PathAccess, PermissionMatcher, PermissionScope};
use super::validate::{
    is_bare_entry_denied, is_builtin_sensitive_tool, is_safe_command_token,
    is_versioned_interpreter, is_wrapper_token, statically_forbidden,
};

/// The most tokens a suggested command prefix may carry.
const MAX_PREFIX_TOKENS: usize = 8;

/// The longest single token a suggested prefix may carry.
const MAX_TOKEN_BYTES: usize = 64;

/// One known-CLI prefix the approval card may suggest.
struct KnownCliPrefix {
    /// Subcommand words after the program (1..=2 words).
    words: &'static [&'static str],
    /// Whether `-w` means `--web` for this subcommand (`gh run list -w` is `--workflow`).
    web_w: bool,
}

/// One known CLI program and the fixed prefixes it may suggest.
struct KnownCli {
    program: &'static str,
    prefixes: &'static [KnownCliPrefix],
}

/// The closed table of known CLIs that may suggest a fixed prefix (spec 302.1 §3.1).
///
/// The table is the single source of truth: the approval card and the storable
/// suggestion both read it, and `validate.rs` does not reference it. A program
/// or subcommand outside the table keeps `rule_only()`.
const KNOWN_CLI_TABLE: &[KnownCli] = &[
    KnownCli {
        program: "gh",
        prefixes: &[
            KnownCliPrefix {
                words: &["pr", "list"],
                web_w: true,
            },
            KnownCliPrefix {
                words: &["pr", "status"],
                web_w: true,
            },
            KnownCliPrefix {
                words: &["pr", "checks"],
                web_w: true,
            },
            KnownCliPrefix {
                words: &["pr", "diff"],
                web_w: true,
            },
            KnownCliPrefix {
                words: &["pr", "view"],
                web_w: true,
            },
            KnownCliPrefix {
                words: &["issue", "list"],
                web_w: true,
            },
            KnownCliPrefix {
                words: &["issue", "status"],
                web_w: false,
            },
            KnownCliPrefix {
                words: &["issue", "view"],
                web_w: true,
            },
            KnownCliPrefix {
                words: &["repo", "list"],
                web_w: false,
            },
            KnownCliPrefix {
                words: &["repo", "view"],
                web_w: true,
            },
            KnownCliPrefix {
                words: &["run", "list"],
                web_w: false,
            },
            KnownCliPrefix {
                words: &["run", "view"],
                web_w: true,
            },
            KnownCliPrefix {
                words: &["release", "list"],
                web_w: false,
            },
            KnownCliPrefix {
                words: &["release", "view"],
                web_w: true,
            },
            KnownCliPrefix {
                words: &["workflow", "list"],
                web_w: false,
            },
            KnownCliPrefix {
                words: &["workflow", "view"],
                web_w: true,
            },
            KnownCliPrefix {
                words: &["status"],
                web_w: false,
            },
        ],
    },
    KnownCli {
        program: "hf",
        prefixes: &[
            KnownCliPrefix {
                words: &["version"],
                web_w: false,
            },
            KnownCliPrefix {
                words: &["cache", "list"],
                web_w: false,
            },
            KnownCliPrefix {
                words: &["cache", "ls"],
                web_w: false,
            },
            KnownCliPrefix {
                words: &["cache", "verify"],
                web_w: false,
            },
            KnownCliPrefix {
                words: &["models", "card"],
                web_w: false,
            },
            KnownCliPrefix {
                words: &["models", "info"],
                web_w: false,
            },
            KnownCliPrefix {
                words: &["models", "list"],
                web_w: false,
            },
            KnownCliPrefix {
                words: &["models", "ls"],
                web_w: false,
            },
            KnownCliPrefix {
                words: &["auth", "whoami"],
                web_w: false,
            },
            KnownCliPrefix {
                words: &["download"],
                web_w: false,
            },
        ],
    },
];

/// Long flags that disqualify a known-CLI suggestion for every table entry.
const KNOWN_CLI_DENIED_FLAGS: &[&str] = &["--web", "--browser", "--show-token", "--token"];

/// Node package-manager subcommands that execute an arbitrary script.
const NODE_SCRIPT_SUBCOMMANDS: &[&str] = &[
    "run", "exec", "x", "dlx", "test", "start", "restart", "stop",
];

/// Package managers whose payload subcommands execute an arbitrary payload.
const RUNNER_PAIRS: &[(&str, &[&str])] = &[
    ("npm", NODE_SCRIPT_SUBCOMMANDS),
    ("pnpm", NODE_SCRIPT_SUBCOMMANDS),
    ("yarn", NODE_SCRIPT_SUBCOMMANDS),
    ("bun", &["run", "test"]),
    ("cargo", &["run"]),
    ("uv", &["run"]),
    ("deno", &["run", "test", "eval"]),
    ("go", &["run"]),
    ("docker", &["run", "exec"]),
];

/// Programs that execute a payload argument on their own.
const RUNNER_SINGLES: &[&str] = &["make", "just", "npx", "bunx", "go"];

/// Whether `program` runs one of the runner pairs in [`RUNNER_PAIRS`].
fn is_runner_pair(program: &str, subcommand: &str) -> bool {
    RUNNER_PAIRS
        .iter()
        .any(|(runner, subcommands)| *runner == program && subcommands.contains(&subcommand))
}

/// One segment's unwrap projection, the only thing the suggester reads.
pub struct SuggestInput<'a> {
    /// How the segment resolved against the wrapper tables.
    pub kind: UnwrappedKind,
    /// The command class of `program`.
    pub class: CommandClass,
    /// The effective program basename.
    pub program: &'a str,
    /// The effective arguments.
    pub args: &'a [String],
    /// The grant projection: transparent wrappers stripped.
    pub grant: &'a [String],
}

/// Whether `program` executes a payload argument rather than a fixed action.
///
/// Interpreters (including versioned names) and bare-entry programs such as
/// package managers refuse a prefix without a named payload, because the rule
/// would allow arbitrary code. A runner pair such as `npm run` or `docker exec`
/// is treated the same way.
#[must_use]
pub fn payload_runner(program: &str, args: &[String]) -> bool {
    let program = basename(program);
    if class_of(program) == CommandClass::Interpreter || is_bare_entry_denied(program) {
        return true;
    }
    if RUNNER_SINGLES.contains(&program) {
        return true;
    }
    let Some(subcommand) = args.first().map(String::as_str) else {
        return false;
    };
    is_runner_pair(program, subcommand)
}

/// Whether `argv` is a runner program followed by a payload subcommand pair.
/// Later tokens are ignored: any of them can change which payload runs.
#[must_use]
pub fn payload_command_prefix(argv: &[String]) -> bool {
    let Some((program, args)) = argv.split_first() else {
        return false;
    };
    let program = basename(program);
    let Some(subcommand) = args.first().map(String::as_str) else {
        return false;
    };
    is_runner_pair(program, subcommand)
}

/// Whether `program` is invoked without the payload argument it needs.
///
/// This is the narrower refusal predicate. [`payload_runner`] also answers true
/// for every `BARE_ENTRY_DENY` name, but a program such as `rm` or `git` takes
/// ordinary arguments, so `rm -rf build` or `git -C repo status` must stay
/// storable. Only interpreters (including versioned names), a runner pair such
/// as `npm run` or `cargo run`, and the payload-taking single runners are
/// refused when their payload is absent or flag-first.
#[must_use]
pub fn payload_takes_argument(program: &str, args: &[String]) -> bool {
    let program = basename(program);
    if class_of(program) == CommandClass::Interpreter
        || is_versioned_interpreter(program)
        || RUNNER_SINGLES.contains(&program)
    {
        return args.first().is_none_or(|arg| arg.starts_with('-'));
    }
    let Some((subcommand, rest)) = args.split_first() else {
        return false;
    };
    is_runner_pair(program, subcommand.as_str())
        && rest.first().is_none_or(|arg| arg.starts_with('-'))
}

/// Whether a grant prefix ends at a payload runner with no named payload.
///
/// A rule that stops at `npm run`, `make`, or a bare interpreter grants every
/// payload the runner could receive, so it must never be suggested.
#[must_use]
pub fn prefix_ends_with_payload_runner(argv: &[String]) -> bool {
    let Some((last, rest)) = argv.split_last() else {
        return false;
    };
    if let Some(previous) = rest.last()
        && is_runner_pair(previous.as_str(), last.as_str())
    {
        return true;
    }
    payload_runner(last, &[])
}

/// Renders a matcher the way the approver sees it (spec 45.2 §3.6).
///
/// A command renders as its space-joined argv, a path as `read <path>` or
/// `write <path>`, and a tool as its exact id.
#[must_use]
pub fn render_matcher(matcher: &PermissionMatcher) -> String {
    match matcher {
        PermissionMatcher::Tool { tool_id } => tool_id.as_str().to_owned(),
        PermissionMatcher::CommandPrefix { argv } => argv.join(" "),
        PermissionMatcher::Path { path, access } => {
            let verb = match access {
                PathAccess::Read => "read",
                PathAccess::Write => "write",
            };
            format!("{verb} {}", path.display())
        }
    }
}

/// The narrowest command prefix that still covers `argv`, if one is useful.
///
/// Tokens are appended until one disqualifies itself: a flag, a purely numeric
/// token, a UUID, a token longer than 64 bytes, a token with a shell
/// metacharacter, or a path outside `allowed_roots`. A longer command is
/// truncated to the first eight safe tokens rather than dropped, because a
/// prefix rule still matches the call. Interpreters invoked with an inline
/// `-c` script and wrapper-first commands get no suggestion.
#[must_use]
pub fn suggest_command_prefix(
    argv: &[String],
    allowed_roots: &[PathBuf],
    cwd: &Path,
) -> Option<Vec<String>> {
    let first = argv.first()?;
    if is_wrapper_token(first) {
        return None;
    }
    if payload_command_prefix(argv) {
        return None;
    }
    let args = argv.get(1..).unwrap_or_default();
    if payload_takes_argument(first, args) {
        return None;
    }

    let mut prefix = vec![first.clone()];
    for token in &argv[1..] {
        if prefix.len() >= MAX_PREFIX_TOKENS {
            break;
        }
        if !is_prefix_token(token, allowed_roots, cwd) {
            break;
        }
        prefix.push(token.clone());
    }
    Some(prefix)
}

/// The narrowest command rule that covers one unwrap projection, if useful.
///
/// The kind and class gate decide whether a rule may exist at all: an exec
/// vehicle, an opaque resolution, and a probe fail closed, as does an
/// unresolved segment whose class is neither interpreter nor package. A
/// known CLI (`gh`/`hf`) under the unknown class takes its fixed table prefix
/// (spec 302.1 §3.1) instead of the generic scan. A passthrough segment is
/// suggestable under any class, because its grant keeps the profile word
/// (`rtk grep`), which is the narrow rule the approver wants. A payload
/// runner with no named payload, and a computed prefix that stops at one,
/// yield no suggestion.
#[must_use]
pub fn suggest_command_from(
    input: &SuggestInput<'_>,
    allowed_roots: &[PathBuf],
    cwd: &Path,
) -> Option<ApprovalSuggestion> {
    if matches!(
        input.kind,
        UnwrappedKind::ExecVehicle | UnwrappedKind::Opaque | UnwrappedKind::Probe
    ) {
        return None;
    }
    if let Some(suggestion) = suggest_known_cli(input) {
        return Some(suggestion);
    }
    if payload_takes_argument(input.program, input.args) {
        return None;
    }
    if prefix_ends_with_payload_runner(input.grant) {
        return None;
    }
    if input.kind != UnwrappedKind::Passthrough
        && !matches!(
            input.class,
            CommandClass::Interpreter | CommandClass::Package
        )
    {
        return None;
    }
    let argv = suggest_command_prefix(input.grant, allowed_roots, cwd)?;
    if prefix_ends_with_payload_runner(&argv) {
        return None;
    }
    Some(command_suggestion(argv))
}

/// The narrowest path rule that covers `check`, if the path is suggestable.
///
/// `canonical` is already canonical: the path guard resolved it before
/// classifying, and re-canonicalizing here would fail for a not-yet-existing
/// write target and drop the suggestion entirely. A write suggestion is the
/// parent directory when the target is a file or does not exist (the parent
/// must exist for the write to commit) and the target itself when it is an
/// existing directory. A read suggestion is the target itself, and a read of a
/// missing target yields none. Stateless protected paths are refused here; the
/// caller validates the rule against its
/// [`super::validate::RuleEnvironment`] before storing it.
#[must_use]
pub fn suggest_path(check: &PathCheck, canonical: &Path) -> Option<ApprovalSuggestion> {
    let access = match check.access {
        Access::Read => PathAccess::Read,
        Access::Write => PathAccess::Write,
    };
    let path = match access {
        PathAccess::Read => {
            if !canonical.exists() {
                return None;
            }
            canonical.to_path_buf()
        }
        PathAccess::Write => {
            if canonical.is_dir() {
                canonical.to_path_buf()
            } else {
                canonical.parent()?.to_path_buf()
            }
        }
    };
    if statically_forbidden(&path).is_some() {
        return None;
    }

    let matcher = PermissionMatcher::Path { path, access };
    Some(ApprovalSuggestion {
        scope: PermissionScope::Project,
        summary: suggestion_summary(&matcher),
        matcher,
    })
}

/// The narrowest command rule that covers `argv`, if one is useful.
///
/// The matcher and its one-line summary come from
/// [`suggest_command_prefix`], so every command suggestion renders exactly
/// like the CLI's (spec 45.2 §3.6).
#[must_use]
pub fn suggest_command(
    argv: &[String],
    allowed_roots: &[PathBuf],
    cwd: &Path,
) -> Option<ApprovalSuggestion> {
    let argv = suggest_command_prefix(argv, allowed_roots, cwd)?;
    Some(command_suggestion(argv))
}

/// One `CommandPrefix` suggestion with its one-line summary.
fn command_suggestion(argv: Vec<String>) -> ApprovalSuggestion {
    let matcher = PermissionMatcher::CommandPrefix { argv };
    ApprovalSuggestion {
        scope: PermissionScope::Project,
        summary: suggestion_summary(&matcher),
        matcher,
    }
}

/// The suggestion for allowing one tool id, or `None` when the id must always
/// be approved on its own.
///
/// The built-in `shell.exec`, every `fs.*` id, and `git.push` get no
/// suggestion: their allow rule would be a blanket grant, and
/// [`super::validate::validate_rule`] refuses to store one. `mcp__*` ids and
/// every other non-builtin id are suggestable.
#[must_use]
pub fn suggest_tool(tool_id: &ToolId) -> Option<ApprovalSuggestion> {
    if is_builtin_sensitive_tool(tool_id.as_str()) {
        return None;
    }
    let matcher = PermissionMatcher::Tool {
        tool_id: tool_id.clone(),
    };
    Some(ApprovalSuggestion {
        scope: PermissionScope::Project,
        summary: suggestion_summary(&matcher),
        matcher,
    })
}

/// The one-line summary the approval UI shows; the `a` row label and the
/// notice prefix are this exact string.
pub fn suggestion_summary(matcher: &PermissionMatcher) -> String {
    format!("always allow {} (this project)", render_matcher(matcher))
}

/// The fixed known-CLI prefix suggestion, or `None` outside the table.
///
/// Only a known-CLI unknown-class suggestion is eligible; the approval card's
/// unknown-kind branch calls this directly so a passthrough profile prefix
/// (`rtk gh pr list`) never gains a suggestion (spec 302.1 AC-6).
#[must_use]
pub fn suggest_known_cli(input: &SuggestInput<'_>) -> Option<ApprovalSuggestion> {
    Some(command_suggestion(known_cli_prefix(input)?))
}

/// The fixed prefix a known CLI may suggest, or `None` outside the table.
#[must_use]
fn known_cli_prefix(input: &SuggestInput<'_>) -> Option<Vec<String>> {
    if input.kind != UnwrappedKind::Unknown || input.class != CommandClass::Unknown {
        return None;
    }
    let program = basename(input.program);
    let entry = KNOWN_CLI_TABLE.iter().find(|cli| cli.program == program)?;
    // The gate matches the invoked token (`unwrapped.grant`), which keeps a
    // path (`/opt/homebrew/bin/gh`) that the table lookup normalizes away.
    let invoked = input.grant.first().map_or(program, String::as_str);
    entry.prefixes.iter().find_map(|prefix| {
        let matched = input.args.len() >= prefix.words.len()
            && prefix
                .words
                .iter()
                .zip(input.args.iter())
                .all(|(word, arg)| arg == word);
        if !matched || known_cli_denied_flag(input.args, prefix.web_w) {
            return None;
        }
        let mut argv = vec![invoked.to_owned()];
        argv.extend(prefix.words.iter().map(|word| (*word).to_owned()));
        Some(argv)
    })
}

/// Whether `args` carries a flag that must withhold a known-CLI suggestion.
#[must_use]
fn known_cli_denied_flag(args: &[String], web_w: bool) -> bool {
    has_flag(args, KNOWN_CLI_DENIED_FLAGS)
        || has_prefix(args, KNOWN_CLI_DENIED_FLAGS)
        || (web_w && has_short(args, 'w'))
}

/// Whether `token` can extend a suggested prefix.
fn is_prefix_token(token: &str, allowed_roots: &[PathBuf], cwd: &Path) -> bool {
    if token.starts_with('-')
        || token.len() > MAX_TOKEN_BYTES
        || !is_safe_command_token(token)
        || token.chars().all(|c| c.is_ascii_digit())
        || is_uuid(token)
    {
        return false;
    }
    if token.contains('/') {
        let Ok(resolved) = fs::canonicalize(cwd.join(token)) else {
            return false;
        };
        return allowed_roots.iter().any(|root| {
            let root = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
            resolved.starts_with(root)
        });
    }
    true
}

/// Whether `token` is a canonical hyphenated UUID.
fn is_uuid(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(index, byte)| match index {
        8 | 13 | 18 | 23 => *byte == b'-',
        _ => byte.is_ascii_hexdigit(),
    })
}

#[cfg(test)]
mod tests {
    use super::{payload_takes_argument, prefix_ends_with_payload_runner, suggest_command_prefix};
    use std::path::Path;

    #[test]
    fn runner_pairs_require_named_payloads() {
        assert!(prefix_ends_with_payload_runner(&[
            "bun".into(),
            "test".into()
        ]));
        assert!(prefix_ends_with_payload_runner(&[
            "deno".into(),
            "eval".into()
        ]));
        assert!(prefix_ends_with_payload_runner(&[
            "uv".into(),
            "run".into()
        ]));
        assert!(payload_takes_argument(
            "uv",
            &["run".into(), "--with".into(), "pkg".into(), "python".into()]
        ));
        assert_eq!(
            suggest_command_prefix(
                &[
                    "uv".into(),
                    "run".into(),
                    "--with".into(),
                    "pkg".into(),
                    "python".into(),
                ],
                &[],
                Path::new("/"),
            ),
            None
        );
    }
}
