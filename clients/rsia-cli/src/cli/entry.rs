//! Parsing for the p41 entry subcommands: `init`, `ask`, `chat`, `status`,
//! `doctor`, `session`, `provider list|default|test|login|logout`,
//! `config path|status|validate|apply`, `permissions list|add|revoke`, and the
//! p60 `tui` frontend (spec 41 §2).

use super::global::{GlobalArgs, OutputMode, missing};
use super::{Command, UsageError, tree};
use clap::FromArgMatches;

/// Parse the arguments after the program name.
///
/// `-h/--help` and `-V/--version` are ordinary declarations in the clap tree;
/// clap prints them to stdout and exits through [`clap::Error::exit`].
///
/// A clap parse failure also exits: clap prints its own multi-line error to
/// stderr and exits 2 (41.13). No rewrite layer sits in between.
///
/// A `permissions` command word, optionally after a run of shared flags, goes
/// through [`parse_permissions`] instead of `clap`: `permissions` stays outside
/// the parse tree (41.5 §3.4, 41.11).
///
/// # Errors
///
/// Returns [`UsageError`] only for semantic refusals made after a successful
/// parse: the `approvals` hint, the separator guard, the `permissions` usage
/// error, the deferred subtrees' own converters, and
/// [`super::validate::validate`].
pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Command, UsageError> {
    let args: Vec<String> = args.into_iter().collect();
    if args.first().is_some_and(|first| first == "approvals") {
        return Err(UsageError::new(
            "unknown command: approvals; use permissions",
        ));
    }
    if let Some(hint) = removed_workspace_hint(&args) {
        return Err(UsageError::new(hint));
    }
    if let Some(index) = permissions_position(&args)
        && !permissions_help_requested(&args[index + 1..])
    {
        let mut words = args[..index].to_vec();
        words.extend_from_slice(&args[index + 1..]);
        return parse_permissions(words);
    }
    if args.iter().any(|arg| arg == "--") {
        return Err(unknown_argument("--"));
    }
    let mut matches = tree::root()
        .try_get_matches_from(std::iter::once("rsia".to_string()).chain(args))
        .unwrap_or_else(|error| error.exit());
    if let Some(deferred) = matches.subcommand_name().and_then(Deferred::from_name) {
        let (_, sub) = matches
            .remove_subcommand()
            .expect("the parsed subcommand has a sub-match");
        return resolve_deferred(deferred, sub, &mut matches);
    }
    let parsed =
        tree::Args::from_arg_matches_mut(&mut matches).unwrap_or_else(|error| error.exit());
    let connection = GlobalArgs::from_flags(&parsed.global)?;
    // A bare run opens the TUI (41.14). It shares the explicit `rsia tui` path,
    // including `validate`, so `--json`, `--ndjson`, and `--plain` are refused
    // with the TUI wording instead of entering chat.
    let mut command = parsed.command.unwrap_or(Command::Tui {
        connection: GlobalArgs::default(),
    });
    command.inject_connection(connection);
    super::validate::validate(&command)?;
    Ok(command)
}

/// The seven appended subtrees whose converter stays outside this step.
#[derive(Debug, Clone, Copy)]
enum Deferred {
    Workspace,
    Trust,
    WriteAuth,
    Agent,
    Channel,
    Cron,
    Goal,
}

impl Deferred {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "workspace" => Some(Self::Workspace),
            "trust" => Some(Self::Trust),
            "write-auth" => Some(Self::WriteAuth),
            "agent" => Some(Self::Agent),
            "channel" => Some(Self::Channel),
            "cron" => Some(Self::Cron),
            "goal" => Some(Self::Goal),
            _ => None,
        }
    }
}

/// Resolve one of the seven subtrees whose converter stays outside this step.
fn resolve_deferred(
    deferred: Deferred,
    mut sub: clap::ArgMatches,
    matches: &mut clap::ArgMatches,
) -> Result<Command, UsageError> {
    let global =
        tree::GlobalFlags::from_arg_matches_mut(matches).unwrap_or_else(|error| error.exit());
    let connection = GlobalArgs::from_flags(&global)?;
    match deferred {
        Deferred::Workspace => {
            let args = tree::WorkspaceArgs::from_arg_matches_mut(&mut sub)
                .unwrap_or_else(|error| error.exit());
            super::workspace::resolve(args, connection).map(Command::Workspace)
        }
        Deferred::Trust => {
            let args = tree::TrustArgs::from_arg_matches_mut(&mut sub)
                .unwrap_or_else(|error| error.exit());
            super::trust::resolve(args, connection).map(Command::Trust)
        }
        Deferred::WriteAuth => {
            let args = tree::WriteAuthArgs::from_arg_matches_mut(&mut sub)
                .unwrap_or_else(|error| error.exit());
            super::write_auth::resolve(args, connection).map(Command::WriteAuth)
        }
        Deferred::Agent => {
            let args = tree::AgentArgs::from_arg_matches_mut(&mut sub)
                .unwrap_or_else(|error| error.exit());
            super::agent::resolve(args, connection).map(Command::Agent)
        }
        Deferred::Channel => {
            let args = tree::ChannelArgs::from_arg_matches_mut(&mut sub)
                .unwrap_or_else(|error| error.exit());
            super::channel::resolve(args, &connection).map(|command| Command::Channel {
                command,
                connection,
            })
        }
        Deferred::Cron => {
            let args =
                tree::CronArgs::from_arg_matches_mut(&mut sub).unwrap_or_else(|error| error.exit());
            super::cron::resolve(args, &connection).map(|command| Command::Cron {
                command,
                connection,
            })
        }
        Deferred::Goal => {
            let args =
                tree::GoalArgs::from_arg_matches_mut(&mut sub).unwrap_or_else(|error| error.exit());
            super::goal::resolve(args, connection).map(Command::Goal)
        }
    }
}

/// The index of a `permissions` command word after a run of shared flags.
///
/// A help flag before the command word means the user asked for top-level
/// help, so `None` lets `clap` keep it. A value-taking flag consumes the next
/// word, so a value spelled `permissions` is never the command.
fn permissions_position(args: &[String]) -> Option<usize> {
    let mut index = 0;
    while index < args.len() {
        let word = args[index].as_str();
        if is_help_flag(word) {
            return None;
        }
        if !is_global_flag(word) {
            return (word == "permissions").then_some(index);
        }
        index += if global_takes_value(word) { 2 } else { 1 };
    }
    None
}

/// Whether a `permissions` request asks for help outside a value position.
///
/// `permissions` is not in the parse tree (41.5 §3.4), so the command bypasses
/// `clap`. A help flag in a flag position is forwarded to `clap` so the
/// declared surface renders it. A help token used as a flag value
/// (`--allow-path --help`, `--root --help`) stays a value, and after the first
/// `--` token every `--help` is a rule word. A `--` is never a flag value, so a
/// boundary after a value-taking flag still ends the help scan.
fn permissions_help_requested(words: &[String]) -> bool {
    let mut skip_value = false;
    for word in words {
        if word == "--" {
            return false;
        }
        if skip_value {
            skip_value = false;
            continue;
        }
        if is_help_flag(word) {
            return true;
        }
        if permissions_takes_value(word) {
            skip_value = true;
        }
    }
    false
}

/// Whether `word` is a `permissions` flag whose next token is its value.
///
/// The CLI strips shared global flags before the shared parser sees the words,
/// so a global-looking token such as `--json` never reaches `--tool` through
/// this route. The TUI hands the words over verbatim, so it can store such a
/// token as a tool id; real tool ids never start with `--`.
fn permissions_takes_value(word: &str) -> bool {
    global_takes_value(word)
        || matches!(
            word,
            "--scope" | "--session" | "--effect" | "--allow-path" | "--tool"
        )
}

fn is_help_flag(word: &str) -> bool {
    word == "-h" || word == "--help"
}

/// Parses `permissions <list|add|revoke> ... [shared flags]`.
///
/// Shared flags are accepted before the subcommand and before the `--`
/// boundary. Everything after `--` is rule text and is copied verbatim, so a
/// command's own flags (`cargo test --release`) and a global-looking word are
/// never stolen. The argument parse itself is the same frontend-neutral
/// [`rsia_client::permissions::parse_permissions_args`] the TUI `/permissions`
/// command uses.
fn parse_permissions(words: Vec<String>) -> Result<Command, UsageError> {
    let mut connection = GlobalArgs::default();
    let mut words = words.into_iter().peekable();
    // Shared flags may precede the subcommand.
    while let Some(word) = words.peek() {
        if !is_global_flag(word) {
            break;
        }
        let some_word = words.next().ok_or_else(|| unknown_argument("--"))?;
        if !apply_global(&mut connection, &some_word, &mut words)? {
            return Err(unknown_argument(&some_word));
        }
    }
    let Some(subcommand) = words.next() else {
        return Err(permissions_usage_error());
    };
    let mut rule_words = vec![subcommand];
    while let Some(word) = words.next() {
        if word == "--" {
            rule_words.push(word);
            rule_words.extend(words.by_ref());
            break;
        }
        if is_global_flag(&word) {
            if !apply_global(&mut connection, &word, &mut words)? {
                return Err(unknown_argument(&word));
            }
            continue;
        }
        rule_words.push(word);
    }
    let request = rsia_client::permissions::parse_permissions_args(&rule_words)
        .map_err(|_| permissions_usage_error())?;
    reject_ndjson(&connection)?;
    Ok(Command::Permissions {
        request,
        connection,
    })
}

/// The CLI usage line for `rsia permissions`, with the CLI's own prefix.
fn permissions_usage_error() -> UsageError {
    UsageError::new(format!(
        "usage: {}",
        rsia_client::permissions::usage("rsia permissions")
    ))
}

/// Consume one shared flag for the `permissions` pre-scan.
///
/// `permissions` stays outside the `clap` tree (spec 41.5 §3.4), so it still
/// takes its shared flags out of the rule words by hand.
pub(crate) fn apply_global(
    connection: &mut GlobalArgs,
    word: &str,
    words: &mut impl Iterator<Item = String>,
) -> Result<bool, UsageError> {
    let value = if global_takes_value(word) {
        Some(words.next().ok_or_else(|| missing(word))?)
    } else {
        None
    };
    connection.apply(word, value)
}

/// The shared flags whose value is the next word.
fn global_takes_value(flag: &str) -> bool {
    matches!(
        flag,
        "--socket" | "--root" | "--workspace" | "--approval" | "--allow-tool"
    )
}

/// Whether `flag` is a shared flag and therefore ends the rule arguments.
pub(crate) fn is_global_flag(flag: &str) -> bool {
    global_takes_value(flag)
        || matches!(
            flag,
            "--json"
                | "--ndjson"
                | "--plain"
                | "--quiet"
                | "--verbose"
                | "--no-color"
                | "--no-start"
        )
}

/// Reject `--ndjson` for every one-shot command (spec 41 §2: only `ask` and
/// `session attach` stream NDJSON).
pub(crate) fn reject_ndjson(connection: &GlobalArgs) -> Result<(), UsageError> {
    if connection.output.mode == OutputMode::Ndjson {
        return Err(UsageError::new(
            "--ndjson is not supported for this command",
        ));
    }
    Ok(())
}

pub(crate) fn unknown_argument(word: &str) -> UsageError {
    UsageError::new(format!("unknown argument: {word}"))
}

/// Return a replacement hint (exit 2) for removed `workspace` verbs and flags.
fn removed_workspace_hint(args: &[String]) -> Option<&'static str> {
    if args.iter().any(|arg| is_help_flag(arg)) {
        return None;
    }
    let mut index = 0;
    while index < args.len() {
        let word = args[index].as_str();
        if !is_global_flag(word) {
            break;
        }
        index += if global_takes_value(word) { 2 } else { 1 };
    }
    if args.get(index).map(String::as_str) != Some("workspace") {
        return None;
    }
    let verb = args.get(index + 1).map(String::as_str)?;
    match verb {
        "update" => Some(
            "workspace update was removed; use `rsia workspace rename <handle> <new-name>` to rename, \
             `rsia trust trusted|untrusted [<path|id>]` for trust, or edit config.toml for agent bindings",
        ),
        "authorize" => Some(
            "workspace authorize was removed; use `rsia write-auth grant [<path|id>] --for <session|workspace>`",
        ),
        "write-authorization" => Some(
            "workspace write-authorization was removed; use `rsia write-auth status [<path|id>]`",
        ),
        "revoke-write" => {
            Some("workspace revoke-write was removed; use `rsia write-auth revoke [<path|id>]`")
        }
        "add" => {
            for token in &args[index + 2..] {
                if token == "--to" || token.starts_with("--to=") {
                    return Some(
                        "workspace add --to was removed; use `--add-dir <path>` on ask or session commands",
                    );
                }
                if token == "--id" || token.starts_with("--id=") {
                    return Some(
                        "workspace add --id was removed; workspace IDs are derived from the path, use `--name <display-name>` for display",
                    );
                }
                if token == "--mode" || token.starts_with("--mode=") {
                    return Some(
                        "workspace add --mode was removed; use `--add-dir <path>` for read-only access",
                    );
                }
                if token == "--trust" || token.starts_with("--trust=") {
                    return Some(
                        "workspace add --trust was removed; use `rsia trust trusted|untrusted <path>`",
                    );
                }
            }
            None
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::permissions_help_requested;

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn permissions_help_is_recognized_before_and_after_the_verb() {
        for text in [
            "--help",
            "-h",
            "list --help",
            "add -h",
            "add --scope project --help",
            "add --allow-path /tmp --help",
            "--verbose add --help",
            "--root /srv revoke --help",
            "revoke --all --help",
            "revoke last --help",
            "list --root /srv --help",
        ] {
            assert!(permissions_help_requested(&words(text)), "{text}");
        }
    }

    #[test]
    fn a_help_word_after_the_boundary_stays_a_rule_word() {
        for text in ["add -- cargo --help", "add -- --help"] {
            assert!(!permissions_help_requested(&words(text)), "{text}");
        }
    }

    #[test]
    fn a_boundary_after_a_value_flag_is_not_its_value() {
        for text in ["add --allow-path -- --help", "add --scope -- --help"] {
            assert!(!permissions_help_requested(&words(text)), "{text}");
        }
    }

    #[test]
    fn a_help_word_in_a_flag_value_stays_a_value() {
        for text in [
            "add --allow-path --help",
            "add --tool --help",
            "add --effect --help",
            "list --scope --help",
            "list --session --help",
            "list --root --help",
        ] {
            assert!(!permissions_help_requested(&words(text)), "{text}");
        }
    }
}
