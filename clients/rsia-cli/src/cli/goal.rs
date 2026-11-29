//! Parsing for `rsia goal show|clear` (spec 144 §3.8).
//!
//! The parser sees only goal words: [`super::entry`] routes every shared flag
//! to the connection first. Both verbs require exactly one `--session`, and a
//! missing one is a usage error naming the flag.

use rsia_protocol::SessionId;

use super::{GlobalArgs, UsageError};

/// One `goal` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoalCommand {
    /// `goal show --session <id>`.
    Show {
        /// The session whose goal is read.
        session: SessionId,
        /// The connection flags shared by every command.
        connection: GlobalArgs,
    },
    /// `goal clear --session <id>`.
    Clear {
        /// The session whose goal is cleared.
        session: SessionId,
        /// The connection flags shared by every command.
        connection: GlobalArgs,
    },
}

impl GoalCommand {
    /// The connection flags this command runs with.
    #[must_use]
    pub fn connection(&self) -> &GlobalArgs {
        match self {
            Self::Show { connection, .. } | Self::Clear { connection, .. } => connection,
        }
    }
}

/// The fixed usage line for a bare, mistyped, or session-less `goal` entry.
pub(crate) fn usage() -> UsageError {
    UsageError::new("usage: rsia goal <show|clear> --session <id>")
}

/// Resolve a declared `goal` subtree into its semantic command.
pub(crate) fn resolve(
    args: super::tree::GoalArgs,
    connection: GlobalArgs,
) -> Result<GoalCommand, UsageError> {
    super::entry::reject_ndjson(&connection)?;
    let Some(subcommand) = args.command else {
        return Err(usage());
    };
    let (verb, sessions) = match subcommand {
        super::tree::GoalTree::Show(args) => ("show", args.session),
        super::tree::GoalTree::Clear(args) => ("clear", args.session),
    };
    let mut words = vec![verb.to_string()];
    for session in sessions {
        words.push("--session".to_string());
        words.push(session);
    }
    parse_goal(&words, connection)
}

/// Parse the words after `goal`.
///
/// # Errors
///
/// Returns [`UsageError`] for a missing or unknown subcommand, a missing,
/// repeated, or invalid `--session`, and any other argument.
pub fn parse_goal(words: &[String], connection: GlobalArgs) -> Result<GoalCommand, UsageError> {
    let mut words = words.iter();
    let Some(subcommand) = words.next() else {
        return Err(usage());
    };
    let mut sessions = Vec::new();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--session" => match words.next() {
                Some(value) => sessions.push(value.clone()),
                None => return Err(UsageError::new("missing value for --session")),
            },
            _ => return Err(UsageError::new(format!("unknown argument: {word}"))),
        }
    }
    let session = match sessions.as_slice() {
        [only] => SessionId::parse(only)
            .map_err(|_| UsageError::new(format!("invalid --session: {only}")))?,
        [] => return Err(usage()),
        _ => return Err(UsageError::new("--session given more than once")),
    };
    match subcommand.as_str() {
        "show" => Ok(GoalCommand::Show {
            session,
            connection,
        }),
        "clear" => Ok(GoalCommand::Clear {
            session,
            connection,
        }),
        // Never echo an arbitrary token: it may be a pasted credential.
        _ => Err(usage()),
    }
}
