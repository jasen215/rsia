//! Parsing for `rsia goal show|clear` (spec 144 §3.8).
//!
//! [`super::tree`] owns flag recognition and help. Both verbs require exactly
//! one `--session`; a missing one is a usage error naming the flag.

use rsia_protocol::SessionId;

use super::tree::{GoalArgs, GoalSessionArgs, GoalTree};
use super::{GlobalArgs, UsageError, global};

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
pub(crate) fn resolve(args: GoalArgs, connection: GlobalArgs) -> Result<GoalCommand, UsageError> {
    super::entry::reject_ndjson(&connection)?;
    let Some(subcommand) = args.command else {
        return Err(usage());
    };
    match subcommand {
        GoalTree::Show(GoalSessionArgs { session }) => Ok(GoalCommand::Show {
            session: parse_session(&session)?,
            connection,
        }),
        GoalTree::Clear(GoalSessionArgs { session }) => Ok(GoalCommand::Clear {
            session: parse_session(&session)?,
            connection,
        }),
    }
}

/// Read the one required `--session`, keeping the goal refusal wording.
fn parse_session(sessions: &[String]) -> Result<SessionId, UsageError> {
    let Some(text) = global::one(sessions, "--session")? else {
        return Err(usage());
    };
    SessionId::parse(&text).map_err(|_| UsageError::new(format!("invalid --session: {text}")))
}
