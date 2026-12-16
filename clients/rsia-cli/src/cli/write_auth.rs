//! Parsing for `rsia write-auth <grant|status|revoke>` (spec 250, spec 280).

use rsia_protocol::{
    DEFAULT_WORKSPACE_AUTHORIZATION_SECONDS, MAX_WORKSPACE_AUTHORIZATION_SECONDS, SessionId,
};

use super::UsageError;
use super::connection::GlobalArgs;
use super::global::{OutputMode, one, optional_handle};
use super::tree;

/// How long `write-auth grant` grants write access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum AuthorizationLifetimeArg {
    /// until the session ends or the operator revokes it
    Session,
    /// until the explicit expiry or the operator revokes it
    Workspace,
}

impl AuthorizationLifetimeArg {
    /// The wire spelling the daemon expects.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Workspace => "workspace",
        }
    }
}

/// One `write-auth` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteAuthCommand {
    Grant {
        handle: Option<String>,
        lifetime: AuthorizationLifetimeArg,
        expires_in_seconds: Option<u64>,
        session: Option<String>,
        json: bool,
        connection: GlobalArgs,
    },
    Status {
        handle: Option<String>,
        session: Option<String>,
        json: bool,
        connection: GlobalArgs,
    },
    Revoke {
        handle: Option<String>,
        session: Option<String>,
        json: bool,
        connection: GlobalArgs,
    },
}

pub(crate) fn usage() -> UsageError {
    UsageError::new("usage: rsia write-auth <grant|status|revoke> [<path|id>] ...")
}

/// Resolve a declared `write-auth` subtree into its semantic command.
pub(crate) fn resolve(
    args: tree::WriteAuthArgs,
    connection: GlobalArgs,
) -> Result<WriteAuthCommand, UsageError> {
    let Some(command) = args.command else {
        return Err(usage());
    };
    from_tree(command, connection)
}

fn from_tree(
    command: tree::WriteAuthTree,
    connection: GlobalArgs,
) -> Result<WriteAuthCommand, UsageError> {
    match command {
        tree::WriteAuthTree::Grant(args) => {
            let connection = finish(connection)?;
            let lifetime = args
                .lifetime
                .ok_or_else(|| UsageError::new("--for is required: session or workspace"))?;
            let expires_in = one(args.expires_in, "--expires-in")?;
            let session = one_session(args.session)?;
            if lifetime == AuthorizationLifetimeArg::Workspace && session.is_some() {
                return Err(UsageError::new(
                    "--session is only valid with --for session",
                ));
            }
            let handle = optional_handle(args.words)?;
            let expires_in_seconds = match lifetime {
                AuthorizationLifetimeArg::Workspace => Some(match expires_in {
                    Some(text) => expires_in_seconds(&text)?,
                    None => DEFAULT_WORKSPACE_AUTHORIZATION_SECONDS,
                }),
                AuthorizationLifetimeArg::Session => {
                    if expires_in.is_some() {
                        return Err(UsageError::new(
                            "--expires-in is only valid with --for workspace",
                        ));
                    }
                    None
                }
            };
            let json = connection.output.mode == OutputMode::Json;
            Ok(WriteAuthCommand::Grant {
                handle,
                lifetime,
                expires_in_seconds,
                session,
                json,
                connection,
            })
        }
        tree::WriteAuthTree::Status(args) => {
            let connection = finish(connection)?;
            let session = one_session(args.session)?;
            let handle = optional_handle(args.words)?;
            let json = connection.output.mode == OutputMode::Json;
            Ok(WriteAuthCommand::Status {
                handle,
                session,
                json,
                connection,
            })
        }
        tree::WriteAuthTree::Revoke(args) => {
            let connection = finish(connection)?;
            let session = one_session(args.session)?;
            let handle = optional_handle(args.words)?;
            let json = connection.output.mode == OutputMode::Json;
            Ok(WriteAuthCommand::Revoke {
                handle,
                session,
                json,
                connection,
            })
        }
    }
}

fn finish(connection: GlobalArgs) -> Result<GlobalArgs, UsageError> {
    if connection.output.mode == OutputMode::Ndjson {
        return Err(UsageError::new(
            "--ndjson is not supported for write-auth commands",
        ));
    }
    connection.validate()?;
    Ok(connection)
}

fn one_session(values: Vec<String>) -> Result<Option<String>, UsageError> {
    let Some(text) = one(values, "--session")? else {
        return Ok(None);
    };
    let session = SessionId::parse(&text)
        .map_err(|_| UsageError::new(format!("invalid session id: {text}")))?;
    Ok(Some(session.to_string()))
}

/// Parse `--expires-in`: `30m`, `12h`, `7d`, `90s`, or plain seconds.
///
/// A grant lasts between one second and thirty days, matching the daemon.
fn expires_in_seconds(text: &str) -> Result<u64, UsageError> {
    let (number, unit) = if let Some(number) = text.strip_suffix('d') {
        (number, 86_400)
    } else if let Some(number) = text.strip_suffix('h') {
        (number, 3_600)
    } else if let Some(number) = text.strip_suffix('m') {
        (number, 60)
    } else if let Some(number) = text.strip_suffix('s') {
        (number, 1)
    } else {
        (text, 1)
    };
    let value: u64 = number.parse().map_err(|_| {
        UsageError::new(format!(
            "invalid --expires-in: {text} (expected 30m, 12h, 7d, or seconds)"
        ))
    })?;
    let seconds = value
        .checked_mul(unit)
        .ok_or_else(|| UsageError::new("--expires-in is too large"))?;
    if seconds == 0 || seconds > MAX_WORKSPACE_AUTHORIZATION_SECONDS {
        return Err(UsageError::new(format!(
            "--expires-in must be between 1 second and 30 days, got {text}"
        )));
    }
    Ok(seconds)
}
