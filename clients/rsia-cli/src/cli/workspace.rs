//! Parsing for `rsia workspace ...` (spec 40 §4).

use std::path::PathBuf;

use rsia_protocol::{
    AgentId, DEFAULT_WORKSPACE_AUTHORIZATION_SECONDS, MAX_WORKSPACE_AUTHORIZATION_SECONDS,
    RootMode, SessionId, WorkspaceTrust,
};

use super::UsageError;
use super::connection::{GlobalArgs, parse_mode};
use super::entry::unknown_argument;
use super::global::{OutputMode, duplicate, flag_once, one};
use super::tree;

/// One `workspace` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceCommand {
    List {
        current: bool,
        json: bool,
        connection: GlobalArgs,
    },
    Add {
        path: PathBuf,
        to: Option<String>,
        id: Option<String>,
        name: Option<String>,
        mode: Option<RootMode>,
        trust: Option<WorkspaceTrust>,
        json: bool,
        connection: GlobalArgs,
    },
    Update {
        handle: String,
        workspace_root: Option<PathBuf>,
        mode: Option<RootMode>,
        default_agent: Option<AgentId>,
        trust: Option<WorkspaceTrust>,
        json: bool,
        connection: GlobalArgs,
    },
    Remove {
        handle: String,
        json: bool,
        connection: GlobalArgs,
    },
    Name {
        handle: String,
        new_name: String,
        json: bool,
        connection: GlobalArgs,
    },
    Reorder {
        handles: Vec<String>,
        json: bool,
        connection: GlobalArgs,
    },
    Authorize {
        handle: String,
        lifetime: AuthorizationLifetimeArg,
        expires_in_seconds: Option<u64>,
        session: Option<String>,
        json: bool,
        connection: GlobalArgs,
    },
    WriteAuthorization {
        handle: String,
        session: Option<String>,
        json: bool,
        connection: GlobalArgs,
    },
    RevokeWrite {
        handle: String,
        session: Option<String>,
        json: bool,
        connection: GlobalArgs,
    },
}

/// How long `workspace authorize` grants write access.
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

/// The usage line for a bare or mistyped `workspace` command.
pub(crate) fn usage() -> UsageError {
    UsageError::new(
        "usage: rsia workspace <list|add|update|remove|reorder|name|authorize|write-authorization|revoke-write> ...",
    )
}

/// Resolve a declared `workspace` subtree into its semantic command.
pub(crate) fn resolve(
    args: tree::WorkspaceArgs,
    connection: GlobalArgs,
) -> Result<WorkspaceCommand, UsageError> {
    let Some(command) = args.command else {
        return Err(usage());
    };
    from_tree(command, connection)
}

/// Turn a parsed `workspace` subcommand into the CLI's [`WorkspaceCommand`].
pub(crate) fn from_tree(
    command: tree::WorkspaceTree,
    connection: GlobalArgs,
) -> Result<WorkspaceCommand, UsageError> {
    match command {
        tree::WorkspaceTree::List(args) => {
            let connection = finish(connection)?;
            let current = flag_once(args.current, "--current")?;
            if let Some(word) = args.words.first() {
                return Err(unknown_argument(word));
            }
            let json = connection.output.mode == OutputMode::Json;
            Ok(WorkspaceCommand::List {
                current,
                json,
                connection,
            })
        }
        tree::WorkspaceTree::Add(args) => {
            let connection = finish(connection)?;
            let to = one(args.to, "--to")?;
            let id = one(args.id, "--id")?;
            let name = one(args.name, "--name")?;
            let mode = one_mode(args.mode)?;
            let trust = one_trust(args.trust)?;
            if id.is_some() && to.is_some() {
                return Err(UsageError::new("--id and --to are mutually exclusive"));
            }
            let mut words = args.words.into_iter();
            let Some(path) = words.next() else {
                return Err(UsageError::new("missing <path>"));
            };
            if let Some(word) = words.next() {
                return Err(unexpected_argument(&word));
            }
            let json = connection.output.mode == OutputMode::Json;
            Ok(WorkspaceCommand::Add {
                path: PathBuf::from(path),
                to,
                id,
                name,
                mode,
                trust,
                json,
                connection,
            })
        }
        tree::WorkspaceTree::Update(args) => {
            let connection = finish(connection)?;
            let workspace_root = one(args.workspace_root, "--workspace-root")?.map(PathBuf::from);
            let mode = one_mode(args.mode)?;
            let default_agent = one_agent(args.default_agent)?;
            let trust = one_trust(args.trust)?;
            let mut words = args.words.into_iter();
            let Some(handle) = words.next() else {
                return Err(UsageError::new("missing <handle>"));
            };
            if let Some(word) = words.next() {
                return Err(unexpected_argument(&word));
            }
            let json = connection.output.mode == OutputMode::Json;
            Ok(WorkspaceCommand::Update {
                handle,
                workspace_root,
                mode,
                default_agent,
                trust,
                json,
                connection,
            })
        }
        tree::WorkspaceTree::Remove(args) => {
            let connection = finish(connection)?;
            let mut words = args.words.into_iter();
            let Some(handle) = words.next() else {
                return Err(UsageError::new("missing <handle>"));
            };
            if let Some(word) = words.next() {
                return Err(unexpected_argument(&word));
            }
            let json = connection.output.mode == OutputMode::Json;
            Ok(WorkspaceCommand::Remove {
                handle,
                json,
                connection,
            })
        }
        tree::WorkspaceTree::Reorder(args) => {
            let connection = finish(connection)?;
            if args.words.is_empty() {
                return Err(UsageError::new("usage: rsia workspace reorder <handle>..."));
            }
            let json = connection.output.mode == OutputMode::Json;
            Ok(WorkspaceCommand::Reorder {
                handles: args.words,
                json,
                connection,
            })
        }
        tree::WorkspaceTree::Name(args) => {
            let connection = finish(connection)?;
            let [handle, new_name] = <[String; 2]>::try_from(args.words)
                .map_err(|_| UsageError::new("usage: rsia workspace name <handle> <new-name>"))?;
            let json = connection.output.mode == OutputMode::Json;
            Ok(WorkspaceCommand::Name {
                handle,
                new_name,
                json,
                connection,
            })
        }
        tree::WorkspaceTree::Authorize(args) => {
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
            let handle = one_handle(args.words)?;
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
            Ok(WorkspaceCommand::Authorize {
                handle,
                lifetime,
                expires_in_seconds,
                session,
                json,
                connection,
            })
        }
        tree::WorkspaceTree::WriteAuthorization(args) => {
            let connection = finish(connection)?;
            let session = one_session(args.session)?;
            let handle = one_handle(args.words)?;
            let json = connection.output.mode == OutputMode::Json;
            Ok(WorkspaceCommand::WriteAuthorization {
                handle,
                session,
                json,
                connection,
            })
        }
        tree::WorkspaceTree::RevokeWrite(args) => {
            let connection = finish(connection)?;
            let session = one_session(args.session)?;
            let handle = one_handle(args.words)?;
            let json = connection.output.mode == OutputMode::Json;
            Ok(WorkspaceCommand::RevokeWrite {
                handle,
                session,
                json,
                connection,
            })
        }
    }
}

/// Reject `--ndjson` and a conflicting `--socket`/`--root` pair.
///
/// Both refusals happen while parsing, before any request is sent.
fn finish(connection: GlobalArgs) -> Result<GlobalArgs, UsageError> {
    if connection.output.mode == OutputMode::Ndjson {
        return Err(UsageError::new(
            "--ndjson is not supported for workspace commands",
        ));
    }
    connection.validate()?;
    Ok(connection)
}

/// One repeatable `--mode` value, parsed in order so a bad value still names
/// the root mode before a repeat is reported.
fn one_mode(values: Vec<String>) -> Result<Option<RootMode>, UsageError> {
    let mut parsed = Vec::with_capacity(values.len());
    for text in values {
        parsed.push(parse_mode(&text)?);
    }
    if parsed.len() > 1 {
        return Err(duplicate("--mode"));
    }
    Ok(parsed.into_iter().next())
}

/// One repeatable `--default-agent` value, parsed in order so a bad id still
/// names the agent before a repeat is reported.
fn one_agent(values: Vec<String>) -> Result<Option<AgentId>, UsageError> {
    let mut parsed = Vec::with_capacity(values.len());
    for text in values {
        let agent = AgentId::parse(&text)
            .map_err(|_| UsageError::new(format!("invalid agent id: {text}")))?;
        parsed.push(agent);
    }
    if parsed.len() > 1 {
        return Err(duplicate("--default-agent"));
    }
    Ok(parsed.into_iter().next())
}

/// One repeatable `--trust` value.
fn one_trust(values: Vec<String>) -> Result<Option<WorkspaceTrust>, UsageError> {
    let mut parsed = Vec::with_capacity(values.len());
    for text in values {
        let trust = WorkspaceTrust::parse(&text).ok_or_else(|| {
            UsageError::new(format!(
                "invalid trust: {text} (expected trusted or untrusted)"
            ))
        })?;
        parsed.push(trust);
    }
    if parsed.len() > 1 {
        return Err(duplicate("--trust"));
    }
    Ok(parsed.into_iter().next())
}

/// One repeatable `--session` value, validated as a ULID before any request.
fn one_session(values: Vec<String>) -> Result<Option<String>, UsageError> {
    let Some(text) = one(values, "--session")? else {
        return Ok(None);
    };
    let session = SessionId::parse(&text)
        .map_err(|_| UsageError::new(format!("invalid session id: {text}")))?;
    Ok(Some(session.to_string()))
}

/// The single positional `<handle>`.
fn one_handle(words: Vec<String>) -> Result<String, UsageError> {
    let mut words = words.into_iter();
    let Some(handle) = words.next() else {
        return Err(UsageError::new("missing <handle>"));
    };
    if let Some(word) = words.next() {
        return Err(unexpected_argument(&word));
    }
    Ok(handle)
}

/// Parse `--expires-in`: `30m`, `12h`, `7d`, `90s`, or plain seconds.
///
/// A grant last between one second and thirty days, matching the daemon.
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

fn unexpected_argument(word: &str) -> UsageError {
    UsageError::new(format!("unexpected argument: {word}"))
}
