//! Parsing for `rsia workspace <list|add|remove|reorder|rename>` (spec 40 §4, spec 280).

use std::path::PathBuf;

use super::UsageError;
use super::connection::GlobalArgs;
use super::entry::unknown_argument;
use super::global::{OutputMode, flag_once, one};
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
        name: Option<String>,
        json: bool,
        connection: GlobalArgs,
    },
    Remove {
        handle: String,
        json: bool,
        connection: GlobalArgs,
    },
    Reorder {
        handles: Vec<String>,
        json: bool,
        connection: GlobalArgs,
    },
    Rename {
        handle: String,
        new_name: String,
        json: bool,
        connection: GlobalArgs,
    },
}

/// The usage line for a bare or mistyped `workspace` command.
pub(crate) fn usage() -> UsageError {
    UsageError::new(
        "usage: rsia workspace <list|add|remove|reorder|rename> ...\n\
         note: trust moved to `rsia trust`; write authorization moved to `rsia write-auth`",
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
            let name = one(args.name, "--name")?;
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
                name,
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
        tree::WorkspaceTree::Rename(args) => {
            let connection = finish(connection)?;
            let [handle, new_name] = <[String; 2]>::try_from(args.words)
                .map_err(|_| UsageError::new("usage: rsia workspace rename <handle> <new-name>"))?;
            let json = connection.output.mode == OutputMode::Json;
            Ok(WorkspaceCommand::Rename {
                handle,
                new_name,
                json,
                connection,
            })
        }
    }
}

/// Reject `--ndjson` and a conflicting `--socket`/`--root` pair.
fn finish(connection: GlobalArgs) -> Result<GlobalArgs, UsageError> {
    if connection.output.mode == OutputMode::Ndjson {
        return Err(UsageError::new(
            "--ndjson is not supported for workspace commands",
        ));
    }
    connection.validate()?;
    Ok(connection)
}

fn unexpected_argument(word: &str) -> UsageError {
    UsageError::new(format!("unexpected argument: {word}"))
}
