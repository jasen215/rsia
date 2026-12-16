//! Parsing for `rsia trust [status|trusted|untrusted] [<path|id>]` (spec 280).

use rsia_protocol::WorkspaceTrust;

use super::UsageError;
use super::connection::GlobalArgs;
use super::global::{OutputMode, optional_handle};
use super::tree;

/// One `trust` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustCommand {
    /// Report the effective workspace trust, its source, and project resource presence.
    Status {
        handle: Option<String>,
        json: bool,
        connection: GlobalArgs,
    },
    /// Set the explicit workspace trust for a directory or workspace id.
    Set {
        trust: WorkspaceTrust,
        handle: Option<String>,
        json: bool,
        connection: GlobalArgs,
    },
}

#[allow(dead_code)]
pub(crate) fn usage() -> UsageError {
    UsageError::new("usage: rsia trust [status|trusted|untrusted] [<path|id>]")
}

/// Resolve a declared `trust` subtree into its semantic command.
pub(crate) fn resolve(
    args: tree::TrustArgs,
    connection: GlobalArgs,
) -> Result<TrustCommand, UsageError> {
    let connection = finish(connection)?;
    let json = connection.output.mode == OutputMode::Json;
    match args.command {
        None => {
            let handle = optional_handle(args.words)?;
            Ok(TrustCommand::Status {
                handle,
                json,
                connection,
            })
        }
        Some(tree::TrustTree::Status(sub)) => {
            let handle = optional_handle(sub.words)?;
            Ok(TrustCommand::Status {
                handle,
                json,
                connection,
            })
        }
        Some(tree::TrustTree::Trusted(sub)) => {
            let handle = optional_handle(sub.words)?;
            Ok(TrustCommand::Set {
                trust: WorkspaceTrust::Trusted,
                handle,
                json,
                connection,
            })
        }
        Some(tree::TrustTree::Untrusted(sub)) => {
            let handle = optional_handle(sub.words)?;
            Ok(TrustCommand::Set {
                trust: WorkspaceTrust::Untrusted,
                handle,
                json,
                connection,
            })
        }
    }
}

fn finish(connection: GlobalArgs) -> Result<GlobalArgs, UsageError> {
    if connection.output.mode == OutputMode::Ndjson {
        return Err(UsageError::new(
            "--ndjson is not supported for trust commands",
        ));
    }
    connection.validate()?;
    Ok(connection)
}
