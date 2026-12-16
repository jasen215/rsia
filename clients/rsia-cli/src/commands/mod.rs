//! Command execution and rendering for the CLI.

use std::io::Write;

pub mod agent;
pub(crate) mod agent_content;
pub(crate) mod agent_drafts;
pub(crate) mod agent_workspace;
pub mod approval;
pub mod ask;
pub mod attach;
pub mod bridge;
pub mod channel;
pub mod chat;
pub mod client;
pub mod config;
pub mod cred_client;
pub mod credential;
pub mod cron;
pub mod daemon;
pub(crate) mod deployment;
pub mod diagnostics;
pub mod doctor;
pub mod envelope;
pub mod goal;
pub(crate) mod init_content;
pub mod lock;
pub mod mcp;
pub mod output;
pub mod permissions;
pub mod provider;
pub(crate) mod provider_config;
pub mod provider_manage;
pub mod sandbox_connect;
pub mod sandbox_ssh;
pub mod service;
pub mod session;
pub mod setup;
pub mod skills;
pub mod status;
pub mod stream;
pub mod tool_step;
pub mod trust;
pub mod tui;
mod user_input;
pub mod workspace;
pub mod write_auth;

pub use agent_drafts::soul_draft;
pub use client::{connect_one_shot, connect_options};
pub use envelope::{CliError, Ndjson, failure_envelope, success_envelope, write_json};
pub use lock::{LockView, read_lock};
pub use output::{WorkspaceRow, render_list, render_view, row_of, status_of};
pub use status::StatusData;
pub use workspace::run;

/// Write each row as one line. A closed stdout (`rsia ... | head`) ends the
/// listing quietly instead of panicking on a broken pipe.
pub(crate) fn print_lines(lines: &[String]) {
    let mut out = std::io::stdout().lock();
    for line in lines {
        if writeln!(out, "{line}").is_err() {
            break;
        }
    }
}

/// Run one hidden helper with its fixed stderr prefix and failure code.
pub(crate) fn run_hidden<E: std::fmt::Display>(prefix: &str, result: Result<(), E>) -> u8 {
    match result {
        Ok(()) => 0,
        Err(reason) => {
            eprintln!("{prefix} {reason}");
            125
        }
    }
}

/// Mint the key for one command. A reconnect resends the stored request, so a
/// fresh key per command is enough.
pub(crate) fn mint_idempotency_key() -> Result<rsia_protocol::IdempotencyKey, CliError> {
    rsia_protocol::IdempotencyKey::parse(ulid::Ulid::new().to_string())
        .map_err(|error| CliError::Io(error.to_string()))
}

/// Map one model-reference failure to the CLI's frozen error envelope.
///
/// `requested` is the token the user typed; when it names an alias whose
/// target is missing, the message names the alias as well as the target.
pub(crate) fn model_reference_error(
    error: rsia_provider::config::ModelReferenceError,
    requested: &str,
    aliases: &std::collections::BTreeMap<String, rsia_provider::config::ModelBinding>,
) -> CliError {
    use rsia_provider::config::ModelReferenceError as Error;
    match error {
        Error::UnknownModel { provider_id, model } => {
            if aliases.contains_key(requested) {
                CliError::validation(format!(
                    "alias `{requested}` targets model `{model}`, which is not listed under provider `{provider_id}`"
                ))
            } else {
                CliError::validation(format!(
                    "model `{model}` is not listed under provider `{provider_id}`"
                ))
            }
        }
        Error::AliasProviderMismatch {
            alias,
            expected_provider_id,
            alias_provider_id,
        } => CliError::validation(format!(
            "alias `{alias}` targets provider `{alias_provider_id}`, but provider `{expected_provider_id}` was given"
        )),
    }
}
