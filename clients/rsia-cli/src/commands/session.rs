//! `rsia session list|rm|restore`: one-shot session commands (spec 41 §5).

use rsia_protocol::{Page, SessionId, SessionSummary};
use serde_json::{Value, json};

use crate::cli::{GlobalArgs, OutputMode, SessionCommand};
use crate::workspace::Profile;

use super::client::connect_one_shot;
use super::{CliError, success_envelope, write_json};

/// `rsia session ...`: dispatch to a one-shot subcommand and return the exit code.
pub async fn run(command: SessionCommand, connection: GlobalArgs) -> u8 {
    let start = command.start_sequence();
    match command {
        SessionCommand::List { all, cursor, .. } => {
            run_list(all > 0, cursor.into_iter().next(), connection).await
        }
        SessionCommand::Rm { words } => {
            run_mutate("session.delete", one_id(words), connection).await
        }
        SessionCommand::Restore { words } => {
            run_mutate("session.restore", one_id(words), connection).await
        }
        SessionCommand::Attach { words, .. } => {
            super::attach::run(
                one_id(words),
                start,
                connection,
                super::stream::Interrupts::ctrl_c(),
            )
            .await
        }
    }
}

/// The single session id `validate` required.
fn one_id(words: Vec<String>) -> String {
    words
        .into_iter()
        .next()
        .expect("validate requires one session id")
}

/// `session list`: page the agent's sessions, or hint that no agent is set.
async fn run_list(all: bool, cursor: Option<String>, connection: GlobalArgs) -> u8 {
    let json = connection.output.mode == OutputMode::Json;

    // Resolve the socket first so `--socket` together with `--root` is exit 2
    // before the data root is ever consulted.
    if let Err(error) = connection.socket() {
        eprintln!("{error}");
        return error.exit_code();
    }
    let data_root = match connection.data_root() {
        Ok(root) => root,
        Err(error) => {
            let error = CliError::from_client(error);
            eprintln!("{error}");
            return error.exit_code();
        }
    };

    let profile = match Profile::load(&data_root, None) {
        Ok(profile) => profile,
        Err(error) => {
            let error = CliError::from(error);
            eprintln!("{error}");
            return error.exit_code();
        }
    };
    let Some(agent_id) = profile.agent_id else {
        eprintln!("run `rsia init` or configure an agent");
        return 2;
    };

    let mut params = json!({ "agent_id": agent_id });
    if let Some(cursor) = cursor {
        params["cursor"] = json!(cursor);
    }
    if all {
        params["include_archived"] = json!(true);
    }

    let client = match connect_one_shot(&connection).await {
        Ok(client) => client,
        Err(error) => {
            eprintln!("{error}");
            return error.exit_code();
        }
    };
    let page = match client.request("session.list", params).await {
        Ok(result) => match decode_page(result) {
            Ok(page) => page,
            Err(error) => {
                eprintln!("{error}");
                let _ = client.close().await;
                return error.exit_code();
            }
        },
        Err(error) => {
            let error = CliError::from_client(error);
            eprintln!("{error}");
            let _ = client.close().await;
            return error.exit_code();
        }
    };
    let _ = client.close().await;

    if json {
        let data = serde_json::to_value(&page).unwrap_or(Value::Null);
        write_json(&success_envelope(data));
    } else {
        let text = render_page(&page);
        if !text.is_empty() {
            println!("{text}");
        }
        if let Some(next) = &page.next_cursor {
            eprintln!("next cursor: {next}");
        }
    }
    0
}

/// `session rm`/`session restore`: send one idempotent command and render the summary.
async fn run_mutate(method: &str, id: String, connection: GlobalArgs) -> u8 {
    let json = connection.output.mode == OutputMode::Json;

    let session_id = match SessionId::parse(&id) {
        Ok(id) => id,
        Err(_) => {
            eprintln!("invalid session id: {id}");
            return 2;
        }
    };

    let params = json!({
        "session_id": session_id,
        "idempotency_key": ulid::Ulid::new().to_string(),
    });

    let client = match connect_one_shot(&connection).await {
        Ok(client) => client,
        Err(error) => {
            eprintln!("{error}");
            return error.exit_code();
        }
    };
    let summary = match client.request(method, params).await {
        Ok(result) => match serde_json::from_value::<SessionSummary>(result) {
            Ok(summary) => summary,
            Err(error) => {
                let error = CliError::Io(format!("invalid {method} result: {error}"));
                eprintln!("{error}");
                let _ = client.close().await;
                return error.exit_code();
            }
        },
        Err(error) => {
            let error = CliError::from_client(error);
            eprintln!("{error}");
            let _ = client.close().await;
            return error.exit_code();
        }
    };
    let _ = client.close().await;

    if json {
        let data = serde_json::to_value(&summary).unwrap_or(Value::Null);
        write_json(&success_envelope(data));
    } else {
        println!("{}", render_summary(&summary));
    }
    0
}

/// Decode a `session.list` result into a `Page<SessionSummary>`.
///
/// # Errors
///
/// [`CliError::Io`] when the daemon's result does not match the page shape.
pub fn decode_page(value: Value) -> Result<Page<SessionSummary>, CliError> {
    serde_json::from_value(value)
        .map_err(|error| CliError::Io(format!("invalid session.list result: {error}")))
}

/// One human line for a session summary.
#[must_use]
pub fn render_summary(summary: &SessionSummary) -> String {
    format!(
        "{} archived={} turns={} last_seq={} created_at={}",
        summary.session_id,
        summary.archived,
        summary.turn_count,
        summary.last_seq,
        summary.created_at.as_millis(),
    )
}

/// One summary per line.
#[must_use]
pub fn render_page(page: &Page<SessionSummary>) -> String {
    page.items
        .iter()
        .map(render_summary)
        .collect::<Vec<_>>()
        .join("\n")
}
