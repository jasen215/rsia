//! Executing `rsia write-auth <grant|status|revoke>` (spec 250, spec 280).

use rsia_client::Client;
use rsia_protocol::{WorkspaceWriteAuthorizationView, WriteAuthorizationLifetime};
use serde_json::{Value, json};

use crate::cli::WriteAuthCommand;
use crate::commands::envelope::{CliError, success_envelope, write_json};
use crate::commands::workspace::{close, connect, request, set};

/// Run one `write-auth` subcommand; the return value is the exit code.
pub async fn run(command: WriteAuthCommand) -> u8 {
    match execute(command).await {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            error.exit_code()
        }
    }
}

async fn execute(command: WriteAuthCommand) -> Result<(), CliError> {
    match command {
        WriteAuthCommand::Grant {
            handle,
            lifetime,
            expires_in_seconds,
            session,
            json,
            connection,
        } => {
            let client = connect(&connection).await?;
            let mut params = json!({
                "action": "grant",
                "lifetime": lifetime.as_str(),
            });
            set(&mut params, "handle", handle.map(Value::from));
            set(
                &mut params,
                "expires_in_seconds",
                expires_in_seconds.map(Value::from),
            );
            set(&mut params, "session_id", session.map(Value::from));
            let view = write_authorization(&client, params).await?;
            print_write_authorization(&view, json)?;
            close(&client).await;
            Ok(())
        }
        WriteAuthCommand::Status {
            handle,
            session,
            json,
            connection,
        } => {
            let client = connect(&connection).await?;
            let mut params = json!({"action": "status"});
            set(&mut params, "handle", handle.map(Value::from));
            set(&mut params, "session_id", session.map(Value::from));
            let view = write_authorization(&client, params).await?;
            print_write_authorization(&view, json)?;
            close(&client).await;
            Ok(())
        }
        WriteAuthCommand::Revoke {
            handle,
            session,
            json,
            connection,
        } => {
            let client = connect(&connection).await?;
            let mut params = json!({"action": "revoke"});
            set(&mut params, "handle", handle.map(Value::from));
            match session {
                Some(session) => {
                    params["lifetime"] = json!("session");
                    params["session_id"] = json!(session);
                }
                None => params["lifetime"] = json!("workspace"),
            }
            let view = write_authorization(&client, params).await?;
            print_write_authorization(&view, json)?;
            close(&client).await;
            Ok(())
        }
    }
}

async fn write_authorization(
    client: &Client,
    params: Value,
) -> Result<WorkspaceWriteAuthorizationView, CliError> {
    serde_json::from_value(request(client, "workspace.write_authorization", params).await?).map_err(
        |error| {
            CliError::Io(format!(
                "invalid workspace write authorization result: {error}"
            ))
        },
    )
}

fn print_write_authorization(
    view: &WorkspaceWriteAuthorizationView,
    json: bool,
) -> Result<(), CliError> {
    if json {
        let data = serde_json::to_value(view).map_err(|error| {
            CliError::Io(format!(
                "cannot serialize workspace write authorization result: {error}"
            ))
        })?;
        write_json(&success_envelope(data));
        return Ok(());
    }
    println!("workspace write: {}", view.workspace_write);
    println!("scope: {}", view.scope);
    if view.lifetime == Some(WriteAuthorizationLifetime::Session) {
        println!("expires: session");
    } else if let Some(expires_at) = view.expires_at {
        println!("expires: {expires_at}");
    }
    if let Some(reason) = &view.reason {
        println!("reason: {reason}");
    }
    Ok(())
}
