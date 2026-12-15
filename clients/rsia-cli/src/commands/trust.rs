//! Executing `rsia trust [status|trusted|untrusted] [<path|id>]` (spec 280).

use rsia_protocol::{WorkspaceId, WorkspaceTrustSetView, WorkspaceTrustView};
use serde_json::{Value, json};

use crate::cli::TrustCommand;
use crate::commands::envelope::{CliError, success_envelope, write_json};
use crate::commands::workspace::{close, connect, request};

/// Run one `trust` command; the return value is the exit code.
pub async fn run(command: TrustCommand) -> u8 {
    match execute(command).await {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            error.exit_code()
        }
    }
}

async fn execute(command: TrustCommand) -> Result<(), CliError> {
    match command {
        TrustCommand::Status {
            handle,
            json,
            connection,
        } => {
            let client = connect(&connection).await?;
            let params = target_params(handle.as_deref());
            let view: WorkspaceTrustView =
                serde_json::from_value(request(&client, "workspace.trust_get", params).await?)
                    .map_err(|error| {
                        CliError::Io(format!("invalid workspace.trust_get result: {error}"))
                    })?;
            if json {
                write_json(&success_envelope(
                    serde_json::to_value(&view).unwrap_or_default(),
                ));
            } else {
                println!("workspace: {}", view.workspace_id);
                println!("trust: {}", view.trust.as_str());
                println!("source: {:?}", view.source);
                println!("project_resources: {}", view.has_project_resources);
            }
            close(&client).await;
            Ok(())
        }
        TrustCommand::Set {
            trust,
            handle,
            json,
            connection,
        } => {
            let client = connect(&connection).await?;
            let mut params = target_params(handle.as_deref());
            params["trust"] = json!(trust.as_str());
            let view: WorkspaceTrustSetView =
                serde_json::from_value(request(&client, "workspace.trust_set", params).await?)
                    .map_err(|error| {
                        CliError::Io(format!("invalid workspace.trust_set result: {error}"))
                    })?;
            if json {
                write_json(&success_envelope(
                    serde_json::to_value(&view).unwrap_or_default(),
                ));
            } else {
                println!("workspace: {}", view.workspace_id);
                println!("old_trust: {}", view.old_trust.as_str());
                println!("trust: {}", view.trust.as_str());
                println!("effective_from: {}", view.effective_from);
            }
            close(&client).await;
            Ok(())
        }
    }
}

fn target_params(handle: Option<&str>) -> Value {
    match handle {
        None => json!({}),
        Some(raw) if WorkspaceId::parse(raw).is_ok() => json!({ "workspace_id": raw }),
        Some(raw) => json!({ "path": raw }),
    }
}
