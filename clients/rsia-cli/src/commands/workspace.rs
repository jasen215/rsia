//! Executing `rsia workspace ...` against the daemon (spec 40 §4, workspace
//! list design §4).

use std::sync::LazyLock;

use rsia_client::{Client, ConnectOptions, Transport};
use rsia_protocol::{
    Capability, WorkspaceId, WorkspaceListValue, WorkspaceRemovedView, WorkspaceSummary,
    WorkspaceView, WorkspaceWriteAuthorizationView, WriteAuthorizationLifetime,
};
use serde_json::{Value, json};

use crate::cli::{GlobalArgs, WorkspaceCommand, environment_workspace};
use crate::commands::envelope::{CliError, success_envelope, write_json};
use crate::commands::output::{render_list, render_view, row_of, update_params};
use crate::workspace::{
    Catalog, Profile, ResolutionInput, RootWarnings, WorkspaceResolution, cwd_outside_hint,
    name_key, resolve,
};

static ROOT_WARNINGS: LazyLock<RootWarnings> = LazyLock::new(RootWarnings::default);

/// Run one workspace subcommand; the return value is the exit code.
pub async fn run(command: WorkspaceCommand) -> u8 {
    match execute(command).await {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            error.exit_code()
        }
    }
}

async fn execute(command: WorkspaceCommand) -> Result<(), CliError> {
    match command {
        WorkspaceCommand::List {
            current,
            json,
            connection,
        } => list(current, json, &connection).await,
        WorkspaceCommand::Add {
            path,
            to,
            id,
            name,
            mode,
            trust,
            json,
            connection,
        } => {
            let client = connect(&connection).await?;
            let mut params = json!({
                "path": path.display().to_string(),
                "idempotency_key": new_key(),
            });
            set(&mut params, "to", to.map(Value::from));
            set(&mut params, "id", id.map(Value::from));
            set(&mut params, "name", name.map(Value::from));
            set(&mut params, "mode", mode.map(|mode| json!(mode)));
            set(
                &mut params,
                "trust",
                trust.map(|trust| json!(trust.as_str())),
            );
            let view = view_of(request(&client, "workspace.add", params).await?)?;
            print_view(&view, json)?;
            close(&client).await;
            Ok(())
        }
        WorkspaceCommand::Update {
            handle,
            workspace_root,
            mode,
            default_agent,
            trust,
            json,
            connection,
        } => {
            let client = connect(&connection).await?;
            let current =
                view_of(request(&client, "workspace.get", json!({"handle": handle})).await?)?;
            let mut params = serde_json::to_value(update_params(
                &current,
                workspace_root.as_deref(),
                mode,
                default_agent,
                trust,
            )?)
            .map_err(|error| CliError::Io(error.to_string()))?;
            params["idempotency_key"] = json!(new_key());
            let view = view_of(request(&client, "workspace.update", params).await?)?;
            print_view(&view, json)?;
            close(&client).await;
            Ok(())
        }
        WorkspaceCommand::Remove {
            handle,
            json,
            connection,
        } => remove(&handle, json, &connection).await,
        WorkspaceCommand::Reorder {
            handles,
            json,
            connection,
        } => reorder(&handles, json, &connection).await,
        WorkspaceCommand::Name {
            handle,
            new_name,
            json,
            connection,
        } => {
            let client = connect(&connection).await?;
            let params = json!({"handle": handle, "name": new_name, "idempotency_key": new_key()});
            let view = view_of(request(&client, "workspace.update", params).await?)?;
            print_view(&view, json)?;
            close(&client).await;
            Ok(())
        }
        WorkspaceCommand::Authorize {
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
                "handle": handle,
                "lifetime": lifetime.as_str(),
            });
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
        WorkspaceCommand::WriteAuthorization {
            handle,
            session,
            json,
            connection,
        } => {
            let client = connect(&connection).await?;
            let mut params = json!({"action": "status", "handle": handle});
            set(&mut params, "session_id", session.map(Value::from));
            let view = write_authorization(&client, params).await?;
            print_write_authorization(&view, json)?;
            close(&client).await;
            Ok(())
        }
        WorkspaceCommand::RevokeWrite {
            handle,
            session,
            json,
            connection,
        } => {
            let client = connect(&connection).await?;
            let mut params = json!({"action": "revoke", "handle": handle});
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

async fn list(current: bool, json: bool, connection: &GlobalArgs) -> Result<(), CliError> {
    let selected = if current {
        Some(current_workspace(connection)?)
    } else {
        None
    };
    let client = connect(connection).await?;
    let (revision, items) = fetch_list(&client).await?;
    print_list(&items, revision, selected, json)?;
    close(&client).await;
    Ok(())
}

async fn remove(handle: &str, json: bool, connection: &GlobalArgs) -> Result<(), CliError> {
    let client = connect(connection).await?;
    let params = json!({"handle": handle, "idempotency_key": new_key()});
    let removed: WorkspaceRemovedView =
        serde_json::from_value(request(&client, "workspace.remove", params).await?)
            .map_err(|error| CliError::Io(format!("invalid workspace.remove result: {error}")))?;
    if json {
        write_json(&success_envelope(
            serde_json::to_value(&removed).unwrap_or_default(),
        ));
    } else {
        println!("removed {}", removed.workspace_id);
        println!("path {}", removed.path);
    }
    close(&client).await;
    Ok(())
}

async fn reorder(handles: &[String], json: bool, connection: &GlobalArgs) -> Result<(), CliError> {
    let client = connect(connection).await?;
    let (revision, items) = fetch_list(&client).await?;
    if handles.len() != items.len() {
        close(&client).await;
        return Err(CliError::Usage(
            "workspace reorder requires every listed workspace exactly once".into(),
        ));
    }
    let mut workspace_ids = Vec::with_capacity(handles.len());
    for handle in handles {
        workspace_ids.push(resolve_summary(&items, handle)?);
    }
    let unique: std::collections::HashSet<WorkspaceId> = workspace_ids.iter().cloned().collect();
    if unique.len() != workspace_ids.len() {
        close(&client).await;
        return Err(CliError::Usage(
            "workspace reorder received a duplicate handle".into(),
        ));
    }
    let params = json!({
        "workspace_ids": workspace_ids,
        "expected_revision": revision,
        "idempotency_key": new_key(),
    });
    let value = parse_list_value(request(&client, "workspace.reorder", params).await?)?;
    print_list(&value.page.items, value.revision, None, json)?;
    close(&client).await;
    Ok(())
}

/// Resolve one reorder handle against the snapshot `workspace.list` just returned.
fn resolve_summary(items: &[WorkspaceSummary], raw: &str) -> Result<WorkspaceId, CliError> {
    if let Ok(id) = WorkspaceId::parse(raw)
        && let Some(item) = items.iter().find(|item| item.handle == id.to_string())
    {
        return WorkspaceId::parse(&item.handle).map_err(|error| CliError::Io(error.to_string()));
    }
    let key = name_key(raw);
    let by_name: Vec<&WorkspaceSummary> = items
        .iter()
        .filter(|item| name_key(&item.name) == key)
        .collect();
    if let [item] = by_name.as_slice() {
        return WorkspaceId::parse(&item.handle).map_err(|error| CliError::Io(error.to_string()));
    }
    if by_name.len() > 1 {
        return Err(CliError::Usage(format!(
            "ambiguous workspace handle: {raw}"
        )));
    }
    let path = std::path::Path::new(raw)
        .canonicalize()
        .map_err(|_| CliError::Usage(format!("unknown workspace handle: {raw}")))?;
    let by_path: Vec<&WorkspaceSummary> = items
        .iter()
        .filter(|item| {
            item.roots
                .iter()
                .any(|root| std::path::Path::new(&root.path) == path)
        })
        .collect();
    match by_path.as_slice() {
        [item] => WorkspaceId::parse(&item.handle).map_err(|error| CliError::Io(error.to_string())),
        _ => Err(CliError::Usage(format!("unknown workspace handle: {raw}"))),
    }
}

/// Read every page of `workspace.list`, keeping the array order.
async fn fetch_list(client: &Client) -> Result<(u64, Vec<WorkspaceSummary>), CliError> {
    let mut items: Vec<WorkspaceSummary> = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let params = match &cursor {
            Some(cursor) => json!({"cursor": cursor}),
            None => json!({}),
        };
        let value = parse_list_value(request(client, "workspace.list", params).await?)?;
        items.extend(value.page.items);
        if !value.page.has_more {
            return Ok((value.revision, items));
        }
        cursor = match value.page.next_cursor {
            Some(cursor) => Some(cursor.as_str().to_string()),
            None => {
                return Err(CliError::Io(
                    "workspace.list returned has_more without a cursor".into(),
                ));
            }
        };
    }
}

fn parse_list_value(value: Value) -> Result<WorkspaceListValue, CliError> {
    serde_json::from_value(value)
        .map_err(|error| CliError::Io(format!("invalid workspace list result: {error}")))
}

fn print_list(
    items: &[WorkspaceSummary],
    revision: u64,
    current: Option<WorkspaceId>,
    json: bool,
) -> Result<(), CliError> {
    if json {
        write_json(&success_envelope(
            json!({"workspaces": items, "revision": revision}),
        ));
    } else {
        let rows = items
            .iter()
            .map(row_of)
            .collect::<Result<Vec<_>, CliError>>()?;
        println!("{}", render_list(&rows, current));
    }
    Ok(())
}

/// Resolve the current Workspace before connecting (spec 41 §4 step 1).
fn current_workspace(connection: &GlobalArgs) -> Result<WorkspaceId, CliError> {
    let root = connection
        .data_root()
        .map_err(|error| CliError::Io(error.to_string()))?;
    let catalog = Catalog::load(&root).map_err(|error| CliError::Io(error.to_string()))?;
    let profile = Profile::load(&root, None).map_err(CliError::from)?;
    let cwd = std::env::current_dir().map_err(|error| CliError::Io(error.to_string()))?;
    let env = environment_workspace();
    let input = ResolutionInput {
        cwd: &cwd,
        explicit: connection.workspace.as_deref(),
        env: env.as_deref(),
        profile: &profile,
    };
    match resolve(&input, &catalog) {
        Ok(WorkspaceResolution::RootMissing { id, path }) => {
            if ROOT_WARNINGS.warn_once(&id) {
                eprintln!(
                    "workspace root {} is missing; run `rsia workspace add {}`",
                    path.display(),
                    path.display()
                );
            }
            Ok(id)
        }
        Ok(WorkspaceResolution::Ephemeral(ephemeral)) => {
            eprintln!(
                "workspace not listed; using ephemeral workspace at {} (run `rsia workspace add {}` to list it)",
                ephemeral.primary_root.display(),
                ephemeral.primary_root.display()
            );
            Ok(ephemeral.id)
        }
        Ok(resolution) => {
            let id = resolution
                .id()
                .ok_or_else(|| CliError::Usage("no workspace resolved from here".into()))?;
            if let Some(entry) = catalog.get(id.clone())
                && let Some(hint) = cwd_outside_hint(entry, &cwd)
            {
                eprintln!("{hint}");
            }
            Ok(id)
        }
        Err(error) => Err(CliError::Resolution(error)),
    }
}

async fn connect(connection: &GlobalArgs) -> Result<Client, CliError> {
    let socket = connection.socket()?;
    Client::connect(
        Transport::Unix(socket),
        ConnectOptions {
            client_name: "rsia-cli".into(),
            accepts: vec![Capability::Approval],
            ..ConnectOptions::default()
        },
    )
    .await
    .map_err(|error| CliError::Unavailable(format!("cannot connect to the daemon: {error}")))
}

async fn close(client: &Client) {
    let _ = client.close().await;
}

async fn request(client: &Client, method: &str, params: Value) -> Result<Value, CliError> {
    client
        .request(method, params)
        .await
        .map_err(CliError::from_client)
}

fn view_of(value: Value) -> Result<WorkspaceView, CliError> {
    serde_json::from_value(value)
        .map_err(|error| CliError::Io(format!("invalid workspace result: {error}")))
}

fn print_view(view: &WorkspaceView, json: bool) -> Result<(), CliError> {
    if json {
        write_json(&success_envelope(serialize(view, "workspace result")?));
    } else {
        println!("{}", render_view(view));
    }
    Ok(())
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
        write_json(&success_envelope(serialize(
            view,
            "workspace write authorization result",
        )?));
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

fn serialize<T: serde::Serialize>(view: &T, what: &str) -> Result<Value, CliError> {
    serde_json::to_value(view)
        .map_err(|error| CliError::Io(format!("cannot serialize {what}: {error}")))
}

fn set(params: &mut Value, key: &str, value: Option<Value>) {
    if let Some(value) = value {
        params[key] = value;
    }
}

fn new_key() -> String {
    ulid::Ulid::new().to_string()
}
