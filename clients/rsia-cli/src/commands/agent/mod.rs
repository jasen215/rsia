//! `rsia agent ...`.
//!
//! `agent list` merges every `agent.list` page and may filter by Workspace.
//! With a binding it retains the authored-document filter behavior.
//!
//! `agent create` validates local flag combinations, connects once, and sends
//! one `agent.create` request. The daemon authors configuration and personal
//! assets, resolves bindings and models, and returns the view rendered here.

use rsia_client::Client;
use rsia_protocol::{
    AgentCreateParams, AgentCreateView, AgentSummary, Page, PresetId, WorkspaceId,
};
use serde_json::json;

use crate::cli::{AgentCommand, AgentCreateOptions, GlobalArgs, OutputMode};
use crate::commands::agent_workspace::{fetch_workspaces, resolve_workspace};
use crate::commands::client::connect_one_shot;
use crate::commands::deployment;
use crate::commands::envelope::{CliError, failure_envelope, success_envelope, write_json};

/// The next four steps printed after a bot skeleton is generated.
fn next_steps(bot_id: &str) -> [String; 4] {
    [
        format!("set [channels.feishu.{bot_id}].app_id"),
        format!(
            "set [channels.feishu.{bot_id}].app_secret_ref (default keychain:channel-feishu-{bot_id})"
        ),
        format!("set [channels.feishu.{bot_id}].enabled = true"),
        "run: rsia config apply".to_string(),
    ]
}

/// Run one `agent` subcommand and return the process exit code.
pub async fn run(command: AgentCommand) -> u8 {
    let json = match &command {
        AgentCommand::List { connection, .. } => connection.output.mode == OutputMode::Json,
        AgentCommand::Create(options) => options.connection.output.mode == OutputMode::Json,
    };
    match execute(command).await {
        Ok(()) => 0,
        Err(error) => {
            if json {
                write_json(&failure_envelope(&error));
            } else {
                eprintln!("{error}");
            }
            error.exit_code()
        }
    }
}

async fn execute(command: AgentCommand) -> Result<(), CliError> {
    match command {
        AgentCommand::List {
            workspace,
            connection,
        } => list(workspace, connection).await,
        AgentCommand::Create(options) => create(options).await,
    }
}

/// List every Agent, optionally narrowed to one Workspace binding.
async fn list(workspace: Option<String>, connection: GlobalArgs) -> Result<(), CliError> {
    let client = connect_one_shot(&connection).await?;
    let result = listed_agents(&client, workspace.as_deref(), &connection).await;
    let _ = client.close().await;
    render_agent_list(&result?, &connection)
}

/// Fetch the Agent list and apply the optional local Workspace filter.
async fn listed_agents(
    client: &Client,
    workspace: Option<&str>,
    connection: &GlobalArgs,
) -> Result<Vec<AgentSummary>, CliError> {
    let agents = fetch_agents(client).await?;
    let Some(raw) = workspace else {
        return Ok(agents);
    };
    let root = connection.data_root().map_err(CliError::from_client)?;
    let view = deployment::read_view(&root)?;
    let items = fetch_workspaces(client).await?;
    let workspace_id = resolve_workspace(&items, raw)?;
    Ok(agents
        .into_iter()
        .filter(|agent| {
            view.agents
                .get(&agent.agent_id)
                .and_then(|entry| entry.default_workspace_id.as_ref())
                == Some(&workspace_id)
        })
        .collect())
}

/// Render the merged Agent list as text lines or one JSON page.
fn render_agent_list(agents: &[AgentSummary], connection: &GlobalArgs) -> Result<(), CliError> {
    if connection.output.mode == OutputMode::Json {
        let page = Page {
            items: agents.to_vec(),
            next_cursor: None,
            has_more: false,
        };
        let value = serde_json::to_value(page)
            .map_err(|error| CliError::Io(format!("invalid agent list page: {error}")))?;
        write_json(&success_envelope(value));
        return Ok(());
    }
    if connection.output.quiet {
        return Ok(());
    }
    for agent in agents {
        println!("{} {}", agent.agent_id, agent.name);
    }
    Ok(())
}

/// Read every page of `agent.list`, keeping the array order.
async fn fetch_agents(client: &Client) -> Result<Vec<AgentSummary>, CliError> {
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let params = match &cursor {
            Some(cursor) => json!({ "cursor": cursor }),
            None => json!({}),
        };
        let value = client
            .request("agent.list", params)
            .await
            .map_err(CliError::from_client)?;
        let page: Page<AgentSummary> = serde_json::from_value(value)
            .map_err(|error| CliError::Io(format!("invalid agent list result: {error}")))?;
        items.extend(page.items);
        if !page.has_more {
            return Ok(items);
        }
        cursor = match page.next_cursor {
            Some(cursor) => Some(cursor.as_str().to_string()),
            None => {
                return Err(CliError::Io(
                    "agent.list returned has_more without a cursor".into(),
                ));
            }
        };
    }
}

async fn create(options: AgentCreateOptions) -> Result<(), CliError> {
    options.connection.socket()?;
    if options.personal && options.workspace.is_some() {
        return Err(CliError::Usage(
            "--personal and --bind-workspace cannot be combined".into(),
        ));
    }
    match (&options.provider, &options.model) {
        (None, None) => {}
        (Some(provider), Some(model)) if !provider.is_empty() && !model.is_empty() => {}
        (Some(provider), Some(_)) if provider.is_empty() => {
            return Err(CliError::Usage("--provider must not be empty".into()));
        }
        (Some(_), Some(_)) => return Err(CliError::Usage("--model must not be empty".into())),
        _ => {
            return Err(CliError::Usage(
                "--provider and --model must be given together".into(),
            ));
        }
    }
    let params = AgentCreateParams {
        agent_id: options.id,
        name: options.name,
        workspace: options.workspace,
        personal: options.personal,
        provider: options.provider,
        model: options.model,
        preset: Some(options.preset.unwrap_or_else(PresetId::standard)),
    };
    let value = serde_json::to_value(params).map_err(|error| CliError::Io(error.to_string()))?;
    let client = connect_one_shot(&options.connection).await?;
    let result = client.request("agent.create", value).await;
    let _ = client.close().await;
    let value = result.map_err(CliError::from_client)?;
    let view: AgentCreateView = serde_json::from_value(value)
        .map_err(|error| CliError::Io(format!("invalid agent.create result: {error}")))?;
    render(&view, &options.connection);
    Ok(())
}

fn render(created: &AgentCreateView, connection: &GlobalArgs) {
    if connection.output.mode == OutputMode::Json {
        let mut data = json!({
            "agent_id": created.agent_id.as_str(),
            "workspace_id": created.workspace_id.as_ref().map(WorkspaceId::as_str),
            "bot_id": created.bot_id,
            "enabled": false,
            "generation": created.generation,
            "config_path": created.config_path,
        });
        if created.soul_written.is_some() {
            data["personal"] = json!(true);
        }
        write_json(&success_envelope(data));
        return;
    }
    if connection.output.quiet {
        return;
    }
    println!("agent {}", created.agent_id);
    match &created.workspace_id {
        Some(id) => println!("workspace {id}"),
        None => println!("workspace none"),
    }
    if let Some(soul_written) = created.soul_written {
        println!("personal yes (workspace_mode fixed)");
        if !soul_written {
            println!("note SOUL.md already exists; not overwritten");
        }
    }
    if let Some(bot_id) = &created.bot_id {
        println!("bot {bot_id} disabled");
    }
    println!("config {}", created.config_path);
    match &created.bot_id {
        None => println!("note no bot created; pass --bind-workspace to add a disabled feishu bot"),
        Some(bot_id) => {
            if created.master_disabled {
                println!("note channels.feishu.enabled is false; enable it too");
            }
            println!("next:");
            for (index, step) in next_steps(bot_id).iter().enumerate() {
                println!("  {}. {step}", index + 1);
            }
        }
    }
}
