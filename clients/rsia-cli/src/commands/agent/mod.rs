//! `rsia agent ...` (spec 143.1).
//!
//! `agent list` merges every `agent.list` page and may narrow the result to the
//! Agents bound to one Workspace. `agent create` reads the authored
//! `config.toml`, appends one `[agents.<id>]` table (and, when a Workspace is
//! bound, one disabled `[channels.feishu.<bot>]` skeleton), and publishes the
//! candidate with one `config.apply`. Neither command writes a content file:
//! the daemon remains the only writer of the deployment document.
//!
//! The create conflict check runs twice on purpose: first against the local
//! text, so a stopped daemon still yields a definite answer, then against
//! `agent.list`, which covers a published row that the local file does not show
//! yet.
//!
//! `--personal` (spec 143.2) takes the same inputs and continues in [`personal`],
//! which registers an internal Workspace, writes the drafts, and binds the Agent
//! `fixed`.

mod personal;

use std::path::PathBuf;

use rsia_client::Client;
use rsia_protocol::{
    AgentId, AgentSummary, ConfigApplyView, ErrorCode, Page, PresetId, WorkspaceId,
};
use rsia_provider::config::{DeploymentView, resolve_model_reference};
use serde_json::json;

use crate::cli::{AgentCommand, AgentCreateOptions, GlobalArgs, OutputMode};
use crate::commands::agent_content::{
    AgentTable, derive_bot_id, feishu_bot_ids, feishu_master_enabled, placeholder_secret_ref,
    unique_bot_id, with_agent_table, with_bot_skeleton,
};
use crate::commands::agent_workspace::{
    fetch_workspaces, resolve_workspace, resolve_workspace_binding,
};
use crate::commands::client::connect_one_shot;
use crate::commands::deployment::{self, Authored};
use crate::commands::envelope::{CliError, failure_envelope, success_envelope, write_json};
use crate::workspace::name_key;

/// The next four steps printed after a bot skeleton is generated.
fn next_steps(bot_id: &str) -> [String; 4] {
    let secret_ref = placeholder_secret_ref(bot_id);
    [
        format!("set [channels.feishu.{bot_id}].app_id"),
        format!("set [channels.feishu.{bot_id}].app_secret_ref (default {secret_ref})"),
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
    let agents = result?;

    render_agent_list(&agents, &connection)
}

/// Fetch the Agent list and apply the optional local Workspace filter.
///
/// The filter reads `default_workspace_id` from the authored deployment
/// document, not from the daemon view, so a binding that is still unpublished
/// behaves exactly like `agent create` would.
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
        // Build the protocol page so the wire shape stays `Page`'s, not a
        // hand-written copy of its three fields.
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

    // Keep the daemon order; `agent list` never sorts.
    for agent in agents {
        println!("{} {}", agent.agent_id, agent.name);
    }
    Ok(())
}

/// The parts of a successful `config.apply` that the renderer needs.
struct Created {
    agent_id: AgentId,
    workspace_id: Option<WorkspaceId>,
    bot_id: Option<String>,
    generation: String,
    config_path: PathBuf,
    master_disabled: bool,
    /// Present only for `--personal`, which is the only path that writes them.
    drafts: Option<Drafts>,
}

/// What the personal create did with the two hand-written files.
struct Drafts {
    /// Whether this run created `SOUL.md` rather than keeping the one it found.
    soul_written: bool,
}

/// Everything a create path needs before it touches the daemon.
///
/// Each path takes the subset it uses: `effective_name` belongs to the
/// standard path, which compares display names; the personal path derives its
/// Workspace name from the id.
struct CreateInputs {
    root: PathBuf,
    path: PathBuf,
    text: String,
    /// The validated `--provider`/`--model` pair, if given.
    model: Option<(String, String)>,
    preset: PresetId,
    /// `--name` or the id, which is the name the conflict check compares.
    effective_name: String,
}

/// Read and validate the authored document: steps 2 to 5 of the create order.
///
/// # Errors
///
/// Exit 2 for a missing config, an unknown provider or model, or a bad preset;
/// exit 5 for an unparsable config; exit 6 when the id or name is taken locally.
fn load_create_inputs(options: &AgentCreateOptions) -> Result<CreateInputs, CliError> {
    let root = options
        .connection
        .data_root()
        .map_err(CliError::from_client)?;
    let Authored { path, text, view } = deployment::read_authored(&root)?;
    let effective_name = options.name.as_deref().unwrap_or(options.id.as_str());
    check_local_conflict(&view, &options.id, effective_name)?;
    let model = check_model(&view, options.provider.as_deref(), options.model.as_deref())?;
    // 5. Resolve the preset. The parser already produced a typed id.
    let preset = options.preset.unwrap_or_else(PresetId::standard);
    Ok(CreateInputs {
        root,
        path,
        text,
        model,
        preset,
        effective_name: effective_name.to_string(),
    })
}

async fn create(options: AgentCreateOptions) -> Result<(), CliError> {
    // 1. Shared flags first, so `--socket` together with `--root` is exit 2
    //    before the root is ever consulted. Then read and validate the
    //    authored document, which every path needs.
    options.connection.socket().map_err(CliError::from)?;
    let inputs = load_create_inputs(&options)?;
    if options.personal {
        return personal::create(options, inputs).await;
    }

    // 2-5. Reading the document, resolving the deployment, the local conflict
    //      check, and the model and preset checks all happen inside
    //      `load_create_inputs`, so both create paths share them.
    let CreateInputs {
        path,
        text,
        model,
        preset,
        effective_name,
        ..
    } = inputs;
    let model = model
        .as_ref()
        .map(|(provider, model)| (provider.as_str(), model.as_str()));

    // 6. Connect. `workspace.list` runs only when `--bind-workspace` was given.
    let client = connect_one_shot(&options.connection).await?;
    let resolved = match &options.workspace {
        Some(raw) => {
            let items = fetch_workspaces(&client).await?;
            Some(resolve_workspace_binding(&items, raw)?)
        }
        None => None,
    };

    // 7. Re-check against the daemon view: a row that is published but not yet
    //    on disk is still a conflict.
    let agents = fetch_agents(&client).await?;
    check_daemon_conflict(&agents, &options.id, &effective_name)?;

    // 8. Derive the bot id only when a Workspace is bound.
    let bot_id = match &resolved {
        Some(_) => {
            let base = derive_bot_id(options.id.as_str());
            let taken = feishu_bot_ids(&text)?;
            Some(unique_bot_id(&taken, &base).ok_or_else(|| bot_exhausted(&options.id))?)
        }
        None => None,
    };
    // Read the master switch before publishing: a malformed value must be a
    // config error before the candidate is confirmed, never after.
    let master_disabled = if bot_id.is_some() {
        feishu_master_enabled(&text)? == Some(false)
    } else {
        false
    };

    // 9. Build the candidate in memory; existing bytes are preserved.
    let table = AgentTable {
        agent_id: &options.id,
        name: options.name.as_deref(),
        workspace_mode: "follow",
        default_workspace_id: None,
        default_workspace: resolved.as_ref().map(|(_, path)| path.as_str()),
        preset_id: &preset,
        model,
    };
    let mut candidate = with_agent_table(&text, &table)?;
    if let (Some((workspace_id, _)), Some(bot_id)) = (&resolved, &bot_id) {
        candidate = with_bot_skeleton(&candidate, bot_id, &options.id, workspace_id)?;
    }

    // 10. Publish. This is the only write in the whole command.
    let result = client
        .request("config.apply", json!({ "content": candidate }))
        .await;
    let _ = client.close().await;
    let value = result
        .map_err(CliError::from_client)
        .map_err(|error| apply_failure(error, &options.id, bot_id.as_deref()))?;
    let view: ConfigApplyView = decode_apply(value)?;

    // 11. Render.
    let created = Created {
        agent_id: options.id,
        workspace_id: resolved.map(|(id, _)| id),
        bot_id,
        generation: view.generation,
        config_path: std::path::absolute(&path).unwrap_or(path),
        master_disabled,
        drafts: None,
    };
    render(&created, &options.connection);
    Ok(())
}

/// Read every page of `agent.list`, keeping the array order.
///
/// # Errors
///
/// [`CliError::Io`] when a page does not decode, or when the daemon reports
/// `has_more` without a `next_cursor` to continue from.
async fn fetch_agents(client: &Client) -> Result<Vec<AgentSummary>, CliError> {
    let mut items: Vec<AgentSummary> = Vec::new();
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

fn check_local_conflict(
    view: &DeploymentView,
    id: &AgentId,
    effective_name: &str,
) -> Result<(), CliError> {
    if view.agents.contains_key(id) {
        return Err(agent_exists(id));
    }
    let key = name_key(effective_name);
    if view
        .agents
        .values()
        .any(|agent| name_key(&agent.name) == key)
    {
        return Err(name_taken(effective_name));
    }
    Ok(())
}

fn check_daemon_conflict(
    agents: &[AgentSummary],
    id: &AgentId,
    effective_name: &str,
) -> Result<(), CliError> {
    if agents.iter().any(|agent| &agent.agent_id == id) {
        return Err(agent_exists(id));
    }
    let key = name_key(effective_name);
    if agents.iter().any(|agent| name_key(&agent.name) == key) {
        return Err(name_taken(effective_name));
    }
    Ok(())
}

fn agent_exists(id: &AgentId) -> CliError {
    CliError::conflict(
        "agent_exists",
        format!("agent `{id}` already exists; choose another id"),
    )
}

fn name_taken(name: &str) -> CliError {
    CliError::conflict(
        "agent_name_taken",
        format!("an agent named `{name}` already exists; choose another --name"),
    )
}

/// Reject an empty, unknown, or unlisted provider/model pair.
///
/// The returned pair is the concrete `(provider_id, model)`: an alias is
/// resolved here, so every caller writes the model the alias names, never the
/// alias itself.
fn check_model(
    view: &DeploymentView,
    provider: Option<&str>,
    model: Option<&str>,
) -> Result<Option<(String, String)>, CliError> {
    match (provider, model) {
        (None, None) => Ok(None),
        (Some(provider), Some(model)) => {
            if provider.is_empty() {
                return Err(CliError::Usage("--provider must not be empty".into()));
            }
            if model.is_empty() {
                return Err(CliError::Usage("--model must not be empty".into()));
            }
            if view.provider(provider).is_none() {
                return Err(CliError::Usage(format!(
                    "provider `{provider}` is not configured in config.toml; \
                     add a [[providers]] entry first"
                )));
            }
            let resolved = resolve_model_reference(provider, model, &view.model_aliases, view)
                .map_err(|error| super::model_reference_error(error, model, &view.model_aliases))?;
            Ok(Some((resolved.provider_id, resolved.model)))
        }
        _ => Err(CliError::Usage(
            "--provider and --model must be given together".into(),
        )),
    }
}

fn bot_exhausted(id: &AgentId) -> CliError {
    CliError::conflict(
        "bot_id_exhausted",
        format!("no free feishu bot id is left for `{id}`; every suffix from -2 to -99 is taken"),
    )
}

/// Append the fixed recovery guidance when the publication itself failed.
///
/// The guidance is attached to `data.message`, so both the text and the JSON
/// failure envelope carry it.
fn apply_failure(error: CliError, id: &AgentId, bot_id: Option<&str>) -> CliError {
    let recovery = matches!(
        error.code(),
        Some(ErrorCode::ConfigInvalid | ErrorCode::ConfigApplyFailed)
    );
    match error {
        CliError::Server { mut data } if recovery => {
            data.message = format!("{}. {}", data.message, guidance(id, bot_id));
            CliError::Server { data }
        }
        other => other,
    }
}

/// The fixed sentences spec 143.1 §4.4 requires on an unconfirmed publication.
fn guidance(id: &AgentId, bot_id: Option<&str>) -> String {
    let (belong, add) = match bot_id {
        Some(bot) => (
            format!(
                "`[agents.{id}]` and the `[channels.feishu.{bot}]` bot skeleton belong to \
                 this one publication, so neither took effect"
            ),
            format!(
                "add `[agents.{id}]`, and `[channels.feishu.{bot}]` because a bot skeleton was generated"
            ),
        ),
        None => (
            format!("`[agents.{id}]` belongs to this one publication, so it did not take effect"),
            format!("add `[agents.{id}]`"),
        ),
    };
    format!(
        "Agent was not created; this publication is unconfirmed: config.toml may still be the \
         old content or may already hold the candidate. {belong}. Next run `rsia config status`, \
         fix the deployment config ({add}), then `rsia config apply`. Note that re-running \
         `agent create` is not useful: the name check exits 6 and will not fill in the skeleton"
    )
}

fn decode_apply(value: serde_json::Value) -> Result<ConfigApplyView, CliError> {
    serde_json::from_value(value)
        .map_err(|error| CliError::Io(format!("invalid config.apply result: {error}")))
}

fn render(created: &Created, connection: &GlobalArgs) {
    if connection.output.mode == OutputMode::Json {
        let mut data = json!({
            "agent_id": created.agent_id.as_str(),
            "workspace_id": created.workspace_id.as_ref().map(WorkspaceId::as_str),
            "bot_id": created.bot_id,
            "enabled": false,
            "generation": created.generation,
            "config_path": created.config_path,
        });
        if created.drafts.is_some() {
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
        Some(workspace_id) => println!("workspace {workspace_id}"),
        None => println!("workspace none"),
    }
    if let Some(drafts) = &created.drafts {
        println!("personal yes (workspace_mode fixed)");
        if !drafts.soul_written {
            println!("note SOUL.md already exists; not overwritten");
        }
    }
    if let Some(bot_id) = &created.bot_id {
        println!("bot {bot_id} disabled");
    }
    println!("config {}", created.config_path.display());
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
