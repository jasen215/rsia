//! Slash-command effects, the panels and cards they return, and the one
//! dispatcher.
//!
//! Command execution is asynchronous because query commands await a daemon
//! reply through the actor, while local commands never leave the process. The
//! dispatcher returns a [`CommandEffect`] instead of mutating the view: the
//! interactive loop owns the view, applies the effect, and decides whether the
//! editor and draft survive (spec 60.1 §3.7).
//!
//! The command layer never writes events. `/status` and `/config` read the
//! applied facts and the actor's client into the unified panel; `/todos` and
//! `/help` do the same from local state; `/model` stays a read-only card
//! until 60.17. Nothing here writes `command.run` or `command.done`.

use rsia_client::attachment::{PreparedAttachment, prepare_path};
use rsia_client::permissions::{
    PermissionsRequest, added_row, parse_permissions_args, revoked_row, rule_rows,
    session_grant_rows,
};
use rsia_client::{ClientError, ResumeStatus};
use rsia_command::ParsedCommand;
use rsia_protocol::{
    AgentId, ClientId, ConfigModelsParams, ConfigStatusView, Cursor, EFFORT_LEVELS, ErrorCode,
    ModelCatalogView, Page, PermissionRuleView, RulesListResult, RulesRevokeResult,
    SessionCreateParams, SessionHandle, SessionId, SessionListParams, SessionSummary,
    WorkspaceTrust, WorkspaceWriteAuthorizationView,
};
use rsia_ui_model::{UiBlock, UiNodeKind};
use serde_json::{Value, json};

use crate::copy::CopyFormat;
use crate::session_command::{SessionCommandSender, fresh_key};
use crate::state::TuiState;
use crate::theme::{ColorMode, ThemeChoice, ThemeMode, explicit, theme};
use crate::view::{
    CopyTargetKind, EffortPickerData, LocalCard, PanelContent, PanelKind, SURFACE_PAD, clean_text,
    render_markdown,
};

pub mod card;

pub use card::{config_panel_lines, error_card, status_panel_lines};

/// The fixed preamble every `/skill` submission starts with.
///
/// The placeholder keeps the sentence identical for every skill; [`skill_prompt`]
/// substitutes the name in both places.
pub const SKILL_READ_PREFIX: &str = "Use the skill \"{name}\". Before acting, read it with\n\
     skill_manage(action=\"read\", name=\"{name}\").\n\n";

/// The user message `/skill <name> <instruction>` submits.
#[must_use]
pub fn skill_prompt(name: &str, instruction: &str) -> String {
    format!(
        "{}{}",
        SKILL_READ_PREFIX.replace("{name}", name),
        instruction
    )
}

/// What one command asks the view to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandEffect {
    /// Open the unified Help panel.
    OpenHelp,
    /// Open the unified panel with the given content.
    OpenPanel(PanelContent),
    /// Open the unified todos panel.
    OpenTodoPanel,
    /// Append one client-local card to the transcript.
    AppendCard(LocalCard),
    /// Show the session picker for the first page of sessions.
    OpenSessionPicker(Page<SessionSummary>),
    /// Show the model picker over the configured catalogue.
    OpenModelPicker(ModelCatalogView),
    /// Show the effort picker over the effective model's allowed levels.
    OpenEffortPicker(EffortPickerData),
    /// Switch the session effort override directly, bypassing the picker
    /// (spec 60.20.1 §3.4). `effort` is already normalized to the wire spelling.
    SessionEffortSwitch { effort: String },
    /// Switch the session model override through a deployment alias
    /// (spec 150 §3.3). The daemon resolves the alias; the client never sees
    /// the alias table.
    SessionModelAliasSwitch { alias: String },
    /// Re-resolve and install the color theme for this process (spec 60.22).
    ThemeSwitch { explicit: Option<ThemeMode> },
    /// Show the workspace trust picker starting at the daemon's current state.
    OpenTrustPrompt { current: WorkspaceTrust },
    /// Show the workspace write authorization picker over the daemon's status.
    OpenWriteAuthPrompt {
        status: WorkspaceWriteAuthorizationView,
    },
    /// Switch to another session.
    SwitchSession(SessionTarget),
    /// Exit the client.
    Exit,
    /// Copy `text` in `format` through the loop's clipboard.
    Copy { text: String, format: CopyFormat },
    /// Show a one-line status note.
    Notice(String),
    /// Put `/skill <name> ` in the editor and show an optional note.
    SetDraft {
        /// The exact editor text.
        text: String,
        /// The one-line status note, if any.
        note: Option<String>,
    },
    /// Prepare and upload one local file for the next message.
    Attach {
        /// The validated file, ready for the actor to upload.
        prepared: PreparedAttachment,
    },
    /// Submit `prompt` as one ordinary user message and recall `recall`.
    SubmitPrompt {
        /// The exact user message to send.
        prompt: String,
        /// The line to keep in history, usually the command as typed.
        recall: String,
    },
}

/// Why a command could not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandError {
    /// No command has that name or alias.
    UnknownCommand(String),
    /// The argument count is wrong; the string is the command's usage line.
    BadArguments(String),
    /// The command is known but cannot run in this build or state.
    Unavailable(String),
}

impl CommandError {
    /// The one-line status note describing this failure.
    #[must_use]
    pub fn note(&self) -> String {
        match self {
            CommandError::UnknownCommand(name) => {
                format!("unknown command: /{name} (type /help)")
            }
            CommandError::BadArguments(usage) => format!("usage: {usage}"),
            CommandError::Unavailable(reason) => reason.clone(),
        }
    }
}

/// The destination of a session switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTarget {
    pub session_id: SessionId,
    pub created: bool,
}

/// A parsed command with no borrow into the submitted line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedCommand {
    /// The canonical name, never an alias.
    pub name: String,
    pub args: Vec<String>,
    /// The input exactly as submitted.
    pub raw: String,
    /// The exact text after the command token, untrimmed.
    pub rest: String,
}

impl From<ParsedCommand<'_>> for OwnedCommand {
    fn from(parsed: ParsedCommand<'_>) -> Self {
        Self {
            name: parsed.name.to_string(),
            args: parsed.args.iter().map(|arg| (*arg).to_string()).collect(),
            raw: parsed.raw.to_string(),
            rest: parsed.rest.to_string(),
        }
    }
}

/// The read-only view a command may consult.
pub struct CommandModel<'a> {
    pub state: &'a TuiState,
    /// Whether a replay is still applying events; `/new` and `/resume` refuse.
    pub replay_active: bool,
    /// The client identity later query commands send to the daemon.
    pub client_id: ClientId,
    /// The transcript frame width, used to render markdown for `/copy code`.
    pub width: u16,
}

/// Runs one command and returns the effect the caller must apply.
///
/// `sender` is the only route to the daemon: query commands hand it one
/// request and await the typed reply; no command touches the client directly.
pub async fn execute(
    command: OwnedCommand,
    model: &CommandModel<'_>,
    sender: &SessionCommandSender,
) -> Result<CommandEffect, CommandError> {
    match command.name.as_str() {
        "help" => execute_help(&command.args),
        "todos" => Ok(CommandEffect::OpenTodoPanel),
        "status" => Ok(CommandEffect::OpenPanel(PanelContent::info(
            PanelKind::Status,
            "status",
            status_panel_lines(model.state),
        ))),
        "model" => execute_model(&command, model, sender).await,
        "effort" => execute_effort(&command, model, sender).await,
        "theme" => execute_theme(&command),
        "trust" => execute_trust(model, sender).await,
        "write-auth" => execute_write_auth(model, sender).await,
        "config" => execute_config(model, sender).await,
        "permissions" => execute_permissions(&command, model, sender).await,
        "quit" => {
            if model.state.page.facts.active_turn.is_some() {
                return Err(CommandError::Unavailable(
                    "cancel the current turn first (Esc or Ctrl+C)".to_string(),
                ));
            }
            Ok(CommandEffect::Exit)
        }
        "copy" => execute_copy(&command.args, model),
        "skill" => execute_skill(&command, model),
        "attach" => execute_attach(&command, model),
        "resume" => execute_resume(model, sender).await,
        "new" => execute_new(model, sender).await,
        other => Err(CommandError::UnknownCommand(other.to_string())),
    }
}

/// `/attach <path>`: validate the local file before the actor reads it.
fn execute_attach(
    command: &OwnedCommand,
    model: &CommandModel<'_>,
) -> Result<CommandEffect, CommandError> {
    require_attached(model)?;
    let path = command.rest.trim();
    if path.is_empty() {
        return Err(CommandError::BadArguments(
            "usage: /attach <path>".to_string(),
        ));
    }
    let prepared = prepare_path(std::path::Path::new(path))
        .map_err(|error| CommandError::Unavailable(error.to_string()))?;
    Ok(CommandEffect::Attach { prepared })
}

/// `/theme [auto|dark|light]`: report the resolved theme, or ask the loop to
/// switch it.
///
/// A bare `/theme` is a status note; installing belongs to the loop's
/// [`CommandEffect::ThemeSwitch`] arm, so this function only produces effects.
pub fn execute_theme(command: &OwnedCommand) -> Result<CommandEffect, CommandError> {
    let Some(raw) = command.args.first() else {
        return Ok(CommandEffect::Notice(theme_note()));
    };
    let choice = ThemeChoice::parse(raw)
        .ok_or_else(|| CommandError::BadArguments("/theme [auto|dark|light]".to_string()))?;
    Ok(CommandEffect::ThemeSwitch {
        explicit: choice.explicit(),
    })
}

/// The `/theme` status line: the user's choice, then what it resolved to.
fn theme_note() -> String {
    let palette = theme();
    let suffix = "set with [tui] theme";
    if palette.color_mode == ColorMode::NoColor {
        return format!("theme: plain (NO_COLOR) · {suffix}");
    }
    let choice = explicit().map_or(ThemeChoice::Auto, ThemeChoice::Mode);
    format!(
        "theme: {} (resolved: {}) · {suffix}",
        choice.as_str(),
        palette.mode.as_str()
    )
}

/// `/trust`: read the current workspace trust, then ask the loop to open the
/// picker. The write happens later, through the existing `workspace.update`
/// path, and only when the user accepts the non-default choice.
async fn execute_trust(
    model: &CommandModel<'_>,
    sender: &SessionCommandSender,
) -> Result<CommandEffect, CommandError> {
    require_attached(model)?;
    let workspace = model.state.session.workspace_id.clone();
    if workspace.is_ephemeral() {
        return Err(CommandError::Unavailable(
            "this session is ephemeral; run `rsia workspace add` to persist trust".to_string(),
        ));
    }
    let current = crate::session::read_workspace_trust(&workspace, |params| {
        query(sender, "workspace.get", params)
    })
    .await
    .map_err(|error| CommandError::Unavailable(format!("trust read failed: {error}")))?;
    Ok(CommandEffect::OpenTrustPrompt { current })
}

/// `/write-auth`: read the workspace write authorization, then ask the loop to
/// open the picker.
///
/// The write happens later, only when the user accepts a choice. A failed read
/// reports its note and opens nothing.
async fn execute_write_auth(
    model: &CommandModel<'_>,
    sender: &SessionCommandSender,
) -> Result<CommandEffect, CommandError> {
    require_attached(model)?;
    let workspace = model.state.session.workspace_id.clone();
    let params = json!({"action": "status", "handle": workspace});
    let key = fresh_key().map_err(|error| {
        CommandError::Unavailable(format!(
            "workspace write authorization read failed: {error}"
        ))
    })?;
    let value = sender
        .request("workspace.write_authorization", params, Some(key))
        .await
        .unwrap_or(Err(ClientError::Closed))
        .map_err(|error| {
            CommandError::Unavailable(format!(
                "workspace write authorization read failed: {error}"
            ))
        })?;
    let status: WorkspaceWriteAuthorizationView =
        serde_json::from_value(value).map_err(|error| {
            CommandError::Unavailable(format!(
                "workspace write authorization read failed: {error}"
            ))
        })?;
    Ok(CommandEffect::OpenWriteAuthPrompt { status })
}

/// `/permissions list|add|revoke`: the one in-TUI rule surface.
///
/// `list` renders one line per rule; `add` and `revoke` report one line. The
/// approval modal's `a` remains the only project-layer writer from a decision;
/// this command is also the only in-TUI path that may write a user rule.
///
/// The arguments are split from [`OwnedCommand::rest`], not `args`: the 60.1
/// slash parser removes every bare `--`, and `--` is the rule boundary here.
async fn execute_permissions(
    command: &OwnedCommand,
    model: &CommandModel<'_>,
    sender: &SessionCommandSender,
) -> Result<CommandEffect, CommandError> {
    require_attached(model)?;
    let args: Vec<String> = command
        .rest
        .split_ascii_whitespace()
        .map(str::to_string)
        .collect();
    let request = parse_permissions_args(&args)
        .map_err(|_| CommandError::BadArguments(rsia_client::permissions::usage("/permissions")))?;
    let params = request
        .params()
        .map_err(|error| CommandError::Unavailable(format!("permissions failed: {error}")))?;
    let key =
        if request.is_mutation() {
            Some(fresh_key().map_err(|error| {
                CommandError::Unavailable(format!("permissions failed: {error}"))
            })?)
        } else {
            None
        };
    let value = sender
        .request(request.method(), params, key)
        .await
        .unwrap_or(Err(ClientError::Closed))
        .map_err(|error| CommandError::Unavailable(format!("permissions failed: {error}")))?;
    match request {
        PermissionsRequest::List { .. } => {
            let result: RulesListResult = serde_json::from_value(value).map_err(|error| {
                CommandError::Unavailable(format!("permissions failed: {error}"))
            })?;
            let mut rows = rule_rows(&result);
            rows.extend(session_grant_rows(&result));
            if rows.is_empty() {
                return Ok(CommandEffect::Notice("no permission rules".to_string()));
            }
            Ok(CommandEffect::AppendCard(LocalCard {
                lines: rows,
                anchor_seq: None,
            }))
        }
        PermissionsRequest::Add { scope, effect, .. } => {
            let rule: PermissionRuleView = serde_json::from_value(value).map_err(|error| {
                CommandError::Unavailable(format!("permissions failed: {error}"))
            })?;
            Ok(CommandEffect::AppendCard(LocalCard {
                lines: vec![added_row(scope, effect, &rule.summary)],
                anchor_seq: None,
            }))
        }
        PermissionsRequest::Revoke { .. } => {
            let result: RulesRevokeResult = serde_json::from_value(value).map_err(|error| {
                CommandError::Unavailable(format!("permissions failed: {error}"))
            })?;
            Ok(CommandEffect::AppendCard(LocalCard {
                lines: vec![revoked_row(result.revoked)],
                anchor_seq: None,
            }))
        }
    }
}

/// `/skill <name> [instruction...]`: submit the prompt, or ask for one.
///
/// The typed name is lower-cased before it is matched against the canonical
/// cached names; a miss names up to three near matches. The instruction is the
/// raw text after the name, so repeated spaces and `--` reach the model
/// unchanged.
fn execute_skill(
    command: &OwnedCommand,
    model: &CommandModel<'_>,
) -> Result<CommandEffect, CommandError> {
    require_attached(model)?;
    if !model.state.skills_available {
        return Err(CommandError::Unavailable(
            "skill list unavailable; the daemon has no skills API".to_string(),
        ));
    }
    let Some(parameter) = rsia_command::skill_parameter(&command.raw) else {
        return Err(CommandError::BadArguments(
            "/skill <name> [instruction...]".to_string(),
        ));
    };
    let typed = parameter.token.to_ascii_lowercase();
    let Some(name) = model
        .state
        .skills
        .iter()
        .find(|name| **name == typed)
        .cloned()
    else {
        let suggestions = suggest_skills(&model.state.skills, &typed);
        if suggestions.is_empty() {
            return Err(CommandError::Unavailable(format!("unknown skill: {typed}")));
        }
        return Err(CommandError::Unavailable(format!(
            "unknown skill: {typed} (did you mean: {})",
            suggestions.join(", ")
        )));
    };
    let instruction = command.raw[parameter.range.end..].trim();
    if instruction.is_empty() {
        return Ok(CommandEffect::SetDraft {
            text: format!("/skill {name} "),
            note: Some("enter an instruction".to_string()),
        });
    }
    Ok(CommandEffect::SubmitPrompt {
        prompt: skill_prompt(&name, instruction),
        recall: command.raw.clone(),
    })
}

/// Up to three names nearest `typed`, longest common prefix first, then name.
fn suggest_skills<'a>(names: &'a [String], typed: &str) -> Vec<&'a str> {
    let mut matches: Vec<(usize, &str)> = names
        .iter()
        .filter_map(|name| {
            let lower = name.to_ascii_lowercase();
            let common = lower
                .chars()
                .zip(typed.chars())
                .take_while(|(left, right)| left == right)
                .count();
            (common > 0).then_some((common, name.as_str()))
        })
        .collect();
    matches.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(right.1)));
    matches.into_iter().take(3).map(|(_, name)| name).collect()
}

/// `/new`: create one session in the current agent and workspace, then switch.
///
/// The create carries a fresh idempotency key per user operation, so a
/// reconnect that resends the request cannot create a second session. The
/// command only returns a switch target; the loop owns the actual switch and
/// therefore also owns its failure note.
async fn execute_new(
    model: &CommandModel<'_>,
    sender: &SessionCommandSender,
) -> Result<CommandEffect, CommandError> {
    require_attached(model)?;
    if model.state.page.facts.active_turn.is_some() {
        return Err(CommandError::Unavailable(
            "cancel the current turn first (Esc or Ctrl+C)".to_string(),
        ));
    }
    if model.replay_active {
        return Err(CommandError::Unavailable(
            "wait for the replay to finish or press Esc to cancel it".to_string(),
        ));
    }
    let params = SessionCreateParams {
        agent_id: model.state.session.agent_id.clone(),
        workspace_id: Some(model.state.session.workspace_id.clone()),
        cwd: None,
        workspace_generation: None,
        client_id: model.client_id,
        preset_id: None,
        preset_generation: None,
        security_profile: model.state.session.security_profile.clone(),
        client_env: rsia_client::client_env::capture(),
    };
    let value = serde_json::to_value(params)
        .map_err(|error| CommandError::Unavailable(format!("session create failed: {error}")))?;
    let key = fresh_key()
        .map_err(|error| CommandError::Unavailable(format!("session create failed: {error}")))?;
    let reply = sender.request("session.create", value, Some(key));
    let value = match reply.await {
        Ok(Ok(value)) => value,
        Ok(Err(error)) => {
            return Err(CommandError::Unavailable(format!(
                "session create failed: {error}"
            )));
        }
        Err(_) => {
            return Err(CommandError::Unavailable(
                "session create failed: actor closed".to_string(),
            ));
        }
    };
    let handle: SessionHandle = serde_json::from_value(value)
        .map_err(|error| CommandError::Unavailable(format!("session create failed: {error}")))?;
    Ok(CommandEffect::SwitchSession(SessionTarget {
        session_id: handle.session_id,
        created: true,
    }))
}

/// `/resume`: list one page of sessions and open the picker.
///
/// The list request carries no idempotency key (spec 60.1 §3.4 rule 4). A
/// failure never opens a partial picker: the command returns the protocol
/// error as an `Unavailable` note instead.
async fn execute_resume(
    model: &CommandModel<'_>,
    sender: &SessionCommandSender,
) -> Result<CommandEffect, CommandError> {
    require_attached(model)?;
    if model.state.page.facts.active_turn.is_some() {
        return Err(CommandError::Unavailable(
            "cancel the current turn first (Esc or Ctrl+C)".to_string(),
        ));
    }
    if model.replay_active {
        return Err(CommandError::Unavailable(
            "wait for the replay to finish or press Esc to cancel it".to_string(),
        ));
    }
    let params = match session_list_params(model.state.session.agent_id.clone(), None) {
        Ok(params) => params,
        Err(error) => {
            return Err(CommandError::Unavailable(format!(
                "session list failed: {error}"
            )));
        }
    };
    let value = match query(sender, "session.list", params).await {
        Ok(value) => value,
        Err(error) => {
            return Err(CommandError::Unavailable(format!(
                "session list failed: {error}"
            )));
        }
    };
    let page = match decode_session_page(value) {
        Ok(page) => page,
        Err(error) => {
            return Err(CommandError::Unavailable(format!(
                "session list failed: {error}"
            )));
        }
    };
    Ok(CommandEffect::OpenSessionPicker(page))
}

/// Decodes one `session.list` reply.
pub(crate) fn decode_session_page(value: Value) -> Result<Page<SessionSummary>, serde_json::Error> {
    serde_json::from_value(value)
}

/// The `session.list` params for one page.
///
/// Every caller lists one agent's unarchived sessions with no idempotency key;
/// only the cursor differs, and it is omitted on the first page.
pub(crate) fn session_list_params(
    agent_id: AgentId,
    cursor: Option<Cursor>,
) -> Result<Value, serde_json::Error> {
    serde_json::to_value(SessionListParams {
        agent_id,
        cursor,
        include_archived: Some(false),
    })
}

/// `/model`: open the picker over the configured catalogue, or switch the
/// session override by alias when an argument is given. Activating a picker
/// choice persists it as the deployment default.
async fn execute_model(
    command: &OwnedCommand,
    model: &CommandModel<'_>,
    sender: &SessionCommandSender,
) -> Result<CommandEffect, CommandError> {
    if let Some(alias) = command.args.first() {
        // The one-argument path sends only `session.model { alias }`: no
        // catalogue request and no local pinned prediction (spec 150 §3.3).
        return Ok(CommandEffect::SessionModelAliasSwitch {
            alias: alias.clone(),
        });
    }
    match fetch_catalog(model, sender).await {
        Ok(catalog) => Ok(CommandEffect::OpenModelPicker(catalog)),
        Err(CatalogFailure::Unavailable) => Ok(CommandEffect::Notice(
            "model catalog unavailable".to_string(),
        )),
        Err(CatalogFailure::Client(error)) => {
            Ok(CommandEffect::AppendCard(error_card("model", &error)))
        }
        Err(CatalogFailure::Decode(error)) => {
            Ok(CommandEffect::AppendCard(decode_error("model", error)))
        }
        Err(CatalogFailure::Command(error)) => Err(error),
    }
}

/// `/effort`: open the picker over the effective model's allowed levels.
///
/// A zero-argument `/effort` reads the same catalogue `/model` reads and opens
/// the picker; an argument switches the session override directly (spec 60.20.1
/// §3.4). [`effort_picker_data`] owns the rows, so both paths agree.
async fn execute_effort(
    command: &OwnedCommand,
    model: &CommandModel<'_>,
    sender: &SessionCommandSender,
) -> Result<CommandEffect, CommandError> {
    if let Some(level) = command.args.first() {
        // The wire vocabulary is lowercase and the daemon matches it exactly
        // (spec 60.20.1 §2.2 rule 2): normalize here instead of loosening the
        // daemon's validation.
        return Ok(CommandEffect::SessionEffortSwitch {
            effort: level.trim().to_ascii_lowercase(),
        });
    }
    let catalog = fetch_catalog(model, sender)
        .await
        .map_err(CatalogFailure::into_command_error)?;
    Ok(CommandEffect::OpenEffortPicker(effort_picker_data(
        model.state,
        &catalog,
    )))
}

/// The effort picker's rows for one catalogue, built from the session view.
///
/// This is the single source for both the picker and the `/effort` argument
/// overlay (spec 60.20.1 §3.3), so the two can never disagree: the levels are
/// the effective model's declared `supported` list, or all four levels when it
/// declares none (spec 60.20 §3.2, v1.4). Neither the current model override
/// nor the current effort is required to be in the list: an out-of-list
/// override simply means no row is marked and the next turn falls back to the
/// model default.
#[must_use]
pub fn effort_picker_data(state: &TuiState, catalog: &ModelCatalogView) -> EffortPickerData {
    let choice = effective_choice(state, catalog);
    let levels: Vec<String> = choice
        .map(|choice| choice.supported.clone())
        .filter(|levels| !levels.is_empty())
        .unwrap_or_else(|| {
            EFFORT_LEVELS
                .iter()
                .map(|level| (*level).to_string())
                .collect()
        });
    let override_level = state.session_effort.level();
    let current = override_level
        .map(str::to_string)
        .or_else(|| choice.and_then(|choice| choice.effort.clone()))
        .filter(|level| levels.iter().any(|allowed| allowed == level));
    let source = if override_level.is_some() {
        rsia_protocol::EffortSourceView::SessionOverride
    } else {
        rsia_protocol::EffortSourceView::ModelDefault
    };
    EffortPickerData {
        levels,
        current,
        source,
    }
}

/// The catalogue row the session would run now: the local model override when
/// one is set, otherwise the catalogue's own current choice.
fn effective_choice<'a>(
    state: &TuiState,
    catalog: &'a ModelCatalogView,
) -> Option<&'a rsia_protocol::ModelChoiceView> {
    let pair = state.session_model.pair();
    pair.and_then(|(provider_id, model_id)| {
        catalog
            .choices
            .iter()
            .find(|choice| &choice.provider_id == provider_id && &choice.model == model_id)
    })
    .or(catalog.current.as_ref())
}

/// Reads the configured catalogue for `/model` and `/effort`.
async fn fetch_catalog(
    model: &CommandModel<'_>,
    sender: &SessionCommandSender,
) -> Result<ModelCatalogView, CatalogFailure> {
    if let Err(error) = require_attached(model) {
        return Err(CatalogFailure::Command(error));
    }
    let params = match serde_json::to_value(ConfigModelsParams {
        agent_id: model.state.session.agent_id.clone(),
    }) {
        Ok(params) => params,
        Err(error) => return Err(CatalogFailure::Decode(error)),
    };
    let value = match query(sender, "config.models", params).await {
        Ok(value) => value,
        Err(error) if method_unavailable(&error) => {
            return Err(CatalogFailure::Unavailable);
        }
        Err(error) => return Err(CatalogFailure::Client(error)),
    };
    serde_json::from_value::<ModelCatalogView>(value).map_err(CatalogFailure::Decode)
}

/// Why a catalogue read produced no picker.
enum CatalogFailure {
    /// A state check failed before any request, with its own note.
    Command(CommandError),
    /// The daemon does not serve `config.models`.
    Unavailable,
    /// The request failed for another reason.
    Client(ClientError),
    /// The reply or the params did not match the frozen view.
    Decode(serde_json::Error),
}

impl CatalogFailure {
    /// The one-line note `/effort` shows instead of a picker.
    fn into_command_error(self) -> CommandError {
        match self {
            Self::Command(error) => error,
            Self::Unavailable => CommandError::Unavailable("model catalog unavailable".to_string()),
            Self::Client(error) => {
                CommandError::Unavailable(format!("model catalog failed: {error}"))
            }
            Self::Decode(error) => {
                CommandError::Unavailable(format!("model catalog failed: invalid result: {error}"))
            }
        }
    }
}

/// `/config`: show the saved/applied publication without applying anything.
async fn execute_config(
    model: &CommandModel<'_>,
    sender: &SessionCommandSender,
) -> Result<CommandEffect, CommandError> {
    require_attached(model)?;
    let value = match query(sender, "config.status", json!({})).await {
        Ok(value) => value,
        Err(error) if method_unavailable(&error) => {
            return Ok(CommandEffect::Notice(
                "config status unavailable".to_string(),
            ));
        }
        Err(error) => return Ok(CommandEffect::AppendCard(error_card("config", &error))),
    };
    let view = match serde_json::from_value::<ConfigStatusView>(value) {
        Ok(view) => view,
        Err(error) => return Ok(CommandEffect::AppendCard(decode_error("config", error))),
    };
    Ok(CommandEffect::OpenPanel(PanelContent::info(
        PanelKind::Config,
        "config",
        config_panel_lines(&view),
    )))
}

/// Sends one query through the actor and resolves with its raw result.
async fn query(
    sender: &SessionCommandSender,
    method: &'static str,
    params: Value,
) -> Result<Value, ClientError> {
    let reply = sender.request(method, params, None);
    reply.await.unwrap_or(Err(ClientError::Closed))
}

/// The error card for a reply that did not match the frozen view.
fn decode_error(label: &str, error: serde_json::Error) -> LocalCard {
    card::error_card_text(label, &format!("invalid result: {error}"))
}

/// Refuses a query while the transport is not attached.
fn require_attached(model: &CommandModel<'_>) -> Result<(), CommandError> {
    if matches!(model.state.connection, ResumeStatus::Attached) {
        Ok(())
    } else {
        Err(CommandError::Unavailable("not connected".to_string()))
    }
}

/// Whether the daemon does not implement the query at all.
pub(crate) fn method_unavailable(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Server {
            code: ErrorCode::MethodNotFound | ErrorCode::NotImplemented,
            ..
        }
    )
}

/// `/help`: no argument opens the Help panel, one argument opens its detail.
fn execute_help(args: &[String]) -> Result<CommandEffect, CommandError> {
    let Some(name) = args.first() else {
        return Ok(CommandEffect::OpenHelp);
    };
    match rsia_command::resolve(name) {
        Some(descriptor) => Ok(CommandEffect::OpenPanel(PanelContent::info(
            PanelKind::HelpCommand,
            format!("help · {}", descriptor.name),
            rsia_command::command_detail_lines_for(descriptor),
        ))),
        None => Err(CommandError::UnknownCommand(name.clone())),
    }
}

/// `/copy [message|code]`: copy the newest assistant message or its last code
/// block.
///
/// Arity alone cannot reject a value here: `copy` accepts one optional
/// argument, so the permitted values are checked in this layer and reported
/// with the command's usage line.
pub fn execute_copy(
    args: &[String],
    model: &CommandModel<'_>,
) -> Result<CommandEffect, CommandError> {
    let format = match args.first().map(String::as_str) {
        None | Some("message") => CopyFormat::Markdown,
        Some("code") => CopyFormat::PlainText,
        Some(_) => {
            return Err(CommandError::BadArguments(
                "copy [message|code]".to_string(),
            ));
        }
    };
    let Some((_, streaming)) = last_assistant_message(model.state) else {
        return Err(CommandError::Unavailable(
            "No assistant message found".to_string(),
        ));
    };
    if streaming {
        return Err(CommandError::Unavailable(
            "Message is still streaming".to_string(),
        ));
    }
    let text = match format {
        CopyFormat::Markdown => copy_message_text(model.state)
            .ok_or_else(|| CommandError::Unavailable("No assistant message found".to_string()))?,
        CopyFormat::PlainText => copy_code_text(model.state, model.width)
            .ok_or_else(|| CommandError::Unavailable("No code block found".to_string()))?,
    };
    Ok(CommandEffect::Copy { text, format })
}

/// The original text of every `UiBlock::Text` in the newest assistant message
/// that has one, joined with a blank line.
///
/// Reasoning blocks are never copied: they are model-internal and the user
/// asked for the visible answer.
#[must_use]
pub fn copy_message_text(state: &TuiState) -> Option<String> {
    let (blocks, _) = last_assistant_message(state)?;
    let text = blocks
        .iter()
        .filter_map(|block| match block {
            UiBlock::Text(text) => Some(text.as_str()),
            UiBlock::Reasoning(_) => None,
        })
        .collect::<Vec<_>>()
        .join("\n\n");
    Some(clean_text(&text))
}

/// The content of the last fenced code block in the newest assistant message
/// that has a text block.
///
/// The blocks are rendered at the transcript content width, so the copy
/// targets match what the user sees. `width` is the whole frame width; the
/// surface padding is removed here.
#[must_use]
pub fn copy_code_text(state: &TuiState, width: u16) -> Option<String> {
    let (blocks, _) = last_assistant_message(state)?;
    let content_width = usize::from(width).saturating_sub(2 * SURFACE_PAD).max(1);
    let mut last = None;
    for block in blocks {
        let UiBlock::Text(text) = block else {
            continue;
        };
        for target in render_markdown(text, content_width).targets {
            if matches!(target.kind, CopyTargetKind::CodeBlock { .. }) {
                last = Some(target.content);
            }
        }
    }
    last
}

/// The newest assistant message carrying at least one text block, with its
/// streaming flag.
fn last_assistant_message(state: &TuiState) -> Option<(&[UiBlock], bool)> {
    state
        .page
        .nodes
        .iter()
        .rev()
        .find_map(|node| match &node.kind {
            UiNodeKind::AssistantMessage {
                blocks, streaming, ..
            } if blocks.iter().any(|block| matches!(block, UiBlock::Text(_))) => {
                Some((blocks.as_slice(), *streaming))
            }
            _ => None,
        })
}
