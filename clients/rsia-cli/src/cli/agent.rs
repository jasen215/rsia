//! Parsing for `rsia agent ...` (spec 143.1 §3.1, §3.2, §3.3).
//!
//! The command surface is deliberately one explicit binding: `--bind-workspace`
//! names a registered Workspace to bind, and omitting it leaves the Agent
//! unbound. `--personal` (spec 143.2) selects the personal-agent setup
//! instead, registering the internal `workspaces/<id>/` root; the two are
//! mutually exclusive.

use rsia_protocol::{AgentId, PresetId};

use super::UsageError;
use super::entry::{reject_ndjson, unknown_argument};
use super::global::{GlobalArgs, flag_once, one};
use super::tree;

/// One `agent` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentCommand {
    /// `agent list [--bind-workspace <handle>] [flags]`.
    List {
        /// Filter by `default_workspace_id`; omitted lists every Agent.
        workspace: Option<String>,
        /// The connection flags shared by every command.
        connection: GlobalArgs,
    },
    /// `agent create <id> [options] [flags]`.
    Create(AgentCreateOptions),
}

/// The parsed `agent create` command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCreateOptions {
    /// The Agent slug, which is also the `[agents.<id>]` table name.
    pub id: AgentId,
    /// The display name; omitted, the config defaults to the id.
    pub name: Option<String>,
    /// The registered Workspace to bind; omitted leaves the Agent unbound.
    pub workspace: Option<String>,
    /// Build a personal Agent (spec 143.2); exclusive with `workspace`.
    pub personal: bool,
    /// The provider entry id, given together with `model`.
    pub provider: Option<String>,
    /// The model string, given together with `provider`.
    pub model: Option<String>,
    /// The builtin preset name or preset id; default `standard`.
    pub preset: Option<PresetId>,
    /// The connection flags shared by every command.
    pub connection: GlobalArgs,
}

fn usage() -> UsageError {
    UsageError::new("usage: rsia agent <list|create> [options]")
}

/// Resolve a declared `agent` subtree into its semantic command.
pub(crate) fn resolve(
    args: tree::AgentArgs,
    connection: GlobalArgs,
) -> Result<AgentCommand, UsageError> {
    let Some(command) = args.command else {
        return Err(usage());
    };
    from_tree(command, connection)
}

/// Turn a parsed `agent` subcommand into the CLI's [`AgentCommand`].
pub(crate) fn from_tree(
    command: tree::AgentTree,
    connection: GlobalArgs,
) -> Result<AgentCommand, UsageError> {
    match command {
        tree::AgentTree::List(args) => {
            if let Some(word) = args.words.first() {
                return Err(unknown_argument(word));
            }
            let workspace = one(args.bind_workspace, "--bind-workspace")?;
            reject_ndjson(&connection)?;
            Ok(AgentCommand::List {
                workspace,
                connection,
            })
        }
        tree::AgentTree::Create(args) => {
            let workspace = one(args.bind_workspace, "--bind-workspace")?;
            let personal = flag_once(args.personal, "--personal")?;
            let name = one(args.name, "--name")?;
            if let Some(value) = &name {
                validate_name(value)?;
            }
            let provider = one(args.provider, "--provider")?;
            let model = one(args.model, "--model")?;
            let preset = match one(args.preset, "--preset")? {
                None => None,
                Some(value) => Some(preset_id(&value)?),
            };
            let mut words = args.words.into_iter();
            let Some(word) = words.next() else {
                // Report the conflict as an unknown operand rather than a new
                // usage message, so both argument orders exit 2 through one
                // code path.
                if personal && workspace.is_some() {
                    return Err(unknown_argument("--bind-workspace"));
                }
                return Err(usage());
            };
            let id = parse_agent_id(&word)?;
            if words.next().is_some() {
                return Err(usage());
            }
            // Report the conflict as an unknown operand rather than a new
            // usage message, so both argument orders exit 2 through one code
            // path.
            if personal && workspace.is_some() {
                return Err(unknown_argument("--bind-workspace"));
            }
            if provider.is_some() != model.is_some() {
                return Err(UsageError::new(
                    "--provider and --model must be given together",
                ));
            }
            reject_ndjson(&connection)?;
            Ok(AgentCommand::Create(AgentCreateOptions {
                id,
                name,
                workspace,
                personal,
                provider,
                model,
                preset,
                connection,
            }))
        }
    }
}

/// Validate the display name: non-empty, already trimmed, and control-free.
///
/// Quotes and backslashes are allowed; `toml_edit` escapes them on write.
fn validate_name(value: &str) -> Result<(), UsageError> {
    if value.is_empty() || value.trim() != value || value.chars().any(char::is_control) {
        return Err(UsageError::new(
            "--name must be non-empty, trimmed, and free of control characters",
        ));
    }
    Ok(())
}

/// Map a preset name or id to the typed id, with the parser's message.
fn preset_id(value: &str) -> Result<PresetId, UsageError> {
    PresetId::from_builtin_name(value)
        .or_else(|| PresetId::parse(value).ok())
        .ok_or_else(|| UsageError::new("--preset must be a preset id or a builtin name"))
}

/// Parse the positional `<id>` with the same suggestion the init command uses.
fn parse_agent_id(value: &str) -> Result<AgentId, UsageError> {
    super::value::agent_id(value).map_err(UsageError::new)
}
