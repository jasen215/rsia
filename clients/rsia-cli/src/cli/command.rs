//! The single command model: clap declarations that produce business values.

use std::path::PathBuf;

use clap::ArgAction;
use rsia_client::permissions::PermissionsRequest;
use rsia_protocol::{AddDirParams, AgentId};

use super::global::GlobalArgs;
use super::{
    AgentCommand, ChannelCommand, CronCommand, GoalCommand, TrustCommand, WorkspaceCommand,
    WriteAuthCommand,
};

/// One parsed command.
///
/// The five deferred subtrees (`workspace`, `agent`, `channel`, `cron`, `goal`)
/// are declared but skipped: `parse_args` resolves them through each module's
/// `resolve`, so their payload stays in [`super::tree`].
#[derive(Debug, Clone, PartialEq, Eq, clap::Subcommand)]
pub enum Command {
    /// create config.toml and register a workspace
    #[command(display_order = 1)]
    Init {
        #[command(flatten)]
        options: InitOptions,
    },
    /// run one turn and print the reply
    ///
    /// The prompt is the joined non-flag words.
    #[command(display_order = 2)]
    Ask {
        /// the prompt words
        #[arg(value_name = "prompt", num_args = 0..)]
        words: Vec<String>,
        /// stream deltas as they arrive (default)
        #[arg(long, action = ArgAction::Count)]
        stream: u8,
        /// wait for the complete reply
        #[arg(long, action = ArgAction::Count)]
        no_stream: u8,
        /// add a turn-scoped root; read-only unless :rw (repeatable)
        #[arg(long = "add-dir", action = ArgAction::Append, allow_hyphen_values = true, value_name = "path", value_parser = crate::cli::value::add_dir)]
        add_dirs: Vec<AddDirParams>,
        /// attach a local file to the turn (repeatable)
        #[arg(long = "attach", action = ArgAction::Append, allow_hyphen_values = true, value_name = "path")]
        attachments: Vec<PathBuf>,
        #[arg(skip)]
        connection: GlobalArgs,
    },
    /// interactive line-mode chat
    ///
    /// A TTY starts an installed daemon service before connecting; pass
    /// --no-start to opt out.
    #[command(display_order = 3)]
    Chat {
        #[arg(skip)]
        connection: GlobalArgs,
    },
    /// full-screen terminal UI
    ///
    /// Requires an interactive terminal on stdin. --json, --ndjson, and --plain
    /// are rejected. A TTY starts an installed daemon service before connecting;
    /// pass --no-start to opt out.
    #[command(display_order = 4)]
    Tui {
        #[arg(skip)]
        connection: GlobalArgs,
    },
    /// show daemon health and the lock record
    #[command(display_order = 5)]
    Status {
        #[arg(skip)]
        connection: GlobalArgs,
    },
    /// diagnose the local installation
    ///
    /// By default, each check prints as `<status> <name> <detail>`. Statuses
    /// are `ok`, `warn`, `fail`, and `unavailable`; `warn` never changes the
    /// exit code. After the checks run, a `fail` exits 1; otherwise a `socket`
    /// check reporting `unavailable` exits 3; otherwise 0. Every failure names
    /// a copyable repair command.
    #[command(display_order = 6)]
    Doctor {
        #[arg(skip)]
        connection: GlobalArgs,
    },
    /// list, attach to, remove, or restore sessions
    #[command(display_order = 7)]
    Session {
        #[command(subcommand)]
        command: Option<SessionCommand>,
        #[arg(skip)]
        connection: GlobalArgs,
    },
    /// manage registered workspaces
    #[command(skip)]
    Workspace(WorkspaceCommand),
    /// inspect or set workspace trust
    #[command(skip)]
    Trust(TrustCommand),
    /// grant, inspect, or revoke workspace write authorization
    #[command(skip)]
    WriteAuth(WriteAuthCommand),
    /// create an Agent or list Agents
    #[command(skip)]
    Agent(AgentCommand),
    /// test a model or manage provider credentials
    // A bare `provider` is a clap error, not a help request (41.13).
    #[command(display_order = 10, arg_required_else_help = false)]
    Provider {
        #[command(subcommand)]
        command: ProviderCommand,
        #[arg(skip)]
        connection: GlobalArgs,
    },
    /// inspect or publish configuration
    #[command(display_order = 11)]
    Config {
        #[command(subcommand)]
        command: Option<ConfigCommand>,
        #[arg(skip)]
        connection: GlobalArgs,
    },
    /// list the skills the daemon sees
    #[command(display_order = 12)]
    Skills {
        #[command(subcommand)]
        command: Option<SkillsCommand>,
        #[arg(skip)]
        connection: GlobalArgs,
    },
    /// pair a conversation and manage group bindings
    #[command(skip)]
    Channel {
        command: ChannelCommand,
        connection: GlobalArgs,
    },
    /// manage scheduled reminders
    #[command(skip)]
    Cron {
        command: CronCommand,
        connection: GlobalArgs,
    },
    /// show or clear a session's goal
    #[command(skip)]
    Goal(GoalCommand),
    /// sign in to an MCP server over OAuth
    // A bare `mcp` is a clap error, not a help request (41.13).
    #[command(display_order = 18, arg_required_else_help = false)]
    Mcp {
        #[command(subcommand)]
        command: McpCommand,
        #[arg(skip)]
        connection: GlobalArgs,
    },
    /// run the daemon or control it through the installed service
    #[command(display_order = 16, arg_required_else_help = false)]
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
        #[arg(skip)]
        connection: GlobalArgs,
    },
    /// install, remove, or control the user service
    #[command(display_order = 17, arg_required_else_help = false)]
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
        #[arg(skip)]
        connection: GlobalArgs,
    },
    #[command(skip)]
    Permissions {
        request: PermissionsRequest,
        connection: GlobalArgs,
    },
}

impl Command {
    /// Copy the parsed shared flags into the variant that owns them.
    pub(crate) fn inject_connection(&mut self, connection: GlobalArgs) {
        match self {
            Self::Init { options } => options.connection = connection,
            Self::Ask {
                connection: slot, ..
            }
            | Self::Chat { connection: slot }
            | Self::Tui { connection: slot }
            | Self::Status { connection: slot }
            | Self::Doctor { connection: slot }
            | Self::Session {
                connection: slot, ..
            }
            | Self::Provider {
                connection: slot, ..
            }
            | Self::Config {
                connection: slot, ..
            }
            | Self::Skills {
                connection: slot, ..
            }
            | Self::Mcp {
                connection: slot, ..
            }
            | Self::Daemon {
                connection: slot, ..
            }
            | Self::Service {
                connection: slot, ..
            } => *slot = connection,
            Self::Workspace(_)
            | Self::Trust(_)
            | Self::WriteAuth(_)
            | Self::Agent(_)
            | Self::Channel { .. }
            | Self::Cron { .. }
            | Self::Goal(_)
            | Self::Permissions { .. } => {}
        }
    }
}

/// The parsed `rsia init` command line.
#[derive(Debug, Clone, Default, PartialEq, Eq, clap::Args)]
pub struct InitOptions {
    /// never read stdin; require every value as a flag
    #[arg(long, action = ArgAction::Count)]
    pub non_interactive: u8,
    /// print the setup plan and exit without writing
    #[arg(long, action = ArgAction::Count)]
    pub check: u8,
    /// overwrite a differing config.toml
    #[arg(long, action = ArgAction::Count)]
    pub force: u8,
    /// record that the deployment needs no provider secret
    #[arg(long, action = ArgAction::Count)]
    pub no_secret: u8,
    /// builtin preset to apply (standard or minimal)
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id|name")]
    pub preset: Vec<String>,
    /// provider entry id
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub provider: Vec<String>,
    /// default model
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "model")]
    pub model: Vec<String>,
    /// OpenAI-compatible base URL
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "url")]
    pub base_url: Vec<String>,
    /// provider secret reference
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "ref")]
    pub secret_ref: Vec<String>,
    /// agent display name
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "name")]
    pub agent_name: Vec<String>,
    /// agent id (default: derived from the display name)
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id", value_parser = crate::cli::value::agent_id)]
    pub agent_id: Vec<AgentId>,
    /// directory to register as the default workspace
    // The field is named `workspace`, but clap's arg id must stay
    // `workspace-root`: the global `--workspace` already owns the
    // `workspace` id, and clap panics when two args share one id.
    #[arg(id = "workspace-root", long = "workspace-root", action = ArgAction::Append, allow_hyphen_values = true, value_name = "path")]
    pub workspace: Vec<PathBuf>,
    #[arg(skip)]
    pub connection: GlobalArgs,
}

/// One `session` subcommand.
#[derive(Debug, Clone, PartialEq, Eq, clap::Subcommand)]
pub enum SessionCommand {
    /// list sessions; --all includes archived
    List {
        /// include archived sessions
        #[arg(long, action = ArgAction::Count)]
        all: u8,
        /// resume from this cursor
        #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "c")]
        cursor: Vec<String>,
        #[arg(hide = true, num_args = 0..)]
        words: Vec<String>,
    },
    /// attach and replay from a sequence (default 1)
    Attach {
        /// start replaying from this sequence
        #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "n", value_parser = crate::cli::value::from_seq)]
        from_seq: Vec<u64>,
        /// session id
        #[arg(value_name = "id", num_args = 0..)]
        words: Vec<String>,
    },
    /// remove a session
    Rm {
        /// session id
        #[arg(value_name = "id", num_args = 0..)]
        words: Vec<String>,
    },
    /// restore a removed session
    Restore {
        /// session id
        #[arg(value_name = "id", num_args = 0..)]
        words: Vec<String>,
    },
}

impl SessionCommand {
    /// The replay start sequence of `attach`: `--from-seq`, else 1.
    #[must_use]
    pub fn start_sequence(&self) -> u64 {
        match self {
            Self::Attach { from_seq, .. } => from_seq.first().copied().unwrap_or(1),
            _ => 1,
        }
    }
}

/// The `provider` verbs.
#[derive(Debug, Clone, PartialEq, Eq, clap::Subcommand)]
pub enum ProviderCommand {
    /// list the providers declared in config.toml
    List {
        /// print the built-in provider template catalog
        #[arg(long, action = ArgAction::Count)]
        template: u8,
        #[arg(hide = true, num_args = 0..)]
        words: Vec<String>,
    },
    /// switch the deployment default provider and model
    Default {
        /// model or alias to make the deployment default
        #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "m", required = true)]
        model: Vec<String>,
        /// provider id
        #[arg(value_name = "provider_id")]
        provider_id: String,
    },
    /// send one request and print the verdict
    Test {
        /// provider id to test
        #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
        provider: Vec<String>,
        /// model to test
        #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "m")]
        model: Vec<String>,
        #[arg(hide = true, num_args = 0..)]
        words: Vec<String>,
    },
    /// start an OAuth login for this provider
    Login {
        /// provider id
        #[arg(value_name = "provider_id")]
        provider_id: String,
        /// use the device authorization flow
        #[arg(long, action = ArgAction::Count)]
        device: u8,
    },
    /// delete a stored OAuth session
    Logout {
        /// provider id
        #[arg(value_name = "provider_id")]
        provider_id: String,
    },
    /// create a provider definition and optionally its credential
    ///
    /// The template id comes from `rsia provider list --template`; `custom`
    /// takes a hand-written --base-url. An inline --api-key value is visible in
    /// the shell history; omit the value to read a masked line instead.
    Add {
        /// template id from `rsia provider list --template`, or `custom`
        #[arg(value_name = "template_id")]
        template_id: Option<String>,
        /// model id written as one [[providers.models]] row
        #[arg(long, value_name = "m")]
        model: String,
        /// override the template base_url (required for `custom`)
        #[arg(long, value_name = "url")]
        base_url: Option<String>,
        /// API key; pass it inline (visible in shell history) or omit the value to prompt
        #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "sk-...")]
        api_key: Option<String>,
        /// read the value from this environment variable
        #[arg(long, value_name = "NAME")]
        from_env: Option<String>,
        /// record that the endpoint needs no credential
        #[arg(long, action = ArgAction::Count)]
        no_secret: u8,
        /// select the encrypted store explicitly (already the default)
        #[arg(long, action = ArgAction::Count)]
        store: u8,
        /// write the value to the OS keychain instead of the encrypted store
        #[arg(long, action = ArgAction::Count)]
        keychain: u8,
        /// also make this provider/model the deployment default
        #[arg(long, action = ArgAction::Count)]
        set_default: u8,
    },
    /// replace the stored credential value, leaving the definition unchanged
    SetKey {
        /// provider id
        #[arg(value_name = "provider_id")]
        provider_id: String,
        /// API key; pass it inline (visible in shell history) or omit the value to prompt
        #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "sk-...")]
        api_key: Option<String>,
        /// read the value from this environment variable
        #[arg(long, value_name = "NAME")]
        from_env: Option<String>,
    },
    /// delete the stored credential, idempotently
    ClearKey {
        /// provider id
        #[arg(value_name = "provider_id")]
        provider_id: String,
    },
    /// delete a provider definition and clear its credential
    Remove {
        /// provider id
        #[arg(value_name = "provider_id")]
        provider_id: String,
    },
}

/// The `config` verbs. None takes a positional.
#[derive(Debug, Clone, PartialEq, Eq, clap::Subcommand)]
pub enum ConfigCommand {
    /// print the resolved config.toml path
    Path,
    /// show the saved and applied generations
    Status,
    /// validate config.toml without applying it
    Validate,
    /// publish config.toml to the daemon
    Apply,
}

/// The `skills` verbs.
#[derive(Debug, Clone, PartialEq, Eq, clap::Subcommand)]
pub enum SkillsCommand {
    /// list the skills the daemon sees, one canonical name per line
    ///
    /// --json and --ndjson are rejected.
    List,
}

/// One `mcp` subcommand.
///
/// `Debug` is written by hand: `SetKey` holds a literal token, and a derived
/// rendering would put it in any log line that formats the command.
#[derive(Clone, PartialEq, Eq, clap::Subcommand)]
pub enum McpCommand {
    /// start an OAuth login and wait for the authorization
    Login {
        /// paste the callback URL by hand instead of opening a browser
        #[arg(long, action = ArgAction::Count)]
        manual: u8,
        /// configured server name
        #[arg(value_name = "server")]
        server: String,
    },
    /// write or rotate one server's static bearer token
    SetKey {
        /// the literal token; it enters shell history (prefer --from-env or the prompt)
        #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "token")]
        value: Option<String>,
        /// read the token from this environment variable
        #[arg(long, value_name = "NAME")]
        from_env: Option<String>,
        /// configured server name
        #[arg(value_name = "server")]
        server: String,
    },
    /// delete one server's stored bearer token, idempotently
    ClearKey {
        /// configured server name
        #[arg(value_name = "server")]
        server: String,
    },
    /// forget one server's stored OAuth session, keeping its static token
    Logout {
        /// configured server name
        #[arg(value_name = "server")]
        server: String,
    },
}

impl std::fmt::Debug for McpCommand {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Login { manual, server } => formatter
                .debug_struct("Login")
                .field("manual", manual)
                .field("server", server)
                .finish(),
            Self::SetKey {
                value,
                from_env,
                server,
            } => formatter
                .debug_struct("SetKey")
                .field("value", &value.as_ref().map(|_| "[redacted]"))
                .field("from_env", from_env)
                .field("server", server)
                .finish(),
            Self::ClearKey { server } => formatter
                .debug_struct("ClearKey")
                .field("server", server)
                .finish(),
            Self::Logout { server } => formatter
                .debug_struct("Logout")
                .field("server", server)
                .finish(),
        }
    }
}

/// The `daemon` verbs (spec 42 §3 rule 4, spec 185).
#[derive(Debug, Clone, PartialEq, Eq, clap::Subcommand)]
pub enum DaemonCommand {
    /// run the daemon in this process (the service unit entry point)
    Run {
        /// run in the foreground (required)
        #[arg(long, action = ArgAction::Count)]
        foreground: u8,
    },
    /// start the installed service unit
    Start,
    /// stop then start the installed service unit
    Restart,
    /// stop the installed service unit
    Stop {
        /// send SIGKILL before stopping
        #[arg(long, action = ArgAction::Count)]
        force: u8,
    },
    /// collect unreferenced blobs while the daemon is stopped
    Gc {
        /// report what would be removed without deleting
        #[arg(long, action = ArgAction::Count)]
        dry_run: u8,
    },
}

/// The `service` verbs (spec 42 §3 rule 3, §4).
#[derive(Debug, Clone, PartialEq, Eq, clap::Subcommand)]
pub enum ServiceCommand {
    /// write and start the user service unit
    Install {
        /// install a user service (the default)
        #[arg(long, action = ArgAction::Count)]
        user: u8,
        /// print the manual system-service steps instead of writing them
        #[arg(long, action = ArgAction::Count)]
        system: u8,
        /// overwrite an existing unit
        #[arg(long, action = ArgAction::Count)]
        force: u8,
    },
    /// stop the service and remove its unit
    Uninstall,
    /// start the installed unit
    Start,
    /// stop the installed unit
    Stop,
}
