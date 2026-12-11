//! The `clap` declaration tree for `rsia` (p41.5, p41.12).
//!
//! [`super::command`] declares the semantic tree; this module keeps the shared
//! flags and the five deferred subtrees (`workspace`, `agent`, `channel`,
//! `cron`, `goal`) that still resolve through their own module. `clap` renders
//! `-h/--help` and `-V/--version` directly from these declarations; [`root`] is
//! the tree `parse_args` parses, with the deferred subtrees and the
//! `permissions` surface appended so help lists them. The converters replay the
//! parsed values onto the semantic command and [`super::GlobalArgs`], so a
//! semantic refusal keeps its own wording. A clap parse failure is printed by
//! clap and exits 2 (41.13).
use std::path::PathBuf;

use clap::ArgAction;

use super::{ApprovalPolicy, AuthorizationLifetimeArg};

/// rsia - local-first agent client
///
/// Run without a command to open the TUI.
#[derive(Debug, clap::Parser)]
#[command(name = "rsia", version)]
pub(crate) struct Args {
    #[command(flatten)]
    pub(crate) global: GlobalFlags,
    #[command(subcommand)]
    pub(crate) command: Option<super::Command>,
}

/// The twelve shared flags, accepted before or after a subcommand.
// Value flags repeat (`ArgAction::Append`) and keep a leading hyphen in their
// value; boolean flags count occurrences so the converter can reject a repeat
// with the project's own "given more than once" wording.
#[derive(Debug, clap::Args)]
pub(crate) struct GlobalFlags {
    /// connect to this daemon socket
    #[arg(long, global = true, action = ArgAction::Append, allow_hyphen_values = true, value_name = "path")]
    pub(crate) socket: Vec<PathBuf>,
    /// use this daemon data root
    ///
    /// Cannot be combined with --socket.
    #[arg(long, global = true, action = ArgAction::Append, allow_hyphen_values = true, value_name = "path")]
    pub(crate) root: Vec<PathBuf>,
    /// choose a workspace by name
    #[arg(long, global = true, action = ArgAction::Append, allow_hyphen_values = true, value_name = "name")]
    pub(crate) workspace: Vec<String>,
    /// tool approval policy (default: ask on a TTY, deny otherwise)
    #[arg(long, global = true, action = ArgAction::Append, allow_hyphen_values = true, value_name = "ask|deny|allow")]
    pub(crate) approval: Vec<ApprovalPolicy>,
    /// allow one tool under --approval deny (repeatable)
    #[arg(long, global = true, action = ArgAction::Append, allow_hyphen_values = true, value_name = "name")]
    pub(crate) allow_tool: Vec<String>,
    /// print one JSON value
    ///
    /// Implies --no-stream.
    #[arg(long, global = true, action = ArgAction::Count)]
    pub(crate) json: u8,
    /// print newline-delimited JSON (only ask and session attach accept it)
    ///
    /// Implies --stream.
    #[arg(long, global = true, action = ArgAction::Count)]
    pub(crate) ndjson: u8,
    /// print text without colour
    #[arg(long, global = true, action = ArgAction::Count)]
    pub(crate) plain: u8,
    /// print less
    #[arg(long, global = true, action = ArgAction::Count)]
    pub(crate) quiet: u8,
    /// print more
    #[arg(long, global = true, action = ArgAction::Count)]
    pub(crate) verbose: u8,
    /// disable colour
    #[arg(long, global = true, action = ArgAction::Count)]
    pub(crate) no_color: u8,
    /// do not start an installed daemon service from this command
    #[arg(long, global = true, action = ArgAction::Count)]
    pub(crate) no_start: u8,
}

/// `goal <show|clear> --session <id>`.
#[derive(Debug, clap::Parser)]
#[command(name = "goal", about = "show or clear a session's goal")]
pub(crate) struct GoalArgs {
    #[command(subcommand)]
    pub(crate) command: Option<GoalTree>,
}

/// The `goal` verbs.
#[derive(Debug, clap::Subcommand)]
pub(crate) enum GoalTree {
    /// show the session's goal
    Show(GoalSessionArgs),
    /// clear the session's goal
    Clear(GoalSessionArgs),
}

/// `goal show|clear --session <id>`.
#[derive(Debug, clap::Args)]
pub(crate) struct GoalSessionArgs {
    /// the session whose goal is read or cleared
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) session: Vec<String>,
}

/// `cron <list|add|show|edit|pause|resume|remove|run|runs|status> ...`.
#[derive(Debug, clap::Parser)]
#[command(name = "cron", about = "manage scheduled reminders")]
pub(crate) struct CronArgs {
    #[command(subcommand)]
    pub(crate) command: Option<CronTree>,
}

/// The `cron` verbs.
#[derive(Debug, clap::Subcommand)]
pub(crate) enum CronTree {
    /// list jobs, newest first
    List(CronListArgs),
    /// create a job
    Add(CronAddArgs),
    /// show one job, including its prompt
    Show(CronIdArgs),
    /// change a job with a compare-and-swap
    Edit(CronEditArgs),
    /// stop a job from firing
    Pause(CronIdArgs),
    /// let a job fire again
    Resume(CronIdArgs),
    /// delete a job
    Remove(CronIdArgs),
    /// fire a job now
    Run(CronIdArgs),
    /// list a job's runs, newest first
    Runs(CronRunsArgs),
    /// show the scheduler's health
    Status(CronStatusArgs),
}

/// The rule flags shared by `cron add` and `cron edit`.
///
/// Exactly one source is required; the converter enforces it with the CLI's
/// own wording.
#[derive(Debug, Default, PartialEq, clap::Args)]
pub(crate) struct CronRuleArgs {
    /// one absolute RFC 3339 instant
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "rfc3339")]
    pub(crate) at: Vec<String>,
    /// one instant this many seconds from now
    #[arg(long = "in", action = ArgAction::Append, allow_hyphen_values = true, value_name = "duration")]
    pub(crate) after: Vec<String>,
    /// a fixed interval, at least 60 seconds
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "duration")]
    pub(crate) every: Vec<String>,
    /// every day at this local time
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "HH:mm[:ss]")]
    pub(crate) daily: Vec<String>,
    /// every listed day (mon..sun) at this local time
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, num_args = 2, value_names = ["days", "HH:mm[:ss]"])]
    pub(crate) weekly: Vec<String>,
    /// a five-field cron expression
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "expression")]
    pub(crate) cron: Vec<String>,
    /// IANA time zone for --daily, --weekly, or --cron
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "zone")]
    pub(crate) tz: Vec<String>,
}

impl CronRuleArgs {
    /// Whether no rule flag was given.
    ///
    /// `--tz` alone counts as non-empty so `cron edit --tz ...` still reaches
    /// the rule error instead of being read as "no rule".
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    /// Whether a calendar rule can use a configured default time zone.
    #[must_use]
    pub(crate) fn needs_default_time_zone(&self) -> bool {
        self.tz.is_empty()
            && (!self.daily.is_empty() || !self.weekly.is_empty() || !self.cron.is_empty())
    }
}

/// `cron list [--status <status>] [--kind <agent|shell>] [--session <id>]
/// [--limit <n>] [--cursor <c>]`.
#[derive(Debug, clap::Args)]
pub(crate) struct CronListArgs {
    /// only return jobs in this state
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "status")]
    pub(crate) status: Vec<String>,
    /// only return jobs with this payload kind
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "agent|shell")]
    pub(crate) kind: Vec<String>,
    /// only return jobs owned by this session
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) session: Vec<String>,
    /// maximum rows to return, 1..=100
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "n")]
    pub(crate) limit: Vec<String>,
    /// resume after this cursor
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "cursor")]
    pub(crate) cursor: Vec<String>,
}

/// `cron add --title <t> <--prompt <p>|--command <c>> --session <id> <rule>
/// [--output-format <wrapped|raw>] [--timeout-seconds <n>] [--kind <agent|shell>]
/// [delivery] [--none] [--paused]`.
#[derive(Debug, Default, clap::Args)]
pub(crate) struct CronAddArgs {
    /// short label for the job
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "title")]
    pub(crate) title: Vec<String>,
    /// the reminder text sent when the job fires
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "prompt")]
    pub(crate) prompt: Vec<String>,
    /// the shell command sent when the job fires
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "command")]
    pub(crate) command: Vec<String>,
    /// how a shell job's output is wrapped: wrapped or raw
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "wrapped|raw")]
    pub(crate) output_format: Vec<String>,
    /// a shell job's timeout in seconds, 30..=3600
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "n")]
    pub(crate) timeout_seconds: Vec<String>,
    /// the payload kind, which must match --prompt or --command
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "agent|shell")]
    pub(crate) kind: Vec<String>,
    /// the session that owns the job
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) session: Vec<String>,
    #[command(flatten)]
    pub(crate) rule: CronRuleArgs,
    /// run in a child session; the result returns to the parent
    #[arg(long, action = ArgAction::Count)]
    pub(crate) isolated: u8,
    /// send to a channel conversation instead of a session
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) channel: Vec<String>,
    /// the channel peer to message
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "peer")]
    pub(crate) chat: Vec<String>,
    /// the configured bot that sends the message
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) bot: Vec<String>,
    /// deliver nowhere; shell jobs only
    #[arg(long, action = ArgAction::Count)]
    pub(crate) none: u8,
    /// create the job and then pause it with a second request
    #[arg(long, action = ArgAction::Count)]
    pub(crate) paused: u8,
}

/// `cron edit <job_id> --revision <n> [--title <t>] [--prompt <p>|--command <c>]
/// [--output-format <wrapped|raw>] [--timeout-seconds <n>] [--kind <agent|shell>] [rule]`.
#[derive(Debug, clap::Args)]
pub(crate) struct CronEditArgs {
    /// the job to change
    #[arg(value_name = "job_id", num_args = 0..)]
    pub(crate) words: Vec<String>,
    /// the revision last read
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "n")]
    pub(crate) revision: Vec<String>,
    /// new short label
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "title")]
    pub(crate) title: Vec<String>,
    /// new reminder text
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "prompt")]
    pub(crate) prompt: Vec<String>,
    /// the new shell command
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "command")]
    pub(crate) command: Vec<String>,
    /// how a shell job's output is wrapped: wrapped or raw
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "wrapped|raw")]
    pub(crate) output_format: Vec<String>,
    /// a shell job's timeout in seconds, 30..=3600
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "n")]
    pub(crate) timeout_seconds: Vec<String>,
    /// the payload kind, which must match --prompt or --command
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "agent|shell")]
    pub(crate) kind: Vec<String>,
    #[command(flatten)]
    pub(crate) rule: CronRuleArgs,
}

/// `cron show|pause|resume|remove|run <job_id>`.
#[derive(Debug, clap::Args)]
pub(crate) struct CronIdArgs {
    /// the job id
    #[arg(value_name = "job_id", num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `cron runs <job_id> [--limit <n>] [--cursor <c>]`.
#[derive(Debug, clap::Args)]
pub(crate) struct CronRunsArgs {
    /// the job id
    #[arg(value_name = "job_id", num_args = 0..)]
    pub(crate) words: Vec<String>,
    /// maximum rows to return, 1..=100
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "n")]
    pub(crate) limit: Vec<String>,
    /// resume after this cursor
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "cursor")]
    pub(crate) cursor: Vec<String>,
}

/// `cron status`.
#[derive(Debug, clap::Args)]
pub(crate) struct CronStatusArgs {}

/// `workspace [list|add|update|remove|reorder|name|authorize|write-authorization|revoke-write]`.
// The subcommand is optional so a bare `workspace` reaches the converter and
// keeps the CLI's own usage line instead of `clap`'s rendering.
#[derive(Debug, clap::Parser)]
#[command(name = "workspace", about = "manage registered workspaces")]
pub(crate) struct WorkspaceArgs {
    #[command(subcommand)]
    pub(crate) command: Option<WorkspaceTree>,
}

/// The `workspace` verbs.
#[derive(Debug, clap::Subcommand)]
pub(crate) enum WorkspaceTree {
    /// list workspaces; --current marks the active one
    List(WorkspaceListArgs),
    /// register a workspace directory
    Add(WorkspaceAddArgs),
    /// change a registered workspace
    Update(WorkspaceUpdateArgs),
    /// unregister a workspace
    Remove(WorkspaceRemoveArgs),
    /// set the list order
    Reorder(WorkspaceReorderArgs),
    /// rename a workspace
    Name(WorkspaceNameArgs),
    /// authorize a session or the workspace to write
    Authorize(WorkspaceAuthorizeArgs),
    /// report the workspace write authorization
    WriteAuthorization(WorkspaceWriteAuthorizationArgs),
    /// revoke the workspace write authorization
    RevokeWrite(WorkspaceRevokeWriteArgs),
}

/// `workspace list [--current]`.
#[derive(Debug, clap::Args)]
pub(crate) struct WorkspaceListArgs {
    /// mark the currently resolved workspace
    #[arg(long, action = ArgAction::Count)]
    pub(crate) current: u8,
    #[arg(hide = true, num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `workspace add <path> [--to <handle>|--id <id>] [--name <n>] [--mode <m>] [--trust <t>]`.
// Every value flag keeps a leading hyphen in its value, as the legacy parser did.
#[derive(Debug, clap::Args)]
pub(crate) struct WorkspaceAddArgs {
    /// add the path as an extra root of this workspace
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "handle")]
    pub(crate) to: Vec<String>,
    /// explicit workspace handle
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) id: Vec<String>,
    /// display name
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "name")]
    pub(crate) name: Vec<String>,
    /// root mode: ro or rw
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "ro|rw")]
    pub(crate) mode: Vec<String>,
    /// workspace trust: trusted or untrusted
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "trusted|untrusted")]
    pub(crate) trust: Vec<String>,
    /// directory to register
    #[arg(value_name = "path", num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `workspace update <handle> [--workspace-root <path>] [--mode <m>]
/// [--default-agent <id>] [--trust <t>]`.
#[derive(Debug, clap::Args)]
pub(crate) struct WorkspaceUpdateArgs {
    /// new workspace root
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "path")]
    pub(crate) workspace_root: Vec<String>,
    /// root mode: ro or rw
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "ro|rw")]
    pub(crate) mode: Vec<String>,
    /// default agent id
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) default_agent: Vec<String>,
    /// workspace trust: trusted or untrusted
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "trusted|untrusted")]
    pub(crate) trust: Vec<String>,
    /// workspace handle
    #[arg(value_name = "handle", num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `workspace remove <handle>`.
#[derive(Debug, clap::Args)]
pub(crate) struct WorkspaceRemoveArgs {
    /// workspace handle
    #[arg(value_name = "handle", num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `workspace reorder <handle>...`.
#[derive(Debug, clap::Args)]
pub(crate) struct WorkspaceReorderArgs {
    /// workspace handles in the new order
    #[arg(value_name = "handle", num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `workspace name <handle> <new-name>`.
#[derive(Debug, clap::Args)]
pub(crate) struct WorkspaceNameArgs {
    /// workspace handle and its new name
    #[arg(value_names = ["handle", "new-name"], num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `workspace authorize <handle> --for <session|workspace> [--expires-in <d>]
/// [--session <id>]`.
#[derive(Debug, clap::Args)]
pub(crate) struct WorkspaceAuthorizeArgs {
    /// how long the grant lasts: session or workspace
    #[arg(
        long = "for",
        value_enum,
        required = true,
        allow_hyphen_values = true,
        value_name = "session|workspace"
    )]
    pub(crate) lifetime: Option<AuthorizationLifetimeArg>,
    /// grant expiry: 30m, 12h, 7d, or seconds (workspace grants; default 7d)
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "duration")]
    pub(crate) expires_in: Vec<String>,
    /// session to grant; defaults to the connection's session
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) session: Vec<String>,
    /// workspace handle
    #[arg(value_name = "handle", num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `workspace write-authorization <handle> [--session <id>]`.
#[derive(Debug, clap::Args)]
pub(crate) struct WorkspaceWriteAuthorizationArgs {
    /// session whose grant to report; defaults to the connection's session
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) session: Vec<String>,
    /// workspace handle
    #[arg(value_name = "handle", num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `workspace revoke-write <handle> [--session <id>]`.
#[derive(Debug, clap::Args)]
pub(crate) struct WorkspaceRevokeWriteArgs {
    /// revoke this session's grant instead of the workspace grant
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) session: Vec<String>,
    /// workspace handle
    #[arg(value_name = "handle", num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `agent [list|create]`.
// The subcommand is optional so a bare `agent` reaches the converter and keeps
// the CLI's own usage line instead of `clap`'s rendering.
#[derive(Debug, clap::Parser)]
#[command(name = "agent", about = "create an Agent or list Agents")]
pub(crate) struct AgentArgs {
    #[command(subcommand)]
    pub(crate) command: Option<AgentTree>,
}

/// The `agent` verbs.
#[derive(Debug, clap::Subcommand)]
pub(crate) enum AgentTree {
    /// list Agents
    List(AgentListArgs),
    /// create an Agent by appending [agents.<id>] to config.toml
    Create(AgentCreateArgs),
}

/// `agent list [--bind-workspace <handle>]`.
#[derive(Debug, clap::Args)]
pub(crate) struct AgentListArgs {
    /// only list Agents bound to this workspace
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id|name|path")]
    pub(crate) bind_workspace: Vec<String>,
    #[arg(hide = true, num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `agent create <id> [--bind-workspace <handle>] [--personal] [--name <n>]
/// [--provider <p>] [--model <m>] [--preset <preset>]`.
// Every value flag keeps a leading hyphen in its value, as the legacy parser
// did; `--personal` counts occurrences so a repeat keeps the CLI's own wording.
// The `<id>` word is left for the converter, which also reports the
// `--personal`/`--bind-workspace` conflict.
#[derive(Debug, clap::Args)]
pub(crate) struct AgentCreateArgs {
    /// bind one registered workspace
    ///
    /// Omitting --bind-workspace leaves the Agent unbound and creates no Feishu
    /// bot.
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id|name|path")]
    pub(crate) bind_workspace: Vec<String>,
    /// builtin preset to apply (default: standard)
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id|name")]
    pub(crate) preset: Vec<String>,
    /// with --model: write the agent's model override
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) provider: Vec<String>,
    /// with --provider: write the agent's model override (model or alias)
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "model")]
    pub(crate) model: Vec<String>,
    /// display name; omitted, the config defaults to the id
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "text")]
    pub(crate) name: Vec<String>,
    /// create a personal agent
    ///
    /// Registers `workspaces/<id>/` under the data root, writes a personality
    /// draft, and sets `workspace_mode = fixed`.
    ///
    /// This flag cannot be combined with --bind-workspace.
    #[arg(long, action = ArgAction::Count)]
    pub(crate) personal: u8,
    /// agent id
    #[arg(value_name = "id", num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `channel [pending|approve|deny|bindings|set-tools|set-memory|member|set-key|clear-key|status]`.
// The subcommand is optional so a bare `channel` reaches the converter and
// keeps the CLI's own usage line instead of `clap`'s rendering.
#[derive(Debug, clap::Parser)]
#[command(
    name = "channel",
    about = "pair a conversation and manage group bindings"
)]
pub(crate) struct ChannelArgs {
    #[command(subcommand)]
    pub(crate) command: Option<ChannelTree>,
}

/// The `channel` verbs.
#[derive(Debug, clap::Subcommand)]
pub(crate) enum ChannelTree {
    /// list pairing requests awaiting approval
    Pending(ChannelPendingArgs),
    /// approve a request; a group prints a warning
    Approve(ChannelApproveArgs),
    /// deny a request
    Deny(ChannelDenyArgs),
    /// list bindings, one page at a time
    Bindings(ChannelBindingsArgs),
    /// change a group's tool posture
    SetTools(ChannelSetToolsArgs),
    /// allow or stop memory recall in a group
    SetMemory(ChannelSetMemoryArgs),
    /// manage a group's members
    Member(ChannelMemberArgs),
    /// set or rotate one bot's managed credential
    SetKey(ChannelSetKeyArgs),
    /// delete one bot's managed credential
    ClearKey(ChannelClearKeyArgs),
    /// show one line per configured bot
    Status(ChannelStatusArgs),
}

/// `channel pending [--channel <id>] [--bot <bot_id>]`.
#[derive(Debug, clap::Args)]
pub(crate) struct ChannelPendingArgs {
    /// only pairing requests for this channel
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) channel: Vec<String>,
    /// only pairing requests for this bot
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) bot: Vec<String>,
    #[arg(hide = true, num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `channel approve <pending_id|code> [--bot <id>] [--owner <open_id>]
/// [--group-tools <profile>] [--shared-dir <rel>] [--memory <on|off>]`.
#[derive(Debug, clap::Args)]
pub(crate) struct ChannelApproveArgs {
    /// only this bot
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) bot: Vec<String>,
    /// owner open_id for a group approval
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "open_id")]
    pub(crate) owner: Vec<String>,
    /// group tool profile: inherit, read_only, or none
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "profile")]
    pub(crate) group_tools: Vec<String>,
    /// shared directory relative to the workspace root (read_only only)
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "rel")]
    pub(crate) shared_dir: Vec<String>,
    /// allow memory recall in the group: on or off
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "on|off")]
    pub(crate) memory: Vec<String>,
    /// pairing id or code
    #[arg(value_name = "pending_id|code", num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `channel deny <pending_id|code> [--bot <bot_id>]`.
#[derive(Debug, clap::Args)]
pub(crate) struct ChannelDenyArgs {
    /// only this bot
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) bot: Vec<String>,
    /// pairing id or code
    #[arg(value_name = "pending_id|code", num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `channel bindings [--channel <id>] [--bot <id>] [--cursor <id>]`.
#[derive(Debug, clap::Args)]
pub(crate) struct ChannelBindingsArgs {
    /// only this channel
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) channel: Vec<String>,
    /// only this bot
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) bot: Vec<String>,
    /// resume from this binding cursor
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "binding_id")]
    pub(crate) cursor: Vec<String>,
    #[arg(hide = true, num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `channel set-tools <binding_id> --group-tools <profile> [--shared-dir <rel>]`.
#[derive(Debug, clap::Args)]
pub(crate) struct ChannelSetToolsArgs {
    /// group tool profile: inherit, read_only, or none
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "profile")]
    pub(crate) group_tools: Vec<String>,
    /// shared directory relative to the workspace root (read_only only)
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "rel")]
    pub(crate) shared_dir: Vec<String>,
    /// binding id
    #[arg(value_name = "binding_id", num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `channel set-memory <binding_id> --memory <on|off>`.
#[derive(Debug, clap::Args)]
pub(crate) struct ChannelSetMemoryArgs {
    /// allow or stop memory recall: on or off
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "on|off")]
    pub(crate) memory: Vec<String>,
    /// binding id
    #[arg(value_name = "binding_id", num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `channel member [list|add|remove|set-role] ...`.
#[derive(Debug, clap::Args)]
pub(crate) struct ChannelMemberArgs {
    #[command(subcommand)]
    pub(crate) command: Option<ChannelMemberTree>,
}

/// The `channel member` verbs. Each takes positional words for the converter.
#[derive(Debug, clap::Subcommand)]
pub(crate) enum ChannelMemberTree {
    /// list a group's members
    List(ChannelMemberListArgs),
    /// admit a member
    Add(ChannelMemberAddArgs),
    /// remove a member
    Remove(ChannelMemberRemoveArgs),
    /// change a member's role
    SetRole(ChannelMemberSetRoleArgs),
}

/// `channel member list <binding_id>`.
#[derive(Debug, clap::Args)]
pub(crate) struct ChannelMemberListArgs {
    /// binding id
    #[arg(value_name = "binding_id", num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `channel member add <binding_id> <open_id> [--display <name>]`.
#[derive(Debug, clap::Args)]
pub(crate) struct ChannelMemberAddArgs {
    /// local display name; not sent to the channel
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "name")]
    pub(crate) display: Vec<String>,
    /// binding id and the member's open_id
    #[arg(value_names = ["binding_id", "open_id"], num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `channel member remove <binding_id> <open_id>`.
#[derive(Debug, clap::Args)]
pub(crate) struct ChannelMemberRemoveArgs {
    /// binding id and the member's open_id
    #[arg(value_names = ["binding_id", "open_id"], num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `channel member set-role <binding_id> <open_id> <owner|member>`.
#[derive(Debug, clap::Args)]
pub(crate) struct ChannelMemberSetRoleArgs {
    /// binding id, the member's open_id, and the new role
    #[arg(value_names = ["binding_id", "open_id", "owner|member"], num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `channel set-key <channel> <bot_id> [--value <secret> | --from-env <NAME>]`.
#[derive(clap::Args)]
pub(crate) struct ChannelSetKeyArgs {
    /// the literal value; it enters shell history (prefer --from-env or the prompt)
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "secret")]
    pub(crate) value: Vec<String>,
    /// read the value from this environment variable
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "NAME")]
    pub(crate) from_env: Vec<String>,
    /// channel id and bot id
    #[arg(value_names = ["channel", "bot_id"], num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `channel clear-key <channel> <bot_id>`.
#[derive(Debug, clap::Args)]
pub(crate) struct ChannelClearKeyArgs {
    /// channel id and bot id
    #[arg(value_names = ["channel", "bot_id"], num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `Debug` prints the inline value as `[redacted]`, so a future `{:?}` on the
/// command tree cannot leak a credential.
impl std::fmt::Debug for ChannelSetKeyArgs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ChannelSetKeyArgs")
            .field("value", &self.value.first().map(|_| "[redacted]"))
            .field("from_env", &self.from_env)
            .field("words", &self.words)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::ChannelSetKeyArgs;

    #[test]
    fn the_set_key_args_debug_never_prints_the_value() {
        let args = ChannelSetKeyArgs {
            value: vec!["super-secret-token".to_owned()],
            from_env: Vec::new(),
            words: vec!["feishu".to_owned(), "work".to_owned()],
        };
        let rendered = format!("{args:?}");
        assert!(!rendered.contains("super-secret-token"), "{rendered}");
        assert!(rendered.contains("[redacted]"), "{rendered}");
    }
}

/// `channel status`.
#[derive(Debug, clap::Args)]
pub(crate) struct ChannelStatusArgs {
    #[arg(hide = true, num_args = 0..)]
    pub(crate) words: Vec<String>,
}

// The `permissions` surface is declared for help rendering only. Every request
// that reaches `parse_args`, including one after shared flags, is routed to
// `parse_permissions` before `clap`, so this declaration is never parsed from.
//
/// manage persistent permission rules
#[derive(Debug, clap::Parser)]
#[command(name = "permissions")]
pub(crate) struct PermissionsArgs {
    #[command(subcommand)]
    #[allow(dead_code)] // declared for help rendering; never read
    pub(crate) command: Option<PermissionsTree>,
}

/// The `permissions` verbs.
#[derive(Debug, clap::Subcommand)]
pub(crate) enum PermissionsTree {
    /// list permission rules
    List(PermissionsListArgs),
    /// add one rule
    Add(PermissionsAddArgs),
    /// revoke rules
    Revoke(PermissionsRevokeArgs),
}

/// `permissions list [--scope project|user] [--session <id>]`.
#[derive(Debug, clap::Args)]
pub(crate) struct PermissionsListArgs {
    /// restrict to this scope: project or user
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "project|user")]
    pub(crate) scope: Vec<String>,
    /// list the session grants of this session
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) session: Vec<String>,
    #[arg(hide = true, num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// `permissions add [--scope project|user] [--effect allow|ask|deny]
/// (-- <words...> | --allow-path <path> [--write] | --tool <tool_id>)`.
#[derive(Debug, clap::Args)]
pub(crate) struct PermissionsAddArgs {
    /// match one path
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "path")]
    pub(crate) allow_path: Vec<String>,
    /// allow writes for the path rule
    #[arg(long, action = ArgAction::Count)]
    pub(crate) write: u8,
    /// rule effect: allow, ask, or deny
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "allow|ask|deny")]
    pub(crate) effect: Vec<String>,
    /// scope of the rule: project or user
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "project|user")]
    pub(crate) scope: Vec<String>,
    /// pre-authorize one exact tool id
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "tool_id")]
    pub(crate) tool: Vec<String>,
    /// the rule words, verbatim, after a literal `--`
    #[arg(last = true, value_name = "words", num_args = 1..)]
    pub(crate) words: Vec<String>,
}

/// `permissions revoke <id|last> [--all] [--scope project|user] [--session <id>]`.
#[derive(Debug, clap::Args)]
pub(crate) struct PermissionsRevokeArgs {
    /// revoke every rule in the scope
    #[arg(long, action = ArgAction::Count)]
    pub(crate) all: u8,
    /// scope to revoke from: project or user
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "project|user")]
    pub(crate) scope: Vec<String>,
    /// revoke the session grants of this session
    #[arg(long, action = ArgAction::Append, allow_hyphen_values = true, value_name = "id")]
    pub(crate) session: Vec<String>,
    /// rule id, or last
    #[arg(value_name = "id|last", num_args = 0..)]
    pub(crate) words: Vec<String>,
}

/// The single declaration for parsing and help: the semantic tree plus the
/// five deferred subtrees and the `permissions` surface. `parse_args` parses
/// through this, so `--help` lists every command and `rsia help <command>`
/// works. `permissions` stays outside the parse tree (41.5 §3.4); 41.11 only
/// changes its grammar, so this render-only declaration and the help bridge
/// remain.
pub(crate) fn root() -> clap::Command {
    <Args as clap::CommandFactory>::command()
        .subcommand(<WorkspaceArgs as clap::CommandFactory>::command().display_order(8))
        .subcommand(<AgentArgs as clap::CommandFactory>::command().display_order(9))
        .subcommand(<ChannelArgs as clap::CommandFactory>::command().display_order(13))
        .subcommand(<CronArgs as clap::CommandFactory>::command().display_order(14))
        .subcommand(<GoalArgs as clap::CommandFactory>::command().display_order(15))
        .subcommand(<PermissionsArgs as clap::CommandFactory>::command().display_order(19))
}
