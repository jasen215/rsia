//! The typed schema of the deployment document (spec 28 §3).

use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use rsia_core_domain_imports::*;

use rsia_extension::GitAuthor;
use rsia_protocol::{AgentId, PresetId, RouteCapability, WorkspaceId};
use url::{Host, Url};

use super::tui::TuiConfig;
use super::{ConfigError, SecretSource, is_valid_env_name};
use crate::context::budget::{BudgetRef, ContextBudget, ContextBudgetOverrides};
use crate::permissions::{ExternalDefault, PermissionDefaults, WorkspaceWriteDefault};
use crate::tools::shell::session::{
    DEFAULT_SESSION_TTL_MS, SESSION_TTL_MAX_MS, SESSION_TTL_MIN_MS, SessionLimits,
};

/// The deployment document. `config.toml` has no `schema` key; the builtin
/// layer supplies this constant (spec 28 rule 11, accepted reconciliation).
pub const DEPLOYMENT_SCHEMA: &str = "rsia.deployment/v1";

/// The most candidates one agent's route may name (spec 124 rule 6).
pub const MAX_ROUTE_CANDIDATES: usize = 8;
/// The largest attempt budget, including the preferred candidate.
pub const MAX_ROUTE_ATTEMPTS: u8 = 3;
/// The default attempt budget, single-sourced from the wire contract so the
/// configuration default and the frozen plan cannot drift.
pub use rsia_protocol::DEFAULT_ROUTE_ATTEMPTS;

/// The most MCP servers a deployment may configure, disabled ones included.
pub const MAX_MCP_SERVERS: usize = 8;
/// The default per-call timeout for an MCP tool call.
pub const DEFAULT_MCP_TIMEOUT_MS: u64 = 30_000;
/// The lower bound of a configured MCP tool-call timeout.
pub const MCP_TIMEOUT_MIN_MS: u64 = 1_000;
/// The upper bound of a configured MCP tool-call timeout.
pub const MCP_TIMEOUT_MAX_MS: u64 = 600_000;
/// The default per-call body budget for an MCP tool result.
pub const DEFAULT_MCP_MAX_OUTPUT_BYTES: usize = 65_536;
/// The lower bound of a configured MCP body budget.
pub const MCP_MAX_OUTPUT_MIN_BYTES: usize = 1_024;
/// The upper bound of a configured MCP body budget.
pub const MCP_MAX_OUTPUT_MAX_BYTES: usize = 1_048_576;
/// The time limit of one handshake or one `tools/list` page.
pub const MCP_INIT_TIMEOUT_MS: u64 = 10_000;
/// The total time limit of the background startup phase; it never delays
/// daemon readiness.
pub const MCP_STARTUP_BUDGET_MS: u64 = 15_000;
/// How long to wait for exit after closing stdin.
pub const MCP_SHUTDOWN_GRACE_MS: u64 = 2_000;
/// The most bytes a single JSON-RPC message may occupy.
pub const MAX_MCP_MESSAGE_BYTES: usize = 4_194_304;
/// The most tools one server may register.
pub const MAX_MCP_TOOLS_PER_SERVER: usize = 256;
/// The most `tools/list` pages that are read from one server.
pub const MAX_MCP_TOOL_PAGES: usize = 16;
/// The most entries `enabled_tools` and `disabled_tools` may each carry.
pub const MAX_MCP_TOOL_FILTER_ENTRIES: usize = 256;
/// The most in-flight requests one server may have.
pub const MAX_MCP_PENDING_REQUESTS: usize = 64;
/// The most bytes of a server's `instructions` that are kept.
pub const MAX_MCP_INSTRUCTIONS_BYTES: usize = 4_096;
/// The shortest value that enters exact-value redaction; shorter values are
/// skipped and logged.
pub const MIN_MCP_REDACT_VALUE_BYTES: usize = 8;
/// The most tool names `security.status` lists per server.
pub const MAX_MCP_STATUS_TOOLS: usize = 32;
/// The most bytes one streamable-HTTP SSE event's `data` may occupy.
pub const MAX_MCP_SSE_EVENT_BYTES: usize = 1_048_576;
/// The most SSE events one streamable-HTTP response may carry.
pub const MAX_MCP_SSE_EVENTS: usize = 1_024;
/// The longest accepted `Mcp-Session-Id`.
pub const MAX_MCP_SESSION_ID_BYTES: usize = 256;
/// The longest accepted bearer token.
pub const MAX_MCP_TOKEN_BYTES: usize = 8_192;
/// The streamable-HTTP connect timeout.
pub const MCP_HTTP_CONNECT_TIMEOUT_MS: u64 = 10_000;
/// The streamable-HTTP closing `DELETE` timeout.
pub const MCP_HTTP_DELETE_TIMEOUT_MS: u64 = 2_000;
/// The longest accepted OAuth `client_id`.
pub const MAX_MCP_CLIENT_ID_BYTES: usize = 1_024;
/// The longest an interactive OAuth login may run.
pub const MCP_OAUTH_LOGIN_TIMEOUT_MS: u64 = 300_000;
/// The largest callback request line accepted by the loopback listener.
pub const MCP_OAUTH_CALLBACK_MAX_BYTES: usize = 16_384;
/// The OAuth authorization-server metadata fetch timeout.
pub const MCP_OAUTH_METADATA_TIMEOUT_MS: u64 = 10_000;
/// The largest OAuth authorization-server metadata document accepted.
pub const MAX_MCP_OAUTH_METADATA_BYTES: usize = 1_048_576;
/// The loopback redirect shown when no browser can be opened.
pub const MCP_OAUTH_MANUAL_REDIRECT: &str = "http://127.0.0.1:1455/callback";

/// The default number of cron runs allowed at once.
pub const DEFAULT_CRON_MAX_CONCURRENT_RUNS: u32 = 4;
/// The default cron scheduler poll interval.
pub const DEFAULT_CRON_POLL_INTERVAL_MS: u64 = 30_000;
/// The lower bound of `cron.max_concurrent_runs`.
pub const CRON_MAX_CONCURRENT_RUNS_MIN: u32 = 1;
/// The upper bound of `cron.max_concurrent_runs`.
pub const CRON_MAX_CONCURRENT_RUNS_MAX: u32 = 32;
/// The lower bound of `cron.poll_interval_ms`.
pub const CRON_POLL_INTERVAL_MIN_MS: u64 = 1_000;
/// The upper bound of `cron.poll_interval_ms`.
pub const CRON_POLL_INTERVAL_MAX_MS: u64 = 60_000;

/// The `[cron.shell]` default command timeout, in seconds.
pub const DEFAULT_CRON_SHELL_TIMEOUT_SECONDS: u32 = 300;
/// The `[cron.shell]` default delivery truncation threshold, in bytes.
pub const DEFAULT_CRON_SHELL_MAX_OUTPUT_BYTES: u32 = 65_536;
/// The smallest accepted shell timeout.
pub const CRON_SHELL_TIMEOUT_MIN_SECONDS: u32 = 30;
/// The largest accepted shell timeout.
pub const CRON_SHELL_TIMEOUT_MAX_SECONDS: u32 = 3_600;
/// The smallest accepted delivery truncation threshold.
pub const CRON_SHELL_MAX_OUTPUT_MIN_BYTES: u32 = 1;
/// The largest accepted delivery truncation threshold.
pub const CRON_SHELL_MAX_OUTPUT_MAX_BYTES: u32 = 1_048_576;

/// The eight budget fields of feature 59's `Budget`, used by AC-21 until that
/// type lands. The order is the spec's order.
pub const FEATURE_59_BUDGET_FIELDS: &[&str] = &[
    "tokens_in",
    "tokens_out",
    "wall_time_ms",
    "tool_calls",
    "network_bytes",
    "sandbox_fuel",
    "sandbox_memory_bytes",
    "cost_micros",
];

/// How an agent assembles the prompt across turns (definition owned by
/// feature 32; turn context fixes the value to `InPlace`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PromptUpdate {
    #[default]
    InPlace,
    InHistory,
}

/// One agent's model binding: a provider and one of its models.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelBinding {
    pub provider_id: String,
    pub model: String,
}

/// An ordered candidate set an agent tries within one turn (spec 124 §3).
///
/// The order is the strategy: the first candidate is preferred, and a later
/// one is attempted only before any model-visible delta. `max_attempts`
/// includes the preferred candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutePolicy {
    /// How many candidates one turn may attempt, including the first.
    #[serde(default = "default_route_attempts")]
    pub max_attempts: u8,
    /// The candidates in preference order, at most [`MAX_ROUTE_CANDIDATES`].
    pub candidates: Vec<ModelCandidate>,
}

/// One endpoint-and-model pair in a route, with the requirements it must meet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCandidate {
    /// The provider the candidate talks to.
    pub provider_id: String,
    /// The model requested from that provider.
    pub model: String,
    /// The model capabilities the candidate must declare.
    #[serde(default)]
    pub required_capabilities: Vec<RouteCapability>,
    /// The smallest context window the candidate may have.
    ///
    /// A candidate whose model window is unset is never rejected by this
    /// check (spec 225 §3.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_context_window: Option<u32>,
}

/// The `RoutePolicy.max_attempts` default.
fn default_route_attempts() -> u8 {
    DEFAULT_ROUTE_ATTEMPTS
}

/// Per-field budget overrides. Every field is optional so "change one entry"
/// is expressible; absent is not the same as zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BudgetOverride {
    #[serde(default)]
    pub tokens_in: Option<u64>,
    #[serde(default)]
    pub tokens_out: Option<u64>,
    #[serde(default)]
    pub wall_time_ms: Option<u64>,
    #[serde(default)]
    pub tool_calls: Option<u32>,
    #[serde(default)]
    pub network_bytes: Option<u64>,
    #[serde(default)]
    pub sandbox_fuel: Option<u64>,
    #[serde(default)]
    pub sandbox_memory_bytes: Option<u64>,
    #[serde(default)]
    pub cost_micros: Option<u64>,
}

/// The `[model]` table: the only deployment default pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelDefault {
    pub default_provider: String,
    pub default_model: String,
}

/// `config.toml`, as far as this feature defines it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentConfig {
    pub schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelDefault>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_budget: Option<ContextBudgetTable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<crate::sandbox::SandboxTable>,
    /// The optional `[ssh]` table: operator-registered host profiles (spec 259 §5.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<super::ssh::SshProfileTable>,
    /// The optional `[git]` table: operator-configured SSH remotes (spec 258).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<super::git::GitConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<PermissionsTable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels: Option<crate::config::ChannelsConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<ProviderConfig>,
    #[serde(
        default,
        deserialize_with = "deserialize_agents",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub agents: BTreeMap<AgentId, AgentConfig>,
    /// The deployment-wide model aliases (spec 148 §3.1).
    #[serde(
        default,
        deserialize_with = "deserialize_model_aliases",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub model_aliases: BTreeMap<String, ModelBinding>,
    /// The optional default Agent selected at startup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<AgentDefaults>,
    /// The optional `[tui]` table: keybinding overrides (spec 28.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tui: Option<TuiConfig>,
    /// The optional `[cron]` table: scheduler limits (spec 130 §3.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cron: Option<CronConfig>,
    /// The optional `[goal]` table: round driver limits (spec 144 §3.7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal: Option<GoalConfig>,
    /// The optional `[power]` table: the idle-sleep inhibitor switch (spec 168 §4.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power: Option<PowerConfig>,
    /// The optional `[shell]` table: process session limits (spec 52.1 §3, D2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<ShellTable>,
}

/// The `[goal]` table: the round driver's operator limits (spec 144 §3.7).
///
/// An absent table means the default: disabled, eight rounds at most, blocked
/// after three rounds without progress, and no token budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GoalConfig {
    /// Whether the round driver runs for a session that carries a goal.
    pub enabled: bool,
    /// The most rounds one goal may run.
    pub max_rounds: u32,
    /// How many goal rounds must have started before a model may mark the goal
    /// blocked (there is no progress sensor; §8 risk 2).
    pub blocked_after_rounds: u32,
    /// The token budget for the whole goal; absent means unbounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_budget: Option<u64>,
}

impl Default for GoalConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_rounds: 8,
            blocked_after_rounds: 3,
            token_budget: None,
        }
    }
}

impl GoalConfig {
    /// Reject a value outside the documented range.
    ///
    /// # Errors
    ///
    /// Returns `ConfigInvalid` naming `goal.max_rounds`,
    /// `goal.blocked_after_rounds`, or `goal.token_budget`.
    pub fn resolve(&self) -> Result<(), ConfigError> {
        if !(1..=100).contains(&self.max_rounds) {
            return Err(ConfigError::invalid(
                "goal.max_rounds",
                format!(
                    "max_rounds must be between 1 and 100, got {}",
                    self.max_rounds
                ),
            ));
        }
        if !(1..=100).contains(&self.blocked_after_rounds) {
            return Err(ConfigError::invalid(
                "goal.blocked_after_rounds",
                format!(
                    "blocked_after_rounds must be between 1 and 100, got {}",
                    self.blocked_after_rounds
                ),
            ));
        }
        if self.token_budget == Some(0) {
            return Err(ConfigError::invalid(
                "goal.token_budget",
                "token_budget must be greater than zero",
            ));
        }
        Ok(())
    }
}

/// The `[power]` table: the idle-sleep inhibitor's operator switch (spec 168 §4.1).
///
/// An absent table means enabled: the daemon service is built to keep working
/// while the machine is unattended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PowerConfig {
    /// Hold the platform's idle-sleep inhibitor while a turn or cron shell run runs.
    pub prevent_sleep_while_active: bool,
}

impl Default for PowerConfig {
    fn default() -> Self {
        Self {
            prevent_sleep_while_active: true,
        }
    }
}

/// The default ceiling on concurrently `Running` process sessions (spec 52.1 §3).
pub const DEFAULT_SESSION_MAX_ACTIVE: u32 = 8;
/// The lowest accepted process session ceiling.
pub const SESSION_MAX_ACTIVE_MIN: u32 = 1;
/// The highest accepted process session ceiling.
pub const SESSION_MAX_ACTIVE_MAX: u32 = 64;
/// The default per-session output buffer in bytes.
pub const DEFAULT_SESSION_BUFFER_BYTES: u64 = 1_048_576;
/// The smallest accepted per-session output buffer.
pub const SESSION_BUFFER_MIN_BYTES: u64 = 65_536;
/// The largest accepted per-session output buffer.
pub const SESSION_BUFFER_MAX_BYTES: u64 = 16_777_216;
/// The default foreground budget of a one-shot `shell.exec` call, in
/// milliseconds (spec 52.4 D23).
pub const DEFAULT_FOREGROUND_BUDGET_MS: u64 = 15_000;
/// The smallest accepted non-zero foreground budget (spec 52.4 D23).
pub const FOREGROUND_BUDGET_MIN_MS: u64 = 250;
/// The largest accepted foreground budget, matching the `yield_ms` ceiling
/// (spec 52.4 D23).
pub const FOREGROUND_BUDGET_MAX_MS: u64 = 30_000;

/// The `[shell]` table: process session limits and the default foreground
/// budget (spec 52.1 §3, D2; spec 52.4 §2.1 item 1).
///
/// Every field is optional; an absent field keeps its default. An absent
/// table and an empty one mean the same thing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct ShellTable {
    /// The concurrent `Running` process session ceiling for one turn.
    #[serde(default)]
    pub session_max_active: Option<u32>,
    /// The per-session output buffer in bytes.
    #[serde(default)]
    pub session_buffer_bytes: Option<u64>,
    /// The default foreground budget of an unparameterized `shell.exec` call in
    /// milliseconds; `0` disables the default handoff (spec 52.4 §2.1 item 1).
    #[serde(default)]
    pub foreground_budget_ms: Option<u64>,
    /// The default residency TTL of a `shell.session reside` in milliseconds
    /// (spec 52.7 §3 rule 1); absent keeps the 30 minute default.
    #[serde(default)]
    pub session_ttl_ms: Option<u64>,
    /// Whether `shell.exec` `command` calls of one turn reuse one resident
    /// pipe shell so `cd`, `export`, and the active environment persist
    /// (spec 52.6 §2.1, D1). Absent means off.
    #[serde(default)]
    pub sticky_shell: Option<bool>,
    /// The optional `[shell.git]` table: shell-side git network session
    /// memory (spec 314.1 C5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<ShellGitTable>,
}

/// The `[shell.git]` table: shell-side git network session memory
/// (spec 314.1 C5).
///
/// Every field is optional; an absent field keeps its default. An absent table
/// and an empty one mean the same thing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct ShellGitTable {
    /// Whether an approved `git fetch` / `git pull` is remembered for the
    /// session; absent means `session`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remember: Option<String>,
}

impl ShellGitTable {
    /// Whether an approved `git fetch` / `git pull` is remembered for the
    /// session (spec 314.1 C5).
    #[must_use]
    pub fn remember_for_session(&self) -> bool {
        self.remember.as_deref() != Some("off")
    }
}

impl ShellTable {
    /// Rejects a value outside the documented range.
    ///
    /// # Errors
    ///
    /// Returns `ConfigInvalid` naming `shell.session_max_active`,
    /// `shell.session_buffer_bytes`, `shell.foreground_budget_ms`,
    /// `shell.session_ttl_ms`, or `shell.git.remember`.
    pub fn resolve(&self) -> Result<(), ConfigError> {
        if let Some(max_active) = self.session_max_active
            && !(SESSION_MAX_ACTIVE_MIN..=SESSION_MAX_ACTIVE_MAX).contains(&max_active)
        {
            return Err(ConfigError::invalid(
                "shell.session_max_active",
                format!(
                    "session_max_active must be between {SESSION_MAX_ACTIVE_MIN} and \
                     {SESSION_MAX_ACTIVE_MAX}, got {max_active}"
                ),
            ));
        }
        if let Some(bytes) = self.session_buffer_bytes
            && !(SESSION_BUFFER_MIN_BYTES..=SESSION_BUFFER_MAX_BYTES).contains(&bytes)
        {
            return Err(ConfigError::invalid(
                "shell.session_buffer_bytes",
                format!(
                    "session_buffer_bytes must be between {SESSION_BUFFER_MIN_BYTES} and \
                     {SESSION_BUFFER_MAX_BYTES}, got {bytes}"
                ),
            ));
        }
        if let Some(budget) = self.foreground_budget_ms
            && budget != 0
            && !(FOREGROUND_BUDGET_MIN_MS..=FOREGROUND_BUDGET_MAX_MS).contains(&budget)
        {
            return Err(ConfigError::invalid(
                "shell.foreground_budget_ms",
                format!(
                    "foreground_budget_ms must be 0 or between {FOREGROUND_BUDGET_MIN_MS} and \
                     {FOREGROUND_BUDGET_MAX_MS}, got {budget}"
                ),
            ));
        }
        if let Some(ttl) = self.session_ttl_ms
            && !(SESSION_TTL_MIN_MS..=SESSION_TTL_MAX_MS).contains(&ttl)
        {
            return Err(ConfigError::invalid(
                "shell.session_ttl_ms",
                format!(
                    "session_ttl_ms must be between {SESSION_TTL_MIN_MS} and \
                     {SESSION_TTL_MAX_MS}, got {ttl}"
                ),
            ));
        }
        if let Some(remember) = self.git.as_ref().and_then(|git| git.remember.as_deref())
            && !matches!(remember, "session" | "off")
        {
            return Err(ConfigError::invalid(
                "shell.git.remember",
                format!("{remember:?} is not one of \"session\" or \"off\""),
            ));
        }
        Ok(())
    }

    /// The effective default foreground budget in milliseconds (spec 52.4
    /// §2.1 item 1). `None` keeps the default; `0` disables the default
    /// handoff.
    #[must_use]
    pub fn foreground_budget_ms(&self) -> u64 {
        self.foreground_budget_ms
            .unwrap_or(DEFAULT_FOREGROUND_BUDGET_MS)
    }

    /// The effective residency TTL in milliseconds (spec 52.7 §3 rule 1); an
    /// absent field keeps the 30 minute default.
    #[must_use]
    pub fn session_ttl_ms(&self) -> u64 {
        self.session_ttl_ms.unwrap_or(DEFAULT_SESSION_TTL_MS)
    }

    /// Resolves the table into the limits a turn's manager is built with.
    #[must_use]
    pub fn shell_config(&self) -> SessionLimits {
        SessionLimits {
            max_active: self
                .session_max_active
                .map_or(DEFAULT_SESSION_MAX_ACTIVE as usize, |value| value as usize),
            buffer_bytes: self
                .session_buffer_bytes
                .map_or(DEFAULT_SESSION_BUFFER_BYTES as usize, |value| {
                    value as usize
                }),
        }
    }
}

/// The `[cron]` table: the scheduler's operator limits.
///
/// `enabled` and `max_concurrent_runs` are hot: the running scheduler reads
/// them from the published snapshot. `poll_interval_ms` is cold because the
/// ticker fixes its interval when the daemon starts (spec 130 §3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CronConfig {
    /// Whether the scheduler starts at daemon start.
    pub enabled: bool,
    /// The most runs executed at once.
    pub max_concurrent_runs: u32,
    /// How often the scheduler polls for due jobs.
    pub poll_interval_ms: u64,
    /// The default IANA zone for new cron jobs; absent means strict mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    /// The optional `[cron.shell]` table.
    #[serde(default)]
    pub shell: CronShellConfig,
}

/// Which backend a cron shell job runs on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CronExecutionBackend {
    /// The daemon's own user and environment.
    #[default]
    Host,
    /// The process sandbox; requires an explicit selection.
    Process,
}

/// The `[cron.shell]` table: shell job defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CronShellConfig {
    /// The timeout a shell payload uses when it names none.
    pub default_timeout_seconds: u32,
    /// The delivered output size cap; the archive is never truncated by it.
    pub max_output_bytes: u32,
    /// Which backend runs a shell job.
    pub execution: CronExecutionBackend,
    /// The host allowlist; empty means a host job fails closed.
    pub allow_commands: Vec<String>,
    /// Basenames always refused before the allowlist.
    pub deny_commands: Vec<String>,
}

impl Default for CronShellConfig {
    fn default() -> Self {
        Self {
            default_timeout_seconds: DEFAULT_CRON_SHELL_TIMEOUT_SECONDS,
            max_output_bytes: DEFAULT_CRON_SHELL_MAX_OUTPUT_BYTES,
            execution: CronExecutionBackend::Host,
            allow_commands: Vec::new(),
            deny_commands: Vec::new(),
        }
    }
}

impl Default for CronConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_concurrent_runs: DEFAULT_CRON_MAX_CONCURRENT_RUNS,
            poll_interval_ms: DEFAULT_CRON_POLL_INTERVAL_MS,
            time_zone: None,
            shell: CronShellConfig::default(),
        }
    }
}

impl CronConfig {
    /// Reject a value outside the documented range.
    ///
    /// # Errors
    ///
    /// Returns `ConfigInvalid` naming `cron.max_concurrent_runs` or
    /// `cron.poll_interval_ms`.
    pub fn resolve(&self) -> Result<(), ConfigError> {
        if !(CRON_MAX_CONCURRENT_RUNS_MIN..=CRON_MAX_CONCURRENT_RUNS_MAX)
            .contains(&self.max_concurrent_runs)
        {
            return Err(ConfigError::invalid(
                "cron.max_concurrent_runs",
                format!(
                    "max_concurrent_runs must be between {CRON_MAX_CONCURRENT_RUNS_MIN} and \
                     {CRON_MAX_CONCURRENT_RUNS_MAX}, got {}",
                    self.max_concurrent_runs
                ),
            ));
        }
        if !(CRON_POLL_INTERVAL_MIN_MS..=CRON_POLL_INTERVAL_MAX_MS).contains(&self.poll_interval_ms)
        {
            return Err(ConfigError::invalid(
                "cron.poll_interval_ms",
                format!(
                    "poll_interval_ms must be between {CRON_POLL_INTERVAL_MIN_MS} and \
                     {CRON_POLL_INTERVAL_MAX_MS}, got {}",
                    self.poll_interval_ms
                ),
            ));
        }
        if let Some(zone) = &self.time_zone {
            if zone.is_empty() {
                return Err(ConfigError::invalid(
                    "cron.time_zone",
                    "time_zone must not be empty; omit the key to require an explicit zone, or name an IANA zone such as \"Asia/Shanghai\"",
                ));
            }
            if crate::cron::parse_time_zone(zone).is_err() {
                return Err(ConfigError::invalid(
                    "cron.time_zone",
                    format!(
                        "time_zone must be a known IANA zone such as \"Asia/Shanghai\"; it is the default for new cron jobs, got {zone:?}"
                    ),
                ));
            }
        }
        if !(CRON_SHELL_TIMEOUT_MIN_SECONDS..=CRON_SHELL_TIMEOUT_MAX_SECONDS)
            .contains(&self.shell.default_timeout_seconds)
        {
            return Err(ConfigError::invalid(
                "cron.shell.default_timeout_seconds",
                format!(
                    "default_timeout_seconds must be between {CRON_SHELL_TIMEOUT_MIN_SECONDS} and \
                     {CRON_SHELL_TIMEOUT_MAX_SECONDS}, got {}",
                    self.shell.default_timeout_seconds
                ),
            ));
        }
        if !(CRON_SHELL_MAX_OUTPUT_MIN_BYTES..=CRON_SHELL_MAX_OUTPUT_MAX_BYTES)
            .contains(&self.shell.max_output_bytes)
        {
            return Err(ConfigError::invalid(
                "cron.shell.max_output_bytes",
                format!(
                    "max_output_bytes must be between {CRON_SHELL_MAX_OUTPUT_MIN_BYTES} and \
                     {CRON_SHELL_MAX_OUTPUT_MAX_BYTES}, got {}",
                    self.shell.max_output_bytes
                ),
            ));
        }
        validate_command_list("cron.shell.allow_commands", &self.shell.allow_commands)?;
        validate_command_list("cron.shell.deny_commands", &self.shell.deny_commands)?;
        Ok(())
    }
}

/// Rejects an empty, NUL-bearing, or duplicated command list entry.
fn validate_command_list(field: &str, list: &[String]) -> Result<(), ConfigError> {
    let mut seen = std::collections::BTreeSet::new();
    for entry in list {
        if entry.is_empty() {
            return Err(ConfigError::invalid(
                field,
                "must not contain an empty entry",
            ));
        }
        if entry.contains('\0') {
            return Err(ConfigError::invalid(field, "must not contain a NUL byte"));
        }
        if !seen.insert(entry) {
            return Err(ConfigError::invalid(
                field,
                format!("duplicate entry {entry:?}"),
            ));
        }
    }
    Ok(())
}

/// The top-level `[agent]` table: defaults shared by every Agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AgentDefaults {
    /// The Agent a CLI/TUI invocation uses when no id is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_agent: Option<AgentId>,
}

impl DeploymentConfig {
    /// `agent.default_agent`, when the `[agent]` table names one.
    #[must_use]
    pub fn default_agent(&self) -> Option<&AgentId> {
        self.agent
            .as_ref()
            .and_then(|agent| agent.default_agent.as_ref())
    }

    /// The deployment context budget, defaulted when no table is configured.
    ///
    /// The turn-start path and the `doctor` health check both need this one
    /// value, so the "table or default" rule lives here once.
    ///
    /// # Errors
    ///
    /// Returns `ConfigInvalid` when the configured table is invalid, with the
    /// same rules the turn-start path enforces.
    pub fn resolved_context_budget(&self) -> Result<ContextBudget, ConfigError> {
        self.context_budget
            .as_ref()
            .map(ContextBudgetTable::resolve_context_budget)
            .transpose()
            .map(Option::unwrap_or_default)
    }

    /// The effective `[goal]` configuration; an absent table is the default.
    #[must_use]
    pub fn goal_config(&self) -> GoalConfig {
        self.goal.clone().unwrap_or_default()
    }

    /// The effective `[power]` configuration; an absent table means enabled.
    #[must_use]
    pub fn power_config(&self) -> PowerConfig {
        self.power.clone().unwrap_or_default()
    }

    /// The effective `[shell]` configuration; an absent table is the default.
    #[must_use]
    pub fn shell_config(&self) -> SessionLimits {
        self.shell
            .as_ref()
            .map_or_else(ShellTable::default, Clone::clone)
            .shell_config()
    }

    /// The effective residency TTL in milliseconds (spec 52.7 §3 rule 1); an
    /// absent table or field keeps the 30 minute default.
    #[must_use]
    pub fn session_ttl_ms(&self) -> u64 {
        self.shell
            .as_ref()
            .map_or(DEFAULT_SESSION_TTL_MS, ShellTable::session_ttl_ms)
    }

    /// The effective default foreground budget in milliseconds (spec 52.4
    /// §2.1 item 1); an absent table or field keeps the default and `0`
    /// disables the default handoff.
    #[must_use]
    pub fn foreground_budget_ms(&self) -> u64 {
        self.shell.as_ref().map_or(
            DEFAULT_FOREGROUND_BUDGET_MS,
            ShellTable::foreground_budget_ms,
        )
    }

    /// The default foreground budget the daemon hands off on, or `None` when
    /// `0` turns the default handoff off (spec 52.4 §3 rule 7).
    #[must_use]
    pub fn foreground_budget(&self) -> Option<u64> {
        let budget = self.foreground_budget_ms();
        (budget != 0).then_some(budget)
    }

    /// Whether the operator enabled sticky shell reuse (spec 52.6 §2.1, D1);
    /// an absent table or field is off.
    #[must_use]
    pub fn sticky_shell(&self) -> bool {
        self.shell
            .as_ref()
            .and_then(|table| table.sticky_shell)
            .unwrap_or(false)
    }

    /// Whether an approved shell-side `git fetch` / `git pull` is remembered
    /// for the session (spec 314.1 C5); an absent table or field is on.
    #[must_use]
    pub fn remember_git_session(&self) -> bool {
        self.shell
            .as_ref()
            .and_then(|table| table.git.as_ref())
            .is_none_or(ShellGitTable::remember_for_session)
    }
}

/// The `[permissions]` table: the two gate defaults and the baseline switch
/// (spec 45.2 §3.11, spec 325 §3.6).
///
/// `workspace_write` accepts `auto` or `ask`; `external` accepts `ask` or
/// `deny`. Every other value is a `ConfigInvalid` at load.
///
/// `policy_baseline_reconfirm` defaults to `true`: a changed policy file fails
/// closed until the operator confirms a new baseline. `false` keeps the earlier
/// judgement, where an unrecoverable baseline is an empty change list
/// (spec 325 §3.6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PermissionsTable {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_write: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external: Option<String>,
    #[serde(default = "default_true")]
    pub policy_baseline_reconfirm: bool,
}

impl Default for PermissionsTable {
    fn default() -> Self {
        Self {
            workspace_write: None,
            external: None,
            policy_baseline_reconfirm: true,
        }
    }
}

impl PermissionsTable {
    /// Resolves the table into the gate defaults, refusing an unknown value.
    ///
    /// # Errors
    ///
    /// Returns `ConfigInvalid` naming `permissions.workspace_write` or
    /// `permissions.external` when the value is outside its closed set.
    pub fn resolve(&self) -> Result<PermissionDefaults, ConfigError> {
        let workspace_write = match self.workspace_write.as_deref() {
            None | Some("auto") => WorkspaceWriteDefault::Auto,
            Some("ask") => WorkspaceWriteDefault::Ask,
            Some(other) => {
                return Err(ConfigError::invalid(
                    "permissions.workspace_write",
                    format!("{other:?} is not one of \"auto\" or \"ask\""),
                ));
            }
        };
        let external = match self.external.as_deref() {
            None | Some("ask") => ExternalDefault::Ask,
            Some("deny") => ExternalDefault::Deny,
            Some(other) => {
                return Err(ConfigError::invalid(
                    "permissions.external",
                    format!("{other:?} is not one of \"ask\" or \"deny\""),
                ));
            }
        };
        Ok(PermissionDefaults {
            workspace_write,
            external,
        })
    }
}

/// Fold an empty `[mcp]` table into absence.
///
/// `[mcp] servers = []` and no `[mcp]` table must be indistinguishable: both
/// leave `security.status.mcp` absent and neither is a cold change.
pub(crate) fn normalize_mcp(deployment: &mut DeploymentConfig) {
    if let Some(mcp) = &deployment.mcp
        && mcp.servers.is_empty()
    {
        deployment.mcp = None;
    }
}

/// Fold an empty `[agent]` table into absence.
///
/// `[agent]` with no `default_agent` and no `[agent]` table must hash alike.
pub(crate) fn normalize_agent(deployment: &mut DeploymentConfig) {
    if let Some(agent) = &deployment.agent
        && agent.default_agent.is_none()
    {
        deployment.agent = None;
    }
}

/// Fold a default `[tui]` table into absence.
///
/// `[tui]`, `[tui] theme = "auto"`, `[tui] notifications = true`, and no
/// `[tui]` table at all must hash alike; an explicit theme other than `auto`,
/// an explicit `notifications = false`, and a non-empty `keybindings` map are
/// real values and are kept. An explicitly written empty `[tui.keybindings]`
/// never reaches this point: the typed deserializer rejects it.
pub(crate) fn normalize_tui(deployment: &mut DeploymentConfig) {
    if deployment
        .tui
        .as_ref()
        .is_some_and(|tui| tui.keybindings.is_empty() && tui.theme.is_auto() && tui.notifications)
    {
        deployment.tui = None;
    }
}

/// Fold an explicitly written default `[cron]` table into absence.
///
/// `cron: {}`, a fully spelled-out default table, and no `[cron]` table must
/// hash alike, so the projection only ever sees non-default values.
pub(crate) fn normalize_cron(deployment: &mut DeploymentConfig) {
    if deployment.cron == Some(CronConfig::default()) {
        deployment.cron = None;
    }
}

/// Fold an explicitly written default `[goal]` table into absence.
///
/// `goal: {}`, a fully spelled-out default table, and no `[goal]` table must
/// hash alike (spec 144 §3.7).
pub(crate) fn normalize_goal(deployment: &mut DeploymentConfig) {
    if deployment.goal == Some(GoalConfig::default()) {
        deployment.goal = None;
    }
}

/// Fold an explicitly written default `[power]` table into absence.
///
/// `power: {}` and `power: { prevent_sleep_while_active: true }` mean the same
/// as no `[power]` table (spec 168 §4.1).
pub(crate) fn normalize_power(deployment: &mut DeploymentConfig) {
    if deployment.power == Some(PowerConfig::default()) {
        deployment.power = None;
    }
}

/// The `[context]` table: this deployment's `ContextBudget` defaults.
///
/// Every field is optional so one entry can be changed without restating the
/// rest. An absent field keeps [`ContextBudget::default()`]'s value. `history`
/// has no configurable override (spec 35 ruling R5) and `tool_table` is
/// measured per turn, so neither appears here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ContextBudgetTable {
    /// Safety preamble plus base prompt.
    #[serde(default)]
    pub base_prompt: Option<usize>,
    /// The agent instruction files.
    #[serde(default)]
    pub agent_instructions: Option<usize>,
    /// The preset instruction text.
    #[serde(default)]
    pub preset_instructions: Option<usize>,
    /// The frozen skill catalog.
    #[serde(default)]
    pub skill_catalog: Option<usize>,
    /// The experience memory.
    #[serde(default)]
    pub experience: Option<usize>,
    /// The workspace memory.
    #[serde(default)]
    pub workspace_memory: Option<usize>,
    /// The user memory.
    #[serde(default)]
    pub user_memory: Option<usize>,
    /// The external knowledge.
    #[serde(default)]
    pub external_knowledge: Option<usize>,
    /// The runtime context snapshot.
    #[serde(default)]
    pub runtime_context: Option<usize>,
    /// The active todo snapshot.
    #[serde(default)]
    pub active_todos: Option<usize>,
    /// The compaction summary.
    #[serde(default)]
    pub compaction_summary: Option<usize>,
    /// The policy context.
    #[serde(default)]
    pub policy_context: Option<usize>,
    /// The goal round snapshot.
    #[serde(default)]
    pub goal_round: Option<usize>,
    /// The per-item cap for a single tool result.
    #[serde(default)]
    pub tool_result: Option<usize>,
    /// The explicit input cap, or `None` for the model call window.
    #[serde(default)]
    pub total: Option<usize>,
}

impl ContextBudgetTable {
    /// Resolve the table into the deployment's [`ContextBudget`].
    ///
    /// Starts from the built-in budget, applies every present field, and
    /// leaves `history` as [`BudgetRef::Remaining`] and `tool_table` at `0`.
    /// The result is validated through [`ContextBudgetOverrides::apply`], so
    /// the same rules the turn-start path enforces reject a bad table here.
    ///
    /// # Errors
    ///
    /// Returns `ConfigInvalid` when `preset_instructions` exceeds 4000 or
    /// `total` is zero.
    pub fn resolve_context_budget(&self) -> Result<ContextBudget, ConfigError> {
        let mut budget = ContextBudget::default();
        macro_rules! apply_field {
            ($($field:ident),* $(,)?) => {
                $(
                    if let Some(value) = self.$field {
                        budget.$field = value;
                    }
                )*
            };
        }
        apply_field!(
            base_prompt,
            agent_instructions,
            preset_instructions,
            skill_catalog,
            experience,
            workspace_memory,
            user_memory,
            external_knowledge,
            runtime_context,
            active_todos,
            compaction_summary,
            policy_context,
            goal_round,
            tool_result,
        );
        budget.history = BudgetRef::Remaining;
        budget.tool_table = 0;
        budget.total = self.total;
        if budget.total == Some(0) {
            return Err(ConfigError::invalid(
                "context.total",
                "the context budget total must be greater than zero",
            ));
        }
        ContextBudgetOverrides::default()
            .apply(&ContextBudget::default(), &budget)
            .map_err(|error| match error {
                crate::context::ContextBudgetError::ConfigInvalid { field, value } => {
                    ConfigError::invalid(
                        format!("context.{field}"),
                        format!("{value} is too large"),
                    )
                }
                other => ConfigError::invalid("context", other.to_string()),
            })
    }
}

/// One `[agents.<id>]` entry. The table name is the identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// The display name; an empty value is filled with the table name during
    /// deserialization, so this always holds the effective name.
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub workspace_mode: WorkspaceMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_workspace_id: Option<WorkspaceId>,
    /// Direct directory binding; mutually exclusive with the legacy id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_workspace: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_preset_id: Option<PresetId>,
    #[serde(default)]
    pub allowed_preset_ids: Vec<PresetId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelBinding>,
    /// The ordered candidate set this agent tries within one turn.
    ///
    /// It is mutually exclusive with [`Self::model`]; when both are absent the
    /// deployment `[model]` default supplies a single candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<RoutePolicy>,
    /// When non-empty, the only providers this agent's route may use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_provider_ids: Vec<String>,
    /// The most model-tool batches one turn may execute; zero means no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tool_rounds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<BudgetOverride>,
    /// Lifetime limits on input, output, tool calls, and active wall time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_budget: Option<BudgetOverride>,
    /// The complete git identity this agent uses inside the sandbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_author: Option<GitAuthor>,
    /// The profile a turn uses when the session asked for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_profile: Option<String>,
    /// The highest profile a session may request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_security_profile: Option<String>,
}

/// Deserialize the `[agents]` keyed table.
///
/// The table name is the `AgentId`, an empty `name` becomes that table name,
/// and an empty `budget`/`session_budget` table folds into absence. Errors
/// carry the `agents.<id>` prefix so `document_error_field` can recover the
/// dotted field.
fn deserialize_agents<'de, D>(deserializer: D) -> Result<BTreeMap<AgentId, AgentConfig>, D::Error>
where
    D: Deserializer<'de>,
{
    struct AgentsVisitor;

    impl<'de> Visitor<'de> for AgentsVisitor {
        type Value = BTreeMap<AgentId, AgentConfig>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a table of [agents.<id>] entries")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut agents = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, serde_yaml_ng::Value>()? {
                let id = AgentId::parse(&key).map_err(|_| {
                    use serde::de::Error;
                    let suggestion = AgentId::suggest(&key)
                        .map(|candidate| format!("; did you mean {candidate:?}?"))
                        .unwrap_or_default();
                    A::Error::custom(format!(
                        "agents: {key:?} is not a valid agent id{suggestion}"
                    ))
                })?;
                reject_implicit_unknown_workspace_mode(&id, &value).map_err(|message| {
                    use serde::de::Error;
                    A::Error::custom(message)
                })?;
                let mut agent: AgentConfig = serde_yaml_ng::from_value(value).map_err(|error| {
                    use serde::de::Error;
                    A::Error::custom(format!("agents.{id}: {error}"))
                })?;
                if agent.name.is_empty() {
                    agent.name = id.to_string();
                }
                if agent.budget.as_ref() == Some(&BudgetOverride::default()) {
                    agent.budget = None;
                }
                if agent.session_budget.as_ref() == Some(&BudgetOverride::default()) {
                    agent.session_budget = None;
                }
                agents.insert(id, agent);
            }
            Ok(agents)
        }
    }

    deserializer.deserialize_map(AgentsVisitor)
}

/// Deserialize the `[model_aliases]` keyed table (spec 148 §3.1).
///
/// Each entry is a [`ModelBinding`], so its `deny_unknown_fields` still rejects
/// extra keys. Errors carry the `model_aliases.<name>` prefix so
/// `document_error_field` can recover the dotted field.
fn deserialize_model_aliases<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, ModelBinding>, D::Error>
where
    D: Deserializer<'de>,
{
    struct ModelAliasesVisitor;

    impl<'de> Visitor<'de> for ModelAliasesVisitor {
        type Value = BTreeMap<String, ModelBinding>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a table of [model_aliases.<name>] entries")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut aliases = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, serde_yaml_ng::Value>()? {
                let binding: ModelBinding = serde_yaml_ng::from_value(value).map_err(|error| {
                    use serde::de::Error;
                    A::Error::custom(format!("model_aliases.{key}: {error}"))
                })?;
                aliases.insert(key, binding);
            }
            Ok(aliases)
        }
    }

    deserializer.deserialize_map(ModelAliasesVisitor)
}

/// `workspace_mode` is a closed set; serde's enum error does not name the
/// entry, so the raw value is checked first.
fn reject_implicit_unknown_workspace_mode(
    id: &AgentId,
    value: &serde_yaml_ng::Value,
) -> Result<(), String> {
    let Some(body) = value.as_mapping() else {
        return Ok(());
    };
    let Some(mode) = body.get(serde_yaml_ng::Value::String("workspace_mode".into())) else {
        return Ok(());
    };
    match mode.as_str() {
        Some("fixed" | "follow") => Ok(()),
        Some(other) => Err(format!(
            "agents.{id}.workspace_mode: {other:?} is not one of \"fixed\" or \"follow\""
        )),
        None => Err(format!(
            "agents.{id}.workspace_mode: expected a string, got {mode:?}"
        )),
    }
}

/// The dotted field a deserialization message names for a document table that
/// reports its own paths.
///
/// `agents` and `agents.<id>` map to the table itself; a deeper path such as
/// `agents.<id>.workspace_mode` keeps its own field. `model_aliases` keeps its
/// own path. A `tui.` path always keeps the path the validator wrote, because
/// `TuiKeybindings` is the only validation point and its messages already name
/// the authored field.
pub(crate) fn document_error_field(message: &str) -> Option<String> {
    let path = message
        .split_once(':')
        .map_or(message, |(path, _)| path)
        .trim();
    let mut segments = path.split('.');
    match segments.next()? {
        "agents" => {
            let rest: Vec<&str> = segments.collect();
            Some(if rest.len() <= 1 {
                "agents".to_string()
            } else {
                path.to_string()
            })
        }
        "tui" => Some(path.to_string()),
        "model_aliases" => Some(path.to_string()),
        _ => None,
    }
}

/// Skill resolution for a workspace (spec 28 rule 23).
///
/// A missing `skills` block, or a missing `include_global` inside it, means
/// "true": the bound session reads `<root>/skills`. `workspaces/<id>/skills`
/// is always read regardless of this toggle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillsConfig {
    /// Whether sessions bound to this workspace use `<root>/skills`.
    #[serde(default = "default_true")]
    pub include_global: bool,
}

impl Default for SkillsConfig {
    fn default() -> Self {
        Self {
            include_global: true,
        }
    }
}

/// The `SkillsConfig` default: global skills are inherited.
fn default_true() -> bool {
    true
}

/// The `[mcp]` table: the deployment's MCP servers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    #[serde(default)]
    pub servers: Vec<McpServerConfig>,
}

/// How one MCP server is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum McpTransportKind {
    /// A child process speaking JSON-RPC over stdio.
    Stdio,
    /// A remote endpoint speaking MCP streamable HTTP.
    Http,
}

impl McpTransportKind {
    /// The configuration spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            Self::Http => "http",
        }
    }
}

/// `transport` is omitted for stdio, so an existing stdio config keeps its
/// serialized shape (and its publication digest).
fn is_stdio_transport(value: &Option<McpTransportKind>) -> bool {
    matches!(value, None | Some(McpTransportKind::Stdio))
}

/// One `mcp.servers` entry, authored either as an array element or as a
/// name-keyed table entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "is_stdio_transport")]
    pub transport: Option<McpTransportKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<String>,
    /// The OAuth client identifier this remote server is registered under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enabled_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_tools: Vec<String>,
    #[serde(default = "default_mcp_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_mcp_max_output_bytes")]
    pub max_output_bytes: usize,
}

/// The `McpServerConfig` timeout default.
fn default_mcp_timeout_ms() -> u64 {
    DEFAULT_MCP_TIMEOUT_MS
}

/// The `McpServerConfig` body-budget default.
fn default_mcp_max_output_bytes() -> usize {
    DEFAULT_MCP_MAX_OUTPUT_BYTES
}

impl McpConfig {
    /// Validate every configured server, enabled or not.
    ///
    /// Semantic failures carry the indexed field path
    /// `mcp.servers[<index>].<field>`. Failures of the table itself carry
    /// `mcp.servers`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.servers.len() > MAX_MCP_SERVERS {
            return Err(ConfigError::invalid(
                "mcp.servers",
                format!(
                    "at most {MAX_MCP_SERVERS} MCP servers are allowed, got {}",
                    self.servers.len()
                ),
            ));
        }
        let mut names: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for (index, server) in self.servers.iter().enumerate() {
            let field = |name: &str| format!("mcp.servers[{index}].{name}");
            if !is_mcp_server_name(&server.name) {
                return Err(mcp_server_name_error(field("name"), &server.name));
            }
            if let Some(first) = names.get(server.name.as_str()) {
                return Err(ConfigError::invalid(
                    field("name"),
                    format!(
                        "duplicate server name {:?}; also declared at mcp.servers[{first}]",
                        server.name
                    ),
                ));
            }
            names.insert(server.name.as_str(), index);

            if server.transport.is_none() && !server.command.is_empty() && server.url.is_some() {
                return Err(ConfigError::invalid(
                    field("transport"),
                    "declare either `command` or `url`, not both",
                ));
            }
            let transport = server.resolved_transport();

            match transport {
                McpTransportKind::Stdio => {
                    if server.command.is_empty() {
                        return Err(ConfigError::invalid(
                            field("command"),
                            "command must have at least one element",
                        ));
                    }
                    if server
                        .command
                        .iter()
                        .any(|item| item.is_empty() || item.contains('\0'))
                    {
                        return Err(ConfigError::invalid(
                            field("command"),
                            "command elements must be non-empty and contain no NUL",
                        ));
                    }
                    let program = &server.command[0];
                    if program.contains('/') && !Path::new(program).is_absolute() {
                        return Err(ConfigError::invalid(
                            field("command"),
                            format!("command[0] {program:?} must be an absolute path"),
                        ));
                    }
                    if server.url.is_some() {
                        return Err(ConfigError::invalid(
                            field("url"),
                            "stdio servers must not set url",
                        ));
                    }
                    if server.bearer_token.is_some() {
                        return Err(ConfigError::invalid(
                            field("bearer_token"),
                            "stdio servers must not set bearer_token",
                        ));
                    }
                    if server.client_id.is_some() {
                        return Err(ConfigError::invalid(
                            field("client_id"),
                            "stdio servers must not set client_id",
                        ));
                    }

                    let mut env_names = HashSet::new();
                    for item in &server.env {
                        let (env_name, value) = match item.split_once('=') {
                            Some((name, value)) => (name, Some(value)),
                            None => (item.as_str(), None),
                        };
                        if !is_valid_env_name(env_name) {
                            return Err(ConfigError::invalid(
                                field("env"),
                                format!("env entry {item:?} must be NAME or NAME=literal"),
                            ));
                        }
                        if value.is_some_and(|value| value.contains('\0')) {
                            return Err(ConfigError::invalid(
                                field("env"),
                                format!("env entry {item:?} must not contain NUL"),
                            ));
                        }
                        if !env_names.insert(env_name) {
                            return Err(ConfigError::invalid(
                                field("env"),
                                format!("env name {env_name:?} is declared more than once"),
                            ));
                        }
                    }

                    if let Some(cwd) = &server.cwd
                        && (!cwd.is_absolute()
                            || cwd.components().any(|c| c == Component::ParentDir))
                    {
                        return Err(ConfigError::invalid(
                            field("cwd"),
                            format!(
                                "cwd {} must be absolute and contain no `..` component",
                                cwd.display()
                            ),
                        ));
                    }
                }
                McpTransportKind::Http => {
                    // Report the field the author must delete first, then the
                    // field they must add.
                    if !server.command.is_empty() {
                        return Err(ConfigError::invalid(
                            field("command"),
                            "http servers must not set command",
                        ));
                    }
                    if !server.env.is_empty() {
                        return Err(ConfigError::invalid(
                            field("env"),
                            "http servers must not set env",
                        ));
                    }
                    if server.cwd.is_some() {
                        return Err(ConfigError::invalid(
                            field("cwd"),
                            "http servers must not set cwd",
                        ));
                    }
                    let Some(url) = server.url.as_deref() else {
                        return Err(ConfigError::invalid(
                            field("url"),
                            "http servers require url",
                        ));
                    };
                    validate_http_url(url)
                        .map_err(|message| ConfigError::invalid(field("url"), message))?;
                    if let Some(token) = &server.bearer_token
                        && !is_valid_bearer_token(&server.name, token)
                    {
                        return Err(ConfigError::invalid(
                            field("bearer_token"),
                            format!(
                                "bearer_token must be `keychain:{}` or `store:providers/{}`",
                                server.name, server.name
                            ),
                        ));
                    }
                    if let Some(client_id) = &server.client_id
                        && !is_valid_client_id(client_id)
                    {
                        return Err(ConfigError::invalid(
                            field("client_id"),
                            format!(
                                "client_id must be 1..={MAX_MCP_CLIENT_ID_BYTES} bytes of visible ASCII"
                            ),
                        ));
                    }
                }
            }

            if !(MCP_TIMEOUT_MIN_MS..=MCP_TIMEOUT_MAX_MS).contains(&server.timeout_ms) {
                return Err(ConfigError::invalid(
                    field("timeout_ms"),
                    format!(
                        "timeout_ms {} must be within {MCP_TIMEOUT_MIN_MS}..={MCP_TIMEOUT_MAX_MS}",
                        server.timeout_ms
                    ),
                ));
            }
            if !(MCP_MAX_OUTPUT_MIN_BYTES..=MCP_MAX_OUTPUT_MAX_BYTES)
                .contains(&server.max_output_bytes)
            {
                return Err(ConfigError::invalid(
                    field("max_output_bytes"),
                    format!(
                        "max_output_bytes {} must be within {MCP_MAX_OUTPUT_MIN_BYTES}..={MCP_MAX_OUTPUT_MAX_BYTES}",
                        server.max_output_bytes
                    ),
                ));
            }

            validate_tool_filter(&field, "enabled_tools", &server.enabled_tools)?;
            validate_tool_filter(&field, "disabled_tools", &server.disabled_tools)?;
        }
        Ok(())
    }
}

impl McpServerConfig {
    /// The transport this entry actually uses.
    ///
    /// An authored `transport` wins. Otherwise a `url` selects HTTP and every
    /// other shape stays on stdio, matching 54.1's implicit default.
    #[must_use]
    pub fn resolved_transport(&self) -> McpTransportKind {
        match self.transport {
            Some(kind) => kind,
            None if self.url.is_some() => McpTransportKind::Http,
            None => McpTransportKind::Stdio,
        }
    }
}

/// Enforce the streamable-HTTP URL policy: HTTPS anywhere, plain HTTP only on
/// loopback, and neither userinfo nor a fragment anywhere.
fn validate_http_url(value: &str) -> Result<(), String> {
    let url = Url::parse(value).map_err(|_| format!("url {value:?} is not an absolute URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("url {value:?} must not carry userinfo"));
    }
    if url.fragment().is_some() {
        return Err(format!("url {value:?} must not carry a fragment"));
    }
    match url.scheme() {
        "https" => {}
        "http" => {
            let loopback = match url.host() {
                Some(Host::Ipv4(address)) => address.is_loopback(),
                Some(Host::Ipv6(address)) => address.is_loopback(),
                Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
                None => false,
            };
            if !loopback {
                return Err(format!(
                    "url {value:?} uses plain http; only loopback hosts are allowed"
                ));
            }
        }
        scheme => {
            return Err(format!(
                "url {value:?} must use https, or http on loopback, not {scheme:?}"
            ));
        }
    }
    if url.host().is_none() {
        return Err(format!("url {value:?} must have a host"));
    }
    Ok(())
}

/// Accept a writable reference whose account is owned by this server.
///
/// The same parser the host uses at resolution time decides, so config
/// validation cannot accept a reference the host will reject later.
fn is_valid_bearer_token(server_name: &str, value: &str) -> bool {
    SecretSource::parse(value, server_name).is_ok()
}

/// An OAuth `client_id` is 1..=MAX_MCP_CLIENT_ID_BYTES bytes of visible ASCII.
fn is_valid_client_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_MCP_CLIENT_ID_BYTES
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Check one tool-name filter list: bounded, non-empty, NUL-free, unique.
fn validate_tool_filter(
    field: &impl Fn(&str) -> String,
    name: &str,
    entries: &[String],
) -> Result<(), ConfigError> {
    if entries.len() > MAX_MCP_TOOL_FILTER_ENTRIES {
        return Err(ConfigError::invalid(
            field(name),
            format!(
                "{name} may hold at most {MAX_MCP_TOOL_FILTER_ENTRIES} entries, got {}",
                entries.len()
            ),
        ));
    }
    let mut seen = HashSet::new();
    for entry in entries {
        if entry.is_empty() || entry.contains('\0') {
            return Err(ConfigError::invalid(
                field(name),
                format!("{name} entries must be non-empty and contain no NUL"),
            ));
        }
        if !seen.insert(entry.as_str()) {
            return Err(ConfigError::invalid(
                field(name),
                format!("{name} entry {entry:?} is declared more than once"),
            ));
        }
    }
    Ok(())
}

/// `^[a-z][a-z0-9_-]{0,31}$`, checked by hand to avoid a regex dependency.
pub(crate) fn is_mcp_server_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return false;
    };
    first.is_ascii_lowercase()
        && rest.len() <= 31
        && rest.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

/// The `ConfigInvalid` error for a name that breaks the server-name rule.
pub(crate) fn mcp_server_name_error(field: String, name: &str) -> ConfigError {
    ConfigError::invalid(
        field,
        format!("server name {name:?} must match ^[a-z][a-z0-9_-]{{0,31}}$"),
    )
}

/// The `[providers.oauth]` table: the authorization-code endpoints one
/// provider uses. No discovery, dynamic client registration, or client secret
/// in v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderOAuthConfig {
    pub authorization_url: String,
    pub token_url: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_authorization_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_url: Option<String>,
}

/// One `[[providers]]` entry. Shape owned by feature 28; semantics by feature
/// 32.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    pub provider_id: String,
    pub kind: String,
    pub base_url: String,
    pub models: Vec<ModelSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth: Option<ProviderOAuthConfig>,
    /// Provider-native compaction. Accepted only as `None` or `false` in v1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_compaction: Option<bool>,
    #[serde(default)]
    pub compat: Compat,
    #[serde(default)]
    pub timeouts: Timeouts,
    #[serde(default)]
    pub retry: RetryPolicy,
}

/// A known provider protocol. An unknown `kind` string is kept in the config
/// and rejected before any connection is opened.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    /// The OpenAI chat-completions dialect.
    OpenAiCompatible,
}

impl ProviderKind {
    /// Parse a known spelling; `None` means "keep the raw string".
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "openai_compatible" => Some(Self::OpenAiCompatible),
            _ => None,
        }
    }

    /// The wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiCompatible => "openai_compatible",
        }
    }
}

/// Dialect switches for an OpenAI-compatible endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Compat {
    pub max_tokens_field: MaxTokensField,
    pub stream_usage: bool,
    pub finish_reason: bool,
    pub cumulative_reasoning: bool,
    pub reasoning_format: ReasoningFormat,
    /// Whether the model's output budget is part of its context window.
    #[serde(default = "default_true")]
    pub output_counts_in_window: bool,
    /// How much the provider's model catalog is trusted.
    #[serde(default)]
    pub catalog_trust: CatalogTrust,
    /// Response header that reports the model's context window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window_header: Option<String>,
    /// Response header that reports the maximum completion tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_completion_tokens_header: Option<String>,
    /// Response header that carries the model catalog's ETag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models_etag_header: Option<String>,
}

impl Default for Compat {
    fn default() -> Self {
        Self {
            max_tokens_field: MaxTokensField::MaxTokens,
            stream_usage: true,
            finish_reason: true,
            cumulative_reasoning: false,
            reasoning_format: ReasoningFormat::OpenRouter,
            output_counts_in_window: true,
            catalog_trust: CatalogTrust::Authoritative,
            context_window_header: None,
            max_completion_tokens_header: None,
            models_etag_header: None,
        }
    }
}

/// How much a provider's advertised model limits are trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CatalogTrust {
    /// The catalog is authoritative; its limits win.
    #[default]
    Authoritative,
    /// The catalog is advisory; configured limits win.
    Advisory,
}

/// Which request field carries the output ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MaxTokensField {
    /// `max_tokens`.
    #[default]
    MaxTokens,
    /// `max_completion_tokens`.
    MaxCompletionTokens,
}

/// Which reasoning dialect the endpoint accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ReasoningFormat {
    /// `reasoning: { effort }`.
    #[default]
    #[serde(rename = "openrouter")]
    OpenRouter,
    /// `thinking: { type }` plus `reasoning_effort`, and `reasoning_content`.
    #[serde(rename = "deepseek")]
    DeepSeek,
}

impl ReasoningFormat {
    /// The display and log spelling, and the only name mapping for this enum.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenRouter => "openrouter",
            Self::DeepSeek => "deepseek",
        }
    }
}

/// The four call budgets, all in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Timeouts {
    pub connect_ms: u64,
    pub first_event_ms: u64,
    pub idle_ms: u64,
    pub total_ms: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect_ms: 10_000,
            first_event_ms: 60_000,
            idle_ms: 120_000,
            total_ms: 600_000,
        }
    }
}

/// Retry bounds and backoff shape.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetryPolicy {
    pub max_retries: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
    pub jitter_ratio: f64,
    pub max_retry_after_ms: u64,
    /// Zero-commit stream replays allowed after a transport failure. `0`
    /// restores the pre-172 behavior of never replaying a stream.
    pub stream_replays: u32,
}

impl RetryPolicy {
    /// Compute the capped exponential delay scaled by a clamped jitter sample.
    #[must_use]
    pub fn backoff_delay(&self, attempt: u32, unit: f64) -> Duration {
        let unit = unit.clamp(0.0, 1.0);
        let exponential = u128::from(self.base_delay_ms)
            .saturating_mul(1u128 << attempt.min(63))
            .min(u128::from(self.max_delay_ms));
        let factor = 1.0 - self.jitter_ratio + 2.0 * self.jitter_ratio * unit;
        let millis = (exponential as f64 * factor).round() as u64;
        Duration::from_millis(millis)
    }

    /// Sample jitter in `[0, 1)` using only the standard library.
    #[must_use]
    pub fn jitter_unit() -> f64 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.subsec_nanos())
            .unwrap_or(0);
        f64::from(nanos) / 1_000_000_000.0
    }
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base_delay_ms: 500,
            max_delay_ms: 30_000,
            jitter_ratio: 0.5,
            max_retry_after_ms: 60_000,
            stream_replays: 1,
        }
    }
}

/// One model under a provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelSpec {
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// 0 means unset; omission deserializes to 0 and an explicit 0 is
    /// serialized as omission. Resolution falls back to the provider catalog,
    /// then a model-family default (spec 225 §3.2).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub context_window: u32,
    /// 0 means unset; omission deserializes to 0 and an explicit 0 is
    /// serialized as omission. Resolution falls back to the provider catalog,
    /// then the static output formula (spec 225 §3.2).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub max_output_tokens: u32,
    /// The capabilities to enable on top of the defaults (`tools` is on by
    /// default; the list cannot disable it). Unmentioned capabilities keep
    /// their defaults, so `["vision"]` alone is a complete vision model
    /// declaration (32.6 §3.1 v2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Vec<ModelCapability>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<ReasoningConfig>,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

impl ModelSpec {
    /// The configured context window, or `None` when the field is unset.
    ///
    /// Callers use this instead of re-testing the 0 sentinel; every consumer
    /// that resolves or displays a limit goes through it (spec 225 §3.2).
    #[must_use]
    pub const fn declared_window(&self) -> Option<u32> {
        if self.context_window == 0 {
            None
        } else {
            Some(self.context_window)
        }
    }

    /// The configured output ceiling, or `None` when the field is unset.
    #[must_use]
    pub const fn declared_output(&self) -> Option<u32> {
        if self.max_output_tokens == 0 {
            None
        } else {
            Some(self.max_output_tokens)
        }
    }
}

/// What a model can do. `None` on `ModelSpec` means undeclared: the catalog
/// fills `vision` and the kind default fills the rest. `Some(list)` is an
/// explicit declaration, including `Some([])`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelCapability {
    /// Tool calls. Listing it is a no-op: `tools` cannot be disabled through
    /// this key (32.6 §3.1 v2).
    Tools,
    /// Image input.
    Vision,
}

impl ModelCapability {
    /// The snake_case wire spelling (spec 70.2 §3).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tools => "tools",
            Self::Vision => "vision",
        }
    }
}

/// Explicit reasoning switch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReasoningConfig {
    pub effort: ReasoningEffort,
    /// The effort levels this model accepts. `None` (absent) means all four.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supported: Option<Vec<ReasoningEffort>>,
}

impl ReasoningConfig {
    /// Whether `effort` may be requested from this model.
    ///
    /// An absent list allows every level (32.2 backward compatibility).
    #[must_use]
    pub fn supports(&self, effort: ReasoningEffort) -> bool {
        self.supported
            .as_ref()
            .is_none_or(|levels| levels.contains(&effort))
    }

    /// The accepted levels in `off`, `low`, `medium`, `high` order.
    #[must_use]
    pub fn effective_levels(&self) -> Vec<ReasoningEffort> {
        ReasoningEffort::ALL
            .into_iter()
            .filter(|level| self.supports(*level))
            .collect()
    }
}

impl Default for ReasoningConfig {
    fn default() -> Self {
        Self {
            effort: ReasoningEffort::Low,
            supported: None,
        }
    }
}

/// The four accepted effort levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffort {
    /// `off`.
    Off,
    /// `low`.
    #[default]
    Low,
    /// `medium`.
    Medium,
    /// `high`.
    High,
}

impl ReasoningEffort {
    /// Every level in canonical order, the one order pickers and validation use.
    pub const ALL: [Self; 4] = [Self::Off, Self::Low, Self::Medium, Self::High];

    /// The display and log spelling, and the only name mapping for this
    /// enum. Request shapes are decided by the dialect writer (32.2 §3.2).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// Parses one wire spelling; this is the inverse of [`Self::as_str`].
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "off" => Some(Self::Off),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }
}

/// The domain enums, imported under one alias to keep the field list readable.
mod rsia_core_domain_imports {
    pub use crate::domain::WorkspaceMode;
}

#[cfg(test)]
mod append_only_budget_config_tests {
    use super::*;

    #[test]
    fn an_absent_total_resolves_to_none_and_zero_is_rejected() {
        let budget = ContextBudgetTable::default()
            .resolve_context_budget()
            .unwrap();
        assert_eq!(budget.total, None);

        let zero = ContextBudgetTable {
            total: Some(0),
            ..Default::default()
        };
        let error = zero.resolve_context_budget().unwrap_err();
        assert_eq!(error.field(), Some("context.total"));
    }

    #[test]
    fn an_override_may_exceed_a_none_total_but_not_an_explicit_one() {
        let open = ContextBudgetOverrides {
            total: Some(200_000),
            ..Default::default()
        }
        .apply(&ContextBudget::default(), &ContextBudget::default())
        .unwrap();
        assert_eq!(open.total, Some(200_000));

        let capped = ContextBudget {
            total: Some(100_000),
            ..ContextBudget::default()
        };
        let too_wide = ContextBudgetOverrides {
            total: Some(150_000),
            ..Default::default()
        };
        assert!(too_wide.apply(&ContextBudget::default(), &capped).is_err());
    }

    #[test]
    fn shell_session_ttl_defaults_and_validates_its_range() {
        let absent: ShellTable = serde_json::from_str("{}").expect("absent");
        assert_eq!(absent.session_ttl_ms(), 1_800_000);
        assert!(absent.resolve().is_ok());

        let configured: ShellTable =
            serde_json::from_str(r#"{"session_ttl_ms": 60000}"#).expect("configured");
        assert_eq!(configured.session_ttl_ms(), 60_000);
        assert!(configured.resolve().is_ok());

        let max: ShellTable = serde_json::from_str(r#"{"session_ttl_ms": 10800000}"#).expect("max");
        assert!(max.resolve().is_ok());

        let too_short: ShellTable =
            serde_json::from_str(r#"{"session_ttl_ms": 59999}"#).expect("too short");
        let error = too_short.resolve().expect_err("too short is refused");
        assert!(
            error.to_string().contains("shell.session_ttl_ms"),
            "{error}"
        );

        let too_long: ShellTable =
            serde_json::from_str(r#"{"session_ttl_ms": 10800001}"#).expect("too long");
        let error = too_long.resolve().expect_err("too long is refused");
        assert!(
            error.to_string().contains("shell.session_ttl_ms"),
            "{error}"
        );
    }
}

#[cfg(test)]
mod sticky_shell_config_tests {
    use super::{DeploymentConfig, ShellTable};

    #[test]
    fn t1_1_the_sticky_switch_deserializes_and_defaults_off() {
        let table: ShellTable =
            serde_json::from_str(r#"{"sticky_shell": true}"#).expect("shell table");
        assert_eq!(table.sticky_shell, Some(true));
        table
            .resolve()
            .expect("sticky_shell has no range to violate");

        let table: ShellTable = serde_json::from_str("{}").expect("empty shell table");
        assert_eq!(table.sticky_shell, None);

        let off: DeploymentConfig =
            serde_json::from_str(r#"{"schema": "1"}"#).expect("empty deployment");
        assert!(!off.sticky_shell());
        let on: DeploymentConfig =
            serde_json::from_str(r#"{"schema": "1", "shell": {"sticky_shell": true}}"#)
                .expect("deployment");
        assert!(on.sticky_shell());
        let disabled: DeploymentConfig =
            serde_json::from_str(r#"{"schema": "1", "shell": {"sticky_shell": false}}"#)
                .expect("deployment");
        assert!(!disabled.sticky_shell());
    }
}
