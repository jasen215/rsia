//! Typed configuration and its layered resolver (spec 28, 28.2).
//!
//! Machine configuration lives in the deployment `config.toml`, including the
//! `[agents.<id>]` tables. Layers are read as untyped YAML trees, merged with
//! three state semantics, then deserialized once. Nothing here writes a file.

mod aliases;
mod apply;
mod capabilities;
pub mod channel;
mod document;
mod effort_profiles;
mod env;
mod files;
mod git;
mod layers;
mod merge;
mod name;
mod paths;
pub mod publication;
mod route;
mod schema;
mod secret_source;
mod security_profile;
mod ssh;
mod store;
mod tui;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_yaml_ng::Value;

pub use aliases::{ModelReferenceError, expand_model_aliases, resolve_model_reference};
pub use apply::{
    MAX_TOOL_ROUNDS_CEILING, ModelCatalog, RUNTIME_KEYS, reject_runtime_keys,
    validate_agent_default, validate_agents, validate_deployment_defaults,
};
pub use capabilities::{
    CapabilitySnapshot, CapabilitySource, CatalogCapabilities, EffectiveCapabilities,
    resolve_effective_capabilities,
};
pub use channel::{
    BotCredential, ChannelsConfig, DEFAULT_ACK_EMOJI, DEFAULT_PART_INTERVAL_MS,
    DEFAULT_TELEGRAM_API_BASE, FeishuBotConfig, FeishuChannelConfig, MAX_ACK_EMOJI_CHARS,
    MAX_PART_INTERVAL_MS, MIN_PART_INTERVAL_MS, ResolvedBot, TelegramBotConfig,
    TelegramChannelConfig, channel_account, channel_entry_id, keychain_account,
};
pub use document::{Document, read_document, split_front_matter};
pub use effort_profiles::{
    EffectiveReasoning, EffortProfile, PRODUCT_EFFORT_PROFILES, ReasoningSource,
    canonical_model_key, effective_reasoning, profile_for,
};
pub use env::{ENV_PATHS, apply_env, env_name};
pub use files::{read_prose, read_user};
pub use git::{GitConfig, GitRemoteConfig, GitUrl, ResolvedGitRemote, parse_git_url};
pub use layers::{
    ConfigRequest, DEPLOYMENT_TABLES, Layer, LayerSet, builtin_layer, deployment_layer_from_toml,
    read_deployment, read_layer_set,
};
pub use merge::merge_document;
pub use name::name_key;
pub use paths::realpath_within;
pub use publication::{
    ConfigPublication, PublicationSnapshot, PublicationStatus, byte_digest, cold_paths,
    cron_cold_paths, load_publication, mcp_cold_paths, power_cold_paths,
};
pub use route::{candidate_skip, plan_route};
pub use schema::{
    AgentConfig, AgentDefaults, BudgetOverride, CRON_MAX_CONCURRENT_RUNS_MAX,
    CRON_MAX_CONCURRENT_RUNS_MIN, CRON_POLL_INTERVAL_MAX_MS, CRON_POLL_INTERVAL_MIN_MS,
    CatalogTrust, Compat, ContextBudgetTable, CronConfig, CronExecutionBackend, CronShellConfig,
    DEFAULT_CRON_MAX_CONCURRENT_RUNS, DEFAULT_CRON_POLL_INTERVAL_MS, DEFAULT_FOREGROUND_BUDGET_MS,
    DEFAULT_MCP_MAX_OUTPUT_BYTES, DEFAULT_MCP_TIMEOUT_MS, DEFAULT_ROUTE_ATTEMPTS,
    DEFAULT_SESSION_BUFFER_BYTES, DEFAULT_SESSION_MAX_ACTIVE, DEPLOYMENT_SCHEMA, DeploymentConfig,
    FEATURE_59_BUDGET_FIELDS, FOREGROUND_BUDGET_MAX_MS, FOREGROUND_BUDGET_MIN_MS, GoalConfig,
    MAX_MCP_CLIENT_ID_BYTES, MAX_MCP_INSTRUCTIONS_BYTES, MAX_MCP_MESSAGE_BYTES,
    MAX_MCP_OAUTH_METADATA_BYTES, MAX_MCP_PENDING_REQUESTS, MAX_MCP_SERVERS,
    MAX_MCP_SESSION_ID_BYTES, MAX_MCP_SSE_EVENT_BYTES, MAX_MCP_SSE_EVENTS, MAX_MCP_STATUS_TOOLS,
    MAX_MCP_TOKEN_BYTES, MAX_MCP_TOOL_FILTER_ENTRIES, MAX_MCP_TOOL_PAGES, MAX_MCP_TOOLS_PER_SERVER,
    MAX_ROUTE_ATTEMPTS, MAX_ROUTE_CANDIDATES, MCP_HTTP_CONNECT_TIMEOUT_MS,
    MCP_HTTP_DELETE_TIMEOUT_MS, MCP_INIT_TIMEOUT_MS, MCP_MAX_OUTPUT_MAX_BYTES,
    MCP_MAX_OUTPUT_MIN_BYTES, MCP_OAUTH_CALLBACK_MAX_BYTES, MCP_OAUTH_LOGIN_TIMEOUT_MS,
    MCP_OAUTH_MANUAL_REDIRECT, MCP_OAUTH_METADATA_TIMEOUT_MS, MCP_SHUTDOWN_GRACE_MS,
    MCP_STARTUP_BUDGET_MS, MCP_TIMEOUT_MAX_MS, MCP_TIMEOUT_MIN_MS, MIN_MCP_REDACT_VALUE_BYTES,
    MaxTokensField, McpConfig, McpServerConfig, McpTransportKind, ModelBinding, ModelCandidate,
    ModelCapability, ModelDefault, ModelSpec, PermissionsTable, PowerConfig, PromptUpdate,
    ProviderConfig, ProviderKind, ProviderOAuthConfig, ReasoningConfig, ReasoningEffort,
    ReasoningFormat, RetryPolicy, RoutePolicy, SESSION_BUFFER_MAX_BYTES, SESSION_BUFFER_MIN_BYTES,
    SESSION_MAX_ACTIVE_MAX, SESSION_MAX_ACTIVE_MIN, ShellGitTable, ShellTable, SkillsConfig,
    Timeouts,
};
pub(crate) use schema::{
    normalize_agent, normalize_cron, normalize_goal, normalize_mcp, normalize_power, normalize_tui,
};

pub use secret_source::{SecretSource, is_valid_env_name, is_valid_provider_id};
pub use security_profile::SecurityProfile;
pub use ssh::{
    ResolvedSshHost, SSH_HOST_ADDRESS_MAX_BYTES, SSH_HOST_TIMEOUT_MAX_MS, SSH_HOST_USER_MAX_BYTES,
    SshHostConfig, SshProfileTable,
};
pub use store::{ConfigStore, LoadOutcome, resolve_layers};
pub use tui::{TuiConfig, TuiKeybindings, TuiTheme};

pub use crate::domain::WorkspaceMode;

use rsia_protocol::{DomainError, ErrorCode};

/// Load `config.toml` as the deployment document, with the builtin schema.
///
/// A missing file yields the builtin defaults: the schema constant and no
/// providers.
pub fn load_deployment(root: &Path) -> Result<DeploymentConfig, ConfigError> {
    let mut tree = match read_deployment(root)? {
        Some(layer) => layer
            .deployment
            .expect("read_deployment always fills the deployment tree"),
        None => builtin_layer()
            .deployment
            .expect("the builtin layer always carries the deployment tree"),
    };
    if let Value::Mapping(mapping) = &mut tree {
        mapping
            .entry(Value::String("schema".into()))
            .or_insert_with(|| Value::String(DEPLOYMENT_SCHEMA.into()));
    }
    layers::expand_mcp_server_map(&mut tree)?;
    let mut deployment: DeploymentConfig = serde_yaml_ng::from_value(tree).map_err(|error| {
        let message = error.to_string();
        match schema::document_error_field(&message) {
            Some(field) => ConfigError::invalid(field, message),
            None => ConfigError::invalid("config.toml", message),
        }
    })?;
    normalize_mcp(&mut deployment);
    normalize_agent(&mut deployment);
    normalize_tui(&mut deployment);
    normalize_cron(&mut deployment);
    normalize_goal(&mut deployment);
    normalize_power(&mut deployment);
    if let Some(table) = &deployment.sandbox {
        table.resolve()?;
    }
    if let Some(mcp) = &deployment.mcp {
        mcp.validate()?;
    }
    if let Some(permissions) = &deployment.permissions {
        permissions.resolve()?;
    }
    if let Some(channels) = &deployment.channels {
        channels.resolve()?;
    }
    if let Some(cron) = &deployment.cron {
        cron.resolve()?;
    }
    if let Some(goal) = &deployment.goal {
        goal.resolve()?;
    }
    if let Some(shell) = &deployment.shell {
        shell.resolve()?;
    }
    // `git_remotes` resolves `[ssh]` as a side effect, so one call validates both
    // tables without resolving the same profiles twice.
    deployment.git_remotes()?;
    Ok(deployment)
}

/// One configuration layer. Variant order is priority order: later overrides
/// earlier.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ConfigSource {
    Builtin,
    Deployment,
    Env,
    Cli,
    Requirements,
}

impl ConfigSource {
    /// Every source in priority order.
    pub const ALL: &[ConfigSource] = &[
        Self::Builtin,
        Self::Deployment,
        Self::Env,
        Self::Cli,
        Self::Requirements,
    ];

    /// The stable lowercase name used in `config explain`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Deployment => "deployment",
            Self::Env => "env",
            Self::Cli => "cli",
            Self::Requirements => "requirements",
        }
    }
}

/// One effective value together with where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedValue<T> {
    pub value: T,
    pub source: ConfigSource,
    pub origin: Option<String>,
}

/// One layer that was read and then dropped (spec 28 rule 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerError {
    pub source: ConfigSource,
    pub origin: String,
    pub code: ErrorCode,
    pub field: Option<String>,
    pub message: String,
}

impl LayerError {
    /// Wrap one `ConfigError` from a dropped layer.
    pub fn from_config(
        source: ConfigSource,
        origin: impl Into<String>,
        error: ConfigError,
    ) -> Self {
        Self {
            source,
            origin: origin.into(),
            code: error.code,
            field: error.field,
            message: error.message,
        }
    }
}

/// The merged configuration plus its provenance.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedConfig {
    pub deployment: DeploymentConfig,
    pub agent: AgentConfig,
    pub provenance: BTreeMap<String, ConfigSource>,
    /// The `RSIA_HOME`-relative file each provenance entry came from. Builtin
    /// and env values have an empty origin (spec 28 rule 8).
    pub origins: BTreeMap<String, String>,
    pub errors: Vec<LayerError>,
    /// Paths that were read through a deprecated alias (spec 28 rule 15), for
    /// `config explain` to mark.
    pub deprecated: BTreeSet<String>,
}

/// A configuration failure. It maps onto the frozen error catalog; the field
/// is a dotted path or a table name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub code: ErrorCode,
    pub field: Option<String>,
    pub message: String,
}

impl ConfigError {
    /// `ConfigInvalid` with a dotted field path (or an empty path for a
    /// document-level failure).
    pub fn invalid(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::with_field(ErrorCode::ConfigInvalid, field, message)
    }

    /// A failure attributed to `field` with an explicit catalog code.
    pub(crate) fn with_field(
        code: ErrorCode,
        field: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        let field = field.into();
        Self {
            code,
            field: (!field.is_empty()).then_some(field),
            message: message.into(),
        }
    }

    /// `PathEscaped` for a path that resolves outside the config root.
    pub fn path_escaped(path: &Path, reason: &'static str) -> Self {
        Self {
            code: ErrorCode::PathEscaped,
            field: None,
            message: format!("path {} escapes the config root: {reason}", path.display()),
        }
    }

    /// `NotFound_` for a missing required file.
    pub fn not_found(what: &'static str, id: String) -> Self {
        Self {
            code: ErrorCode::NotFound_,
            field: None,
            message: format!("{what} {id} not found"),
        }
    }

    /// The dotted field path, when the failure has one.
    pub fn field(&self) -> Option<&str> {
        self.field.as_deref()
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.field {
            Some(field) => write!(
                formatter,
                "{}: {}: {}",
                self.code.as_str(),
                field,
                self.message
            ),
            None => write!(formatter, "{}: {}", self.code.as_str(), self.message),
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<ConfigError> for DomainError {
    fn from(error: ConfigError) -> Self {
        let domain = DomainError::new(error.code, error.message);
        match error.field {
            Some(field) => domain.with_details(serde_json::json!({ "field": field })),
            None => domain,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_source_order_is_priority_order() {
        let mut sources = vec![
            ConfigSource::Env,
            ConfigSource::Requirements,
            ConfigSource::Builtin,
            ConfigSource::Deployment,
            ConfigSource::Cli,
        ];
        sources.sort();
        assert_eq!(
            sources,
            vec![
                ConfigSource::Builtin,
                ConfigSource::Deployment,
                ConfigSource::Env,
                ConfigSource::Cli,
                ConfigSource::Requirements,
            ]
        );
    }

    #[test]
    fn an_empty_field_is_not_recorded() {
        assert_eq!(ConfigError::invalid("", "bad document").field, None);
        assert_eq!(
            ConfigError::invalid("budget.foo", "unknown key")
                .field
                .as_deref(),
            Some("budget.foo")
        );
    }
}
