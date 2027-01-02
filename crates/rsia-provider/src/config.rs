//! Semantic validation of `[[providers]]`, the deployment default pair,
//! `[agents.<id>]`, and `[model_aliases]`, plus the read-only deployment view
//! `rsia init` consumes. It also owns the pure exact-host allowlist derivation
//! from the deployment's own URLs (spec 167).
//!
//! The serde shape is owned by `rsia-core`; this module only rejects values
//! that parse but cannot run (spec 32 §3 rule 3; spec 28.2 §3.3), and resolves
//! the one secret reference prefix v1 supports.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use rsia_core::config::{
    AgentDefaults, ConfigError, ProviderKind, expand_model_aliases, validate_agent_default,
    validate_agents,
};
use rsia_core::context::model_limits::{EndpointFamily, classify_endpoint};
use rsia_extension::CredentialHandle;
use rsia_protocol::{AgentId, PresetId, WorkspaceId};
use serde::Deserialize;

mod derived;

use crate::oauth::{OAuthTokenManager, RefreshError, is_token_bundle};
use crate::secret::{SecretError, SecretScrubber, SecretSource, SecretStore};

/// The deployment document and its OAuth table, re-exported for callers that
/// must not depend on `rsia-core` directly.
pub use rsia_core::config::{
    DeploymentConfig, ProviderConfig, ProviderOAuthConfig, SecurityProfile, load_deployment,
};

/// The exact-host allow entries derived from the deployment's own URLs.
pub use derived::{DerivedAllow, DerivedShape, derived_allow};

/// The workspace mode an Agent entry declares, under the name the view uses.
pub use rsia_core::domain::WorkspaceMode as AgentWorkspaceMode;

/// The alias table and resolver re-exported for callers that must not depend
/// on `rsia-core` directly.
pub use rsia_core::config::{
    ModelBinding, ModelCatalog, ModelReferenceError, resolve_model_reference,
};

/// Validate every provider entry and reject a duplicate `provider_id`.
pub fn validate_provider_configs(providers: &[ProviderConfig]) -> Result<(), ConfigError> {
    let mut seen = std::collections::BTreeSet::new();
    for (index, provider) in providers.iter().enumerate() {
        validate_provider(index, provider)?;
        if !seen.insert(provider.provider_id.as_str()) {
            return Err(ConfigError::invalid(
                "providers",
                format!("provider {} is not unique", provider.provider_id),
            ));
        }
    }
    Ok(())
}

/// Validate the deployment document: expand model aliases, then check
/// providers, the default pair, and every `[agents.<id>]` entry against the
/// concrete references expansion leaves behind.
pub fn validate_deployment(config: &DeploymentConfig) -> Result<(), ConfigError> {
    // Expansion runs on a clone so validation sees the same concrete references
    // that publication will digest, without mutating the caller's snapshot.
    let mut expanded = config.clone();
    expand_model_aliases(&mut expanded)?;
    let config = &expanded;
    validate_provider_configs(&config.providers)?;
    let catalog = ProviderCatalog::new(&config.providers);
    if let Some(default) = &config.model {
        if !catalog.provider_exists(&default.default_provider) {
            return Err(ConfigError::invalid(
                "model.default_provider",
                format!("provider {} does not exist", default.default_provider),
            ));
        }
        if !catalog.has_model(&default.default_provider, &default.default_model) {
            return Err(ConfigError::invalid(
                "model.default_model",
                format!(
                    "model {} is not listed under provider {}",
                    default.default_model, default.default_provider
                ),
            ));
        }
    }
    validate_agents(&config.agents, &catalog)?;
    validate_agent_default(&config.agents, config.default_agent())
}

fn validate_provider(index: usize, provider: &ProviderConfig) -> Result<(), ConfigError> {
    let at = |field: &str| format!("providers.{index}.{field}");
    if provider.native_compaction == Some(true) {
        return Err(ConfigError::invalid(
            at("native_compaction"),
            "native compaction is not supported in v1",
        ));
    }
    if ProviderKind::parse(&provider.kind).is_none() {
        return Err(ConfigError::invalid(
            at("kind"),
            format!(
                "kind {} is not supported; expected {}",
                provider.kind,
                ProviderKind::OpenAiCompatible.as_str()
            ),
        ));
    }
    if !crate::secret::is_valid_provider_id(&provider.provider_id) {
        return Err(ConfigError::invalid(
            at("provider_id"),
            "provider_id must match [a-z0-9][a-z0-9_-]{0,63}",
        ));
    }
    if !valid_base_url(&provider.base_url) {
        return Err(ConfigError::invalid(
            at("base_url"),
            "base_url must be an absolute http or https URL without userinfo, query, or fragment",
        ));
    }
    for (field, header) in [
        (
            "context_window_header",
            provider.compat.context_window_header.as_deref(),
        ),
        (
            "max_completion_tokens_header",
            provider.compat.max_completion_tokens_header.as_deref(),
        ),
        (
            "models_etag_header",
            provider.compat.models_etag_header.as_deref(),
        ),
    ] {
        if let Some(header) = header
            && !is_http_token(header)
        {
            return Err(ConfigError::invalid(
                at(&format!("compat.{field}")),
                "header name must be a non-empty HTTP token: ASCII, no whitespace or control characters, and no ':'",
            ));
        }
    }
    if provider.models.is_empty() {
        return Err(ConfigError::invalid(
            at("models"),
            "models must not be empty",
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for (model_index, model) in provider.models.iter().enumerate() {
        let model_at = at(&format!("models.{model_index}.model"));
        if model.model.trim().is_empty() || model.model.trim() != model.model {
            return Err(ConfigError::invalid(
                model_at,
                "model must be non-empty without leading or trailing whitespace",
            ));
        }
        if !seen.insert(model.model.as_str()) {
            return Err(ConfigError::invalid(model_at, "model is not unique"));
        }
        if let Some(reasoning) = &model.reasoning
            && let Some(supported) = &reasoning.supported
        {
            let supported_at = at(&format!("models.{model_index}.reasoning.supported"));
            if supported.is_empty() {
                return Err(ConfigError::invalid(
                    supported_at,
                    "supported must not be empty",
                ));
            }
            let mut levels = std::collections::BTreeSet::new();
            for level in supported {
                if !levels.insert(level.as_str()) {
                    return Err(ConfigError::invalid(
                        supported_at,
                        format!("level {} is listed twice", level.as_str()),
                    ));
                }
            }
        }
    }
    if provider.retry.max_retries > 10 {
        return Err(ConfigError::invalid(
            at("retry.max_retries"),
            "max_retries must be at most 10",
        ));
    }
    if provider.retry.base_delay_ms > provider.retry.max_delay_ms {
        return Err(ConfigError::invalid(
            at("retry"),
            "base_delay_ms must not exceed max_delay_ms",
        ));
    }
    if !(0.0..=1.0).contains(&provider.retry.jitter_ratio) {
        return Err(ConfigError::invalid(
            at("retry.jitter_ratio"),
            "jitter_ratio must be in [0, 1]",
        ));
    }
    let timeouts = &provider.timeouts;
    if !(timeouts.connect_ms <= timeouts.first_event_ms
        && timeouts.first_event_ms <= timeouts.idle_ms
        && timeouts.idle_ms <= timeouts.total_ms)
    {
        return Err(ConfigError::invalid(
            at("timeouts"),
            "timeouts must satisfy connect_ms <= first_event_ms <= idle_ms <= total_ms",
        ));
    }
    if let Some(secret) = &provider.secret_ref {
        SecretSource::parse(secret, &provider.provider_id)
            .map_err(|error| ConfigError::invalid(at("secret_ref"), error.message))?;
    }
    if provider.oauth.is_some() && provider.secret_ref.is_none() {
        return Err(ConfigError::invalid(
            at("secret_ref"),
            "an oauth provider needs a writable secret_ref (keychain:<id> or store:providers/<id>)",
        ));
    }
    if let Some(oauth) = &provider.oauth {
        validate_oauth(index, oauth)?;
    }
    Ok(())
}

fn validate_oauth(index: usize, oauth: &ProviderOAuthConfig) -> Result<(), ConfigError> {
    let at = |field: &str| format!("providers.{index}.oauth.{field}");
    for (field, url) in [
        ("authorization_url", Some(oauth.authorization_url.as_str())),
        ("token_url", Some(oauth.token_url.as_str())),
        (
            "device_authorization_url",
            oauth.device_authorization_url.as_deref(),
        ),
        ("revocation_url", oauth.revocation_url.as_deref()),
    ] {
        if let Some(url) = url
            && !valid_oauth_endpoint(url)
        {
            return Err(ConfigError::invalid(
                at(field),
                "endpoint must be an absolute https URL, or http on a loopback host, without userinfo, query, or fragment",
            ));
        }
    }
    if !is_visible_ascii_bounded(&oauth.client_id, 256) {
        return Err(ConfigError::invalid(
            at("client_id"),
            "client_id must be 1..=256 visible ASCII bytes",
        ));
    }
    for (scope_index, scope) in oauth.scopes.iter().enumerate() {
        if !is_visible_ascii_bounded(scope, 128) {
            return Err(ConfigError::invalid(
                at(&format!("scopes.{scope_index}")),
                "scope must be 1..=128 visible ASCII bytes",
            ));
        }
    }
    Ok(())
}

fn valid_oauth_endpoint(url: &str) -> bool {
    valid_base_url(url)
        && (url.starts_with("https://")
            || (url.starts_with("http://") && base_url_is_loopback(url)))
}

/// Non-empty visible ASCII (graphic bytes only), bounded in length.
fn is_visible_ascii_bounded(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && value.bytes().all(|byte| byte.is_ascii_graphic())
}

/// The fields of one `mcp.servers` entry that the credential verbs read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpServerView {
    /// The server name (the mapping key in table form).
    pub name: String,
    /// `bearer_token`, when the server uses a static credential.
    pub bearer_token: Option<String>,
}

/// A read-only projection of `config.toml` for `rsia init` and the local
/// credential verbs.
///
/// It reports the providers, the default pair, the `[agent]` default, every
/// `[agents.<id>]` entry, every `[model_aliases.<name>]` binding, and every
/// `mcp.servers` entry (whose table form uses the mapping key as the server
/// name), plus the `[permissions]` defaults. Unknown keys are ignored, and an
/// absent or empty agent `name` is the table id. Structural failures, including
/// an invalid agent id or an invalid `workspace_mode`, are
/// [`DeploymentReadError::Parse`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeploymentView {
    /// `model.default_provider`, when present.
    pub default_provider: Option<String>,
    /// `model.default_model`, when present.
    pub default_model: Option<String>,
    /// Every `[[providers]]` entry, in file order.
    pub providers: Vec<ProviderView>,
    /// Every `[agents.<id>]` entry, keyed by table name.
    pub agents: BTreeMap<AgentId, DeploymentAgentView>,
    /// `agent.default_agent`, when present.
    pub default_agent: Option<AgentId>,
    /// Every `[model_aliases.<name>]` entry, keyed by alias.
    pub model_aliases: BTreeMap<String, ModelBinding>,
    /// Every `mcp.servers` entry, in file order for the array form.
    pub mcp_servers: Vec<McpServerView>,
    /// `[permissions]`, when present.
    pub permissions: Option<DeploymentPermissionsView>,
}

impl DeploymentView {
    /// The `[[providers]]` entry with this id, in file order.
    #[must_use]
    pub fn provider(&self, provider_id: &str) -> Option<&ProviderView> {
        self.providers
            .iter()
            .find(|provider| provider.provider_id == provider_id)
    }

    /// The `mcp.servers` entry with this name, if any.
    #[must_use]
    pub fn mcp_server(&self, name: &str) -> Option<&McpServerView> {
        self.mcp_servers.iter().find(|server| server.name == name)
    }
}

impl ModelCatalog for DeploymentView {
    fn provider_exists(&self, provider_id: &str) -> bool {
        self.provider(provider_id).is_some()
    }

    fn has_model(&self, provider_id: &str, model: &str) -> bool {
        self.provider(provider_id)
            .is_some_and(|provider| provider.models.iter().any(|listed| listed == model))
    }
}

/// The fields of one `[agents.<id>]` entry that onboarding and the doctor
/// security posture read.
///
/// The security fields are projected verbatim with no validation, so a
/// document a newer build wrote still reads and the caller can report an
/// unknown value instead of the projection guessing. Unknown keys are ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeploymentAgentView {
    /// The effective display name; an absent or empty `name` is the id.
    pub name: String,
    /// `workspace_mode`, defaulting to `follow`.
    pub workspace_mode: AgentWorkspaceMode,
    /// `default_workspace_id`, if any.
    pub default_workspace_id: Option<WorkspaceId>,
    pub default_workspace: Option<std::path::PathBuf>,
    /// `default_preset_id`, if any.
    pub default_preset_id: Option<PresetId>,
    /// `allowed_preset_ids`, in file order.
    pub allowed_preset_ids: Vec<PresetId>,
    /// `security_profile`, if any.
    pub security_profile: Option<String>,
    /// `max_security_profile`, if any.
    pub max_security_profile: Option<String>,
}

/// The `[permissions]` defaults the security posture projection reads.
///
/// Values are projected verbatim with no validation, and unknown keys are
/// ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeploymentPermissionsView {
    /// `permissions.workspace_write`, if any.
    pub workspace_write: Option<String>,
    /// `permissions.external`, if any.
    pub external: Option<String>,
    /// `permissions.policy_baseline_reconfirm`, if set (spec 325 §3.6).
    pub policy_baseline_reconfirm: Option<bool>,
}

/// The fields of one `[[providers]]` entry that onboarding reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProviderView {
    /// `provider_id`.
    pub provider_id: String,
    /// `base_url`.
    pub base_url: String,
    /// `secret_ref`, if any.
    pub secret_ref: Option<String>,
    /// The `[providers.oauth]` table, if any.
    pub oauth: Option<ProviderOAuthConfig>,
    /// The `model` value of every `[[providers.models]]` entry, in file order.
    pub models: Vec<String>,
}

/// Why [`read_deployment`] could not produce a view.
///
/// Each variant carries the path and the underlying cause, already composed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeploymentReadError {
    /// The file could not be read.
    Io(String),
    /// The file is not valid TOML for this projection.
    Parse(String),
}

impl fmt::Display for DeploymentReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(detail) => write!(formatter, "cannot read {detail}"),
            Self::Parse(detail) => write!(formatter, "cannot parse {detail}"),
        }
    }
}

/// Read `path` as a deployment projection.
///
/// # Errors
///
/// Returns [`DeploymentReadError::Io`] when the file exists but cannot be read,
/// and [`DeploymentReadError::Parse`] when it is not valid for this projection:
/// malformed TOML, or a structurally invalid provider or `[agents.<id>]`
/// entry.
pub fn read_deployment(path: &Path) -> Result<Option<DeploymentView>, DeploymentReadError> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(DeploymentReadError::Io(format!(
                "{}: {error}",
                path.display()
            )));
        }
    };
    parse_deployment(&text, path).map(Some)
}

/// Project already-read `config.toml` text, naming `path` in any error.
///
/// Callers that keep the bytes (to edit and publish them) use this so the
/// validated projection and the edited text come from one read.
///
/// # Errors
///
/// [`DeploymentReadError::Parse`] when `text` is not valid for this projection.
pub fn parse_deployment(text: &str, path: &Path) -> Result<DeploymentView, DeploymentReadError> {
    let raw: RawDeployment = toml::from_str(text)
        .map_err(|error| DeploymentReadError::Parse(format!("{}: {error}", path.display())))?;
    Ok(raw.into_view())
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawDeployment {
    model: Option<RawModel>,
    providers: Vec<RawProvider>,
    agents: BTreeMap<AgentId, RawAgent>,
    agent: Option<AgentDefaults>,
    model_aliases: BTreeMap<String, ModelBinding>,
    mcp: Option<RawMcp>,
    permissions: Option<RawPermissions>,
}

impl RawDeployment {
    fn into_view(self) -> DeploymentView {
        let (default_provider, default_model) = self.model.map_or((None, None), |model| {
            (model.default_provider, model.default_model)
        });
        DeploymentView {
            default_provider,
            default_model,
            providers: self
                .providers
                .into_iter()
                .map(RawProvider::into_view)
                .collect(),
            agents: self
                .agents
                .into_iter()
                .map(|(id, raw)| {
                    let view = raw.into_view(&id);
                    (id, view)
                })
                .collect(),
            default_agent: self.agent.and_then(|agent| agent.default_agent),
            model_aliases: self.model_aliases,
            mcp_servers: self.mcp.map(RawMcp::into_view).unwrap_or_default(),
            permissions: self.permissions.map(RawPermissions::into_view),
        }
    }
}

/// The `[permissions]` table. Unknown keys are ignored.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawPermissions {
    workspace_write: Option<String>,
    external: Option<String>,
    policy_baseline_reconfirm: Option<bool>,
}

impl RawPermissions {
    fn into_view(self) -> DeploymentPermissionsView {
        DeploymentPermissionsView {
            workspace_write: self.workspace_write,
            external: self.external,
            policy_baseline_reconfirm: self.policy_baseline_reconfirm,
        }
    }
}

/// The `[mcp]` table. Unknown keys are ignored, and an absent table or an
/// absent `servers` key projects to no servers.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawMcp {
    servers: Option<RawMcpServers>,
}

/// `mcp.servers` accepts either the `[[mcp.servers]]` array form or the
/// `[mcp.servers.<name>]` table form.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawMcpServers {
    Array(Vec<RawMcpServer>),
    Table(BTreeMap<String, RawMcpTableServer>),
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawMcpServer {
    name: String,
    bearer_token: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawMcpTableServer {
    bearer_token: Option<String>,
}

impl RawMcp {
    fn into_view(self) -> Vec<McpServerView> {
        match self.servers {
            None => Vec::new(),
            Some(RawMcpServers::Array(servers)) => servers
                .into_iter()
                .map(|server| McpServerView {
                    name: server.name,
                    bearer_token: server.bearer_token,
                })
                .collect(),
            Some(RawMcpServers::Table(servers)) => servers
                .into_iter()
                .map(|(name, server)| McpServerView {
                    name,
                    bearer_token: server.bearer_token,
                })
                .collect(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawModel {
    default_provider: Option<String>,
    default_model: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawProvider {
    provider_id: String,
    base_url: String,
    secret_ref: Option<String>,
    oauth: Option<ProviderOAuthConfig>,
    models: Vec<RawModelSpec>,
}

impl RawProvider {
    fn into_view(self) -> ProviderView {
        ProviderView {
            provider_id: self.provider_id,
            base_url: self.base_url,
            secret_ref: self.secret_ref,
            oauth: self.oauth,
            models: self.models.into_iter().map(|spec| spec.model).collect(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawModelSpec {
    model: String,
}

/// One `[agents.<id>]` entry. Unknown keys are ignored, so the view can read a
/// document a newer build wrote.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawAgent {
    name: Option<String>,
    workspace_mode: Option<AgentWorkspaceMode>,
    default_workspace_id: Option<WorkspaceId>,
    default_workspace: Option<std::path::PathBuf>,
    default_preset_id: Option<PresetId>,
    allowed_preset_ids: Vec<PresetId>,
    security_profile: Option<String>,
    max_security_profile: Option<String>,
}

impl RawAgent {
    fn into_view(self, id: &AgentId) -> DeploymentAgentView {
        let name = self
            .name
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| id.as_str().to_owned());
        DeploymentAgentView {
            name,
            workspace_mode: self.workspace_mode.unwrap_or_default(),
            default_workspace_id: self.default_workspace_id,
            default_workspace: self.default_workspace,
            default_preset_id: self.default_preset_id,
            allowed_preset_ids: self.allowed_preset_ids,
            security_profile: self.security_profile,
            max_security_profile: self.max_security_profile,
        }
    }
}

/// Whether `value` is usable as an HTTP field name.
///
/// The contract is the one the config surface states: non-empty ASCII with no
/// whitespace, no control characters, and no `:` separator.
fn is_http_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii()
                && !byte.is_ascii_whitespace()
                && !byte.is_ascii_control()
                && byte != b':'
        })
}

/// Whether `url` is an absolute http(s) URL without userinfo, query, or
/// fragment. Shared with the CLI's preflight so both reject the same inputs.
pub fn valid_base_url(url: &str) -> bool {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"));
    let Some(rest) = rest else {
        return false;
    };
    if rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or_default();
    !authority.is_empty()
}

/// Whether `url` names a loopback host, the local-inference shape that
/// normally needs no credential. Reuses the endpoint classifier so the same
/// hosts (`localhost`, `127.0.0.1`, `::1`, `[::1]`) are loopback here and in
/// the context-window defaults.
#[must_use]
pub fn base_url_is_loopback(url: &str) -> bool {
    valid_base_url(url) && !matches!(classify_endpoint(url), EndpointFamily::Remote)
}

/// A `ModelCatalog` over this apply's candidate providers.
pub struct ProviderCatalog<'a> {
    providers: &'a [ProviderConfig],
}

impl<'a> ProviderCatalog<'a> {
    /// Wrap the candidate list.
    #[must_use]
    pub fn new(providers: &'a [ProviderConfig]) -> Self {
        Self { providers }
    }
}

impl ModelCatalog for ProviderCatalog<'_> {
    fn provider_exists(&self, provider_id: &str) -> bool {
        self.providers
            .iter()
            .any(|provider| provider.provider_id == provider_id)
    }

    fn has_model(&self, provider_id: &str, model: &str) -> bool {
        self.providers
            .iter()
            .filter(|provider| provider.provider_id == provider_id)
            .any(|provider| provider.models.iter().any(|spec| spec.model == model))
    }
}

/// Why resolving one secret reference failed.
#[derive(Debug)]
pub enum ResolveError {
    /// The reference is malformed or names another provider.
    Config(ConfigError),
    /// The store could not hand over the value.
    Secret(SecretError),
    /// An OAuth bundle could not be turned into a usable credential.
    OAuth(RefreshError),
}

impl fmt::Display for ResolveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => write!(formatter, "{error}"),
            Self::Secret(error) => write!(formatter, "{error}"),
            Self::OAuth(error) => write!(
                formatter,
                "OAuth credential unavailable: {}",
                error.as_str()
            ),
        }
    }
}

impl std::error::Error for ResolveError {}

/// Resolve one secret reference. The adapter never calls this.
///
/// `None` means the provider is unauthenticated. A present reference is parsed
/// against `provider_id`, read once from `store`, and registered with
/// `scrubber`, so every later line can remove the exact value. A missing entry
/// is an error: resolution never falls back to another scheme or the
/// environment.
///
/// An `oat1:` bundle is resolved through `oauth`, which refreshes it when due
/// and returns its access token; a plain value is returned as-is.
///
/// # Errors
///
/// Returns [`ResolveError::Config`] for a malformed or foreign reference,
/// [`ResolveError::Secret`] for every store failure, and
/// [`ResolveError::OAuth`] when a present OAuth bundle cannot be refreshed.
pub async fn resolve_credential(
    provider: &ProviderConfig,
    store: Arc<dyn SecretStore>,
    scrubber: &SecretScrubber,
    oauth: Option<&OAuthTokenManager>,
) -> Result<Option<CredentialHandle>, ResolveError> {
    let Some(raw) = provider.secret_ref.as_deref() else {
        return Ok(None);
    };
    let source = SecretSource::parse(raw, &provider.provider_id).map_err(ResolveError::Config)?;
    let value = {
        let store = Arc::clone(&store);
        let source = source.clone();
        tokio::task::spawn_blocking(move || store.get(&source))
            .await
            .map_err(|_| ResolveError::Secret(SecretError::Unavailable))?
            .map_err(ResolveError::Secret)?
    };
    if is_token_bundle(value.expose()) {
        let oauth = oauth.ok_or(ResolveError::OAuth(RefreshError::Unconfigured))?;
        let handle = oauth
            .resolve_bundle(provider, store, &source, value.expose(), scrubber)
            .await
            .map_err(ResolveError::OAuth)?;
        return Ok(Some(handle));
    }
    scrubber.register(&value);
    Ok(Some(CredentialHandle::from_secret(value)))
}
