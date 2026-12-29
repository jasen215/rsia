//! The publication snapshot, its canonical digest, and cold-path diff (spec 29).
//!
//! A publication is one immutable view of the typed deployment document
//! `config.toml`, including its `[agents.<id>]` tables. The digest is computed
//! over the semantic deployment projection only, so comments, key order, empty
//! lines, and the runtime key (`generation`) never change it (spec 29 §3.2,
//! 28.2 §3.6).
//!
//! Workspace configuration is deliberately absent: workspace rows are owned by
//! the registry and `workspace_generation` (spec 26), not by a config
//! publication.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use serde_yaml_ng::Value;

use rsia_protocol::{AgentId, Timestamp};

use super::schema::{
    AgentConfig, AgentDefaults, CronConfig, DeploymentConfig, GoalConfig, McpConfig, ModelBinding,
    ModelDefault, PowerConfig, ProviderConfig,
};
use super::store::merge_namespace;
use super::tui::TuiConfig;
use super::{
    ConfigError, ConfigSource, Layer, LayerSet, apply_env, builtin_layer, expand_model_aliases,
    read_deployment,
};
use crate::context::budget::ContextBudget;
use crate::permissions::PermissionDefaults;
use crate::sandbox::SandboxConfig;

/// Domain separator for every configuration digest (spec 29 §3.2 rule 4).
const DIGEST_PREFIX: &str = "rsia.config.digest.v1\n";

/// Load one publication unit strictly: the builtin defaults, `config.toml`,
/// and the env layer (spec 29 rules 1, 7).
///
/// A missing `config.toml` is not an error; it falls back to the builtin
/// deployment.
///
/// `deployment_override` is the validated `content` of a save request. When it
/// is present it replaces `config.toml` entirely; the file is not read, so the
/// two layers can never collide. `content` may add, change, or remove
/// `[agents.<id>]` tables because they are part of the deployment document.
///
/// # Errors
///
/// Returns `ConfigInvalid` for an unregistered env variable or an invalid
/// deployment document.
pub fn load_publication(
    root: &Path,
    env: &BTreeMap<String, String>,
    deployment_override: Option<&Layer>,
) -> Result<PublicationSnapshot, ConfigError> {
    let deployment_layer = match deployment_override {
        Some(layer) => Some(layer.clone()),
        None => read_deployment(root)?,
    };

    let mut base = BTreeMap::new();
    base.insert(ConfigSource::Builtin, builtin_layer());
    if let Some(layer) = deployment_layer {
        base.insert(ConfigSource::Deployment, layer);
    }

    let mut set = LayerSet::default();
    apply_env(&mut set, env)?;
    if let Some(layer) = set.layers.get(&ConfigSource::Env) {
        base.insert(ConfigSource::Env, layer.clone());
    }

    let (deployment, overridden_paths) = resolve_deployment(&base)?;

    Ok(PublicationSnapshot {
        deployment,
        overridden_paths,
    })
}

/// Merge only the deployment tree and report the paths env decided.
fn resolve_deployment(
    layers: &BTreeMap<ConfigSource, Layer>,
) -> Result<(DeploymentConfig, Vec<String>), ConfigError> {
    let mut provenance = BTreeMap::new();
    let tree = merge_namespace(
        layers,
        |layer| layer.deployment.as_ref(),
        "",
        &mut provenance,
    );
    let mut deployment = deserialize_deployment(tree)?;
    // The snapshot resolves every reference to a concrete catalog pair while
    // the authored `model_aliases` table stays as written (spec 148 §3.5).
    expand_model_aliases(&mut deployment)?;
    let overridden = provenance
        .into_iter()
        .filter(|(_, source)| *source == ConfigSource::Env)
        .map(|(path, _)| path)
        .collect();
    Ok((deployment, overridden))
}

/// The field name a serde `unknown field` message quotes.
fn unknown_field_name(message: &str) -> Option<&str> {
    message
        .split_once("unknown field `")
        .and_then(|(_, rest)| rest.split_once('`'))
        .map(|(name, _)| name)
}

/// Whether `value` contains `key` as an object member, at any depth.
fn contains_key(value: &Value, key: &str) -> bool {
    match value {
        Value::Mapping(mapping) => mapping
            .iter()
            .any(|(member, nested)| member.as_str() == Some(key) || contains_key(nested, key)),
        Value::Sequence(sequence) => sequence.iter().any(|item| contains_key(item, key)),
        _ => false,
    }
}

/// Deserialize a merged deployment tree, naming the serde path on failure.
///
/// `serde_yaml_ng` drops the member path when deserializing from a `Value`, so
/// the one completeness rule an env-only deployment can break is checked
/// first: `[model]` needs both halves. Without it an env override of a single
/// model half would report a document-level error with no field at all.
fn deserialize_deployment(mut tree: Value) -> Result<DeploymentConfig, ConfigError> {
    // Expand first: `mcp_tree` below must observe the canonical array form.
    super::layers::expand_mcp_server_map(&mut tree)?;
    let mcp_tree = tree.get("mcp").cloned();
    if let Some(Value::Mapping(model)) = tree.get("model") {
        for key in ["default_provider", "default_model"] {
            if !model.contains_key(Value::String(key.into())) {
                return Err(ConfigError::invalid(
                    format!("model.{key}"),
                    "[model] needs both default_provider and default_model",
                ));
            }
        }
    }
    let mut deployment: DeploymentConfig = serde_yaml_ng::from_value(tree).map_err(|error| {
        let message = error.to_string();
        if let Some(field) = super::schema::document_error_field(&message) {
            return ConfigError::invalid(field, message);
        }
        // An unknown key inside `[[mcp.servers]]` is a `config.toml` error
        // (spec 28 §3.1 / AC-2), not a field of an MCP document. Relabel only
        // when the rejected key actually exists under `mcp`; a typo in
        // `[model]` must keep its own field even when `[mcp]` is present.
        let mcp_unknown = unknown_field_name(&message)
            .is_some_and(|key| mcp_tree.as_ref().is_some_and(|mcp| contains_key(mcp, key)));
        if mcp_unknown && message.contains("unknown field") {
            return ConfigError::invalid("config.toml", message);
        }
        let field = message
            .split_once(": ")
            .map(|(path, _)| path)
            .filter(|path| {
                !path.is_empty()
                    && path
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '[' | ']'))
            })
            .unwrap_or_default()
            .to_string();
        ConfigError::invalid(field, message)
    })?;
    super::normalize_mcp(&mut deployment);
    super::normalize_agent(&mut deployment);
    super::normalize_tui(&mut deployment);
    super::normalize_cron(&mut deployment);
    super::normalize_goal(&mut deployment);
    super::normalize_power(&mut deployment);
    if let Some(cron) = &deployment.cron {
        cron.resolve()?;
    }
    if let Some(goal) = &deployment.goal {
        goal.resolve()?;
    }
    if let Some(shell) = &deployment.shell {
        shell.resolve()?;
    }
    if let Some(permissions) = &deployment.permissions {
        permissions.resolve()?;
    }
    if let Some(channels) = &deployment.channels {
        channels.resolve()?;
    }
    Ok(deployment)
}

/// The immutable input of one publication.
///
/// `overridden_paths` records which paths the env layer decided, for
/// `config.status`; it is provenance, not configuration, so it never enters
/// the digest.
#[derive(Debug, Clone, PartialEq)]
pub struct PublicationSnapshot {
    pub deployment: DeploymentConfig,
    pub overridden_paths: Vec<String>,
}

impl PublicationSnapshot {
    /// Every `[agents.<id>]` table in this snapshot.
    #[must_use]
    pub fn agents(&self) -> &BTreeMap<AgentId, AgentConfig> {
        &self.deployment.agents
    }

    /// The canonical `sha256:<hex>` digest of the deployment projection.
    ///
    /// One projection struct defines the hash input. Nested documents keep
    /// their own serde shape, while the projection forces absent top-level
    /// optional members to JSON `null`, so a missing field and an explicitly
    /// written default hash alike. The deployment's `context_budget` and
    /// `sandbox` tables are normalized through their resolvers, so an absent
    /// table and an explicitly written empty table also hash alike.
    ///
    /// # Errors
    ///
    /// Returns `ConfigInvalid` when a provider's `retry.jitter_ratio` is not
    /// finite (TOML accepts `nan`/`inf`, and JSON would collapse both to
    /// `null`), when a table fails its resolver, or when the projection cannot
    /// be serialized to JSON.
    pub fn digest(&self) -> Result<String, ConfigError> {
        reject_non_finite_jitter(&self.deployment.providers)?;
        let input = DigestDeployment::try_from(&self.deployment)?;
        let value = serde_json::to_value(&input)
            .map_err(|error| ConfigError::invalid("", error.to_string()))?;
        let canonical = crate::context::canonical_json(&value);
        let hex =
            crate::surface::sha256_hex_parts(&[DIGEST_PREFIX.as_bytes(), canonical.as_bytes()]);
        Ok(format!("sha256:{hex}"))
    }

    /// The effective `[sandbox]` configuration of this snapshot.
    ///
    /// # Errors
    ///
    /// Returns `ConfigInvalid` when the sandbox table fails validation, the
    /// same contract as [`crate::sandbox::SandboxTable::resolve`].
    pub fn sandbox_config(&self) -> Result<SandboxConfig, ConfigError> {
        Ok(DigestDeployment::try_from(&self.deployment)?.sandbox)
    }
}

/// Reject a non-finite `providers[*].retry.jitter_ratio`.
///
/// JSON has no spelling for `nan` or `inf`, so serde writes both as `null` and
/// would let two different configurations collide on the same digest.
fn reject_non_finite_jitter(providers: &[ProviderConfig]) -> Result<(), ConfigError> {
    for (index, provider) in providers.iter().enumerate() {
        if !provider.retry.jitter_ratio.is_finite() {
            return Err(ConfigError::invalid(
                format!("providers.{index}.retry.jitter_ratio"),
                "the jitter ratio must be a finite number",
            ));
        }
    }
    Ok(())
}

/// `DeploymentConfig` with the mutable tables normalized.
///
/// `context_budget` and `sandbox` always serialize in their resolved form, so
/// an absent table and an explicitly written empty table produce the same
/// bytes.
#[derive(Debug, Serialize)]
struct DigestDeployment {
    schema: String,
    model: Option<ModelDefault>,
    context_budget: ContextBudget,
    sandbox: SandboxConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh: Option<super::ssh::SshProfileTable>,
    #[serde(skip_serializing_if = "Option::is_none")]
    git: Option<super::git::GitConfig>,
    cron: CronConfig,
    goal: GoalConfig,
    power: PowerConfig,
    mcp: Option<McpConfig>,
    permissions: PermissionDefaults,
    #[serde(skip_serializing_if = "Option::is_none")]
    channels: Option<super::ChannelsConfig>,
    providers: Vec<ProviderConfig>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    agents: BTreeMap<AgentId, AgentConfig>,
    // An absent and an empty table must produce the same bytes, so the key is
    // omitted when empty.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    model_aliases: BTreeMap<String, ModelBinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent: Option<AgentDefaults>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tui: Option<TuiConfig>,
}

impl TryFrom<&DeploymentConfig> for DigestDeployment {
    type Error = ConfigError;

    fn try_from(config: &DeploymentConfig) -> Result<Self, ConfigError> {
        let context_budget = match &config.context_budget {
            Some(table) => table.resolve_context_budget()?,
            None => ContextBudget::default(),
        };
        let sandbox = match &config.sandbox {
            Some(table) => table.resolve()?,
            None => SandboxConfig::default(),
        };
        let permissions = match &config.permissions {
            Some(table) => table.resolve()?,
            None => PermissionDefaults::default(),
        };
        Ok(Self {
            schema: config.schema.clone(),
            model: config.model.clone(),
            context_budget,
            sandbox,
            ssh: config.ssh.clone(),
            git: config.git.clone().filter(|git| !git.remotes.is_empty()),
            cron: config.cron.clone().unwrap_or_default(),
            goal: config.goal_config(),
            power: config.power_config(),
            mcp: config.mcp.clone().filter(|mcp| !mcp.servers.is_empty()),
            permissions,
            // A configured channel is runtime state: editing only
            // `[channels]` must advance the publication digest so the
            // channel runtime reloads. An empty table folds into absence.
            channels: config
                .channels
                .clone()
                .filter(super::ChannelsConfig::has_bots),
            providers: config.providers.clone(),
            agents: config.agents.clone(),
            model_aliases: config.model_aliases.clone(),
            agent: config.default_agent().map(|id| AgentDefaults {
                default_agent: Some(id.clone()),
            }),
            tui: config.tui.clone(),
        })
    }
}

/// Whether the last successful publication needs a daemon restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationStatus {
    /// The snapshot replaced the runtime one and no cold field changed.
    Applied,
    /// The snapshot replaced the runtime one but a cold field changed.
    RestartRequired,
}

impl PublicationStatus {
    /// The stable lowercase name used in storage and `config.status`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::RestartRequired => "restart_required",
        }
    }

    /// Parse the stored name, or `None` when it is not one of the two states.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "applied" => Some(Self::Applied),
            "restart_required" => Some(Self::RestartRequired),
            _ => None,
        }
    }
}

/// One persisted successful publication (spec 29 §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigPublication {
    pub generation: u64,
    pub saved_digest: String,
    pub applied_digest: String,
    pub status: PublicationStatus,
    pub saved_at: Timestamp,
    pub applied_at: Timestamp,
}

/// The raw-bytes digest of one file, used by the file version precondition.
///
/// The bytes are hashed as-is, with no domain prefix, so any reader can
/// reproduce the value from the file content alone (spec 29 §3.2).
#[must_use]
pub fn byte_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", crate::context::blob_of(bytes).as_str())
}

/// The sorted dotted names of the `[sandbox]` fields that changed.
///
/// A non-empty result means the change is cold: it takes effect on the next
/// daemon start, so the publication is `RestartRequired` (spec 29 §3.5).
#[must_use]
pub fn cold_paths(current: &SandboxConfig, baseline: &SandboxConfig) -> Vec<String> {
    let mut changed = Vec::new();
    if current.allow_unavailable != baseline.allow_unavailable {
        changed.push("sandbox.allow_unavailable".to_owned());
    }
    if current.backend != baseline.backend {
        changed.push("sandbox.backend".to_owned());
    }
    if current.extra_read_paths != baseline.extra_read_paths {
        changed.push("sandbox.extra_read_paths".to_owned());
    }
    if current.extra_write_paths != baseline.extra_write_paths {
        changed.push("sandbox.extra_write_paths".to_owned());
    }
    if current.scratch_tmp != baseline.scratch_tmp {
        changed.push("sandbox.fs.scratch_tmp".to_owned());
    }
    if current.network_egress != baseline.network_egress {
        changed.push("sandbox.network.egress".to_owned());
    }
    if current.policy != baseline.policy {
        changed.push("sandbox.network.policy".to_owned());
    }
    if current.probe_timeout_ms != baseline.probe_timeout_ms {
        changed.push("sandbox.probe_timeout_ms".to_owned());
    }
    if current.require_full_for != baseline.require_full_for {
        changed.push("sandbox.require_full_for".to_owned());
    }
    changed
}

/// The dotted names of the MCP configuration that changed.
///
/// The whole `Option<McpConfig>` is compared, so any server field (including
/// `enabled`, `env`, and the tool filters) is a cold change: an MCP connection
/// is established at daemon start and is rebuilt only on restart.
/// An empty `servers` list is folded into absence first, so `Some(empty)` and
/// `None` never report a cold change for a direct caller either.
#[must_use]
pub fn mcp_cold_paths(current: &Option<McpConfig>, baseline: &Option<McpConfig>) -> Vec<String> {
    let present = |value: &Option<McpConfig>| {
        value
            .as_ref()
            .filter(|mcp| !mcp.servers.is_empty())
            .cloned()
    };
    if present(current) == present(baseline) {
        Vec::new()
    } else {
        vec!["mcp.servers".to_owned()]
    }
}

/// The dotted names of the `[cron]` fields that changed cold.
///
/// `enabled` and `max_concurrent_runs` are hot: a running scheduler reads them
/// from the published snapshot. `poll_interval_ms` is fixed when the ticker
/// starts, so only that field needs a restart (spec 130 §3.5).
#[must_use]
pub fn cron_cold_paths(current: &CronConfig, baseline: &CronConfig) -> Vec<String> {
    if current.poll_interval_ms == baseline.poll_interval_ms {
        Vec::new()
    } else {
        vec!["cron.poll_interval_ms".to_owned()]
    }
}

/// The dotted names of the `[power]` fields that changed cold.
///
/// The inhibitor is assembled from the startup publication, so any change to
/// the table needs a restart (spec 168 §4.1).
#[must_use]
pub fn power_cold_paths(current: &PowerConfig, baseline: &PowerConfig) -> Vec<String> {
    if current == baseline {
        Vec::new()
    } else {
        vec!["power.prevent_sleep_while_active".to_owned()]
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use serde_json::Value;

    use super::super::ContextBudgetTable;
    use super::*;
    use crate::config::schema::ModelSpec;
    use crate::sandbox::{BackendPreference, NetworkEgress, SandboxTable, ScratchTmp};

    fn provider() -> ProviderConfig {
        ProviderConfig {
            provider_id: "provider".to_owned(),
            kind: "openai_compatible".to_owned(),
            base_url: "https://example.test/v1".to_owned(),
            models: Vec::new(),
            secret_ref: None,
            oauth: None,
            native_compaction: None,
            compat: Default::default(),
            timeouts: Default::default(),
            retry: Default::default(),
        }
    }

    fn deployment() -> DeploymentConfig {
        DeploymentConfig {
            shell: None,
            schema: super::super::DEPLOYMENT_SCHEMA.to_owned(),
            model: None,
            context_budget: None,
            sandbox: None,
            ssh: None,
            git: None,
            mcp: None,
            permissions: None,
            channels: None,
            providers: vec![provider()],
            agents: BTreeMap::new(),
            model_aliases: BTreeMap::new(),
            agent: None,
            tui: None,
            cron: None,
            goal: None,
            power: None,
        }
    }

    fn agent(name: &str) -> AgentConfig {
        AgentConfig {
            name: name.to_owned(),
            workspace_mode: crate::domain::WorkspaceMode::Follow,
            default_workspace_id: None,
            default_workspace: None,
            default_preset_id: None,
            allowed_preset_ids: Vec::new(),
            model: None,
            route: None,
            allowed_provider_ids: Vec::new(),
            max_tool_rounds: None,
            budget: None,
            session_budget: None,
            git_author: None,
            security_profile: None,
            max_security_profile: None,
        }
    }

    fn mcp_config() -> McpConfig {
        serde_yaml_ng::from_str("servers:\n  - name: srv\n    command: [\"/bin/sh\"]\n")
            .expect("mcp config")
    }

    fn snapshot(deployment: DeploymentConfig) -> PublicationSnapshot {
        PublicationSnapshot {
            deployment,
            overridden_paths: Vec::new(),
        }
    }

    fn keys(value: &Value) -> BTreeSet<String> {
        value
            .as_object()
            .expect("the value is a JSON object")
            .keys()
            .cloned()
            .collect()
    }

    #[test]
    fn publication_status_round_trips_its_stored_names() {
        for status in [
            PublicationStatus::Applied,
            PublicationStatus::RestartRequired,
        ] {
            assert_eq!(PublicationStatus::parse(status.as_str()), Some(status));
        }
        assert_eq!(PublicationStatus::parse("validated"), None);
    }

    #[test]
    fn an_absent_sandbox_table_resolves_to_the_default() {
        assert_eq!(
            snapshot(deployment())
                .sandbox_config()
                .expect("the default resolves"),
            SandboxConfig::default()
        );
    }

    #[test]
    fn an_absent_table_and_an_explicitly_empty_table_hash_alike() {
        let absent = snapshot(deployment());
        let empty = snapshot(DeploymentConfig {
            shell: None,
            context_budget: Some(ContextBudgetTable::default()),
            sandbox: Some(SandboxTable::default()),
            ..deployment()
        });
        assert_eq!(
            absent.digest().expect("an absent table hashes"),
            empty.digest().expect("an empty table hashes")
        );
    }

    #[test]
    fn cold_paths_names_every_changed_sandbox_field_sorted() {
        let baseline = SandboxConfig::default();
        assert!(cold_paths(&baseline, &baseline).is_empty());

        let mut current = baseline.clone();
        current.allow_unavailable = !baseline.allow_unavailable;
        current.backend = BackendPreference::Bubblewrap;
        current.extra_read_paths = vec![PathBuf::from("/read")];
        current.extra_write_paths = vec![PathBuf::from("/write")];
        current.scratch_tmp = ScratchTmp::Deny;
        current.network_egress = NetworkEgress::Allow;
        current.policy = Some(crate::sandbox::NetworkPolicy {
            allow: vec!["github.com".to_owned()],
            ..crate::sandbox::NetworkPolicy::default()
        });
        current.probe_timeout_ms = baseline.probe_timeout_ms + 1;
        current.require_full_for = Vec::new();

        let changed = cold_paths(&current, &baseline);
        assert_eq!(
            changed,
            vec![
                "sandbox.allow_unavailable",
                "sandbox.backend",
                "sandbox.extra_read_paths",
                "sandbox.extra_write_paths",
                "sandbox.fs.scratch_tmp",
                "sandbox.network.egress",
                "sandbox.network.policy",
                "sandbox.probe_timeout_ms",
                "sandbox.require_full_for",
            ]
        );
        assert!(
            changed.windows(2).all(|pair| pair[0] < pair[1]),
            "cold paths must be sorted"
        );
    }

    #[test]
    fn egress_change_is_a_cold_path_and_changes_the_probe_key() {
        let baseline = SandboxConfig::default();
        let mut current = baseline.clone();
        current.network_egress = crate::sandbox::NetworkEgress::Allow;
        assert_eq!(
            cold_paths(&current, &baseline),
            vec!["sandbox.network.egress"]
        );
        assert_ne!(current.hash(), baseline.hash());
    }

    #[test]
    fn the_deployment_projection_covers_every_source_field() {
        let id = AgentId::parse("scout").unwrap();
        let mut aliased = provider();
        aliased.models.push(ModelSpec {
            model: "model".to_owned(),
            label: None,
            context_window: 200_000,
            max_output_tokens: 8_192,
            capabilities: None,
            reasoning: None,
        });
        let source = DeploymentConfig {
            shell: None,
            schema: "rsia.deployment/v1".to_owned(),
            model: Some(ModelDefault {
                default_provider: "provider".to_owned(),
                default_model: "model".to_owned(),
            }),
            context_budget: Some(ContextBudgetTable::default()),
            sandbox: Some(SandboxTable::default()),
            ssh: None,
            git: None,
            mcp: Some(mcp_config()),
            cron: Some(CronConfig::default()),
            goal: Some(GoalConfig::default()),
            power: Some(PowerConfig::default()),
            permissions: Some(super::super::PermissionsTable::default()),
            channels: None,
            providers: vec![aliased],
            agents: [(id, agent("Scout"))].into(),
            // A non-empty table keeps the key on both sides, so the key-set
            // comparison fails if the projection drops `model_aliases`.
            model_aliases: [(
                "fast".to_owned(),
                ModelBinding {
                    provider_id: "provider".to_owned(),
                    model: "model".to_owned(),
                },
            )]
            .into(),
            agent: None,
            tui: Some(super::super::TuiConfig {
                keybindings: super::super::TuiKeybindings(
                    [("view.clear".to_owned(), vec!["alt+l".to_owned()])].into(),
                ),
                theme: super::super::TuiTheme::Auto,
                notifications: true,
            }),
        };
        let projected = DigestDeployment::try_from(&source).expect("the deployment projects");
        assert_eq!(
            keys(&serde_json::to_value(projected).expect("the projection serializes")),
            keys(&serde_json::to_value(&source).expect("the source serializes"))
        );
    }

    #[test]
    fn an_empty_mcp_table_is_not_a_cold_change() {
        let empty = Some(McpConfig {
            servers: Vec::new(),
        });
        assert!(mcp_cold_paths(&empty, &None).is_empty());
        assert!(mcp_cold_paths(&None, &empty).is_empty());
        assert_eq!(
            mcp_cold_paths(&Some(mcp_config()), &None),
            vec!["mcp.servers"]
        );
    }

    #[test]
    fn an_unknown_mcp_server_key_on_the_publication_path_is_config_toml() {
        let mut layer = super::super::deployment_layer_from_toml(
            "[[mcp.servers]]\nname = \"x\"\ncommand = [\"/bin/sh\"]\ntypo = 1\n",
        )
        .expect("the layer parses: the typo is inside a server entry, not a [mcp] key");
        let mut tree = layer
            .deployment
            .take()
            .expect("the layer carries a deployment tree");
        if let serde_yaml_ng::Value::Mapping(mapping) = &mut tree {
            mapping.insert(
                serde_yaml_ng::Value::String("schema".into()),
                serde_yaml_ng::Value::String(super::super::DEPLOYMENT_SCHEMA.into()),
            );
        }

        let error = deserialize_deployment(tree).expect_err("the typo is rejected");
        assert_eq!(error.field(), Some("config.toml"));
        assert!(error.message.contains("typo"), "got {}", error.message);
    }

    #[test]
    fn an_unknown_key_outside_mcp_keeps_its_own_field_when_mcp_exists() {
        let mut tree: serde_yaml_ng::Value = serde_yaml_ng::from_str(
            "mcp:\n  servers:\n    - name: x\n      command: [\"/bin/sh\"]\nmodel:\n  default_provider: test\n  default_model: test-model\n  typo: 1\n",
        )
        .expect("the tree parses: the typo is outside a server entry");
        if let serde_yaml_ng::Value::Mapping(mapping) = &mut tree {
            mapping.insert(
                serde_yaml_ng::Value::String("schema".into()),
                serde_yaml_ng::Value::String(super::super::DEPLOYMENT_SCHEMA.into()),
            );
        }
        let error = deserialize_deployment(tree).expect_err("the typo is rejected");
        assert_ne!(
            error.field(),
            Some("config.toml"),
            "an outside-MCP typo must not be relabeled: {}",
            error.message
        );
        assert!(error.message.contains("typo"), "got {}", error.message);
    }

    #[test]
    fn an_agents_error_keeps_its_dotted_field() {
        let mut tree: serde_yaml_ng::Value =
            serde_yaml_ng::from_str("agents:\n  scout:\n    role: x\n").expect("tree");
        if let serde_yaml_ng::Value::Mapping(mapping) = &mut tree {
            mapping.insert(
                serde_yaml_ng::Value::String("schema".into()),
                serde_yaml_ng::Value::String(super::super::DEPLOYMENT_SCHEMA.into()),
            );
        }
        let error = deserialize_deployment(tree).expect_err("the legacy key is rejected");
        assert_eq!(error.field(), Some("agents"));
        assert!(
            error.message.starts_with("agents.scout:"),
            "got {}",
            error.message
        );
    }
}
