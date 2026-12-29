//! The published configuration view and its startup reconciliation (spec 29).
//!
//! One [`ConfigService`] owns the last successful publication this process
//! serves: the immutable [`PublicationSnapshot`], its generation, the digest
//! the runtime applied, and the digest last read from disk. `config.status`
//! compares the saved digest with the applied one; a failed apply or a bad
//! `config.toml` never advances the generation.
//!
//! Startup is deliberately tolerant (spec 29 rule 6, spec 28 rule 7): a broken
//! configuration serves the last successful publication, or `SafeDefaults`
//! when nothing was ever published, and records a redacted error. Only a
//! storage failure stops the daemon.

pub mod apply;
pub mod handlers;

pub use apply::{ConfigApplyOutcome, ConfigApplyRequest};

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use rsia_core::StorageError;
use rsia_core::config::publication::{
    PublicationSnapshot, PublicationStatus, byte_digest, cold_paths, cron_cold_paths,
    load_publication, mcp_cold_paths, power_cold_paths,
};
use rsia_core::config::{
    AgentConfig, ConfigError, CronConfig, DEPLOYMENT_SCHEMA, DeploymentConfig, McpConfig,
    PowerConfig, ResolvedConfig, TuiKeybindings, realpath_within,
};
use rsia_core::sandbox::SandboxConfig;
use rsia_core::tools::output::{default_policy, redact};
use rsia_core::turn::Clock;
use rsia_extension::Provider;
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_protocol::{AgentId, DomainError, ErrorCode, ErrorObject, WorkspaceId};
use rsia_provider::ProviderBuilder;
use rsia_provider::config::validate_deployment;
use rsia_provider::registry::{ProviderSet, build_set};
use rsia_storage::paths::PlatformFs;
use rsia_storage::registry::{Registry, RegistryError};
use rsia_storage::{ConfigPublicationRow, DataPaths, LayoutError, SqliteIndex};
use serde_json::json;

use crate::log::DaemonLog;

/// The message served when redaction itself fails.
const REDACTION_FALLBACK: &str = "the configuration could not be validated";

/// The seams startup and `config.apply` need from the process.
pub struct ConfigServiceDeps {
    /// Every path under the data root.
    pub paths: DataPaths,
    /// The publication rows.
    pub store: Arc<dyn PublicationStore>,
    /// The registry, absent when it could not be opened at startup.
    pub registry: Option<Arc<dyn Registry>>,
    /// Builds one provider instance from its configuration.
    pub builder: Arc<dyn ProviderFactory>,
    /// The wall clock used for row timestamps.
    pub clock: Arc<dyn Clock>,
    /// The process log.
    pub log: Arc<DaemonLog>,
    /// The environment overrides applied to every load.
    pub env: Arc<BTreeMap<String, String>>,
    /// Writes `config.toml` atomically.
    pub writer: Arc<dyn PublicationWriter>,
}

/// The publication-row store.
pub trait PublicationStore: Send + Sync {
    /// The most recent successful publication row, if any.
    fn latest(&self) -> Result<Option<ConfigPublicationRow>, StorageError>;

    /// The generation the next successful publication claims.
    fn next_generation(&self) -> Result<u64, StorageError>;

    /// Record one successful publication.
    fn insert(&self, row: &ConfigPublicationRow) -> Result<(), StorageError>;
}

impl PublicationStore for SqliteIndex {
    fn latest(&self) -> Result<Option<ConfigPublicationRow>, StorageError> {
        self.latest_config_publication()
    }

    fn next_generation(&self) -> Result<u64, StorageError> {
        let current = self.config_generation()?;
        current
            .checked_add(1)
            .ok_or_else(|| StorageError::Database {
                detail: "config publication generation overflow".to_owned(),
            })
    }

    fn insert(&self, row: &ConfigPublicationRow) -> Result<(), StorageError> {
        self.insert_config_publication(row)
    }
}

/// Builds a provider instance from its configuration.
pub trait ProviderFactory: Send + Sync {
    /// Build one provider.
    ///
    /// # Errors
    ///
    /// Returns the constructor's error.
    fn build(
        &self,
        config: &rsia_core::config::ProviderConfig,
    ) -> Result<Arc<dyn Provider>, rsia_extension::ProviderError>;
}

impl ProviderFactory for ProviderBuilder {
    fn build(
        &self,
        config: &rsia_core::config::ProviderConfig,
    ) -> Result<Arc<dyn Provider>, rsia_extension::ProviderError> {
        ProviderBuilder::build(self, config)
    }
}

/// Writes one configuration document atomically.
pub trait PublicationWriter: Send + Sync {
    /// Replace `path` with `bytes`.
    ///
    /// # Errors
    ///
    /// Returns the layout layer's write error.
    fn write(&self, path: &Path, bytes: &[u8]) -> Result<(), LayoutError>;
}

impl PublicationWriter for PlatformFs {
    fn write(&self, path: &Path, bytes: &[u8]) -> Result<(), LayoutError> {
        PlatformFs::write_atomic(path, bytes)
    }
}

/// The published state behind one mutex, so `snapshot()` and `status()` can
/// never pair a snapshot with a different generation.
struct PublishedState {
    snapshot: Arc<PublicationSnapshot>,
    /// The provider instances built from this same publication, keyed by
    /// `provider_id`.
    ///
    /// It lives inside the published state so a reader can never pair a
    /// snapshot with a provider built from a different generation.
    providers: ProviderSet,
    generation: u64,
    applied_digest: String,
    saved_digest: String,
    status: PublicationStatus,
    overridden_paths: Vec<String>,
    error: Option<String>,
    /// The dotted field the recorded failure names, when it names one.
    ///
    /// `error` is a redacted display string; this keeps the structured field
    /// available to a caller that wants to point at it without parsing text.
    error_field: Option<String>,
}

/// The cold configuration this process started with.
///
/// A publication that changes either half is `RestartRequired`: the sandbox
/// probe and the MCP servers are both established at daemon start.
#[derive(Clone, Default)]
pub(crate) struct ColdBaseline {
    /// The `[sandbox]` table the probe ran from.
    pub sandbox: SandboxConfig,
    /// The `[mcp]` table the host was built from.
    pub mcp: Option<McpConfig>,
    /// The `[cron]` table the scheduler started from.
    pub cron: CronConfig,
    /// The `[power]` table the inhibitor was assembled from.
    pub power: PowerConfig,
}

/// The process-wide configuration service.
pub struct ConfigService {
    deps: ConfigServiceDeps,
    state: Mutex<PublishedState>,
    cold_baseline: Mutex<ColdBaseline>,
    /// The generation feed a channel runtime subscribes to.
    ///
    /// Only a successful reconciliation or apply advances it, so a subscriber
    /// never reloads from a publication the runtime refused.
    generation: tokio::sync::watch::Sender<u64>,
    /// Serializes `config.apply` from the disk read through the state swap.
    ///
    /// `config.status` never takes it: status only reads the published state
    /// and the file.
    apply_lock: Mutex<()>,
}

impl ConfigService {
    /// A service holding `SafeDefaults` until startup reconciliation runs.
    #[must_use]
    pub fn open(deps: ConfigServiceDeps) -> Self {
        let (generation, _receiver) = tokio::sync::watch::channel(0);
        Self {
            deps,
            state: Mutex::new(PublishedState {
                snapshot: Arc::new(safe_defaults_snapshot()),
                providers: ProviderSet::default(),
                generation: 0,
                applied_digest: String::new(),
                saved_digest: String::new(),
                status: PublicationStatus::Applied,
                overridden_paths: Vec::new(),
                error: None,
                error_field: None,
            }),
            cold_baseline: Mutex::new(ColdBaseline::default()),
            generation,
            apply_lock: Mutex::new(()),
        }
    }

    /// Subscribe to successful publication generations.
    ///
    /// The receiver starts at the currently published generation, so a
    /// subscriber can compare before it waits for the next change.
    #[must_use]
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.generation.subscribe()
    }

    /// Publish one generation to subscribers, without waking them when the
    /// value did not move (a byte-layout apply or a repeated startup
    /// reconciliation).
    fn publish_generation(&self, generation: u64) {
        self.generation.send_if_modified(|current| {
            if *current == generation {
                false
            } else {
                *current = generation;
                true
            }
        });
    }

    /// Reconcile the stored publication with the files on disk (spec 29 rule
    /// 6).
    ///
    /// A configuration failure is recorded and served, not returned; only a
    /// storage failure is an `Err`, because no row can be trusted then.
    ///
    /// # Errors
    ///
    /// Returns `Internal` when the publication row cannot be read or written.
    pub fn reconcile_startup(&self) -> Result<(), ConfigServiceError> {
        // The last row names the generation `config.status` must report even
        // when the registry or the files are unreadable.
        let last = self
            .deps
            .store
            .latest()
            .map_err(|error| ConfigServiceError::Internal(error.to_string()))?;
        let prepared = match self.prepare_startup() {
            Ok(prepared) => prepared,
            Err(error) => {
                self.fail_startup(last.as_ref(), error);
                return Ok(());
            }
        };
        let generation = match last.as_ref() {
            Some(row) if row.applied_hash == prepared.digest => row.generation,
            _ => {
                let generation = self
                    .deps
                    .store
                    .next_generation()
                    .map_err(|error| ConfigServiceError::Internal(error.to_string()))?;
                let now = self.deps.clock.now().as_millis();
                let row = ConfigPublicationRow {
                    generation,
                    saved_hash: prepared.digest.clone(),
                    applied_hash: prepared.digest.clone(),
                    status: PublicationStatus::Applied.as_str().to_owned(),
                    saved_at: now,
                    applied_at: now,
                };
                self.deps
                    .store
                    .insert(&row)
                    .map_err(|error| ConfigServiceError::Internal(error.to_string()))?;
                generation
            }
        };
        *lock(&self.cold_baseline) = ColdBaseline {
            sandbox: prepared.sandbox,
            mcp: prepared.mcp,
            cron: prepared.cron,
            power: prepared.power,
        };
        let providers = prepared.providers;
        *lock(&self.state) = PublishedState {
            snapshot: Arc::new(prepared.snapshot),
            providers,
            generation,
            applied_digest: prepared.digest.clone(),
            saved_digest: prepared.digest,
            status: PublicationStatus::Applied,
            overridden_paths: prepared.overridden_paths,
            error: None,
            error_field: None,
        };
        self.publish_generation(generation);
        Ok(())
    }

    /// The read-only status `config.status` serves (spec 29 rule 7).
    ///
    /// # Errors
    ///
    /// Returns `Invalid` only when the published snapshot's own sandbox table
    /// cannot be resolved; a broken file on disk is reported through `error`.
    pub fn status(&self) -> Result<ConfigStatus, ConfigServiceError> {
        let state = self.published_state();
        let mut error = state.error.clone();
        let mut saved = state.saved_digest.clone();
        let mut overridden = state.overridden_paths.clone();
        match load_publication(&self.deps.paths.root, &self.deps.env, None) {
            Ok(snapshot) => {
                match validate_publication(&snapshot).and_then(|()| snapshot.digest()) {
                    Ok(digest) => {
                        saved = digest;
                        overridden = snapshot.overridden_paths.clone();
                    }
                    Err(failure) => error = Some(redacted(&failure.to_string())),
                }
            }
            Err(failure) => error = Some(redacted(&failure.to_string())),
        }
        let sandbox = state
            .snapshot
            .sandbox_config()
            .map_err(ConfigServiceError::Invalid)?;
        let cold = self.cold_paths_for(&state.snapshot.deployment, &sandbox);
        Ok(ConfigStatus {
            saved,
            applied: state.applied_digest.clone(),
            generation: state.generation,
            restart_required: state.status == PublicationStatus::RestartRequired,
            cold_paths: cold,
            overridden_paths: overridden,
            error,
        })
    }

    /// One document read from the configuration root (spec 24 §3.2).
    ///
    /// The `[tui]` overrides come from the published snapshot, not from
    /// re-parsing the file, so a `config.get` reader sees exactly what the
    /// runtime applied.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigServiceError::InvalidParams`] for a path that is not a
    /// plain relative path, [`ConfigServiceError::Invalid`] for a missing or
    /// non-UTF-8 file, and [`ConfigServiceError::Internal`] for a read failure.
    pub fn get_document(&self, path: &str) -> Result<ConfigDocument, ConfigServiceError> {
        let relative = Path::new(path);
        if relative.is_absolute()
            || relative
                .components()
                .any(|part| !matches!(part, std::path::Component::Normal(_)))
        {
            return Err(ConfigServiceError::InvalidParams {
                field: "params.path",
                message: format!("{path:?} must be a relative path inside the configuration root"),
            });
        }
        let candidate = self.deps.paths.root.join(relative);
        let resolved = realpath_within(&self.deps.paths.root, &candidate)
            .map_err(ConfigServiceError::Invalid)?
            .ok_or_else(|| {
                ConfigServiceError::Invalid(ConfigError::not_found(
                    "config document",
                    path.to_owned(),
                ))
            })?;
        let bytes = std::fs::read(&resolved)
            .map_err(|error| ConfigServiceError::Internal(error.to_string()))?;
        let version = byte_digest(&bytes);
        let content = String::from_utf8(bytes).map_err(|_| {
            ConfigServiceError::Invalid(ConfigError::invalid(path, "the file is not UTF-8"))
        })?;
        let (tui, tui_theme, tui_notifications) = if path == "config.toml" {
            let (snapshot, _) = self.snapshot();
            match snapshot.deployment.tui.as_ref() {
                Some(table) => (
                    Some(table.keybindings.clone()),
                    (!table.theme.is_auto()).then_some(table.theme.as_str()),
                    if table.notifications {
                        None
                    } else {
                        Some(false)
                    },
                ),
                None => (None, None, None),
            }
        } else {
            (None, None, None)
        };
        Ok(ConfigDocument {
            content,
            version,
            tui,
            tui_theme,
            tui_notifications,
        })
    }

    /// The published snapshot and its generation, from one lock.
    #[must_use]
    pub fn snapshot(&self) -> (Arc<PublicationSnapshot>, u64) {
        let state = lock(&self.state);
        (Arc::clone(&state.snapshot), state.generation)
    }

    /// The snapshot, its generation, and the providers built from it, from one
    /// lock.
    #[must_use]
    pub fn publication(&self) -> (Arc<PublicationSnapshot>, u64, ProviderSet) {
        let state = lock(&self.state);
        (
            Arc::clone(&state.snapshot),
            state.generation,
            Arc::clone(&state.providers),
        )
    }

    /// The published snapshot for a request that needs `agent`.
    ///
    /// # Errors
    ///
    /// Returns the recorded startup failure when the deployment never loaded
    /// and `NotFound_` when a loaded publication simply lacks the agent.
    pub fn snapshot_for_agent(
        &self,
        agent: &AgentId,
    ) -> Result<(Arc<PublicationSnapshot>, u64), ConfigError> {
        let state = lock(&self.state);
        if !state.snapshot.agents().contains_key(agent) {
            return Err(missing_agent_error(&state, agent));
        }
        Ok((Arc::clone(&state.snapshot), state.generation))
    }

    /// One agent's resolved configuration and the publication generation it
    /// came from, from one lock (spec 29 rule 11).
    ///
    /// # Errors
    ///
    /// Returns the recorded startup failure when the deployment never loaded
    /// and `NotFound_` when a loaded publication simply lacks the agent.
    pub fn resolved_for(
        &self,
        agent: AgentId,
        _workspace: WorkspaceId,
    ) -> Result<(ResolvedConfig, u64), ConfigError> {
        let (deployment, agent_config, generation) = {
            let state = lock(&self.state);
            let agent_config = state
                .snapshot
                .agents()
                .get(&agent)
                .cloned()
                .ok_or_else(|| missing_agent_error(&state, &agent))?;
            (
                state.snapshot.deployment.clone(),
                agent_config,
                state.generation,
            )
        };
        // The published snapshot is authoritative for the deployment and the
        // agent. The workspace layer no longer contributes configuration: list
        // membership lives in `workspace_list.json`, and a session for an
        // unlisted workspace has no projection row to read.
        Ok((
            ResolvedConfig {
                deployment,
                agent: agent_config,
                provenance: BTreeMap::new(),
                origins: BTreeMap::new(),
                errors: Vec::new(),
                deprecated: BTreeSet::new(),
            },
            generation,
        ))
    }

    /// The last recorded, already-redacted error.
    #[must_use]
    pub fn error(&self) -> Option<String> {
        lock(&self.state).error.clone()
    }

    /// The cold configuration this process started with.
    #[must_use]
    pub(crate) fn cold_baseline(&self) -> ColdBaseline {
        lock(&self.cold_baseline).clone()
    }

    /// The dotted paths whose change needs a restart (spec 29).
    ///
    /// `apply` and `status` must agree on this list, so both call this one
    /// place instead of repeating the per-table assembly.
    fn cold_paths_for(
        &self,
        deployment: &DeploymentConfig,
        sandbox: &SandboxConfig,
    ) -> Vec<String> {
        let baseline = self.cold_baseline();
        let mut cold = cold_paths(sandbox, &baseline.sandbox);
        cold.extend(mcp_cold_paths(&deployment.mcp, &baseline.mcp));
        let cron = deployment.cron.clone().unwrap_or_default();
        cold.extend(cron_cold_paths(&cron, &baseline.cron));
        cold.extend(power_cold_paths(
            &deployment.power_config(),
            &baseline.power,
        ));
        cold.sort();
        cold.dedup();
        cold
    }

    /// The current published state, cloned out of the mutex.
    fn published_state(&self) -> PublishedState {
        let state = lock(&self.state);
        PublishedState {
            snapshot: Arc::clone(&state.snapshot),
            providers: Arc::clone(&state.providers),
            generation: state.generation,
            applied_digest: state.applied_digest.clone(),
            saved_digest: state.saved_digest.clone(),
            status: state.status,
            overridden_paths: state.overridden_paths.clone(),
            error: state.error.clone(),
            error_field: state.error_field.clone(),
        }
    }

    /// Load, validate, and prepare the provider for one publication unit.
    ///
    /// The configured Agent set is projected only after validation, the
    /// channel-target check, and a successful provider preparation, so a
    /// document that will not be served never mutates the registry. A storage
    /// failure records the publication error and serves `SafeDefaults`; it is
    /// not fatal to the daemon process.
    ///
    /// Channel Agent targets are validated against the candidate deployment's
    /// own `[agents]` table before the projection, so one document may add an
    /// Agent and a channel that references it. Workspace targets stay
    /// registry-backed because `workspace_list.json` is their fact source and
    /// never passes through `config.apply`.
    fn prepare_startup(&self) -> Result<PreparedStartup, ConfigServiceError> {
        let snapshot = load_publication(&self.deps.paths.root, &self.deps.env, None)
            .map_err(ConfigServiceError::Invalid)?;
        validate_publication(&snapshot).map_err(ConfigServiceError::Invalid)?;
        self.validate_channel_targets(&snapshot, None, None)?;
        let sandbox = snapshot
            .sandbox_config()
            .map_err(ConfigServiceError::Invalid)?;
        let mcp = snapshot.deployment.mcp.clone();
        let cron = snapshot.deployment.cron.clone().unwrap_or_default();
        let power = snapshot.deployment.power_config();
        let digest = snapshot.digest().map_err(ConfigServiceError::Invalid)?;
        let overridden_paths = snapshot.overridden_paths.clone();
        let providers = self.prepare_providers(&snapshot.deployment)?;
        self.project_agents(snapshot.agents())
            .map_err(|error| ConfigServiceError::Internal(error.to_string()))?;
        Ok(PreparedStartup {
            snapshot,
            digest,
            sandbox,
            mcp,
            cron,
            power,
            overridden_paths,
            providers,
        })
    }

    /// Project the whole configured Agent set into the registry, when the
    /// process has one.
    ///
    /// The projection replaces the row set, so a removed `[agents.<id>]` table
    /// removes its row. Without a registry there is nothing to project.
    fn project_agents(&self, agents: &BTreeMap<AgentId, AgentConfig>) -> Result<(), RegistryError> {
        match self.deps.registry.as_ref() {
            Some(registry) => registry.project_agents(agents),
            None => Ok(()),
        }
    }

    /// Build every provider the candidate deployment names.
    ///
    /// Every entry is built before the set is returned, so one failure rejects
    /// the whole publication and no row is written.
    fn prepare_providers(
        &self,
        deployment: &DeploymentConfig,
    ) -> Result<ProviderSet, ConfigServiceError> {
        build_set(deployment, |config| {
            self.deps.builder.build(config).map_err(|error| {
                ConfigServiceError::ApplyFailed(format!("provider {}: {error}", config.provider_id))
            })
        })
    }

    /// Check every configured channel bot's target against its fact source.
    ///
    /// Document syntax is validated by [`rsia_core::config::ChannelsConfig`]
    /// when the deployment deserializes. This is the deployment-state half of
    /// spec 110 rule 16: an Agent missing from the candidate `[agents]` table,
    /// or a workspace that is not registered, rejects the publication, naming
    /// the bot field the author must fix.
    ///
    /// The Agent set is read from the candidate snapshot, not the registry,
    /// because the deployment document is the Agent fact source (spec 28.2).
    /// Reading the registry here would compare against the previously
    /// published projection and reject a document that adds an Agent and a
    /// channel that references it in one apply.
    ///
    /// `pending_workspace` exempts one workspace that a caller is about to
    /// materialize after apply (for example a personal agent's internal
    /// workspace).
    fn validate_channel_targets(
        &self,
        snapshot: &PublicationSnapshot,
        pending_workspace: Option<&WorkspaceId>,
        pending_bot_id: Option<&str>,
    ) -> Result<(), ConfigServiceError> {
        let Some(channels) = snapshot.deployment.channels.as_ref() else {
            return Ok(());
        };
        let bots = channels.resolve().map_err(ConfigServiceError::Invalid)?;
        if bots.is_empty() {
            return Ok(());
        }
        let Some(registry) = self.deps.registry.as_ref() else {
            return Err(ConfigServiceError::Invalid(ConfigError::invalid(
                "channels",
                "a registry is required to validate channel targets",
            )));
        };
        for bot in &bots {
            let agent_field = format!("channels.{}.{}.agent_id", bot.channel_id, bot.bot_id);
            if !snapshot.agents().contains_key(&bot.agent_id) {
                return Err(ConfigServiceError::Invalid(ConfigError::invalid(
                    agent_field,
                    format!("agent {} is not declared under [agents]", bot.agent_id),
                )));
            }
            if pending_workspace == Some(&bot.workspace_id)
                && pending_bot_id == Some(bot.bot_id.as_str())
            {
                continue;
            }
            let workspace_field =
                format!("channels.{}.{}.workspace_id", bot.channel_id, bot.bot_id);
            match registry.get_workspace(bot.workspace_id.clone()) {
                Ok(_) => {}
                Err(RegistryError::NotFound { .. }) => {
                    return Err(ConfigServiceError::Invalid(ConfigError::invalid(
                        workspace_field,
                        format!("workspace {} does not exist", bot.workspace_id),
                    )));
                }
                Err(error) => return Err(ConfigServiceError::Internal(error.to_string())),
            }
        }
        Ok(())
    }

    /// Serve `SafeDefaults` with the last row's identity and a redacted error.
    fn fail_startup(&self, last: Option<&ConfigPublicationRow>, failure: ConfigServiceError) {
        let message = redacted(&failure.to_string());
        let error_field = match &failure {
            ConfigServiceError::Invalid(error) => error.field.clone(),
            _ => None,
        };
        *lock(&self.cold_baseline) = ColdBaseline::default();
        let (generation, applied, saved, status) = match last {
            Some(row) => (
                row.generation,
                row.applied_hash.clone(),
                row.saved_hash.clone(),
                PublicationStatus::parse(&row.status).unwrap_or(PublicationStatus::Applied),
            ),
            None => (0, String::new(), String::new(), PublicationStatus::Applied),
        };
        *lock(&self.state) = PublishedState {
            snapshot: Arc::new(safe_defaults_snapshot()),
            providers: ProviderSet::default(),
            generation,
            applied_digest: applied,
            saved_digest: saved,
            status,
            overridden_paths: Vec::new(),
            error: Some(message.clone()),
            error_field,
        };
        self.deps
            .log
            .error(&format!("config startup error={message}"));
    }
}

/// Validate one publication unit: the deployment and the sandbox table.
///
/// The deployment validation includes every `[agents.<id>]` table, so this
/// function never repeats the Agent checks.
///
/// `config.apply`, `config.validate`, startup reconciliation, and
/// `config.status` all call this one function so a saved document, an applied
/// document, and a status read agree on what "valid" means.
///
/// # Errors
///
/// Returns the first validation failure.
pub fn validate_publication(snapshot: &PublicationSnapshot) -> Result<(), ConfigError> {
    validate_deployment(&snapshot.deployment)?;
    snapshot.sandbox_config()?;
    if let Some(mcp) = &snapshot.deployment.mcp {
        mcp.validate()?;
    }
    Ok(())
}

/// What one successful startup load prepared.
struct PreparedStartup {
    snapshot: PublicationSnapshot,
    digest: String,
    sandbox: SandboxConfig,
    mcp: Option<McpConfig>,
    cron: CronConfig,
    power: PowerConfig,
    overridden_paths: Vec<String>,
    providers: ProviderSet,
}

/// One document read from the configuration root for `config.get`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDocument {
    /// The file's UTF-8 content.
    pub content: String,
    /// The raw-bytes digest of the file.
    pub version: String,
    /// The `[tui]` keybinding overrides the runtime applied, for
    /// `config.toml` only.
    pub tui: Option<TuiKeybindings>,
    /// The explicit `[tui] theme` the runtime applied, for `config.toml` only.
    /// `auto` and an absent table both map to `None`.
    pub tui_theme: Option<&'static str>,
    /// The explicit `[tui] notifications = false`, for `config.toml` only.
    /// The default `true` and an absent table both map to `None`.
    pub tui_notifications: Option<bool>,
}

/// The publication status `config.status` serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigStatus {
    /// The digest read from disk now.
    pub saved: String,
    /// The digest the runtime applied.
    pub applied: String,
    /// The applied generation.
    pub generation: u64,
    /// Whether the last successful publication changed a cold field.
    pub restart_required: bool,
    /// Cold fields that differ from this process's startup baseline.
    pub cold_paths: Vec<String>,
    /// Paths whose runtime value comes from the env layer.
    pub overridden_paths: Vec<String>,
    /// The last redacted failure, if any.
    pub error: Option<String>,
}

/// A configuration service failure, before it becomes a wire error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigServiceError {
    /// A document failed validation.
    Invalid(ConfigError),
    /// A request parameter is malformed.
    InvalidParams {
        /// The wire parameter path, e.g. `params.expected_version`.
        field: &'static str,
        /// The redaction-safe explanation.
        message: String,
    },
    /// A precondition did not hold.
    VersionConflict {
        /// The field that conflicted.
        field: &'static str,
        /// The value the request expected.
        expected: String,
        /// The value the runtime holds.
        actual: String,
    },
    /// A validation failure tagged with a domain field (e.g. `provider`,
    /// `model`, `workspace`, `preset`, `config.toml`).
    Validation {
        /// The offending field name.
        field: &'static str,
        /// The redaction-safe explanation.
        message: String,
    },
    /// A state conflict (e.g. duplicate agent, bot, or non-empty workspace
    /// directory).
    Conflict {
        /// The machine-readable conflict reason.
        reason: &'static str,
        /// The redaction-safe explanation.
        message: String,
    },
    /// Writing or publishing failed.
    ApplyFailed(String),
    /// A storage or filesystem write failed.
    Storage(String),
    /// Something outside the configuration failed.
    Internal(String),
}

impl ConfigServiceError {
    /// The wire error for this failure.
    #[must_use]
    pub fn to_error_object(&self) -> ErrorObject {
        match self {
            Self::Invalid(error) => {
                let domain: DomainError = error.clone().into();
                domain.into()
            }
            Self::InvalidParams { field, message } => ErrorObject::from_code(
                ErrorCode::InvalidParams,
                ErrorCode::InvalidParams.default_message(),
            )
            .with_details(json!({ "path": field, "detail": message })),
            Self::VersionConflict {
                field,
                expected,
                actual,
            } => ErrorObject::from_code(
                ErrorCode::VersionConflict,
                ErrorCode::VersionConflict.default_message(),
            )
            .with_details(json!({
                "field": field,
                "expected": expected,
                "actual": actual,
            })),
            Self::Validation { field, message } => {
                ErrorObject::from_code(ErrorCode::Validation_, message.clone())
                    .with_details(json!({ "field": field }))
            }
            Self::Conflict { reason, message } => {
                ErrorObject::from_code(ErrorCode::Conflict_, message.clone())
                    .with_details(json!({ "reason": reason }))
            }
            Self::ApplyFailed(message) => {
                ErrorObject::from_code(ErrorCode::ConfigApplyFailed, message.clone())
            }
            Self::Storage(message) => {
                ErrorObject::from_code(ErrorCode::StorageFull, message.clone())
            }
            Self::Internal(_) => ErrorObject::from_code(
                ErrorCode::InternalError,
                ErrorCode::InternalError.default_message(),
            ),
        }
    }
}

impl std::fmt::Display for ConfigServiceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(error) => write!(formatter, "{error}"),
            Self::InvalidParams { field, message } => write!(formatter, "{field}: {message}"),
            Self::VersionConflict {
                field,
                expected,
                actual,
            } => write!(
                formatter,
                "version conflict on {field}: expected {expected}, actual {actual}"
            ),
            Self::Validation { field, message } => write!(formatter, "{field}: {message}"),
            Self::Conflict { reason, message } => write!(formatter, "{reason}: {message}"),
            Self::ApplyFailed(message) => write!(formatter, "{message}"),
            Self::Storage(message) => write!(formatter, "{message}"),
            Self::Internal(message) => write!(formatter, "{message}"),
        }
    }
}

impl std::error::Error for ConfigServiceError {}

/// The reason an agent lookup could not be served.
///
/// A startup failure serves `SafeDefaults`, which carries no agents. Reporting
/// `agent <id> not found` would hide the recorded cause (spec 29 rule 6), so a
/// lookup in that state reports the configuration error and how to republish.
fn missing_agent_error(state: &PublishedState, agent: &AgentId) -> ConfigError {
    match state.error.as_deref() {
        Some(recorded) => startup_failure_error(recorded, state.error_field.as_deref()),
        None => ConfigError::not_found("agent", agent.to_string()),
    }
}

/// Render a recorded startup failure as an error a client can act on.
///
/// The recorded string is already redacted. It leads the message because the
/// terminal renders one note and truncates long text, while the field is the
/// part a user must edit. The trailer is one short action so the note stays
/// readable.
fn startup_failure_error(recorded: &str, field: Option<&str>) -> ConfigError {
    ConfigError::invalid(
        field.unwrap_or("config.toml"),
        format!(
            "{}; fix config.toml and run `rsia config apply`",
            without_code_prefix(recorded)
        ),
    )
}

/// Drop the leading `<code>: ` a [`ConfigError`] display adds.
///
/// Repeating the code inside a `ConfigInvalid` message would read as
/// `config_invalid: config_invalid: ...`.
fn without_code_prefix(recorded: &str) -> &str {
    let Some((head, rest)) = recorded.split_once(": ") else {
        return recorded;
    };
    if ErrorCode::ALL.iter().any(|code| code.as_str() == head) {
        rest
    } else {
        recorded
    }
}

/// `SafeDefaults`: the builtin deployment with no agents.
fn safe_defaults_snapshot() -> PublicationSnapshot {
    PublicationSnapshot {
        deployment: safe_defaults(),
        overridden_paths: Vec::new(),
    }
}

/// `SafeDefaults` deployment (spec 28 rule 7).
fn safe_defaults() -> DeploymentConfig {
    DeploymentConfig {
        shell: None,
        schema: DEPLOYMENT_SCHEMA.to_owned(),
        model: None,
        context_budget: None,
        sandbox: None,
        ssh: None,
        git: None,
        mcp: None,
        permissions: None,
        channels: None,
        providers: Vec::new(),
        agents: BTreeMap::new(),
        model_aliases: BTreeMap::new(),
        agent: None,
        tui: None,
        cron: None,
        goal: None,
        power: None,
    }
}

/// Redact one configuration error before it is stored or logged.
fn redacted(message: &str) -> String {
    let policy = default_policy(SourceKind::Structured, RedactionMode::Mask);
    match redact(message, &policy) {
        Ok(result) => result.text,
        Err(_) => REDACTION_FALLBACK.to_owned(),
    }
}

/// Redact a failure's message before it becomes a wire error.
///
/// The stored `error` is redacted at the point it is recorded; this covers the
/// value returned to the caller, so neither path can leak a provider secret.
fn redacted_failure(error: ConfigServiceError) -> ConfigServiceError {
    match error {
        ConfigServiceError::Invalid(error) => ConfigServiceError::Invalid(ConfigError {
            code: error.code,
            field: error.field,
            message: redacted(&error.message),
        }),
        ConfigServiceError::InvalidParams { field, message } => ConfigServiceError::InvalidParams {
            field,
            message: redacted(&message),
        },
        ConfigServiceError::Validation { field, message } => ConfigServiceError::Validation {
            field,
            message: redacted(&message),
        },
        ConfigServiceError::Conflict { reason, message } => ConfigServiceError::Conflict {
            reason,
            message: redacted(&message),
        },
        ConfigServiceError::ApplyFailed(message) => {
            ConfigServiceError::ApplyFailed(redacted(&message))
        }
        ConfigServiceError::Storage(message) => ConfigServiceError::Storage(redacted(&message)),
        ConfigServiceError::Internal(message) => ConfigServiceError::Internal(redacted(&message)),
        conflict @ ConfigServiceError::VersionConflict { .. } => conflict,
    }
}

/// Lock a mutex, recovering from a poisoned lock.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn published_agent(name: &str) -> AgentConfig {
        AgentConfig {
            name: name.to_owned(),
            workspace_mode: rsia_core::domain::WorkspaceMode::Follow,
            default_workspace: None,
            default_workspace_id: None,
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

    #[test]
    fn a_round_limit_above_the_ceiling_is_rejected_by_publication_validation() {
        let id = AgentId::parse("agent-a").unwrap();
        let mut agent = published_agent("Scout");
        agent.max_tool_rounds = Some(rsia_core::config::MAX_TOOL_ROUNDS_CEILING + 1);
        let mut deployment = safe_defaults();
        deployment.agents.insert(id, agent);
        let snapshot = PublicationSnapshot {
            deployment,
            overridden_paths: Vec::new(),
        };
        let error = validate_publication(&snapshot).expect_err("the ceiling rejects it");
        assert_eq!(
            error.field.as_deref(),
            Some("agents.agent-a.max_tool_rounds")
        );
    }

    #[test]
    fn a_snapshot_reads_its_agents_from_the_deployment() {
        let id = AgentId::parse("agent-a").unwrap();
        let mut deployment = safe_defaults();
        deployment
            .agents
            .insert(id.clone(), published_agent("Scout"));
        let snapshot = PublicationSnapshot {
            deployment,
            overridden_paths: Vec::new(),
        };
        assert_eq!(snapshot.agents().len(), 1);
        assert_eq!(snapshot.agents()[&id].name, "Scout");
    }

    #[test]
    fn a_startup_failure_leads_with_the_field_and_the_recovery() {
        let error = startup_failure_error(
            "config_invalid: model_aliases.ds.provider_id: unknown provider",
            Some("model_aliases.ds.provider_id"),
        );
        assert_eq!(error.code, ErrorCode::ConfigInvalid);
        assert_eq!(error.field.as_deref(), Some("model_aliases.ds.provider_id"));
        assert!(
            error
                .message
                .starts_with("model_aliases.ds.provider_id: unknown provider"),
            "the field leads so a truncating note keeps it: {}",
            error.message
        );
        assert!(error.message.contains("rsia config apply"));
    }

    #[test]
    fn a_startup_failure_without_a_field_names_the_document() {
        let error = startup_failure_error("config_invalid: the file is not TOML", None);
        assert_eq!(error.field.as_deref(), Some("config.toml"));
        assert_eq!(
            error.message,
            "the file is not TOML; fix config.toml and run `rsia config apply`"
        );
    }

    #[test]
    fn only_a_catalog_code_prefix_is_dropped() {
        assert_eq!(
            without_code_prefix("config_invalid: agents.scout: bad"),
            "agents.scout: bad"
        );
        assert_eq!(
            without_code_prefix("agents.scout: bad"),
            "agents.scout: bad"
        );
        assert_eq!(without_code_prefix("not a code"), "not a code");
    }
}
