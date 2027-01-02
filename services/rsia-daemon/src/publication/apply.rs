//! `config.apply`: validate, check preconditions, write content atomically,
//! project the configured Agents, commit one generation, and swap the runtime
//! (spec 29 rules 1-9).
//!
//! The applied `content` may add, change, or remove `[agents.<id>]` tables;
//! there is no separate import step. The Agent projection is part of the
//! publication: a projection failure claims no generation and leaves the
//! previous rows intact. A dry run projects nothing.
//!
//! Channel targets are validated against the registry before the projection,
//! so one document cannot add an Agent and a channel that references it; the
//! Agent row must already exist.
//!
//! The apply lock serializes writers from the disk read through the state
//! swap, so two concurrent applies cannot both claim a generation.
//! `config.status` deliberately does not take it: status only reads the
//! published state and the file, and both readers are lock-free for it.

use std::path::Path;
use std::sync::Arc;

use rsia_core::config::publication::{PublicationStatus, byte_digest};
use rsia_core::config::{
    ConfigError, Layer, deployment_layer_from_toml, load_publication, realpath_within,
};
use rsia_core::context::model_limits::classify_endpoint;
use rsia_core::sandbox::SandboxConfig;
use rsia_protocol::{ConfigApplyStatus, WorkspaceId};
use rsia_storage::ConfigPublicationRow;

use super::{
    ConfigService, ConfigServiceError, PublishedState, lock, redacted, redacted_failure,
    validate_publication,
};
use crate::model_display::display_limits;

/// The output budget below which a reasoning model risks spending its whole
/// answer on hidden reasoning (spec 38.1 §8.1). The static output formula caps
/// at the same 32,768 the request ceiling allows.
const MIN_REASONING_OUTPUT_TOKENS: u32 = 16_384;

/// A save request from the wire, after parameter decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigApplyRequest {
    /// The generation the caller last read; a mismatch is a conflict.
    pub generation: Option<u64>,
    /// Validate only, with no write, row, generation, or swap.
    pub dry_run: bool,
    /// The `config.toml` document to save, when the caller supplies one.
    pub content: Option<String>,
    /// The raw-bytes digest the caller last saw.
    pub expected_version: Option<String>,
}

/// The result of one apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigApplyOutcome {
    /// The publication generation after the call.
    pub generation: u64,
    /// `Validated` for a dry run, `Applied` otherwise.
    pub status: ConfigApplyStatus,
    /// Cold fields this publication changed; a non-empty list needs a restart.
    pub cold_paths: Vec<String>,
    /// Paths whose runtime value comes from the env layer.
    pub overridden_paths: Vec<String>,
}

/// Output produced by a config transform inside [`ConfigService::apply_with`].
pub(crate) struct PreparedApply {
    /// The candidate `config.toml` text to validate and atomically write.
    pub(crate) content: Option<String>,
    /// One creation-only bot target exempted from the workspace lookup: either
    /// a pending personal workspace or a fresh direct ephemeral bot. Existing
    /// bots and config.apply never receive this exemption.
    pub(crate) pending_workspace: Option<WorkspaceId>,
    pub(crate) pending_bot_id: Option<String>,
}

/// Output produced by the agent-creation prepare closure inside
/// [`ConfigService::create_agent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CreateAgentMetadata {
    pub(crate) workspace_id: Option<WorkspaceId>,
    pub(crate) bot_id: Option<String>,
    pub(crate) master_disabled: bool,
}

pub(crate) struct CreateAgentTransform {
    pub(crate) prepared: PreparedApply,
    pub(crate) metadata: CreateAgentMetadata,
}

/// The committed outcome of [`ConfigService::create_agent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CreateAgentCommit {
    /// The underlying configuration apply outcome.
    pub(crate) outcome: ConfigApplyOutcome,
    pub(crate) metadata: CreateAgentMetadata,
}

impl ConfigService {
    /// Apply one configuration publication.
    ///
    /// The order is fixed: read `config.toml` once, build the candidate,
    /// validate it, compute the digest and cold paths, then check the
    /// generation and file-version preconditions, honour a dry run, write the
    /// content, honour a semantic no-op, project the configured Agents,
    /// prepare the provider, claim the next generation, insert the row, and
    /// only then swap the provider and the published state.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigServiceError::Invalid`] for a document or agent failure,
    /// [`ConfigServiceError::InvalidParams`] for a malformed precondition,
    /// [`ConfigServiceError::VersionConflict`] for a failed precondition, and
    /// [`ConfigServiceError::ApplyFailed`]/[`ConfigServiceError::Internal`] for
    /// a write, storage, or registry failure. No error path changes the
    /// generation, the applied digest, the snapshot, or the provider. A write
    /// failure that happens after the temporary file is renamed and flushed
    /// still leaves the new document on disk; only the runtime state is
    /// unchanged. A projection failure leaves the new document on disk with the
    /// previous rows and no new generation; after a successful projection, a
    /// later failure leaves the rows and the file naming the same document
    /// while the runtime stays on the previous generation.
    pub fn apply(
        &self,
        request: ConfigApplyRequest,
    ) -> Result<ConfigApplyOutcome, ConfigServiceError> {
        let ConfigApplyRequest {
            generation,
            dry_run,
            content: supplied,
            expected_version,
        } = request;
        let request = ConfigApplyRequest {
            generation,
            dry_run,
            content: None,
            expected_version,
        };
        self.record_failure(self.apply_with(request, move |disk| {
            Ok(PreparedApply {
                content: supplied.or_else(|| disk.map(str::to_owned)),
                pending_workspace: None,
                pending_bot_id: None,
            })
        }))
    }

    /// Apply one `agent.create` mutation under a single `apply_lock`
    /// acquisition.
    ///
    /// The prepare closure sees the exact on-disk `config.toml` bytes under
    /// the apply lock, so its conflict checks and TOML edit operate on the
    /// same document that is validated and atomically written. Any error from
    /// `prepare` or from the shared apply pipeline records a redacted failure
    /// without writing `config.toml` or claiming a new generation.
    pub(crate) fn create_agent<F>(
        &self,
        prepare: F,
    ) -> Result<CreateAgentCommit, ConfigServiceError>
    where
        F: FnOnce(&str) -> Result<CreateAgentTransform, ConfigServiceError>,
    {
        let mut metadata = None;
        let transform = |disk: Option<&str>| -> Result<PreparedApply, ConfigServiceError> {
            let Some(text) = disk else {
                return Err(ConfigServiceError::Validation {
                    field: "config.toml",
                    message: "config.toml does not exist; run `rsia init` first".to_owned(),
                });
            };
            let output = prepare(text)?;
            metadata = Some(output.metadata);
            Ok(output.prepared)
        };
        let request = ConfigApplyRequest {
            generation: None,
            dry_run: false,
            content: None,
            expected_version: None,
        };
        let result = self.record_failure(self.apply_with(request, transform));
        match result {
            Ok(outcome) => Ok(CreateAgentCommit {
                outcome,
                metadata: metadata.ok_or_else(|| {
                    ConfigServiceError::Internal("agent transform did not run".into())
                })?,
            }),
            Err(error) => Err(error),
        }
    }

    fn record_failure<T>(
        &self,
        result: Result<T, ConfigServiceError>,
    ) -> Result<T, ConfigServiceError> {
        match result {
            Ok(value) => Ok(value),
            Err(error) => {
                let mut state = self.published_state();
                state.error = Some(redacted(&error.to_string()));
                *lock(&self.state) = state;
                Err(redacted_failure(error))
            }
        }
    }

    /// The body of [`Self::apply`] and [`Self::create_agent`], run under the
    /// apply lock.
    fn apply_with(
        &self,
        request: ConfigApplyRequest,
        transform: impl FnOnce(Option<&str>) -> Result<PreparedApply, ConfigServiceError>,
    ) -> Result<ConfigApplyOutcome, ConfigServiceError> {
        let _apply = lock(&self.apply_lock);
        let _dry_run = request.dry_run;
        let next = self.published_state();
        // A stale caller is rejected before any filesystem or registry work.
        if let Some(expected) = request.generation
            && expected != next.generation
        {
            return Err(ConfigServiceError::VersionConflict {
                field: "generation",
                expected: expected.to_string(),
                actual: next.generation.to_string(),
            });
        }
        // `enumerate_agents` is gone: the configured Agent set is the
        // `[agents.<id>]` tables in the candidate deployment.
        let config_path = self.deps.paths.root.join("config.toml");
        // The file is read exactly once. A supplied document may proceed even
        // when the existing file cannot be read, but only when the caller did
        // not also ask to compare against the bytes it could not read.
        let resolved = realpath_within(&self.deps.paths.root, &config_path)
            .map_err(ConfigServiceError::Invalid)?;
        let disk = match read_config(resolved.as_deref()) {
            Ok(disk) => disk,
            Err(error) => {
                if request.content.is_some() && request.expected_version.is_none() {
                    None
                } else {
                    return Err(error);
                }
            }
        };
        if let Some(expected) = request.expected_version.as_deref() {
            validate_version(expected)?;
        }
        let disk_text = disk
            .as_deref()
            .map(|bytes| std::str::from_utf8(bytes).map_err(|_| invalid_disk_toml()))
            .transpose()?;
        let prepared = transform(disk_text)?;
        let content = prepared.content;
        let pending_workspace = prepared.pending_workspace;
        let pending_bot_id = prepared.pending_bot_id;
        let override_layer = build_override_layer(content.as_deref(), disk.as_deref())?;
        let candidate = Arc::new(
            load_publication(
                &self.deps.paths.root,
                &self.deps.env,
                override_layer.as_ref(),
            )
            .map_err(ConfigServiceError::Invalid)?,
        );
        validate_publication(&candidate).map_err(ConfigServiceError::Invalid)?;
        for provider in &candidate.deployment.providers {
            let endpoint_family = classify_endpoint(&provider.base_url);
            for model in &provider.models {
                if model.reasoning.is_none() {
                    continue;
                }
                let effective_output = display_limits(model, endpoint_family).max_output_tokens;
                if effective_output < MIN_REASONING_OUTPUT_TOKENS {
                    self.deps.log.warn(&format!(
                        "config.reasoning_output_budget provider={} model={} max_output_tokens={}",
                        provider.provider_id, model.model, effective_output
                    ));
                }
            }
        }
        self.validate_channel_targets(
            &candidate,
            pending_workspace.as_ref(),
            pending_bot_id.as_deref(),
        )?;
        let sandbox: SandboxConfig = candidate
            .sandbox_config()
            .map_err(ConfigServiceError::Invalid)?;
        let digest = candidate.digest().map_err(ConfigServiceError::Invalid)?;
        let cold = self.cold_paths_for(&candidate.deployment, &sandbox);
        let status = if cold.is_empty() {
            PublicationStatus::Applied
        } else {
            PublicationStatus::RestartRequired
        };
        let overridden = candidate.overridden_paths.clone();

        if let Some(expected) = request.expected_version {
            let actual = disk.as_deref().map(byte_digest).unwrap_or_default();
            if actual != expected {
                return Err(ConfigServiceError::VersionConflict {
                    field: "expected_version",
                    expected,
                    actual,
                });
            }
        }
        if request.dry_run {
            return Ok(ConfigApplyOutcome {
                generation: next.generation,
                status: ConfigApplyStatus::Validated,
                cold_paths: cold,
                overridden_paths: overridden,
            });
        }

        if let Some(text) = content.as_deref() {
            self.deps
                .writer
                .write(&self.deps.paths.root.join("config.toml"), text.as_bytes())
                .map_err(|error| ConfigServiceError::ApplyFailed(error.to_string()))?;
            // The daemon's own write is accepted into the baseline anchor
            // (spec 315.4 §3.1); a failure here never fails the apply.
            let reconfirm = candidate
                .deployment
                .permissions
                .as_ref()
                .is_none_or(|table| table.policy_baseline_reconfirm);
            crate::turn::policy_integrity::accept_config_write(
                &self.deps.paths.root,
                &self.deps.log,
                reconfirm,
            );
        }

        if digest == next.applied_digest {
            // The file changed at most in its byte layout (for example a
            // comment); nothing in the runtime needs to move.
            let mut state = next;
            state.saved_digest = digest;
            state.overridden_paths = overridden.clone();
            state.error = None;
            let generation = state.generation;
            *lock(&self.state) = state;
            return Ok(ConfigApplyOutcome {
                generation,
                status: ConfigApplyStatus::Applied,
                cold_paths: cold,
                overridden_paths: overridden,
            });
        }

        // Fallible work stays before the row: a projection or provider that
        // cannot be applied must not leave a publication the runtime cannot
        // serve. The provider is prepared first so a document that will not be
        // served never mutates the Agent rows, matching startup. The row set
        // follows the candidate deployment, so this runs before the generation
        // is claimed.
        let providers = self.prepare_providers(&candidate.deployment)?;
        self.project_agents(candidate.agents())
            .map_err(|error| ConfigServiceError::ApplyFailed(error.to_string()))?;
        let now = self.deps.clock.now().as_millis();
        let generation = self
            .deps
            .store
            .next_generation()
            .map_err(|error| ConfigServiceError::ApplyFailed(error.to_string()))?;
        let row = ConfigPublicationRow {
            generation,
            saved_hash: digest.clone(),
            applied_hash: digest.clone(),
            status: status.as_str().to_owned(),
            saved_at: now,
            applied_at: now,
        };
        self.deps
            .store
            .insert(&row)
            .map_err(|error| ConfigServiceError::ApplyFailed(error.to_string()))?;

        let state = PublishedState {
            snapshot: candidate,
            providers,
            generation,
            applied_digest: digest,
            saved_digest: row.saved_hash,
            status,
            overridden_paths: overridden.clone(),
            error: None,
            error_field: None,
        };
        // One assignment publishes the snapshot, the generation, and the
        // provider instances together.
        *lock(&self.state) = state;
        self.publish_generation(generation);
        Ok(ConfigApplyOutcome {
            generation,
            status: ConfigApplyStatus::Applied,
            cold_paths: cold,
            overridden_paths: overridden,
        })
    }
}

/// Build the deployment override layer from the candidate content and the
/// single `config.toml` read from disk.
fn build_override_layer(
    content: Option<&str>,
    disk: Option<&[u8]>,
) -> Result<Option<Layer>, ConfigServiceError> {
    match (content, disk) {
        (Some(text), _) => Ok(Some(
            deployment_layer_from_toml(text).map_err(ConfigServiceError::Invalid)?,
        )),
        (None, Some(bytes)) => {
            let text = std::str::from_utf8(bytes).map_err(|_| invalid_disk_toml())?;
            let mut layer =
                deployment_layer_from_toml(text).map_err(ConfigServiceError::Invalid)?;
            layer.origin = Some("config.toml".to_owned());
            Ok(Some(layer))
        }
        // The file is absent and no document was supplied, so the builtin
        // defaults are the whole deployment. An explicit empty layer keeps
        // `load_publication` from touching the filesystem again.
        (None, None) => Ok(Some(
            deployment_layer_from_toml("").map_err(ConfigServiceError::Invalid)?,
        )),
    }
}

/// The fixed redacted error for a non-UTF-8 `config.toml`.
fn invalid_disk_toml() -> ConfigServiceError {
    ConfigServiceError::Invalid(ConfigError::invalid(
        "config.toml",
        "config.toml is not valid TOML; run `rsia config validate`",
    ))
}

/// Read the current `config.toml` bytes, treating absence as no value.
fn read_config(path: Option<&Path>) -> Result<Option<Vec<u8>>, ConfigServiceError> {
    let Some(path) = path else {
        return Ok(None);
    };
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(ConfigServiceError::ApplyFailed(format!(
            "cannot read {}: {error}",
            path.display()
        ))),
    }
}

/// `expected_version` must name a raw-bytes digest: `sha256:` plus 64
/// lowercase hex characters.
fn validate_version(expected: &str) -> Result<(), ConfigServiceError> {
    let valid = expected
        .strip_prefix("sha256:")
        .and_then(|hex| rsia_protocol::BlobRef::parse(hex).ok())
        .is_some();
    if valid {
        return Ok(());
    }
    Err(ConfigServiceError::InvalidParams {
        field: "params.expected_version",
        message: "expected_version must be sha256:<64 lowercase hex>".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use rsia_core::config::ProviderConfig;
    use rsia_core::turn::SystemClock;
    use rsia_extension::{Provider, ProviderError};
    use rsia_protocol::WorkspaceId;
    use rsia_provider::ProviderBuilder;
    use rsia_provider::diagnostics::NoDiagnostics;
    use rsia_provider::reqwest_transport::ReqwestTransport;
    use rsia_storage::registry::{Registry, RegistryService};
    use rsia_storage::{DataPaths, Overrides, Platform, PlatformEnv, SqliteIndex, resolve_with};
    use tempfile::TempDir;

    use super::*;
    use crate::DaemonLog;
    use crate::publication::{
        ConfigServiceDeps, ProviderFactory, PublicationStore, PublicationWriter,
    };

    const BASE_CONFIG: &str = r#"
[model]
default_provider = "test"
default_model = "test-model"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192
"#;

    struct TestBuilder(ProviderBuilder);

    impl ProviderFactory for TestBuilder {
        fn build(&self, config: &ProviderConfig) -> Result<Arc<dyn Provider>, ProviderError> {
            self.0.build(config)
        }
    }

    struct TestEnv {
        _root: TempDir,
        paths: DataPaths,
        index: Arc<SqliteIndex>,
        service: ConfigService,
    }

    impl TestEnv {
        fn new(initial_config: Option<&str>) -> Self {
            let root = tempfile::Builder::new()
                .prefix("rsia-daemon-apply-unit-")
                .tempdir_in("/tmp")
                .expect("temp data root");
            let env = PlatformEnv {
                platform: Platform::Unix,
                home: Some(root.path().to_path_buf()),
                local_app_data: None,
                rsia_home: None,
            };
            let overrides = Overrides {
                root: Some(root.path().to_path_buf()),
                socket: None,
            };
            let paths = resolve_with(&overrides, &env).expect("paths");
            std::fs::create_dir_all(&paths.root).expect("create data root");
            if let Some(text) = initial_config {
                std::fs::write(paths.root.join("config.toml"), text).expect("write config.toml");
            }
            let index = Arc::new(SqliteIndex::open(&paths.db).expect("open index"));
            let registry = Arc::new(RegistryService::open(paths.clone()).expect("open registry"));
            let log = Arc::new(DaemonLog::open(&paths.logs).expect("open daemon log"));
            let builder = Arc::new(TestBuilder(ProviderBuilder {
                transport: Arc::new(ReqwestTransport::new().expect("HTTP client")),
                diagnostics: Arc::new(NoDiagnostics),
                limits_observer: None,
            }));
            let service = ConfigService::open(ConfigServiceDeps {
                paths: paths.clone(),
                store: Arc::clone(&index) as Arc<dyn PublicationStore>,
                registry: Some(Arc::clone(&registry) as Arc<dyn Registry>),
                builder,
                clock: Arc::new(SystemClock),
                log,
                env: Arc::new(BTreeMap::new()),
                writer: Arc::new(rsia_storage::paths::PlatformFs) as Arc<dyn PublicationWriter>,
            });
            service.reconcile_startup().expect("reconcile");
            Self {
                _root: root,
                paths,
                index,
                service,
            }
        }

        fn config_bytes(&self) -> Option<Vec<u8>> {
            std::fs::read(self.paths.root.join("config.toml")).ok()
        }

        fn row_count(&self) -> i64 {
            self.index.with_connection(|conn| {
                conn.query_row("SELECT count(*) FROM config_publications", [], |row| {
                    row.get(0)
                })
                .expect("count config_publications")
            })
        }
    }

    /// `create_agent` applies a candidate document that references a workspace
    /// not yet registered in the registry when `pending_workspace` matches it,
    /// and leaves non-pending unregistered workspaces rejected.
    #[test]
    fn create_agent_pending_workspace_is_only_exempted_when_requested() {
        let env = TestEnv::new(Some(BASE_CONFIG));
        let workspace = WorkspaceId::parse_user("scout").unwrap();
        let candidate = format!(
            "{BASE_CONFIG}\n[agents.scout]\nname = \"Scout\"\n\n[channels.feishu.scout]\nagent_id = \"scout\"\nworkspace_id = \"scout\"\napp_id = \"placeholder\"\napp_secret_ref = \"keychain:channel-feishu-scout\"\n"
        );
        let before = env.config_bytes();
        let before_rows = env.row_count();
        let before_generation = env.service.snapshot().1;
        for pending in [None, Some(workspace.clone())] {
            let result = env.service.create_agent(|_disk| {
                Ok(CreateAgentTransform {
                    prepared: PreparedApply {
                        content: Some(candidate.clone()),
                        pending_workspace: pending.clone(),
                        pending_bot_id: Some("scout".into()),
                    },
                    metadata: CreateAgentMetadata {
                        workspace_id: Some(workspace.clone()),
                        bot_id: Some("scout".into()),
                        master_disabled: false,
                    },
                })
            });
            if pending.is_some() {
                let commit = result.unwrap();
                assert_eq!(commit.outcome.generation, before_generation + 1);
                assert_eq!(commit.metadata.workspace_id, Some(workspace.clone()));
                assert_eq!(env.config_bytes(), Some(candidate.as_bytes().to_vec()));
                assert_eq!(env.row_count(), before_rows + 1);
            } else {
                assert!(matches!(result, Err(ConfigServiceError::Invalid(_))));
                assert_eq!(env.config_bytes(), before);
                assert_eq!(env.row_count(), before_rows);
            }
        }
    }

    /// When `prepare` returns an error, `create_agent` writes nothing, claims
    /// no generation, and records a redacted failure in `state.error`.
    #[test]
    fn create_agent_error_writes_nothing() {
        let env = TestEnv::new(Some(BASE_CONFIG));
        let before_bytes = env.config_bytes();
        let before_rows = env.row_count();
        let before_gen = env.service.snapshot().1;

        let err = env
            .service
            .create_agent(|_disk| {
                Err(ConfigServiceError::Conflict {
                    reason: "agent_exists",
                    message: "agent already exists".to_owned(),
                })
            })
            .expect_err("prepare error must propagate");
        assert_eq!(
            err,
            ConfigServiceError::Conflict {
                reason: "agent_exists",
                message: "agent already exists".to_owned(),
            }
        );
        assert_eq!(env.config_bytes(), before_bytes);
        assert_eq!(env.row_count(), before_rows);
        assert_eq!(env.service.snapshot().1, before_gen);
        assert_eq!(
            env.service.error().as_deref(),
            Some("agent_exists: agent already exists")
        );
    }
}
