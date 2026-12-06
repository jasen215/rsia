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
    ConfigError, deployment_layer_from_toml, load_publication, realpath_within,
};
use rsia_core::context::model_limits::classify_endpoint;
use rsia_core::sandbox::SandboxConfig;
use rsia_protocol::ConfigApplyStatus;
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
        let _apply = lock(&self.apply_lock);
        let dry_run = request.dry_run;
        match self.apply_locked(request) {
            Ok(outcome) => {
                if !dry_run {
                    self.publish_generation(outcome.generation);
                }
                Ok(outcome)
            }
            Err(error) => {
                let mut state = self.published_state();
                state.error = Some(redacted(&error.to_string()));
                *lock(&self.state) = state;
                Err(redacted_failure(error))
            }
        }
    }

    /// The body of [`Self::apply`], run under the apply lock.
    fn apply_locked(
        &self,
        request: ConfigApplyRequest,
    ) -> Result<ConfigApplyOutcome, ConfigServiceError> {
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
        let override_layer = match (request.content.as_deref(), disk.as_deref()) {
            (Some(text), _) => {
                Some(deployment_layer_from_toml(text).map_err(ConfigServiceError::Invalid)?)
            }
            (None, Some(bytes)) => {
                let text = std::str::from_utf8(bytes).map_err(|error| {
                    ConfigServiceError::Invalid(ConfigError::invalid(
                        "config.toml",
                        format!("the document is not UTF-8: {error}"),
                    ))
                })?;
                let mut layer =
                    deployment_layer_from_toml(text).map_err(ConfigServiceError::Invalid)?;
                layer.origin = Some("config.toml".to_owned());
                Some(layer)
            }
            // The file is absent and no document was supplied, so the builtin
            // defaults are the whole deployment. An explicit empty layer keeps
            // `load_publication` from touching the filesystem again.
            (None, None) => {
                Some(deployment_layer_from_toml("").map_err(ConfigServiceError::Invalid)?)
            }
        };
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
        self.validate_channel_targets(&candidate)?;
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

        if let Some(text) = request.content.as_deref() {
            self.deps
                .writer
                .write(&self.deps.paths.root.join("config.toml"), text.as_bytes())
                .map_err(|error| ConfigServiceError::ApplyFailed(error.to_string()))?;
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
        Ok(ConfigApplyOutcome {
            generation,
            status: ConfigApplyStatus::Applied,
            cold_paths: cold,
            overridden_paths: overridden,
        })
    }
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
