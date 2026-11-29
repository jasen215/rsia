//! Session sandbox persistence and the file-backed snapshot source (spec 146).
//!
//! A preset's `preset.toml` may carry a `[sandbox]` table. This module reads
//! it from `<presets>/<preset_id>/preset.toml` and overlays it on the
//! deployment table frozen at startup, so a session created now captures the
//! policy it will run under. It also owns the stored snapshot's encoding, so
//! create and read cannot drift apart.

use std::fs;
use std::path::PathBuf;

use rsia_core::StorageError;
use rsia_core::config::{ConfigError, realpath_within};
use rsia_core::sandbox::{SandboxConfig, SandboxTable, preset_sandbox};
use rsia_protocol::{PresetRef, SessionId};

use super::{RegistryError, RegistryService, db, session_store};

/// The registry port that turns a pinned preset into the sandbox policy it
/// asks for. Object-safe: the registry stores one behind an `Arc`.
pub trait SandboxSnapshotSource: Send + Sync {
    /// The overlaid configuration, or `None` when the preset writes no
    /// `[sandbox]` table.
    ///
    /// # Errors
    ///
    /// Returns `Config` when the file cannot be read or parsed, when it leaves
    /// the presets root, or when its `[sandbox]` table is invalid.
    fn snapshot(&self, preset: PresetRef) -> Result<Option<SandboxConfig>, RegistryError>;
}

/// Reads `<presets>/<preset_id>/preset.toml` and overlays its `[sandbox]`
/// table on `base`.
pub struct PresetFileSandboxSource {
    presets: PathBuf,
    base: SandboxTable,
}

impl PresetFileSandboxSource {
    /// Build the source rooted at `presets` with `base` as the deployment
    /// table every preset inherits.
    pub fn new(presets: PathBuf, base: SandboxTable) -> Self {
        Self { presets, base }
    }
}

impl SandboxSnapshotSource for PresetFileSandboxSource {
    fn snapshot(&self, preset: PresetRef) -> Result<Option<SandboxConfig>, RegistryError> {
        let id = preset.preset_id.to_string();
        let field = format!("presets.{id}");
        let dir = self.presets.join(&id);
        let Some(path) = realpath_within(&self.presets, &dir.join("preset.toml"))? else {
            return Ok(None);
        };
        let text = fs::read_to_string(&path).map_err(|error| {
            ConfigError::invalid(field.clone(), format!("preset.toml: {error}"))
        })?;
        let document: toml::Value = toml::from_str(&text)
            .map_err(|error| ConfigError::invalid(field.clone(), error.to_string()))?;
        Ok(preset_sandbox(&self.base, &document, &field)?)
    }
}

/// Encode a session's snapshot for the `sandbox_json` column.
pub(crate) fn encode_session_sandbox(config: &SandboxConfig) -> Result<String, RegistryError> {
    serde_json::to_string(config).map_err(session_sandbox_serialization)
}

/// Decode a stored snapshot, failing closed when it no longer parses.
pub(crate) fn decode_session_sandbox(json: &str) -> Result<SandboxConfig, RegistryError> {
    serde_json::from_str(json).map_err(session_sandbox_serialization)
}

fn session_sandbox_serialization(error: serde_json::Error) -> RegistryError {
    RegistryError::Storage(StorageError::Serialization {
        detail: format!("session sandbox: {error}"),
    })
}

impl RegistryService {
    /// The sandbox policy a pinned preset asks for, or `None` when the
    /// registry has no source or the preset writes none. The read lock is
    /// released before the source is called.
    pub(crate) fn preset_sandbox_snapshot(
        &self,
        preset: PresetRef,
    ) -> Result<Option<SandboxConfig>, RegistryError> {
        let source = self
            .sandbox_source
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        match source {
            Some(source) => source.snapshot(preset),
            None => Ok(None),
        }
    }

    /// The sandbox policy a session was created with, read from its row. A
    /// missing row is `NotFound`; a stored snapshot that no longer parses fails
    /// closed rather than falling back to the preset file.
    pub(crate) fn session_sandbox(
        &self,
        id: SessionId,
    ) -> Result<Option<SandboxConfig>, RegistryError> {
        let stored = self
            .index
            .with_connection(|conn| session_store::select_session_sandbox(conn, id))
            .map_err(db)?;
        match stored {
            None => Err(RegistryError::NotFound {
                what: "session",
                id: id.to_string(),
            }),
            Some(None) => Ok(None),
            Some(Some(json)) => decode_session_sandbox(&json).map(Some),
        }
    }
}
