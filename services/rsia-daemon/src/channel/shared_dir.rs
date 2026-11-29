//! Shared-directory validation for a group binding (spec 110.2 §4.5).
//!
//! A shared directory is stored relative to the workspace primary root and
//! must already exist inside one of the workspace's roots. The stored value is
//! the relative form, so a view never exposes an absolute machine path and a
//! later move of the workspace does not break the binding.

use std::fs;
use std::path::{Component, Path, PathBuf};

use rsia_core::domain::WorkspaceRoot;
use rsia_protocol::{BotId, DomainError, ErrorCode};
use rsia_storage::registry::path_within;
use serde_json::json;

use crate::channel::settings::AdapterLookup;
use rsia_storage::registry::Registry;

/// The workspace roots one bot's group bindings validate against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRoots {
    /// The workspace's primary root, the base of every stored shared path.
    pub primary_root: PathBuf,
    /// Every root of the workspace, primary included.
    pub roots: Vec<WorkspaceRoot>,
}

/// Resolves the workspace a bot's bindings belong to.
pub trait WorkspaceRootsProvider: Send + Sync {
    /// The primary root and roots of `bot`'s workspace.
    ///
    /// # Errors
    ///
    /// Returns a validation error when the bot is unconfigured or its
    /// workspace cannot be read.
    fn workspace_roots(&self, bot: &BotId) -> Result<WorkspaceRoots, DomainError>;
}

/// The production provider: published bot settings and the registry.
pub struct PublishedRoots {
    adapters: std::sync::Arc<dyn AdapterLookup>,
    registry: std::sync::Arc<dyn Registry>,
}

impl PublishedRoots {
    /// A provider over the configured bots and the registry.
    #[must_use]
    pub fn new(
        adapters: std::sync::Arc<dyn AdapterLookup>,
        registry: std::sync::Arc<dyn Registry>,
    ) -> Self {
        Self { adapters, registry }
    }
}

impl WorkspaceRootsProvider for PublishedRoots {
    fn workspace_roots(&self, bot: &BotId) -> Result<WorkspaceRoots, DomainError> {
        let key = self
            .adapters
            .keys()
            .into_iter()
            .find(|key| key.bot_id == *bot)
            .ok_or_else(|| {
                DomainError::new(ErrorCode::Validation_, "the bot is not configured")
                    .with_details(json!({ "field": "shared_dir" }))
            })?;
        let settings = self.adapters.settings(&key).ok_or_else(|| {
            DomainError::new(ErrorCode::Validation_, "the bot is not configured")
                .with_details(json!({ "field": "shared_dir" }))
        })?;
        let workspace = self
            .registry
            .get_workspace(settings.target.workspace_id.clone())
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::Validation_,
                    "the bot workspace cannot be resolved",
                )
                .with_details(json!({ "field": "shared_dir" }))
            })?;
        Ok(WorkspaceRoots {
            primary_root: workspace.primary_root,
            roots: workspace.roots,
        })
    }
}

/// Validate one caller-supplied shared directory.
///
/// The path is resolved against `primary_root` only: a directory under a
/// secondary root is not expressible, because reaching it from the primary
/// root requires `..`, which this function rejects. A later revision that
/// needs secondary-root directories must add an explicit root-relative
/// encoding. The path must be relative, must not climb with `..`, must already
/// exist as a directory, and must canonicalize to a strict subdirectory of one
/// of `roots`. The canonical path is returned; the caller stores the form
/// relative to `primary_root`.
///
/// # Errors
///
/// [`ErrorCode::Validation_`] for every rejected path, with `field` set to
/// `shared_dir`.
pub fn validate_shared_dir(
    primary_root: &Path,
    roots: &[WorkspaceRoot],
    raw: &str,
) -> Result<PathBuf, DomainError> {
    if raw.trim().is_empty() {
        return Err(invalid("the shared directory is empty"));
    }
    let relative = Path::new(raw);
    if relative.is_absolute() {
        return Err(invalid("the shared directory must be relative"));
    }
    if relative
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(invalid("the shared directory cannot climb with .."));
    }

    let joined = primary_root.join(relative);
    let canonical =
        fs::canonicalize(&joined).map_err(|_| invalid("the shared directory does not exist"))?;
    if !canonical.is_dir() {
        return Err(invalid("the shared directory is not a directory"));
    }

    let mut inside = false;
    for root in roots {
        let canonical_root = fs::canonicalize(&root.path).unwrap_or_else(|_| root.path.clone());
        if canonical == canonical_root {
            return Err(invalid(
                "the shared directory must be a subdirectory of a workspace root",
            ));
        }
        if path_within(&canonical_root, &canonical) {
            inside = true;
        }
    }
    if !inside {
        return Err(invalid(
            "the shared directory is outside every workspace root",
        ));
    }
    Ok(canonical)
}

/// The stored form of a validated path: relative to the canonical primary
/// root.
///
/// # Errors
///
/// [`ErrorCode::Validation_`] when the canonical path is not beneath the
/// primary root.
pub fn relative_to_primary(primary_root: &Path, canonical: &Path) -> Result<String, DomainError> {
    let primary = fs::canonicalize(primary_root).unwrap_or_else(|_| primary_root.to_path_buf());
    let relative = canonical
        .strip_prefix(&primary)
        .map_err(|_| invalid("the shared directory is outside the primary root"))?;
    let text = relative
        .to_str()
        .map(str::to_string)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| invalid("the shared directory is outside the primary root"))?;
    Ok(text)
}

fn invalid(message: &str) -> DomainError {
    DomainError::new(ErrorCode::Validation_, message).with_details(json!({ "field": "shared_dir" }))
}
