//! Workspace resolution and the local registry catalog (spec 40).

use std::path::{Path, PathBuf};

use rsia_protocol::WorkspaceId;

pub mod catalog;
pub mod error;
pub mod git;
pub mod handle;
pub mod marker;
pub mod name;
pub mod profile;
pub mod resolve;

/// The root an internal workspace is registered at: `R/workspaces/<id>`.
///
/// The rule is derived, not stored: 26.1 §3 rule 1 treats a root equal to this
/// path as internal. The function only joins, it never creates or canonicalizes.
#[must_use]
pub fn internal_root(data_root: &Path, id: &WorkspaceId) -> PathBuf {
    data_root.join("workspaces").join(id.as_str())
}

pub use catalog::{Catalog, CatalogEntry, CatalogError, CatalogRoot};
pub use error::ResolutionError;
pub use git::git_root;
pub use handle::{RawHandle, classify, resolve_handle, resolve_handle_with};
pub use marker::{Marker, MarkerError, find_marker};
pub use name::name_key;
pub use profile::{Profile, WorkspaceMode};
pub use resolve::{
    EphemeralResolution, ResolutionInput, RootWarnings, WorkspaceResolution, cwd_outside_hint,
    resolve,
};
