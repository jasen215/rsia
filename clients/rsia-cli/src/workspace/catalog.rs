//! The read-only registry snapshot the resolver reads before it connects
//! (spec 40 §3, workspace-list design §4).
//!
//! `workspace_list.json` is the registry's source of truth, so the CLI can
//! tell the user which Workspace a directory belongs to without a daemon. A
//! missing document is an empty catalog; a corrupt one is an error, because
//! silently ignoring it would hide a broken registry.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use rsia_protocol::workspace_list::{WorkspaceListError, WorkspaceListFile};
use rsia_protocol::{AgentId, RootMode, Timestamp, WorkspaceId};

use super::name::name_key;

/// Why the catalog could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogError {
    /// The list document exists but cannot be read.
    Unavailable { path: PathBuf, detail: String },
    /// The list document is not a valid document for this version.
    InvalidDocument { path: PathBuf, detail: String },
    /// Several `[agents.*]` tables exist and `[agent].default_agent` is unset,
    /// so no single Agent can be chosen without the user's decision.
    AmbiguousAgent { detail: String },
}

impl fmt::Display for CatalogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable { path, detail } => {
                write!(formatter, "cannot read {}: {detail}", path.display())
            }
            Self::InvalidDocument { path, detail } => {
                write!(formatter, "cannot read {}: {detail}", path.display())
            }
            Self::AmbiguousAgent { detail } => formatter.write_str(detail),
        }
    }
}

impl std::error::Error for CatalogError {}

/// One root as it is written in `workspace_list.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogRoot {
    pub path: PathBuf,
    pub mode: RootMode,
    pub primary: bool,
}

/// One Workspace as the resolver sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    pub id: WorkspaceId,
    pub name: String,
    pub primary_root: PathBuf,
    pub roots: Vec<CatalogRoot>,
    /// The Agent new sessions inherit, when the entry pins one.
    pub default_agent_id: Option<AgentId>,
    pub generation: u64,
    /// When the workspace was created, used to break a duplicate name.
    pub created_at: Timestamp,
}

/// Every Workspace in the list file, in display order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Catalog {
    entries: Vec<CatalogEntry>,
}

impl Catalog {
    /// Read `<root>/workspaces/workspace_list.json`.
    ///
    /// A missing file is an empty catalog. Array order is preserved.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Unavailable`] when the file exists but cannot be read;
    /// [`CatalogError::InvalidDocument`] when it is not a valid document.
    pub fn load(root: &Path) -> Result<Self, CatalogError> {
        let path = root.join("workspaces").join("workspace_list.json");
        if !path.is_file() {
            return Ok(Self::default());
        }
        let file = WorkspaceListFile::read(&path).map_err(|error| match error {
            WorkspaceListError::Io { detail, .. } => CatalogError::Unavailable {
                path: path.clone(),
                detail,
            },
            WorkspaceListError::Parse { detail, .. }
            | WorkspaceListError::Invalid { detail }
            | WorkspaceListError::IdentityConflict { detail } => CatalogError::InvalidDocument {
                path: path.clone(),
                detail,
            },
        })?;
        Ok(Self {
            entries: file
                .workspaces
                .into_iter()
                .map(|entry| CatalogEntry {
                    id: entry.workspace_id,
                    name: entry.name,
                    primary_root: PathBuf::from(entry.primary_root),
                    roots: entry
                        .roots
                        .into_iter()
                        .map(|root| CatalogRoot {
                            path: PathBuf::from(root.path),
                            mode: root.mode,
                            primary: root.primary,
                        })
                        .collect(),
                    default_agent_id: entry.default_agent_id,
                    generation: entry.generation,
                    created_at: entry.created_at,
                })
                .collect(),
        })
    }

    /// Every readable Workspace, in list order.
    #[must_use]
    pub fn entries(&self) -> &[CatalogEntry] {
        &self.entries
    }

    /// One Workspace by id.
    #[must_use]
    pub fn get(&self, id: WorkspaceId) -> Option<&CatalogEntry> {
        self.entries.iter().find(|entry| entry.id == id)
    }

    /// Every Workspace whose name key matches.
    #[must_use]
    pub fn by_name(&self, name: &str) -> Vec<&CatalogEntry> {
        let key = name_key(name);
        self.entries
            .iter()
            .filter(|entry| name_key(&entry.name) == key)
            .collect()
    }

    /// Every Workspace with a root exactly equal to `path`.
    #[must_use]
    pub fn by_root(&self, path: &Path) -> Vec<&CatalogEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.roots.iter().any(|root| same_path(&root.path, path)))
            .collect()
    }

    /// The most specific stored root containing `path`.
    ///
    /// `path` must already be canonical; stored roots are compared as written.
    #[must_use]
    pub fn longest_root_match(&self, path: &Path) -> Option<(&CatalogEntry, PathBuf)> {
        let mut best: Option<(&CatalogEntry, PathBuf, usize)> = None;
        for entry in &self.entries {
            for root in &entry.roots {
                if !component_prefix(&root.path, path) {
                    continue;
                }
                let depth = root.path.components().count();
                if best.as_ref().is_none_or(|(_, _, current)| depth > *current) {
                    best = Some((entry, root.path.clone(), depth));
                }
            }
        }
        best.map(|(entry, path, _)| (entry, path))
    }

    /// Like [`Catalog::longest_root_match`], but canonicalizes each stored root
    /// first. Used only by the git-root fallback for a root written as a
    /// symlink alias or left non-canonical by an older registry.
    #[must_use]
    pub fn longest_canonical_root_match(&self, path: &Path) -> Option<(&CatalogEntry, PathBuf)> {
        let mut best: Option<(&CatalogEntry, PathBuf, usize)> = None;
        for entry in &self.entries {
            for root in &entry.roots {
                let Ok(canonical) = fs::canonicalize(&root.path) else {
                    continue;
                };
                if !component_prefix(&canonical, path) {
                    continue;
                }
                let depth = canonical.components().count();
                if best.as_ref().is_none_or(|(_, _, current)| depth > *current) {
                    best = Some((entry, canonical.clone(), depth));
                }
            }
        }
        best.map(|(entry, path, _)| (entry, path))
    }
}

/// The text between a leading `---` line and the next `---` line.
pub(crate) fn front_matter(text: &str) -> Option<&str> {
    let rest = text.strip_prefix("---\n")?;
    let end = rest.find("\n---\n")?;
    Some(&rest[..end])
}

/// Whether `path` is `prefix` or below it, comparing components and folding
/// case on the platforms the registry folds (spec 26 §3.2 rule 3).
fn component_prefix(prefix: &Path, path: &Path) -> bool {
    if cfg!(any(windows, target_os = "macos")) {
        let prefix = prefix.to_string_lossy().to_lowercase();
        let path = path.to_string_lossy().to_lowercase();
        return component_prefix_exact(Path::new(&prefix), Path::new(&path));
    }
    component_prefix_exact(prefix, path)
}

fn component_prefix_exact(prefix: &Path, path: &Path) -> bool {
    let mut path_components = path.components();
    for component in prefix.components() {
        match path_components.next() {
            Some(found) if found == component => {}
            _ => return false,
        }
    }
    true
}

fn same_path(left: &Path, right: &Path) -> bool {
    if cfg!(any(windows, target_os = "macos")) {
        let left = left.to_string_lossy().to_lowercase();
        let right = right.to_string_lossy().to_lowercase();
        return Path::new(&left) == Path::new(&right);
    }
    left == right
}
