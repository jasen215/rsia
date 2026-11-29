//! Path authorization against the frozen workspace roots (spec 45 rule 3, 45.2 §3.3).

use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

use rsia_protocol::RootMode;

use crate::context::turn_context::TurnContext;
use crate::domain::WorkspaceRoot;
use crate::permissions::is_internal_workspace_root;
use crate::permissions::validate::CREDENTIAL_DIRS;
use crate::permissions::{ClassifiedPath, PathClass};

use super::error::PolicyError;
use super::hook::{Access, PathCheck};

/// The platform system directories no tool may touch, whatever the rules say.
///
/// `/` and `/Users` are ancestors rather than targets and are absent on
/// purpose: denying them would deny every workspace below them.
const SYSTEM_DENY_ROOTS: &[&str] = &[
    "/etc", "/usr", "/bin", "/sbin", "/boot", "/System", "/Library",
];

/// The frozen workspace roots a gate authorises paths against.
#[derive(Debug, Clone, Default)]
pub struct WorkspaceRoots {
    roots: Vec<WorkspaceRoot>,
}

impl WorkspaceRoots {
    /// Roots from the pinned workspace generation.
    #[must_use]
    pub fn new(roots: Vec<WorkspaceRoot>) -> Self {
        Self { roots }
    }

    /// The underlying roots, in workspace order.
    #[must_use]
    pub fn as_slice(&self) -> &[WorkspaceRoot] {
        &self.roots
    }
}

impl From<Vec<WorkspaceRoot>> for WorkspaceRoots {
    fn from(roots: Vec<WorkspaceRoot>) -> Self {
        Self::new(roots)
    }
}

/// The paths no tool may touch regardless of the workspace roots or rules
/// (spec 45.2 §3.3).
///
/// This is the hardline deny set of the older 07/52 checks: the data root, the
/// home credential directories (including the macOS keychain store), the
/// Windows system directory, and the platform system directories.
#[derive(Debug, Clone, Default)]
pub struct PathDenySet {
    paths: Vec<PathBuf>,
    /// Platform system directories, denied for writes and (strictly) reads.
    system: Vec<PathBuf>,
    /// The data-root entry among `paths`, so the internal-workspace carve-out
    /// can be applied without matching a credential or system entry.
    data_root: Option<PathBuf>,
    /// The turn's frozen internal roots. Only a target inside one of these is
    /// allowed below the data root.
    internal_roots: Vec<PathBuf>,
}

impl PathDenySet {
    /// A set that denies nothing.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// A set denying the data root, the home credential directories, the macOS
    /// keychain store, the Windows system directory, and the platform system
    /// directories.
    ///
    /// Every entry is canonicalized when it exists; a missing directory
    /// contributes nothing.
    #[must_use]
    pub fn from_environment(data_root: &Path, home: Option<&Path>) -> Self {
        let mut paths = Vec::new();
        let mut system = Vec::new();
        let data_root = fs::canonicalize(data_root).ok();
        if let Some(root) = &data_root {
            paths.push(root.clone());
        }
        if let Some(home) = home {
            for credential in CREDENTIAL_DIRS {
                push_existing(&mut paths, &home.join(credential));
            }
            #[cfg(target_os = "macos")]
            push_existing(&mut paths, &home.join("Library/Keychains"));
        }
        if let Some(system_root) = std::env::var_os("SystemRoot") {
            push_existing(&mut system, &Path::new(&system_root).join("System32"));
        }
        for root in SYSTEM_DENY_ROOTS {
            push_existing(&mut system, Path::new(root));
        }
        Self {
            paths,
            system,
            data_root,
            internal_roots: Vec::new(),
        }
    }

    /// Bind the turn's frozen workspace roots. Only an exact internal root
    /// (`<data_root>/workspaces/<valid user id>`) is recorded, so a symlinked
    /// root or an external root never opens a data-root path.
    #[must_use]
    pub fn with_bound_workspace_roots(mut self, roots: &[WorkspaceRoot]) -> Self {
        let Some(data_root) = self.data_root.as_deref() else {
            return self;
        };
        self.internal_roots = roots
            .iter()
            .filter(|root| is_internal_workspace_root(&root.path, data_root))
            .filter_map(|root| fs::canonicalize(&root.path).ok())
            .collect();
        self
    }

    /// Whether `canonical` is denied by the strict rule (spec 45.2).
    ///
    /// The strict rule denies a system directory for both accesses.
    #[must_use]
    pub fn denies(&self, canonical: &Path) -> bool {
        self.denied_by_credentials(canonical) || self.in_system(canonical)
    }

    /// Whether `canonical` is denied for a model-declared escalation root.
    ///
    /// Credentials and the data root deny both accesses; a system directory
    /// denies writes only, so `/etc/hosts` can be asked for a read (spec 45.7
    /// §3.1).
    #[must_use]
    pub fn denies_escalation(&self, canonical: &Path, access: Access) -> bool {
        self.denied_by_credentials(canonical)
            || (access == Access::Write && self.in_system(canonical))
    }

    /// Whether `canonical` is one of the platform system directories.
    fn in_system(&self, canonical: &Path) -> bool {
        self.system.iter().any(|root| canonical.starts_with(root))
    }

    /// The data root, credential directories, and the keychain store.
    fn denied_by_credentials(&self, canonical: &Path) -> bool {
        if self
            .data_root
            .as_ref()
            .is_some_and(|root| canonical.starts_with(root))
            && !self.allows_inside_internal_root(canonical)
        {
            return true;
        }
        self.paths.iter().any(|denied| {
            self.data_root.as_ref().is_none_or(|root| denied != root)
                && canonical.starts_with(denied)
        })
    }

    /// Whether `canonical` is a content path inside a bound internal root.
    ///
    /// This governs reads and writes: both must not reach the registry-owned
    /// `PERMISSIONS.toml` or `generations/`. The agent must not grant itself a
    /// rule or rewrite a generation definition.
    fn allows_inside_internal_root(&self, canonical: &Path) -> bool {
        self.internal_roots.iter().any(|root| {
            canonical.starts_with(root)
                && canonical != root.join("PERMISSIONS.toml")
                && !canonical.starts_with(root.join("generations"))
        })
    }
}

/// Records `path` in its canonical form when it exists.
fn push_existing(paths: &mut Vec<PathBuf>, path: &Path) {
    if let Ok(canonical) = fs::canonicalize(path) {
        paths.push(canonical);
    }
}

/// Classifies the paths a tool call touches before it runs.
pub trait PathGuard: Send + Sync {
    /// Classifies every target, or refuses one the hardline deny set covers.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PathEscaped`] for a target that cannot be
    /// canonicalized, a hardline deny hit, or a symlink escape.
    fn classify(
        &self,
        checks: &[PathCheck],
        ctx: &TurnContext,
    ) -> Result<Vec<ClassifiedPath>, PolicyError>;
}

/// The reference roots-containment guard (spec 45 rule 3).
///
/// Canonicalizes each target and classifies it as inside the most specific
/// workspace root or as external. It only refuses a target it cannot
/// canonicalize, one the hardline deny set covers, or one that escapes its
/// workspace root through a symlink.
pub struct RootsGuard {
    roots: WorkspaceRoots,
    deny: PathDenySet,
}

impl RootsGuard {
    /// A guard over the given workspace roots with no hardline deny set.
    #[must_use]
    pub fn new(roots: WorkspaceRoots) -> Self {
        Self {
            roots,
            deny: PathDenySet::empty(),
        }
    }

    /// A guard over the given roots that also refuses `deny`.
    #[must_use]
    pub fn with_deny_set(roots: WorkspaceRoots, deny: PathDenySet) -> Self {
        let deny = deny.with_bound_workspace_roots(roots.as_slice());
        Self { roots, deny }
    }

    /// The most specific workspace root whose canonical form contains
    /// `canonical`, and its mode.
    fn owner(&self, canonical: &Path) -> Option<(PathBuf, RootMode)> {
        self.roots
            .as_slice()
            .iter()
            .filter_map(|root| {
                let canonical_root = canonical_root(&root.path);
                canonical
                    .starts_with(&canonical_root)
                    .then_some((canonical_root, root.mode))
            })
            .max_by_key(|(root, _)| root.components().count())
    }

    /// Whether `candidate` sits lexically inside a root but its canonical form
    /// falls outside, which means a symlink redirected it.
    fn escapes_through_symlink(&self, candidate: &Path, canonical: &Path) -> bool {
        let lexical = normalize_lexical(candidate);
        self.roots.as_slice().iter().any(|root| {
            lexical.starts_with(normalize_lexical(&root.path))
                && !canonical.starts_with(canonical_root(&root.path))
        })
    }
}

impl PathGuard for RootsGuard {
    fn classify(
        &self,
        checks: &[PathCheck],
        ctx: &TurnContext,
    ) -> Result<Vec<ClassifiedPath>, PolicyError> {
        let mut classified = Vec::with_capacity(checks.len());
        for check in checks {
            // Tool arguments are relative to the turn's frozen cwd, not to the
            // daemon process. Resolving here keeps the check and the tool's own
            // resolution on the same base.
            let raw = Path::new(&check.path);
            let candidate = if raw.is_absolute() {
                raw.to_path_buf()
            } else {
                Path::new(ctx.cwd()).join(raw)
            };
            let Some(canonical) = canonical_target(&candidate) else {
                return Err(PolicyError::PathEscaped {
                    path: check.path.clone(),
                });
            };
            let denied = if check.escalated {
                self.deny.denies_escalation(&canonical, check.access)
            } else {
                self.deny.denies(&canonical)
            };
            if denied {
                return Err(PolicyError::PathEscaped {
                    path: check.path.clone(),
                });
            }
            let class = match self.owner(&canonical) {
                Some((root, mode)) => PathClass::Workspace { root, mode },
                None if self.escapes_through_symlink(&candidate, &canonical) => {
                    return Err(PolicyError::PathEscaped {
                        path: check.path.clone(),
                    });
                }
                None => PathClass::External,
            };
            classified.push(ClassifiedPath {
                check: check.clone(),
                canonical,
                class,
            });
        }
        Ok(classified)
    }
}

/// The canonical path of `path`, keeping a not-yet-existing tail.
///
/// The deepest existing ancestor is canonicalized, so every symlink on the way
/// is resolved, and the missing components are appended unchanged. A target
/// that shares no existing ancestor cannot be classified.
fn canonical_target(path: &Path) -> Option<PathBuf> {
    let mut suffix: Vec<OsString> = Vec::new();
    let mut current = Some(path);
    while let Some(candidate) = current {
        match fs::canonicalize(candidate) {
            Ok(mut canonical) => {
                for component in suffix.iter().rev() {
                    canonical.push(component);
                }
                return Some(canonical);
            }
            Err(_) => {
                suffix.push(candidate.file_name()?.to_os_string());
                current = candidate.parent();
            }
        }
    }
    None
}

/// The canonical path of a root, falling back to its configured path.
fn canonical_root(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Resolves `.` and `..` textually without touching the filesystem.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}
