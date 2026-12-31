//! Compilation of a frozen [`ProtectedWritePlan`] into Bubblewrap mount arguments
//! and lifecycle management for host-side synthetic placeholders (spec 278 §5).
//!
//! Argument order contract:
//! 1. Protected masks (`--ro-bind <p> <p>` for existing entries; `--ro-bind /dev/null <p>`
//!    for missing files over an empty host placeholder; `--perms 555 --tmpfs <p> --remount-ro <p>`
//!    for missing dirs/subtrees over an empty host placeholder dir).
//! 2. Approved reopens (`--bind <p> <p>`) emitted after all masks so target-level
//!    approvals override an enclosing masked subtree.
//! 3. `bwrap::insert_protected_mounts` splices these arguments after every deny mask
//!    and before `--chdir`, ahead of `bwrap::insert_exec_bind` so the per-call
//!    private temp directory always wins.

use std::collections::{HashMap, HashSet};
use std::fs::{self, DirBuilder};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use rsia_extension::{ProtectedKind, ProtectedWritePlan};
use serde::{Deserialize, Serialize};

use crate::process::identity::ProcessIdentity;

/// Maximum number of host-side synthetic placeholders one mount plan may create
/// (spec 278 §8).
pub const MAX_SYNTHETIC_PLACEHOLDERS: usize = 128;

/// One compiled Bubblewrap mount plan for a single shell execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountPlan {
    /// The Bubblewrap mount arguments to splice before `--chdir` and before the
    /// private temp exec bind.
    pub args: Vec<String>,
    /// Host-side synthetic placeholders created for missing protected targets.
    pub placeholders: Vec<SyntheticPlaceholder>,
}

/// One host-side synthetic placeholder created to mask a missing protected target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntheticPlaceholder {
    /// The host path the placeholder occupies.
    pub path: PathBuf,
    /// What the placeholder is.
    pub kind: PlaceholderKind,
}

/// The filesystem shape of a synthetic placeholder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaceholderKind {
    /// A 0-byte host file (created with `create_new` and mode `0o600`).
    EmptyFile,
    /// An empty host directory (created with mode `0o700`).
    EmptyDir,
}

/// Why compiling a [`ProtectedWritePlan`] into a [`MountPlan`] failed.
#[derive(Debug)]
pub enum MountPlanError {
    /// Creating or inspecting a placeholder failed.
    Io {
        /// The path that failed.
        path: PathBuf,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// A placeholder's first missing ancestor is not inside a writable root.
    NotUnderWritableRoot(PathBuf),
    /// The plan exceeds [`MAX_SYNTHETIC_PLACEHOLDERS`].
    BudgetExceeded,
}

impl std::fmt::Display for MountPlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "placeholder I/O failed for {}: {source}", path.display())
            }
            Self::NotUnderWritableRoot(path) => {
                write!(
                    f,
                    "missing protected path {} is not under any writable root",
                    path.display()
                )
            }
            Self::BudgetExceeded => write!(
                f,
                "synthetic placeholder count exceeds limit ({MAX_SYNTHETIC_PLACEHOLDERS})"
            ),
        }
    }
}

impl std::error::Error for MountPlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::NotUnderWritableRoot(_) | Self::BudgetExceeded => None,
        }
    }
}

/// Compile the frozen plan into Bubblewrap mount arguments (spec 278 §5.1, §5.2).
///
/// Emission order: masks first, approved reopens last (a later mount wins).
/// An existing entry ro-binds onto itself; a missing file entry gets a
/// host-side empty placeholder masked by `/dev/null`; a missing dir or
/// subtree entry gets an empty placeholder directory masked by a read-only
/// empty tmpfs. A deep-missing path masks the first missing component
/// (the declared fail-closed widening of spec 278 §5.2).
///
/// When an approved path is a child of a protected directory, the directory
/// is not ro-bound as a whole: its non-approved direct children are ro-bound
/// individually so the approved child inherits the workspace's writable bind.
///
/// # Errors
///
/// Returns [`MountPlanError::NotUnderWritableRoot`] if a missing target's
/// first missing ancestor lies outside `write_roots`,
/// [`MountPlanError::BudgetExceeded`] if the plan requires more than
/// [`MAX_SYNTHETIC_PLACEHOLDERS`] placeholders, or [`MountPlanError::Io`] if
/// creating a placeholder fails.
pub fn build(
    plan: &ProtectedWritePlan,
    write_roots: &[PathBuf],
) -> Result<MountPlan, MountPlanError> {
    // Normalize the roots to their canonical spelling when they exist: a
    // caller may pass a lexical path (a macOS tempdir under the /var
    // symlink, for example) while entries always resolve canonically, and
    // the containment check must compare like with like.
    let canonical_roots: Vec<PathBuf> = write_roots
        .iter()
        .map(|root| fs::canonicalize(root).unwrap_or_else(|_| root.clone()))
        .collect();

    // First pass: classify every entry once — an existing path binds onto
    // itself, a missing path maps to its first missing component — check
    // writable-root containment, and enforce the budget before any host
    // file is created.
    let mut existing: Vec<PathBuf> = Vec::new();
    let mut node_dirs: Vec<PathBuf> = Vec::new();
    let mut planned_placeholders: Vec<(PathBuf, PlaceholderKind)> = Vec::new();
    let mut seen_placeholders: HashSet<PathBuf> = HashSet::new();
    let mut canonical_cache: HashMap<PathBuf, PathBuf> = HashMap::new();

    for entry in &plan.entries {
        let path = PathBuf::from(&entry.path);
        if path.exists() {
            // A protected directory node is pinned by a self-bind before any
            // child mount, so its children stay writable (spec 337 §4.3).
            if entry.kind == ProtectedKind::Node && path.is_dir() {
                node_dirs.push(path);
            } else {
                existing.push(path);
            }
            continue;
        }
        let first_missing = find_first_missing(&path)
            .ok_or_else(|| MountPlanError::NotUnderWritableRoot(path.clone()))?;
        let Some(parent) = first_missing.parent() else {
            return Err(MountPlanError::NotUnderWritableRoot(first_missing));
        };
        let canonical_parent = match canonical_cache.get(parent) {
            Some(cached) => cached.clone(),
            None => {
                let canonical = fs::canonicalize(parent).map_err(|source| MountPlanError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
                canonical_cache.insert(parent.to_path_buf(), canonical.clone());
                canonical
            }
        };
        if !canonical_roots
            .iter()
            .any(|root| canonical_parent.starts_with(root))
        {
            // A missing target outside every writable root (a HOME policy
            // path that does not exist yet, for example) needs no
            // placeholder: the read-only host root bind already prevents
            // creation there, and the daemon cannot create placeholders
            // outside the workspace anyway.
            continue;
        }
        let kind = match entry.kind {
            ProtectedKind::File => PlaceholderKind::EmptyFile,
            ProtectedKind::Dir | ProtectedKind::Subtree | ProtectedKind::Node => {
                PlaceholderKind::EmptyDir
            }
        };
        if seen_placeholders.insert(first_missing.clone()) {
            if planned_placeholders.len() >= MAX_SYNTHETIC_PLACEHOLDERS {
                return Err(MountPlanError::BudgetExceeded);
            }
            planned_placeholders.push((first_missing, kind));
        }
    }

    // Second pass: create the placeholders. On failure, remove every
    // placeholder created so far so no unrecorded host file leaks.
    let mut placeholders = Vec::with_capacity(planned_placeholders.len());
    for (placeholder_path, kind) in &planned_placeholders {
        if let Err(error) = create_placeholder(placeholder_path, *kind) {
            for created in &placeholders {
                let _ = remove_if_still_empty(created);
            }
            return Err(error);
        }
        placeholders.push(SyntheticPlaceholder {
            path: placeholder_path.clone(),
            kind: *kind,
        });
    }

    // Third pass: emit mount args from the classified lists. The existing
    // list was captured before placeholder creation, so an entry that is
    // itself the first missing component is masked once (by its placeholder)
    // rather than shadowed by a duplicate self-bind.
    let mut args = Vec::new();

    // Pinned directory nodes come first: the floor placeholders and read-only
    // masks below then mount on top of the bind, so the node itself cannot be
    // renamed or removed while its data entries stay writable (spec 337 §4.3).
    for path in &node_dirs {
        let path_str = path.to_string_lossy().into_owned();
        args.extend(["--bind".to_owned(), path_str.clone(), path_str]);
    }

    // Approved paths that are not under any existing entry get a direct
    // `--bind <path> <path>` after all masks. Existing directories that have
    // approved children are expanded to their direct children so the approved
    // child is left unmasked.
    let mut direct_reopens: Vec<PathBuf> = Vec::new();
    let mut expanded_dirs: HashSet<PathBuf> = HashSet::new();
    let mut approved_set: HashSet<PathBuf> = HashSet::new();

    for approval in &plan.approved {
        let path = PathBuf::from(&approval.path);
        if !path.exists() {
            continue;
        }
        if existing.contains(&path) {
            // An approved path that is itself masked stays masked: fail closed.
            continue;
        }
        approved_set.insert(path.clone());
        let ancestor = existing
            .iter()
            .filter(|entry| path.starts_with(entry))
            .max_by_key(|entry| entry.components().count())
            .cloned();
        match ancestor {
            Some(ancestor) => {
                expanded_dirs.insert(ancestor);
            }
            None => direct_reopens.push(path),
        }
    }

    for placeholder in &placeholders {
        let path_str = placeholder.path.to_string_lossy().into_owned();
        match placeholder.kind {
            PlaceholderKind::EmptyFile => {
                args.extend(["--ro-bind".to_owned(), "/dev/null".to_owned(), path_str]);
            }
            PlaceholderKind::EmptyDir => {
                args.extend([
                    "--perms".to_owned(),
                    "555".to_owned(),
                    "--tmpfs".to_owned(),
                    path_str.clone(),
                    "--remount-ro".to_owned(),
                    path_str,
                ]);
            }
        }
    }

    for path in &existing {
        if expanded_dirs.contains(path) {
            // Expand: ro-bind each non-approved direct child individually.
            // The approved child is left unmasked and inherits the workspace's
            // writable bind.
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    let child = entry.path();
                    if approved_set.contains(&child) {
                        continue;
                    }
                    let path_str = child.to_string_lossy().into_owned();
                    args.extend(["--ro-bind".to_owned(), path_str.clone(), path_str]);
                }
            }
            // The directory itself is not ro-bound: its unapproved children
            // are individually masked above, and the approved child is left
            // accessible.
            continue;
        }
        let path_str = path.to_string_lossy().into_owned();
        args.extend(["--ro-bind".to_owned(), path_str.clone(), path_str]);
    }

    for reopen in &direct_reopens {
        let path_str = reopen.to_string_lossy().into_owned();
        args.extend(["--bind".to_owned(), path_str.clone(), path_str]);
    }

    Ok(MountPlan { args, placeholders })
}

/// Removes every still-empty placeholder when it drops.
///
/// A placeholder that gained real content is left alone and warned about:
/// only the session that created a placeholder may delete it, and only
/// while it is still empty.
#[derive(Debug)]
pub struct SyntheticGuard {
    placeholders: Vec<SyntheticPlaceholder>,
    registry_path: PathBuf,
}

#[derive(Debug, Serialize, Deserialize)]
struct RegistryFile {
    pid: u32,
    placeholders: Vec<SyntheticPlaceholder>,
}

impl SyntheticGuard {
    /// Record `placeholders` in `<exec_dir>/synthetic-placeholders.json`
    /// and take ownership of their cleanup on drop.
    ///
    /// On any registration failure the placeholders are removed before the
    /// error returns, so a guard that never took over cannot leak host files.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `exec_dir` cannot be created or the registry
    /// file cannot be written.
    pub fn new(placeholders: Vec<SyntheticPlaceholder>, exec_dir: &Path) -> io::Result<Self> {
        let fail = |placeholders: &[SyntheticPlaceholder], error: io::Error| {
            for placeholder in placeholders {
                let _ = remove_if_still_empty(placeholder);
            }
            let _ = fs::remove_dir(exec_dir);
            error
        };
        fs::create_dir_all(exec_dir).map_err(|error| fail(&placeholders, error))?;
        let registry_path = exec_dir.join("synthetic-placeholders.json");
        let registry = RegistryFile {
            pid: std::process::id(),
            placeholders: placeholders.clone(),
        };
        let bytes = serde_json::to_vec(&registry).map_err(|error| {
            fail(
                &placeholders,
                io::Error::new(io::ErrorKind::InvalidData, error),
            )
        })?;
        let mut handle = super::super::backend::open_private_file(&registry_path, false)
            .map_err(|error| fail(&placeholders, error))?;
        let write_result = handle.write_all(&bytes).and_then(|()| handle.sync_all());
        drop(handle);
        if let Err(error) = write_result {
            let _ = fs::remove_file(&registry_path);
            return Err(fail(&placeholders, error));
        }
        Ok(Self {
            placeholders,
            registry_path,
        })
    }

    /// Sweep placeholders recorded by dead sessions under `exec_base`.
    ///
    /// Returns the number of still-empty placeholders removed.
    #[must_use]
    pub fn sweep_orphans(exec_base: &Path) -> usize {
        let Ok(entries) = fs::read_dir(exec_base) else {
            return 0;
        };
        let mut swept = 0;
        for entry in entries.flatten() {
            let registry_path = entry.path().join("synthetic-placeholders.json");
            let Ok(bytes) = fs::read(&registry_path) else {
                continue;
            };
            let Ok(registry) = serde_json::from_slice::<RegistryFile>(&bytes) else {
                continue;
            };
            // Reuse ProcessIdentity::capture for libc-free liveness on Linux
            // (/proc/<pid>/stat) and macOS (proc_pidinfo). A live pid returns
            // Some; a dead pid returns None.
            if ProcessIdentity::capture(registry.pid).is_some() {
                continue;
            }
            for placeholder in &registry.placeholders {
                if remove_if_still_empty(placeholder) {
                    swept += 1;
                }
            }
            let _ = fs::remove_file(&registry_path);
            // Remove the exec dir too when the sweep emptied it, so crashed
            // sessions do not accumulate empty directories under exec_base.
            let _ = fs::remove_dir(entry.path());
        }
        swept
    }
}

impl Drop for SyntheticGuard {
    fn drop(&mut self) {
        for placeholder in &self.placeholders {
            let _ = remove_if_still_empty(placeholder);
        }
        let _ = fs::remove_file(&self.registry_path);
    }
}

/// Walk up `path` until an existing ancestor directory is found, returning its
/// missing direct child.
fn find_first_missing(path: &Path) -> Option<PathBuf> {
    let mut cursor = path;
    while !cursor.exists() {
        let parent = cursor.parent()?;
        if !parent.as_os_str().is_empty() && parent.exists() {
            return Some(cursor.to_path_buf());
        }
        cursor = parent;
    }
    None
}

/// Create a single synthetic placeholder on the host with private permissions.
fn create_placeholder(path: &Path, kind: PlaceholderKind) -> Result<(), MountPlanError> {
    let map_io = |source| MountPlanError::Io {
        path: path.to_path_buf(),
        source,
    };
    match kind {
        PlaceholderKind::EmptyFile => {
            super::super::backend::open_private_file(path, true).map_err(map_io)?;
        }
        PlaceholderKind::EmptyDir => {
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(path).map_err(map_io)?;
        }
    }
    Ok(())
}

/// Remove `placeholder` if it is still empty; warn and keep it otherwise.
fn remove_if_still_empty(placeholder: &SyntheticPlaceholder) -> bool {
    match placeholder.kind {
        PlaceholderKind::EmptyFile => match fs::symlink_metadata(&placeholder.path) {
            Ok(meta) if meta.file_type().is_file() && meta.len() == 0 => {
                fs::remove_file(&placeholder.path).is_ok()
            }
            Ok(_) => {
                tracing::warn!(
                    path = %placeholder.path.display(),
                    "synthetic placeholder file is non-empty; leaving in place"
                );
                false
            }
            Err(_) => false,
        },
        PlaceholderKind::EmptyDir => match fs::read_dir(&placeholder.path) {
            Ok(mut entries) => {
                if entries.next().is_none() {
                    fs::remove_dir(&placeholder.path).is_ok()
                } else {
                    tracing::warn!(
                        path = %placeholder.path.display(),
                        "synthetic placeholder directory is non-empty; leaving in place"
                    );
                    false
                }
            }
            Err(_) => false,
        },
    }
}
