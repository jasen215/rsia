//! Frozen protected-write view for one shell call (spec 278 §4.1–§4.3).
//!
//! Under an active p276 workspace-bounded posture and Bubblewrap Process
//! backend, every call freezes the exact set of protected entries before
//! spawn. The frozen plan is a pure function of the turn's
//! [`WorkspaceBoundExecution`], [`EffectiveWritableRoots`], and any
//! target-level approvals that reached execution.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use rsia_extension::{ApprovedPath, ProtectedEntry, ProtectedKind, ProtectedWritePlan};
use rsia_protocol::ToolCallId;

use crate::sandbox::ruleset::git_worktree_layout;
use crate::sandbox::writable::EffectiveWritableRoots;
use crate::tools::shell::policy_paths::{
    HOME_POLICY_PATHS, PROJECT_PROTECTED_DIRS, PROJECT_PROTECTED_FILES,
};
use crate::tools::shell::posture::WorkspaceBoundExecution;

/// Why a call cannot be frozen (fail closed, spec 278 §4.3/§8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    /// A target cannot be canonicalized and its parent does not resolve.
    Unresolvable(PathBuf),
    /// A protected path crosses a symlink component inside a writable root.
    SymlinkBoundary {
        /// The protected path that crossed the symlink.
        protected: PathBuf,
        /// The symlink component inside a writable root.
        component: PathBuf,
    },
    /// The frozen view exceeds [`MAX_PROTECTED_ENTRIES`].
    BudgetExceeded,
}

/// Maximum number of protected entries in one frozen plan (spec 278 §8).
pub const MAX_PROTECTED_ENTRIES: usize = 512;

/// Freeze one call's protected view (spec 278 §4.1).
///
/// Enumerates, per writable root: the four top-level policy files (`File`)
/// and the `.git`/`.rsia` subtrees (`Subtree`); then every `PolicyPathSet`
/// root (`Subtree`, covering the data root and existing HOME policy paths)
/// and every expected HOME policy path that does not exist (`Dir`).
/// Approved targets subtract exact entries; unresolvable or symlink-crossing
/// targets refuse the whole call.
///
/// # Errors
///
/// Returns [`PlanError::Unresolvable`] if any entry path cannot be resolved
/// against an existing ancestor, [`PlanError::SymlinkBoundary`] if any entry
/// crosses a symlink component inside a writable root, or
/// [`PlanError::BudgetExceeded`] if the resulting entry count exceeds
/// [`MAX_PROTECTED_ENTRIES`].
pub fn freeze(
    posture: &WorkspaceBoundExecution,
    writable: &EffectiveWritableRoots,
    call_id: &ToolCallId,
    approved: &[ApprovedPath],
) -> Result<ProtectedWritePlan, PlanError> {
    // `write_roots()` returns canonical roots when they exist
    // (`resolve_root` is `canonical_if_present`), so the frozen view matches
    // the per-turn snapshot instead of re-canonicalizing per call.
    let write_roots = writable.write_roots();

    let mut entries_map: BTreeMap<String, ProtectedKind> = BTreeMap::new();

    // 1. Per writable root: 4 top-level File entries + 2 Subtree entries.
    for root in &write_roots {
        for file in PROJECT_PROTECTED_FILES {
            record_entry(
                &mut entries_map,
                &root.join(file),
                &write_roots,
                ProtectedKind::File,
            )?;
        }
        for dir in PROJECT_PROTECTED_DIRS {
            record_entry(
                &mut entries_map,
                &root.join(dir),
                &write_roots,
                ProtectedKind::Subtree,
            )?;
        }
    }

    // 1b. Worktree metadata named by a writable root's `.git` pointer file is
    // read-only even when it falls inside some write root (spec 303 §3.1
    // rule 7). Invalid or forged layouts return `None` and add nothing.
    for root in &write_roots {
        let Some(layout) = git_worktree_layout(root) else {
            continue;
        };
        let targets = std::iter::once(&layout.gitdir).chain(layout.common_dir.iter());
        for target in targets {
            if write_roots.iter().any(|write| target.starts_with(write)) {
                record_entry(
                    &mut entries_map,
                    target,
                    &write_roots,
                    ProtectedKind::Subtree,
                )?;
            }
        }
    }

    // 2. Every PolicyPathSet root (data root and existing HOME policy paths).
    for root in posture.protected.roots() {
        record_entry(&mut entries_map, root, &write_roots, ProtectedKind::Subtree)?;
    }

    // 3. Every expected HOME policy path missing from PolicyPathSet::roots().
    for home in infer_home_roots(posture.protected.roots()) {
        for relative in HOME_POLICY_PATHS {
            let candidate = home.join(relative);
            record_entry(
                &mut entries_map,
                &candidate,
                &write_roots,
                ProtectedKind::Dir,
            )?;
        }
    }

    // 5. Target-level approvals subtract exact matching entries; remaining
    //    approvals (such as a file inside a masked subtree) travel in
    //    `plan.approved` for writable re-binding after masks.
    let mut subtracted_paths = BTreeSet::new();
    for approval in approved {
        if let Some(kind) = entries_map.get(&approval.path)
            && approval.subtree == (*kind == ProtectedKind::Subtree)
        {
            subtracted_paths.insert(approval.path.as_str());
        }
    }
    entries_map.retain(|path, _| !subtracted_paths.contains(path.as_str()));

    let approved_reopens: Vec<ApprovedPath> = approved
        .iter()
        .filter(|approval| !subtracted_paths.contains(approval.path.as_str()))
        .cloned()
        .collect();

    // 6. Bounded mount table: fail closed above MAX_PROTECTED_ENTRIES.
    if entries_map.len() > MAX_PROTECTED_ENTRIES {
        return Err(PlanError::BudgetExceeded);
    }

    let entries: Vec<ProtectedEntry> = entries_map
        .into_iter()
        .map(|(path, kind)| ProtectedEntry { path, kind })
        .collect();

    Ok(ProtectedWritePlan::new(
        posture.workspace_generation,
        writable.fingerprint.clone(),
        posture.protected.protected_fingerprint(),
        call_id.to_string(),
        entries,
        approved_reopens,
    ))
}

/// The first symlink component of `path` inside any writable root, if any
/// (the codex `first_writable_symlink_component_in_path` rule, spec 278 §4.3).
#[must_use]
pub fn writable_symlink_component(path: &Path, write_roots: &[PathBuf]) -> Option<PathBuf> {
    if write_roots.is_empty() {
        return None;
    }
    let mut hits: Vec<PathBuf> = path
        .ancestors()
        .filter(|component| write_roots.iter().any(|root| component.starts_with(root)))
        .filter(|component| {
            std::fs::symlink_metadata(component)
                .is_ok_and(|metadata| metadata.file_type().is_symlink())
        })
        .map(Path::to_path_buf)
        .collect();
    // `ancestors()` yields deepest first; reversing order via pop gives the
    // shallowest symlink component inside a writable root.
    hits.pop()
}

fn record_entry(
    entries: &mut BTreeMap<String, ProtectedKind>,
    path: &Path,
    write_roots: &[PathBuf],
    kind: ProtectedKind,
) -> Result<(), PlanError> {
    // The symlink boundary must be judged on the logical spelling BEFORE
    // canonicalization: a live symlink component would otherwise resolve
    // the entry outside the writable root, and the sandboxed process could
    // re-point the symlink and write through the logical path (spec 278
    // §4.3). Canonicalization alone only catches dangling symlinks.
    if let Some(component) = writable_symlink_component(path, write_roots) {
        return Err(PlanError::SymlinkBoundary {
            protected: path.to_path_buf(),
            component,
        });
    }
    let resolved = resolve_target(path)?;
    let key = resolved.to_string_lossy().into_owned();
    entries.entry(key).or_insert(kind);
    Ok(())
}

/// Resolves `path` to its canonical path when it exists, or canonicalizes its
/// nearest existing ancestor and appends the missing tail verbatim (spec §4.3).
pub(crate) fn resolve_target(path: &Path) -> Result<PathBuf, PlanError> {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return Ok(canonical);
    }
    let mut tail: Vec<OsString> = Vec::new();
    let mut cursor = path;
    while let Some(name) = cursor.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            return Err(PlanError::Unresolvable(path.to_path_buf()));
        };
        if let Ok(canonical_parent) = std::fs::canonicalize(parent) {
            let mut resolved = canonical_parent;
            for component in tail.into_iter().rev() {
                resolved.push(component);
            }
            return Ok(resolved);
        }
        if let Ok(metadata) = std::fs::symlink_metadata(parent)
            && metadata.file_type().is_symlink()
        {
            return Err(PlanError::Unresolvable(path.to_path_buf()));
        }
        cursor = parent;
    }
    Err(PlanError::Unresolvable(path.to_path_buf()))
}

/// Infers candidate home directories from existing `HOME_POLICY_PATHS` roots
/// already present in `PolicyPathSet::roots()`.
fn infer_home_roots(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut homes = BTreeSet::new();
    for root in roots {
        for relative in HOME_POLICY_PATHS {
            let depth = Path::new(relative).components().count();
            if root.ends_with(relative) {
                let mut base = root.clone();
                for _ in 0..depth {
                    if !base.pop() {
                        break;
                    }
                }
                if !base.as_os_str().is_empty() {
                    homes.insert(base);
                }
            }
        }
    }
    homes.into_iter().collect()
}
