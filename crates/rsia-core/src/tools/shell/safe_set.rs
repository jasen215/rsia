//! The delete-channel safe set (spec 45.7 §3.5).
//!
//! A destructive verdict keeps its prompt unless every target is reproducible
//! by construction: inside a system temp root, named like scratch, or a known
//! build artifact. The decision is a pure function of the targets and the
//! policy roots; it has no state, no store, and no configuration key. Glob
//! targets are never exempt because their expansion is unknown before the
//! command runs.

use std::path::{Path, PathBuf};

use super::paths::{canonical_path, canonical_roots, resolve_candidate, under_any_root};
use super::posture::WorkspaceBoundExecution;

/// Path components that are reproducible build output (spec 45.7 §3.5).
const ARTIFACT_COMPONENTS: &[&str] = &[
    "node_modules",
    "target",
    "dist",
    "build",
    "__pycache__",
    ".cache",
];
/// Filenames that are reproducible or ignored by convention.
const ARTIFACT_FILES: &[&str] = &[".DS_Store"];
/// Suffixes that mark scratch or backup files (`~` is checked separately so a
/// bare `~` is never exempt).
const SCRATCH_SUFFIXES: &[&str] = &[".tmp", ".bak", ".swp"];
/// The project-local scratch directory prefix.
const PROJECT_SCRATCH: &str = ".rsia-tmp";

/// The roots one safe-set decision is scoped to.
#[derive(Debug, Clone, Copy)]
pub struct SafeScope<'a> {
    /// The canonical working directory of the invocation.
    pub cwd: &'a Path,
    /// Roots a write may target; a target outside them is never exempt.
    pub write_roots: &'a [PathBuf],
    /// Roots whose contents are disposable.
    pub temp_roots: &'a [PathBuf],
}

/// The scoped roots once, resolved: the per-target decision reads them for
/// every target, so canonicalizing them per target would repeat the same
/// syscalls.
struct ResolvedScope {
    /// Canonical, so `in_temp` and `in_artifact` compare like with like when
    /// the caller's cwd runs through a symlink (`$TMPDIR` is `/var/folders/…`
    /// on macOS, which canonicalizes to `/private/var/folders/…`).
    cwd: PathBuf,
    write_roots: Vec<PathBuf>,
    temp_roots: Vec<PathBuf>,
}

impl ResolvedScope {
    fn from_safe_scope(scope: &SafeScope<'_>) -> Self {
        Self {
            cwd: canonical_path(scope.cwd),
            write_roots: canonical_roots(scope.write_roots),
            temp_roots: canonical_roots(scope.temp_roots),
        }
    }
}

/// Whether every delete target is in the safe set.
///
/// An empty target list fails closed: a destructive verdict with no collected
/// target cannot prove anything about what it deletes.
#[must_use]
pub fn exempts(targets: &[String], scope: &SafeScope<'_>) -> bool {
    if targets.is_empty() {
        return false;
    }
    let resolved = ResolvedScope::from_safe_scope(scope);
    targets
        .iter()
        .all(|target| exempt_target(target, &resolved))
}

/// Whether one raw target is exempt.
fn exempt_target(raw: &str, scope: &ResolvedScope) -> bool {
    if has_glob(raw) {
        return false;
    }
    let Some(resolved) = resolve_candidate(&scope.cwd, raw) else {
        return false;
    };
    if !under_any_root(&resolved, &scope.write_roots) {
        return false;
    }
    in_temp(&resolved, scope) || has_scratch_name(&resolved) || in_artifact(&resolved, &scope.cwd)
}

/// A target whose text contains a glob metacharacter.
pub(super) fn has_glob(raw: &str) -> bool {
    raw.chars().any(|c| matches!(c, '*' | '?' | '[' | '{'))
}

/// The temp-root arm applies only to targets **outside** the workspace. A
/// workspace that itself lives under `$TMPDIR` (every `tempfile` fixture does)
/// makes "inside a temp root" carry no information about the target, so the
/// arm must not fire for a path under `cwd` (spec 45.7 §3.5).
fn in_temp(resolved: &Path, scope: &ResolvedScope) -> bool {
    !resolved.starts_with(&scope.cwd) && under_any_root(resolved, &scope.temp_roots)
}

/// Whether the basename follows a scratch or backup convention.
fn has_scratch_name(resolved: &Path) -> bool {
    let Some(name) = resolved.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if name.len() > 1 && name.ends_with('~') {
        return true;
    }
    if name.len() > 2 && name.starts_with('#') && name.ends_with('#') {
        return true;
    }
    if name.starts_with("tmp-") {
        return true;
    }
    SCRATCH_SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
}

/// Whether any component below `cwd` is a reproducible artifact or the
/// scratch directory.
///
/// Only components **below** `cwd` count: a workspace that happens to live
/// under a directory named `target` or `build` (a checkout inside a build
/// tree) must not make every delete inside it exempt. A target outside `cwd`
/// keeps only the filename arm.
fn in_artifact(resolved: &Path, cwd: &Path) -> bool {
    let below = resolved.strip_prefix(cwd).ok();
    let component_hit = below.is_some_and(|relative| {
        relative.components().any(|component| {
            let name = component.as_os_str().to_string_lossy();
            ARTIFACT_COMPONENTS.contains(&name.as_ref()) || name.starts_with(PROJECT_SCRATCH)
        })
    });
    component_hit
        || resolved
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| ARTIFACT_FILES.contains(&name))
}

/// The scoped roots one bounded delete decision reads: the same shape as
/// `SafeScope`, plus the posture whose protected set must not be hit.
#[derive(Debug, Clone, Copy)]
pub struct BoundedScope<'a> {
    /// The base safe-set scope (cwd, write roots, and temp roots).
    pub scope: SafeScope<'a>,
    /// This call's private temp root, never a shared system temp directory.
    pub private_temp: Option<&'a Path>,
    /// The workspace-bounded posture whose protected paths must not be hit.
    pub posture: &'a WorkspaceBoundExecution,
}

/// Whether every delete target is an ordinary path inside the writable
/// roots under a workspace-bounded posture (spec 276 §4.1, §4.2).
///
/// Conditions per target: no glob; either outside `cwd` inside a temp root, or
/// canonical/parent-resolved under some write root and never equal to it; not
/// protected by the posture; and, when the target exists, an ordinary file,
/// directory, or symlink (a fifo, socket, or device is never exempt). An empty
/// target list fails closed.
#[must_use]
pub fn exempts_bounded(targets: &[String], scope: &BoundedScope<'_>) -> bool {
    if targets.is_empty() {
        return false;
    }
    let resolved = ResolvedScope::from_safe_scope(&scope.scope);
    let private_temp = scope.private_temp.map(canonical_path);
    targets.iter().all(|target| {
        exempt_target_bounded(target, &resolved, scope.posture, private_temp.as_deref())
    })
}

fn exempt_target_bounded(
    raw: &str,
    scope: &ResolvedScope,
    posture: &WorkspaceBoundExecution,
    private_temp: Option<&Path>,
) -> bool {
    if has_glob(raw) {
        return false;
    }
    let Some(resolved) = resolve_candidate(&scope.cwd, raw) else {
        return false;
    };
    if private_temp.is_some_and(|root| resolved.starts_with(root)) {
        return ordinary_target(&resolved);
    }
    if !under_any_root(&resolved, &scope.write_roots) {
        return false;
    }
    if scope.write_roots.contains(&resolved) {
        return false;
    }
    if posture.protects_canonical(&resolved, &scope.write_roots) {
        return false;
    }
    ordinary_target(&resolved)
}

fn ordinary_target(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            let file_type = meta.file_type();
            file_type.is_file() || file_type.is_dir() || file_type.is_symlink()
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}
