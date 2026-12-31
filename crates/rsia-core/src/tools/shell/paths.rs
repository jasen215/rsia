//! Workspace path classification for shell commands (spec 52 rule 5).
//!
//! Path checks are only a prefilter. The sandbox in spec 53 remains the
//! authority for what a process can actually touch.

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::permissions::RiskKind;

use super::types::{CommandPolicy, RiskFinding, SAFE_SINKS};

/// Classifies a `cwd`, write target, or read argument against the policy.
#[derive(Debug, Clone)]
pub struct PathChecker<'a> {
    policy: &'a CommandPolicy,
    read_roots: Vec<PathBuf>,
    read_only_roots: Vec<PathBuf>,
}

impl<'a> PathChecker<'a> {
    /// Wraps a frozen policy.
    #[must_use]
    pub fn new(policy: &'a CommandPolicy) -> Self {
        Self {
            policy,
            read_roots: canonical_roots(&policy.read_roots),
            read_only_roots: canonical_roots(&policy.read_only_roots),
        }
    }

    /// Requires `cwd` to be a directory inside `read_roots`.
    ///
    /// # Errors
    ///
    /// Returns a `Deny` finding when the directory is missing, is not a
    /// directory, or (`workspace_only`) is outside every read root.
    pub fn check_cwd(&self, cwd: &Path) -> Result<PathBuf, RiskFinding> {
        let canonical = fs::canonicalize(cwd).map_err(|_| {
            finding(
                "shell.path.cwd_unresolved",
                "working directory does not exist",
            )
        })?;
        if !canonical.is_dir() {
            return Err(finding(
                "shell.path.cwd_unresolved",
                "working directory is not a directory",
            ));
        }
        if self.policy.workspace_only && !self.within_read_roots(&canonical) {
            return Err(finding(
                "shell.path.cwd_outside_roots",
                "working directory is outside the workspace roots",
            ));
        }
        Ok(canonical)
    }

    /// Refuses the filesystem root, a device, and a read-only root.
    ///
    /// Every other target, including one outside the workspace, is published
    /// for the rule layer, which owns the external ask/deny boundary.
    ///
    /// # Errors
    ///
    /// Returns a `Deny` finding for an unresolvable target, a device, or a
    /// read-only root.
    pub fn check_write(&self, target: &str, base: &Path) -> Result<PathBuf, RiskFinding> {
        let canonical = resolve_candidate(base, target).ok_or_else(|| {
            finding(
                "shell.path.unresolvable_write",
                "write target cannot be resolved",
            )
        })?;
        if canonical.parent().is_none() {
            return Err(finding(
                "shell.path.system_write",
                "refusing to write the filesystem root",
            ));
        }
        if self.is_safe_sink(&canonical) {
            return Ok(canonical);
        }
        if is_device(&canonical) {
            return Err(finding(
                "shell.path.device_write",
                "refusing to write a device",
            ));
        }
        if self.under_any(&canonical, &self.read_only_roots) {
            return Err(finding(
                "shell.path.read_only_write",
                "write target is inside a read-only root",
            ));
        }
        Ok(canonical)
    }

    /// Resolves a read argument for the rule layer.
    ///
    /// A target outside every root is published, not refused: the rule layer
    /// owns the external ask/deny boundary.
    ///
    /// # Errors
    ///
    /// Returns a `Deny` finding only for an unresolvable target.
    pub fn check_read(&self, target: &str, base: &Path) -> Result<PathBuf, RiskFinding> {
        let canonical = resolve_candidate(base, target).ok_or_else(|| {
            finding(
                "shell.path.unresolvable_read",
                "read target cannot be resolved",
            )
        })?;
        Ok(canonical)
    }

    /// Whether `canonical` is inside one of the configured read roots
    /// (spec 338 C3 pinning condition 2).
    #[must_use]
    pub(super) fn within_read_roots(&self, canonical: &Path) -> bool {
        self.under_any(canonical, &self.read_roots)
    }

    /// Whether `path` is one of the four safe device sinks.
    #[must_use]
    pub fn is_safe_sink(&self, path: &Path) -> bool {
        SAFE_SINKS.iter().any(|sink| path == Path::new(sink))
    }

    /// Whether `canonical` is inside any of the pre-canonicalized `roots`.
    fn under_any(&self, canonical: &Path, roots: &[PathBuf]) -> bool {
        roots.iter().any(|root| contains(canonical, root))
    }
}

/// Resolves `input` against `base` and canonicalizes the nearest existing
/// ancestor, appending the missing suffix unchanged.
#[must_use]
pub fn resolve_candidate(base: &Path, input: &str) -> Option<PathBuf> {
    if input.is_empty() || input.contains('\0') {
        return None;
    }
    let raw = Path::new(input);
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base.join(raw)
    };
    let mut current = PathBuf::new();
    let mut missing = false;
    for component in joined.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                current.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if missing {
                    // A later component cannot be canonicalized, so `..` could
                    // walk through a symlink the policy never saw. Fail closed.
                    return None;
                }
                if !current.pop() {
                    return None;
                }
            }
            Component::Normal(name) => {
                let candidate = current.join(name);
                if missing {
                    current = candidate;
                } else if candidate.symlink_metadata().is_ok() {
                    current = fs::canonicalize(&candidate).ok()?;
                } else {
                    missing = true;
                    current = candidate;
                }
            }
        }
    }
    Some(current)
}

/// Removes `.` and resolves `..` lexically without touching the filesystem.
#[must_use]
pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut parts: Vec<Component<'_>> = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(parts.last(), Some(Component::Normal(_))) {
                    parts.pop();
                } else if !matches!(
                    parts.last(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    parts.push(component);
                }
            }
            _ => parts.push(component),
        }
    }
    let mut result = PathBuf::new();
    for part in parts {
        result.push(part.as_os_str());
    }
    result
}

pub(super) fn canonical_path(path: &Path) -> PathBuf {
    let normalized = normalize_lexical(path);
    let mut missing = Vec::new();
    for ancestor in normalized.ancestors() {
        if let Ok(mut canonical) = fs::canonicalize(ancestor) {
            canonical.extend(missing.iter().rev());
            return canonical;
        }
        if let Some(name) = ancestor.file_name() {
            missing.push(name.to_os_string());
        }
    }
    normalized
}

/// Whether `candidate` is inside any of `roots`, canonicalizing the roots here.
///
/// The caller passes an already-resolved `candidate`; roots may be lexical
/// configuration paths, so they are resolved before comparison.
pub(super) fn under_any_root(candidate: &Path, roots: &[PathBuf]) -> bool {
    roots
        .iter()
        .any(|root| candidate.starts_with(canonical_path(root)))
}

pub(super) fn canonical_roots(roots: &[PathBuf]) -> Vec<PathBuf> {
    roots.iter().map(|root| canonical_path(root)).collect()
}

/// Whether `candidate` is inside any of `roots` when both sides are already
/// canonical.
///
/// Use this after [`canonical_roots`] when comparing many pairs: the
/// [`under_any_root`] form resolves the roots on every call.
pub(super) fn under_any_canonical_root(candidate: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| contains(candidate, root))
}

fn contains(candidate: &Path, prefix: &Path) -> bool {
    candidate.starts_with(prefix)
}

pub(super) fn is_device(path: &Path) -> bool {
    path.starts_with("/dev")
}

fn finding(rule_id: &str, reason: &str) -> RiskFinding {
    RiskFinding {
        rule_id: rule_id.to_owned(),
        reason: reason.to_owned(),
        kind: RiskKind::Other,
    }
}
