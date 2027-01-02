//! Policy-carrying paths and the integrity baseline.
//!
//! Host execution removes filesystem isolation, so an agent command can edit
//! the files that decide its own authorization. This module names those paths
//! and defines the baseline check the daemon freezes per turn. It does not
//! claim OS isolation.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::security::integrity::hex_digest;

use super::types::{Access, CommandPolicy};

/// The project-scope rule file name.
const PROJECT_RULE_FILE: &str = "PERMISSIONS.toml";

/// Protected policy-bearing files at the top level of each writable root.
pub const PROJECT_PROTECTED_FILES: &[&str] = &[
    "AGENTS.md",
    "AGENTS_zh.md",
    PROJECT_RULE_FILE,
    "config.toml",
];

/// Directory components protected in full below a writable root.
///
/// `.git` is not here: only its code-executing entries
/// ([`GIT_DIR_PROTECTED_ENTRIES`]) and the directory node itself are
/// protected; its data entries (index, objects, refs, logs) are ordinary
/// workspace data (spec 337 C1).
pub const PROJECT_PROTECTED_DIRS: &[&str] = &[".rsia"];

/// The entries inside a git directory that run or reconfigure code on the
/// next git action (spec 337 C1): hooks and info are subtrees, config and
/// config.worktree are exact files. They apply to a repository's `.git`
/// directory, its submodule git directories (`modules/<name>`), linked
/// worktree git directories (`worktrees/<name>`), and a worktree's `gitdir`
/// and `common_dir`.
pub const GIT_DIR_PROTECTED_ENTRIES: &[&str] = &["hooks", "config", "config.worktree", "info"];

/// Home-relative paths that decide authorization.
pub const HOME_POLICY_PATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".config/gcloud",
    ".netrc",
    ".gitconfig",
    ".config/git",
    ".config/rsia",
    ".rsia",
];

/// Whether a path decides execution policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyPathKind {
    /// An ordinary workspace or system path.
    NotPolicy,
    /// A path whose contents change authorization or sandbox policy.
    WritePolicyPath,
}

/// The paths that carry authorization or execution policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyPathSet {
    roots: Vec<PathBuf>,
    /// Roots walked for project rule files only.
    project_roots: Vec<PathBuf>,
    /// Extra canonical files protected as exact write targets (spec 343 §3.2).
    extra_protected_files: Vec<PathBuf>,
}

impl PolicyPathSet {
    /// Builds the set from the daemon data root and the operator home.
    #[must_use]
    pub fn from_environment(data_root: &Path, home: &Path) -> Self {
        let mut roots = Vec::new();
        push_canonical(&mut roots, data_root);
        for relative in HOME_POLICY_PATHS {
            push_canonical(&mut roots, &home.join(relative));
        }
        roots.sort();
        roots.dedup();
        Self {
            roots,
            project_roots: Vec::new(),
            extra_protected_files: Vec::new(),
        }
    }

    /// Builds the baseline set: the rule files that decide authorization.
    ///
    /// The data root also holds session state and audit logs that every turn
    /// writes, so baselining the whole root would report the daemon's own
    /// writes as tampering. This set names the user rule file and each
    /// project rule file instead.
    #[must_use]
    pub fn baseline_from_environment(data_root: &Path, home: &Path) -> Self {
        let mut roots = Vec::new();
        push_canonical(&mut roots, &data_root.join("permissions.toml"));
        let mut project_roots = Vec::new();
        push_canonical(&mut project_roots, &data_root.join("workspaces"));
        // When the data root lives under a home policy directory, that
        // directory also holds session and audit state. The exact rule files
        // above cover it, so the wide walk skips it.
        let data_root =
            std::fs::canonicalize(data_root).unwrap_or_else(|_| data_root.to_path_buf());
        for relative in HOME_POLICY_PATHS {
            let path = home.join(relative);
            let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if data_root.starts_with(&canonical) {
                continue;
            }
            push_canonical(&mut roots, &path);
        }
        roots.sort();
        roots.dedup();
        Self {
            roots,
            project_roots,
            extra_protected_files: Vec::new(),
        }
    }

    /// Adds one canonical file to the exact protected write targets.
    ///
    /// The caller passes an already canonicalized path: a logical spelling
    /// whose ancestor is a symlink would refuse the whole freeze with
    /// `SymlinkBoundary` (spec 343 §3.2).
    #[must_use]
    pub fn with_extra_protected_file(mut self, path: PathBuf) -> Self {
        self.extra_protected_files.push(path);
        self
    }

    /// The extra canonical files protected as exact write targets
    /// (spec 343 §3.2).
    #[must_use]
    pub fn extra_protected_files(&self) -> &[PathBuf] {
        &self.extra_protected_files
    }

    /// The canonical roots this set covers.
    #[must_use]
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// A stable digest over the sorted canonical policy roots and the
    /// project protected constants (spec 278 §4.1).
    #[must_use]
    pub fn protected_fingerprint(&self) -> String {
        let roots: Vec<String> = self
            .roots
            .iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect();
        let mut material = serde_json::json!({
            "roots": roots,
            "project_protected_files": PROJECT_PROTECTED_FILES,
            "project_protected_dirs": PROJECT_PROTECTED_DIRS,
            "git_dir_protected_entries": GIT_DIR_PROTECTED_ENTRIES,
        });
        // An empty set keeps the material byte for byte the same as before
        // the extra protected file existed (spec 343 §3.2).
        if !self.extra_protected_files.is_empty() {
            let mut extra: Vec<String> = self
                .extra_protected_files
                .iter()
                .map(|path| path.to_string_lossy().into_owned())
                .collect();
            extra.sort();
            material["extra_protected_files"] = serde_json::json!(extra);
        }
        crate::context::blob_of(crate::context::canonical_json(&material).as_bytes())
            .as_str()
            .to_owned()
    }

    /// Fingerprints every file below every root.
    ///
    /// A missing root is skipped; a root that exists but cannot be read is an
    /// error, because a baseline that silently omits files proves nothing.
    ///
    /// # Errors
    ///
    /// Returns the filesystem error when a root or one of its files cannot be
    /// read.
    pub fn fingerprints(&self) -> io::Result<Vec<PolicyFingerprint>> {
        self.fingerprints_reusing(&[])
    }

    /// Fingerprints every file, reusing a baseline digest when size and
    /// modification time still match.
    ///
    /// A steady-state check therefore reads metadata only; a changed file is
    /// hashed. A path whose metadata changed but whose bytes did not (a touch)
    /// still produces the baseline digest and is not reported as a change.
    ///
    /// # Errors
    ///
    /// Returns the filesystem error when a root or one of its files cannot be
    /// read.
    pub fn fingerprints_reusing(
        &self,
        baseline: &[PolicyFingerprint],
    ) -> io::Result<Vec<PolicyFingerprint>> {
        let previous: BTreeMap<&Path, &PolicyFingerprint> = baseline
            .iter()
            .map(|entry| (entry.path.as_path(), entry))
            .collect();
        let mut files = BTreeMap::new();
        let mut visited = BTreeSet::new();
        for root in &self.roots {
            collect_files(root, None, &mut visited, 0, &mut files)?;
        }
        for root in &self.project_roots {
            collect_files(root, Some(PROJECT_RULE_FILE), &mut visited, 0, &mut files)?;
        }
        let mut out = Vec::with_capacity(files.len());
        for (path, metadata) in files {
            if let Some(known) = previous.get(path.as_path())
                && known.size == metadata.size
                && known.modified_ms == metadata.modified_ms
            {
                out.push((*known).clone());
                continue;
            }
            out.push(fingerprint_file(&path, &metadata)?);
        }
        out.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(out)
    }

    /// Classifies one path target.
    #[must_use]
    pub fn classifies(&self, path: &Path, access: Access) -> PolicyPathKind {
        if !matches!(access, Access::Write | Access::Both) {
            return PolicyPathKind::NotPolicy;
        }
        let Some(target) = canonical_target(path) else {
            return PolicyPathKind::NotPolicy;
        };
        if self.roots.iter().any(|root| target.starts_with(root)) {
            PolicyPathKind::WritePolicyPath
        } else {
            PolicyPathKind::NotPolicy
        }
    }

    /// Whether a write or delete of `path` is protected inside any writable root.
    ///
    /// True when the canonical target sits under a policy root, or below a
    /// write root whose first relative component is a protected directory, or
    /// whose relative path is exactly a top-level protected file. A path that
    /// cannot be canonicalized is protected (fail closed).
    #[must_use]
    pub fn protects(&self, path: &Path, write_roots: &[PathBuf]) -> bool {
        let Some(target) = canonical_target(path) else {
            return true;
        };
        let canonical_roots: Vec<PathBuf> = write_roots
            .iter()
            .map(|root| std::fs::canonicalize(root).unwrap_or_else(|_| root.clone()))
            .collect();
        self.protects_canonical(&target, &canonical_roots)
    }

    /// Whether an already-canonicalized write `target` is protected, given
    /// already canonicalized `canonical_write_roots`.
    ///
    /// A git directory's data entries are writable; its code-executing
    /// entries and the git node itself are not (spec 337 C2).
    #[must_use]
    pub(crate) fn protects_write_canonical(
        &self,
        target: &Path,
        canonical_write_roots: &[PathBuf],
    ) -> bool {
        self.protects_canonical_with(target, canonical_write_roots, is_git_floor_entry)
    }

    /// Whether an already-canonicalized delete `target` is protected, given
    /// already canonicalized `canonical_write_roots`.
    ///
    /// This is the write predicate plus the git directory roots and the
    /// containers above the floor entries, so removing `.git`, `.git/modules`
    /// or a submodule git directory is refused (spec 337 C2).
    #[must_use]
    pub(crate) fn protects_canonical(
        &self,
        target: &Path,
        canonical_write_roots: &[PathBuf],
    ) -> bool {
        self.protects_canonical_with(target, canonical_write_roots, is_git_floor_or_ancestor)
    }

    fn protects_canonical_with(
        &self,
        target: &Path,
        canonical_write_roots: &[PathBuf],
        git_predicate: fn(&[&std::ffi::OsStr]) -> bool,
    ) -> bool {
        if self.roots.iter().any(|root| target.starts_with(root)) {
            return true;
        }
        // Extra protected files cover the exact file only: no subtree and no
        // sibling (spec 343 §3.2).
        if self
            .extra_protected_files
            .iter()
            .any(|file| target == file.as_path())
        {
            return true;
        }
        for canonical_root in canonical_write_roots {
            let Ok(relative) = target.strip_prefix(canonical_root) else {
                continue;
            };
            if relative.components().next().is_some_and(|first| {
                PROJECT_PROTECTED_DIRS
                    .iter()
                    .any(|dir| first.as_os_str() == std::ffi::OsStr::new(dir))
            }) {
                return true;
            }
            if PROJECT_PROTECTED_FILES
                .iter()
                .any(|file| relative == Path::new(file))
            {
                return true;
            }
            if protects_git_target(canonical_root, target, git_predicate) {
                return true;
            }
        }
        false
    }
}

/// Whether `target` is a protected git entry under `write_root` (spec 337
/// C2). The root's `.git` node is covered, as is a validated worktree
/// layout's `gitdir` and `common_dir`; an invalid pointer adds nothing.
fn protects_git_target(
    write_root: &Path,
    target: &Path,
    git_predicate: fn(&[&std::ffi::OsStr]) -> bool,
) -> bool {
    let dotgit = write_root.join(".git");
    if let Ok(relative) = target.strip_prefix(&dotgit) {
        let parts = path_parts(relative);
        // A `.git` pointer file (or a missing `.git`) cannot be written or
        // created; an existing `.git` directory itself can (navigation like
        // `git -C .git` must not turn into a protected-path prompt).
        if parts.is_empty() && !dotgit.is_dir() {
            return true;
        }
        if git_predicate(&parts) {
            return true;
        }
    }
    if let Some(layout) = crate::sandbox::ruleset::git_worktree_layout(write_root) {
        let targets = std::iter::once(layout.gitdir).chain(layout.common_dir);
        for git_root in targets {
            if let Ok(relative) = target.strip_prefix(&git_root) {
                let parts = path_parts(relative);
                if parts.is_empty() && !git_root.is_dir() {
                    return true;
                }
                if git_predicate(&parts) {
                    return true;
                }
            }
        }
    }
    false
}

fn path_parts(relative: &Path) -> Vec<&std::ffi::OsStr> {
    relative.components().map(|c| c.as_os_str()).collect()
}

/// A write target inside a git directory's protected entry: `hooks/**`,
/// `info/**`, exact `config` / `config.worktree`, and the same entries under
/// `modules/<name>` and `worktrees/<name>`.
fn is_git_floor_entry(parts: &[&std::ffi::OsStr]) -> bool {
    let Some((first, rest)) = parts.split_first() else {
        return false;
    };
    if *first == "hooks" || *first == "info" {
        return true;
    }
    if *first == "config" || *first == "config.worktree" {
        return rest.is_empty();
    }
    if *first == "modules" || *first == "worktrees" {
        return matches!(rest, [_name, tail @ ..] if !tail.is_empty() && is_git_floor_entry(tail));
    }
    false
}

/// The delete predicate: like [`is_git_floor_entry`], plus the git directory
/// root itself and the containers above a floor entry (`modules`,
/// `modules/<name>`, `worktrees`, `worktrees/<name>`).
fn is_git_floor_or_ancestor(parts: &[&std::ffi::OsStr]) -> bool {
    let Some((first, rest)) = parts.split_first() else {
        return true;
    };
    if *first == "hooks" || *first == "info" {
        return true;
    }
    if *first == "config" || *first == "config.worktree" {
        return rest.is_empty();
    }
    if *first == "modules" || *first == "worktrees" {
        return match rest {
            [] => true,
            [_name, tail @ ..] => is_git_floor_or_ancestor(tail),
        };
    }
    false
}

fn push_canonical(roots: &mut Vec<PathBuf>, path: &Path) {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        roots.push(canonical);
    }
}

/// Resolves `path` as far as it exists, so a new file below a policy root is
/// still recognized while a symlink escape resolves to its real target.
fn canonical_target(path: &Path) -> Option<PathBuf> {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return Some(canonical);
    }
    let parent = path.parent()?;
    let canonical_parent = std::fs::canonicalize(parent).ok()?;
    Some(canonical_parent.join(path.file_name()?))
}

/// One path fingerprint reduced to what the audit may record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyFingerprint {
    /// The path.
    pub path: PathBuf,
    /// Lowercase hex digest of the file bytes.
    pub digest: String,
    /// File size in bytes.
    pub size: u64,
    /// Last modification time in milliseconds since the Unix epoch.
    pub modified_ms: u128,
}

/// A file's metadata while the walk runs.
#[derive(Debug, Clone, Copy)]
struct FileMetadata {
    size: u64,
    modified_ms: u128,
}

/// Collects the regular files below `path`, optionally keeping one file name.
///
/// Symlinked directories are followed once: the canonical path is recorded in
/// `visited`, so a loop cannot recurse forever. `depth` caps a pathological
/// tree that escapes canonicalization.
fn collect_files(
    path: &Path,
    name: Option<&str>,
    visited: &mut BTreeSet<PathBuf>,
    depth: usize,
    out: &mut BTreeMap<PathBuf, FileMetadata>,
) -> io::Result<()> {
    if depth > 64 {
        return Ok(());
    }
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if metadata.is_file() {
        let keep = name.is_none_or(|name| path.file_name().is_some_and(|file| file == name));
        if keep {
            out.insert(path.to_path_buf(), metadata_of(&metadata));
        }
        return Ok(());
    }
    if !metadata.is_dir() {
        return Ok(());
    }
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(canonical) {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = std::fs::read_dir(path)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<_>>()?;
    entries.sort();
    for entry in entries {
        collect_files(&entry, name, visited, depth + 1, out)?;
    }
    Ok(())
}

fn metadata_of(metadata: &std::fs::Metadata) -> FileMetadata {
    FileMetadata {
        size: metadata.len(),
        modified_ms: metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |duration| duration.as_millis()),
    }
}

fn fingerprint_file(path: &Path, metadata: &FileMetadata) -> io::Result<PolicyFingerprint> {
    let bytes = std::fs::read(path)?;
    Ok(PolicyFingerprint {
        path: path.to_path_buf(),
        digest: hex_digest(&bytes),
        size: metadata.size,
        modified_ms: metadata.modified_ms,
    })
}

/// Differs `current` from `baseline`, including removed files.
#[must_use]
pub fn changed_fingerprints(
    baseline: &[PolicyFingerprint],
    current: Vec<PolicyFingerprint>,
) -> Vec<PolicyFingerprint> {
    let mut by_path: BTreeMap<&Path, &PolicyFingerprint> = baseline
        .iter()
        .map(|entry| (entry.path.as_path(), entry))
        .collect();
    let mut changed = Vec::new();
    for entry in &current {
        match by_path.remove(entry.path.as_path()) {
            Some(previous) if previous == entry => {}
            _ => changed.push(entry.clone()),
        }
    }
    for removed in by_path.into_values() {
        changed.push(PolicyFingerprint {
            path: removed.path.clone(),
            digest: String::new(),
            size: 0,
            modified_ms: 0,
        });
    }
    changed.sort_by(|left, right| left.path.cmp(&right.path));
    changed
}

/// The result of checking a frozen baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyIntegrityState {
    /// Nothing changed.
    Unchanged,
    /// These paths changed or could not be read.
    Changed(Vec<PolicyFingerprint>),
    /// The baseline itself is unavailable.
    Unavailable(String),
}

/// The daemon-side baseline the core shell path consults before execution.
pub trait PolicyIntegrity: Send + Sync {
    /// Check the current files against the frozen baseline.
    ///
    /// `writable_roots` is what this call may write: a policy store path that
    /// resolves inside one of them is refused (spec 315.4 §3.1).
    fn check(&self, writable_roots: &[PathBuf]) -> PolicyIntegrityState;
}

/// The roots one shell call may write, for the policy integrity check.
///
/// `CommandPolicy::write_roots` carries every write root, including the
/// per-call private temp directory that `for_call` adds. The private temp is
/// scratch, never a policy store location, so it is dropped here
/// (spec 315.4 §3.1).
#[must_use]
pub fn evaluable_writable_roots(policy: &CommandPolicy) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = policy
        .write_roots
        .iter()
        .filter(|root| !policy.temp_roots.contains(root))
        .cloned()
        .collect();
    roots.sort();
    roots.dedup();
    roots
}
