//! The rule set a backend enforces (spec 53 §4.3).
//!
//! The ruleset is built once in the parent process and handed to a backend.
//! Every allow is canonical, and the deny set overrides every allow: a path
//! under a deny entry is denied even when a workspace root or an extra read
//! path also covers it. That is what keeps `extra_read_paths` from reopening
//! `~/.ssh`.
//!
//! Deny entries are kept only when the path exists, because a backend mounts a
//! mask over each one, and a mask over a path that does not exist would either
//! fail or create it. Every deny path is canonical and its kind follows
//! symlinks, because a symlinked credential directory is still a directory the
//! child must not read.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use rsia_protocol::security::ReadScope;
use rsia_protocol::{RootMode, SandboxMode};
use thiserror::Error;

use super::config::SandboxConfig;
use super::env::EnvView;
use super::roots;
use super::writable;
use super::writable::EffectiveWritableRoots;
use crate::domain::WorkspaceRoot;
use crate::permissions::{CREDENTIAL_PATHS, DATA_DENY_DIRS, DATA_DENY_FILES, ExternalRoot};

/// The sandbox-owned locations the ruleset needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPaths {
    /// The instance data root.
    pub data_root: PathBuf,
    /// The daemon's unix socket.
    pub socket: PathBuf,
}

/// Whether a deny entry masks a directory or a single file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyKind {
    /// A directory and everything below it.
    Dir,
    /// A single file or socket.
    File,
}

/// One deny entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyPath {
    /// The denied path.
    pub path: PathBuf,
    /// Whether the path is a directory or a file.
    pub kind: DenyKind,
}

impl DenyPath {
    /// Whether this entry denies `path`.
    pub(super) fn covers(&self, path: &Path) -> bool {
        match self.kind {
            DenyKind::Dir => path.starts_with(&self.path),
            DenyKind::File => path == self.path,
        }
    }
}

/// What the ruleset grants for one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathAccess {
    /// Explicitly denied. This overrides every other grant.
    Denied,
    /// Writable.
    Write,
    /// Read-only.
    Read,
    /// Neither granted nor denied.
    None,
}

/// The literal paths the self-test writes and reads.
///
/// The probe adds these to the real ruleset rather than using a smaller
/// example ruleset, so a backend is tested against the policy it will enforce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeCanaries {
    /// The path the self-test must be able to read.
    pub allowed: PathBuf,
    /// The path the self-test must not read.
    pub denied: PathBuf,
}

/// A ruleset construction failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProbeError {
    /// A configured path is missing or unopenable.
    #[error("{field}: {message}")]
    ConfigInvalid {
        /// The configuration field that named the path.
        field: String,
        /// The path and the underlying reason.
        message: String,
    },
    /// A ruleset-side I/O operation failed.
    #[error("{detail}")]
    Io {
        /// What failed.
        detail: String,
    },
}

/// The canonical allow and deny sets one backend is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet {
    /// Read-only roots.
    pub read: Vec<PathBuf>,
    /// Writable roots.
    pub write: Vec<PathBuf>,
    /// Canonical paths masked from both read and write.
    pub deny: Vec<DenyPath>,
    /// Canonicalized workspace roots; the exemption boundary for sensitive-name
    /// denies (spec 306 §3.2). Every entry is also in `read`.
    pub workspace_roots: Vec<PathBuf>,
    /// The sandbox temp root. Each execution gets a private directory below it.
    pub temp_root: PathBuf,
    /// The sandbox mode this ruleset was built for.
    pub mode: SandboxMode,
    /// The read scope the profile must enforce (spec 309 §2.1).
    pub read_scope: ReadScope,
    /// The canonical `rsia` executable that hosts the credential client,
    /// when one was resolved.
    pub tool: Option<PathBuf>,
}

impl RuleSet {
    /// Build the ruleset for one workspace and mode.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError::ConfigInvalid`] when a workspace root or an extra
    /// path is missing or cannot be canonicalized. Missing system and
    /// version-manager roots are skipped, because an uninstalled toolchain is
    /// not a configuration error.
    pub fn build(
        config: &SandboxConfig,
        workspace_roots: &[WorkspaceRoot],
        mode: SandboxMode,
        paths: &SandboxPaths,
        env: &dyn EnvView,
    ) -> Result<Self, ProbeError> {
        Self::build_with_external(config, workspace_roots, &[], mode, paths, env, None)
    }

    /// Build the ruleset for one workspace, mode, and external root set.
    ///
    /// An `Ro` external root joins `read`; an `Rw` root joins `read` and, when
    /// the mode is writable, `write`. `ReadOnly` mode drops every write grant,
    /// including an `Rw` rule. A `tool` executable is canonicalized and joins
    /// `read`; a path that is absent leaves [`RuleSet::tool`] empty.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError::ConfigInvalid`] when a workspace, extra, or
    /// external path is missing or cannot be canonicalized. Missing system and
    /// version-manager roots are skipped, because an uninstalled toolchain is
    /// not a configuration error.
    pub fn build_with_external(
        config: &SandboxConfig,
        workspace_roots: &[WorkspaceRoot],
        external: &[ExternalRoot],
        mode: SandboxMode,
        paths: &SandboxPaths,
        env: &dyn EnvView,
        tool: Option<&Path>,
    ) -> Result<Self, ProbeError> {
        let writable = EffectiveWritableRoots::resolve(
            workspace_roots,
            mode,
            &config.extra_write_paths,
            external,
            None,
        );
        Self::build_with_writable(
            config,
            workspace_roots,
            external,
            mode,
            paths,
            env,
            tool,
            &writable,
        )
    }

    /// Build the ruleset for one workspace, mode, external root set, and
    /// pre-resolved writable-roots snapshot.
    ///
    /// The supplied snapshot is validated against the builder's mode,
    /// `private_temp` host base, writable root sources, and fingerprint
    /// without re-running the writable resolver, then materialized verbatim
    /// into [`RuleSet::write`].
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError::ConfigInvalid`] when a workspace, extra, or
    /// external path is missing or cannot be canonicalized, or when `writable`
    /// disagrees with the supplied mode, `private_temp` host base, writable
    /// root sources, or fingerprint.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit writable snapshot entry point extends build_with_external with the frozen snapshot"
    )]
    pub fn build_with_writable(
        config: &SandboxConfig,
        workspace_roots: &[WorkspaceRoot],
        external: &[ExternalRoot],
        mode: SandboxMode,
        paths: &SandboxPaths,
        env: &dyn EnvView,
        tool: Option<&Path>,
        writable: &EffectiveWritableRoots,
    ) -> Result<Self, ProbeError> {
        let mut read = Vec::new();
        let mut canonical_workspace_roots = Vec::new();
        let mut expected_workspace = Vec::new();
        let mut expected_extra = Vec::new();
        let mut expected_external = Vec::new();

        for root in workspace_roots {
            let canonical = canonicalize(&root.path, "sandbox.roots")?;
            read.push(canonical.clone());
            canonical_workspace_roots.push(canonical.clone());
            if root.mode == RootMode::Rw {
                expected_workspace.push(canonical);
            }
        }
        for path in &config.extra_read_paths {
            let canonical = canonicalize(path, "sandbox.extra_read_paths")?;
            // A symlink names two paths: its target, and the link node itself.
            // macOS shims read their own link (`/usr/bin/git` asks xcode-select
            // for `/var/db/xcode_select_link`), so the node must be allowed
            // too. Resolving only the parent keeps the last component a link
            // while still folding `/var` into `/private/var`, which is the form
            // the kernel matches.
            let node = through_parent(path);
            if node != canonical && !read.contains(&node) {
                read.push(node);
            }
            read.push(canonical);
        }
        for path in &config.extra_write_paths {
            // Validated here even in `ReadOnly`, so a malformed operator root
            // is still a configuration error rather than a silent no-op.
            let canonical = canonicalize(path, "sandbox.extra_write_paths")?;
            expected_extra.push(canonical);
        }
        for root in external {
            // The rule path is already canonical and is used verbatim: a
            // directory replaced by a symlink after the rule was written must
            // not redirect the mount. A root that is gone or is now a symlink
            // grants nothing and is skipped, so one stale rule cannot fail
            // every shell call.
            let Some(path) = usable_external_root(&root.path) else {
                continue;
            };
            match root.mode {
                RootMode::Rw => {
                    read.push(path.clone());
                    expected_external.push(path);
                }
                RootMode::Ro => read.push(path),
            }
        }

        validate_writable_snapshot(
            writable,
            mode,
            &paths.data_root,
            &expected_workspace,
            &expected_extra,
            &expected_external,
        )?;

        let tool = tool.and_then(canonical_if_present);
        if let Some(path) = &tool {
            read.push(path.clone());
        }

        read.extend(optional_canonical(roots::system_baseline()));
        read.extend(optional_canonical(roots::version_manager_roots(env)));
        dedupe(&mut read);
        let write = writable.write_roots();

        Ok(Self {
            read,
            write,
            deny: build_deny(env, paths),
            workspace_roots: canonical_workspace_roots,
            temp_root: writable::exec_base(&paths.data_root),
            mode,
            read_scope: config.read_scope,
            tool,
        })
    }

    /// What this ruleset grants for `path`.
    ///
    /// The query is canonicalized first, so a symlinked home, data root, or
    /// workspace still matches the canonical allow and deny sets. Deny wins
    /// over every allow, so the caller never has to order its checks.
    #[must_use]
    pub fn access(&self, path: &Path) -> PathAccess {
        let canonical = canonical_if_present(path).unwrap_or_else(|| path.to_path_buf());
        if self.deny.iter().any(|entry| entry.covers(&canonical)) {
            return PathAccess::Denied;
        }
        let mut best: Option<(usize, PathAccess)> = None;
        for (root, access) in self
            .write
            .iter()
            .map(|root| (root, PathAccess::Write))
            .chain(self.read.iter().map(|root| (root, PathAccess::Read)))
        {
            if !canonical.starts_with(root) {
                continue;
            }
            let depth = root.components().count();
            best = match best {
                None => Some((depth, access)),
                Some((best_depth, best_access)) => {
                    if depth > best_depth {
                        Some((depth, access))
                    } else if depth == best_depth && access == PathAccess::Write {
                        Some((depth, PathAccess::Write))
                    } else {
                        Some((best_depth, best_access))
                    }
                }
            };
        }
        best.map_or(PathAccess::None, |(_, access)| access)
    }

    /// Whether `root` is writable under the most specific root.
    ///
    /// `write` is the caller's write set; a root outside it is never writable.
    /// A read root nested under a write root stays read-only when a deeper read
    /// root covers it, and `write` wins a same-depth tie.
    #[must_use]
    pub fn is_writable(&self, root: &Path, write: &[PathBuf]) -> bool {
        if !write.iter().any(|allowed| root.starts_with(allowed)) {
            return false;
        }
        self.access(root) == PathAccess::Write
    }

    /// Add the probe canaries to this ruleset.
    ///
    /// The allowed canary joins the read set. The denied and process canaries
    /// join the deny set as files. Every canary is canonicalized first, and a
    /// canary that cannot be canonicalized is skipped. Nothing else changes, so
    /// the probe exercises the real policy plus three literals.
    #[must_use]
    pub fn with_probe_canaries(&self, canaries: &ProbeCanaries) -> Self {
        let mut next = self.clone();
        if let Some(allowed) = canonical_if_present(&canaries.allowed) {
            next.read.push(allowed);
        }
        if let Some(denied) = canonical_if_present(&canaries.denied) {
            next.deny.push(DenyPath {
                path: denied,
                kind: DenyKind::File,
            });
        }
        // The process canary is enforced by the pid namespace or by Seatbelt's
        // same-sandbox signal policy, never by a path deny.
        next
    }
}

/// Validate that an explicit writable-roots snapshot matches the builder's
/// mode, private temp host base, writable root sources (order-independent,
/// duplicate-preserving), and fingerprint, without re-running the writable
/// resolver.
fn validate_writable_snapshot(
    writable: &EffectiveWritableRoots,
    mode: SandboxMode,
    data_root: &Path,
    expected_workspace: &[PathBuf],
    expected_extra: &[PathBuf],
    expected_external: &[PathBuf],
) -> Result<(), ProbeError> {
    if writable.mode != mode {
        return Err(ProbeError::ConfigInvalid {
            field: "sandbox.writable".to_owned(),
            message: format!(
                "writable snapshot mode {:?} does not match builder mode {:?}",
                writable.mode, mode
            ),
        });
    }
    let expected_fingerprint = writable::fingerprint(
        &writable.workspace,
        &writable.extra,
        &writable.external,
        writable.private_temp.as_ref(),
        writable.mode,
    );
    if writable.fingerprint != expected_fingerprint {
        return Err(ProbeError::ConfigInvalid {
            field: "sandbox.writable".to_owned(),
            message: "writable snapshot fingerprint does not match its writable sources".to_owned(),
        });
    }
    if matches!(mode, SandboxMode::ReadOnly) {
        if !writable.workspace.is_empty()
            || !writable.extra.is_empty()
            || !writable.external.is_empty()
            || !writable.write_roots().is_empty()
            || writable.private_temp.is_some()
        {
            return Err(ProbeError::ConfigInvalid {
                field: "sandbox.writable".to_owned(),
                message: "readonly writable snapshot must not contain write roots or private_temp"
                    .to_owned(),
            });
        }
        return Ok(());
    }
    if let Some(private_temp) = &writable.private_temp {
        let expected_base = writable::exec_base(data_root);
        if private_temp.host_base != expected_base {
            return Err(ProbeError::ConfigInvalid {
                field: "sandbox.writable".to_owned(),
                message: format!(
                    "writable snapshot private_temp host_base {} does not match data_root base {}",
                    private_temp.host_base.display(),
                    expected_base.display()
                ),
            });
        }
    }
    if !paths_match_unordered(&writable.workspace, expected_workspace) {
        return Err(ProbeError::ConfigInvalid {
            field: "sandbox.writable".to_owned(),
            message: "writable snapshot workspace roots do not match workspace roots".to_owned(),
        });
    }
    if !paths_match_unordered(&writable.extra, expected_extra) {
        return Err(ProbeError::ConfigInvalid {
            field: "sandbox.writable".to_owned(),
            message: "writable snapshot extra roots do not match extra_write_paths".to_owned(),
        });
    }
    if !paths_match_unordered(&writable.external, expected_external) {
        return Err(ProbeError::ConfigInvalid {
            field: "sandbox.writable".to_owned(),
            message: "writable snapshot external roots do not match external roots".to_owned(),
        });
    }
    Ok(())
}

fn paths_match_unordered(actual: &[PathBuf], expected: &[PathBuf]) -> bool {
    if actual.len() != expected.len() {
        return false;
    }
    let mut left: Vec<&Path> = actual.iter().map(PathBuf::as_path).collect();
    let mut right: Vec<&Path> = expected.iter().map(PathBuf::as_path).collect();
    left.sort_unstable();
    right.sort_unstable();
    left == right
}

/// The stored external path, when it is still safe to mount.
///
/// The path is returned unchanged when it is absolute, names an existing
/// directory, and is not a symlink. The trusted top-level aliases (`/tmp`,
/// `/var/tmp`) fold to their physical target, which is the form the backend
/// matches. Every other symlink grants nothing and is audited and skipped.
/// Anything else is audited and skipped too: the rule stays listed but grants
/// no mount.
pub(crate) fn usable_external_root(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        tracing::warn!(
            path = %path.display(),
            "permissions.external_roots: skipping a non-absolute rule path"
        );
        return None;
    }
    // `/tmp` is a symlink, but `/var/tmp` is a real directory reached through
    // the symlinked `/var`, so the alias fold is checked before the metadata
    // match and covers both spellings.
    if let Some(target) = trusted_alias_target(path) {
        return Some(target);
    }
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            tracing::warn!(
                path = %path.display(),
                "permissions.external_roots: skipping a symlinked rule path"
            );
            None
        }
        Ok(metadata) if metadata.is_dir() => Some(path.to_path_buf()),
        Ok(_) => {
            tracing::warn!(
                path = %path.display(),
                "permissions.external_roots: skipping a rule path that is not a directory"
            );
            None
        }
        Err(error) => {
            tracing::warn!(
                path = %path.display(),
                %error,
                "permissions.external_roots: skipping a missing rule path"
            );
            None
        }
    }
}

/// One trusted top-level scratch alias and its physical target (spec 178 §3).
///
/// This is the single table for the alias rule: the ruleset folds a spelled
/// alias to its physical target, and the Seatbelt profile emitter names the
/// same physical roots and link nodes.
pub(crate) struct TrustedScratchRoot {
    /// The physical path a profile may grant.
    pub physical: &'static str,
    /// The alias that folds to `physical`.
    pub alias: &'static str,
    /// The link-node literals needed to reach `physical` through `alias`.
    pub nodes: &'static [&'static str],
}

/// Every trusted top-level scratch alias, in profile emission order.
pub(crate) const TRUSTED_SCRATCH_ROOTS: &[TrustedScratchRoot] = &[
    TrustedScratchRoot {
        physical: "/private/tmp",
        alias: "/tmp",
        nodes: &["/tmp"],
    },
    TrustedScratchRoot {
        physical: "/private/var/tmp",
        alias: "/var/tmp",
        nodes: &["/var", "/var/tmp"],
    },
];

/// The physical target of a trusted top-level alias (spec 178 §3 rule 2).
///
/// Only a spelled alias from [`TRUSTED_SCRATCH_ROOTS`] is folded, and only
/// when it canonicalizes to that row's physical path and that path is a
/// directory. Every other symlink stays skipped: a directory replaced by a
/// link after the rule was written must not redirect the mount.
fn trusted_alias_target(path: &Path) -> Option<PathBuf> {
    let root = TRUSTED_SCRATCH_ROOTS
        .iter()
        .find(|root| path == Path::new(root.alias))?;
    let canonical = std::fs::canonicalize(path).ok()?;
    (canonical == Path::new(root.physical) && canonical.is_dir()).then_some(canonical)
}

/// Canonicalize a configured path, naming the field on failure.
fn canonicalize(path: &Path, field: &str) -> Result<PathBuf, ProbeError> {
    std::fs::canonicalize(path).map_err(|error| ProbeError::ConfigInvalid {
        field: field.to_owned(),
        message: format!("{}: {error}", path.display()),
    })
}

/// Resolve every component of `path` except the last one.
///
/// The last component is left alone so a symlink stays a symlink, while the
/// ancestors are canonicalized (`/var` becomes `/private/var`). A path with no
/// parent, or a parent that does not exist, is returned unchanged.
fn through_parent(path: &Path) -> PathBuf {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return path.to_path_buf();
    };
    std::fs::canonicalize(parent).map_or_else(|_| path.to_path_buf(), |real| real.join(name))
}

/// Canonicalize every path that exists, skipping the rest.
fn optional_canonical(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    paths
        .into_iter()
        .filter_map(|path| canonical_if_present(&path))
        .collect()
}

/// Canonicalize one path, returning `None` when it does not exist.
pub(crate) fn canonical_if_present(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok()
}

/// Drop later duplicates while preserving order.
pub(crate) fn dedupe(paths: &mut Vec<PathBuf>) {
    let mut seen = HashSet::new();
    paths.retain(|path| seen.insert(path.clone()));
}

/// Build the explicit deny set.
///
/// Entries are canonicalized, kept only when the path exists, then sorted and
/// deduplicated so every backend receives the same order.
fn build_deny(env: &dyn EnvView, paths: &SandboxPaths) -> Vec<DenyPath> {
    let mut entries = Vec::new();
    if let Some(home) = env.home() {
        for relative in CREDENTIAL_PATHS {
            push_if_present(&mut entries, home.join(relative));
        }
    }
    // A CARGO_HOME outside home is still a toolchain read root; its entries are
    // the table's `.cargo/` rows, derived so a new row needs no second edit.
    if let Some((_, root)) = roots::toolchain_env_roots(env)
        .into_iter()
        .find(|(name, _)| name == "CARGO_HOME")
    {
        for relative in CREDENTIAL_PATHS {
            if let Some(relative) = relative.strip_prefix(".cargo/") {
                push_if_present(&mut entries, root.join(relative));
            }
        }
    }
    for dir in DATA_DENY_DIRS {
        push_if_present(&mut entries, paths.data_root.join(dir));
    }
    for file in DATA_DENY_FILES {
        push_if_present(&mut entries, paths.data_root.join(file));
    }
    push_if_present(&mut entries, paths.socket.clone());

    entries.sort_by(|left, right| left.path.cmp(&right.path));
    entries.dedup_by(|left, right| left.path == right.path);
    entries
}

/// Push one canonical deny entry when the path exists.
///
/// The kind comes from the followed metadata, so a symlink to a directory is a
/// `Dir` deny and covers everything below the link target.
fn push_if_present(entries: &mut Vec<DenyPath>, path: PathBuf) {
    let Some(canonical) = canonical_if_present(&path) else {
        return;
    };
    let Ok(metadata) = std::fs::metadata(&canonical) else {
        return;
    };
    let kind = if metadata.is_dir() {
        DenyKind::Dir
    } else {
        DenyKind::File
    };
    entries.push(DenyPath {
        path: canonical,
        kind,
    });
}

/// The host root, which is never masked or rebound as a workspace parent.
pub(crate) const HOST_ROOT: &str = "/";

/// Every root, deepest first. Declaration order breaks depth ties.
pub(crate) fn deepest_first(roots: &[PathBuf]) -> Vec<&PathBuf> {
    let mut ordered: Vec<&PathBuf> = roots.iter().collect();
    ordered.sort_by_key(|root| std::cmp::Reverse(root.components().count()));
    ordered
}

/// Every root, shallowest first, so a nested mount is applied after its
/// ancestors and wins. Declaration order breaks depth ties.
pub(crate) fn shallowest_first(roots: &[PathBuf]) -> Vec<&PathBuf> {
    let mut ordered: Vec<&PathBuf> = roots.iter().collect();
    ordered.sort_by_key(|root| root.components().count());
    ordered
}

/// The immediate parent of a write root when that parent must be masked.
///
/// The parent is masked only when it is not the file-system root and no write
/// root already covers it. Masking the root directory would discard the host
/// bind, and masking a directory that is itself writable or contains a
/// writable root would hide the very tree the rebind restores.
pub(crate) fn maskable_parent(root: &Path, write: &[PathBuf]) -> Option<PathBuf> {
    let parent = root.parent()?;
    if parent == Path::new(HOST_ROOT) || write.iter().any(|allowed| parent.starts_with(allowed)) {
        return None;
    }
    Some(parent.to_path_buf())
}
