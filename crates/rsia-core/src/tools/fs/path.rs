//! Resolution of tool paths against frozen workspace roots (spec 49 §3.1,
//! spec 50 §3.1).

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use crate::domain::WorkspaceRoot;
use crate::permissions::ExternalRoot;
use cap_std::ambient_authority;
use cap_std::fs::Dir;
use rsia_protocol::RootMode;

use super::error::FsError;

/// A path that passed the workspace-root check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPath {
    /// The canonical absolute path, symlinks resolved.
    pub canonical: PathBuf,
    /// Whether the path exists. A successful resolution always finds it.
    pub exists: bool,
}

/// A write target that passed the workspace-root and root-mode checks.
///
/// [`FsRoots::resolve_write`] never creates anything. When `exists` is false,
/// [`FsRoots::ensure_parent_dirs`] creates the directories listed in
/// `missing_dirs` before the caller writes the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteTarget {
    /// The canonical absolute path the content is written to. A final symlink
    /// resolves to its target, so the link itself is preserved.
    pub canonical: PathBuf,
    /// The canonical parent directory of `canonical`.
    pub parent: PathBuf,
    /// Whether `canonical` already exists.
    pub exists: bool,
    /// The canonical writable root owning the target.
    pub root: PathBuf,
    /// The directories that do not exist yet, outermost first. Empty when
    /// `exists` is true or every parent already exists.
    pub missing_dirs: Vec<PathBuf>,
}

/// The workspace roots a tool call resolves paths against.
///
/// The roots are frozen for the life of the turn. Every root is canonicalized
/// once in [`FsRoots::new`], so later containment checks compare canonical
/// paths only. A root whose canonicalization fails keeps its configured path
/// as a fallback.
#[derive(Debug, Clone, Default)]
pub struct FsRoots {
    roots: Vec<WorkspaceRoot>,
    canonical: Vec<PathBuf>,
}

impl FsRoots {
    /// Freezes and canonicalizes the workspace roots.
    #[must_use]
    pub fn new(roots: Vec<WorkspaceRoot>) -> Self {
        Self::new_with_external(roots, &[])
    }

    /// Freezes the workspace roots plus the external roots a permission rule
    /// grants.
    ///
    /// The order is workspace roots first, then external `Rw` roots, then
    /// external `Ro` roots. Every root is canonicalized once, so a containment
    /// check compares canonical paths only.
    #[must_use]
    pub fn new_with_external(roots: Vec<WorkspaceRoot>, extra: &[ExternalRoot]) -> Self {
        let mut roots = roots;
        for external in extra.iter().filter(|root| root.mode == RootMode::Rw) {
            roots.push(WorkspaceRoot {
                path: external.path.clone(),
                mode: RootMode::Rw,
                primary: false,
            });
        }
        for external in extra.iter().filter(|root| root.mode == RootMode::Ro) {
            roots.push(WorkspaceRoot {
                path: external.path.clone(),
                mode: RootMode::Ro,
                primary: false,
            });
        }
        let canonical = roots
            .iter()
            .map(|root| fs::canonicalize(&root.path).unwrap_or_else(|_| root.path.clone()))
            .collect();
        Self { roots, canonical }
    }

    /// The underlying roots, in workspace order.
    #[must_use]
    pub fn as_slice(&self) -> &[WorkspaceRoot] {
        &self.roots
    }

    /// The canonical path of the primary root.
    ///
    /// The first root marked `primary` wins; otherwise this is the first root.
    #[must_use]
    pub fn primary(&self) -> Option<&Path> {
        let index = self.roots.iter().position(|root| root.primary).unwrap_or(0);
        self.canonical.get(index).map(PathBuf::as_path)
    }

    /// Whether `canonical` is inside any root, compared component-wise.
    ///
    /// `Path::starts_with` compares whole components, so `/srv/ws2` is not
    /// inside `/srv/ws`.
    #[must_use]
    pub fn contains(&self, canonical: &Path) -> bool {
        self.root_and_relative(canonical).is_some()
    }

    /// The canonical root owning `canonical` and the path below it.
    ///
    /// The relative path is component-wise: `strip_prefix` never compares
    /// bytes, so an owning root is found even when the root has a trailing
    /// separator. The relative path is what a capability-rooted open resolves
    /// beneath the root, so it can never escape.
    #[must_use]
    pub fn root_and_relative(&self, canonical: &Path) -> Option<(&Path, PathBuf)> {
        self.canonical
            .iter()
            .enumerate()
            .filter_map(|(index, root)| {
                canonical
                    .strip_prefix(root)
                    .ok()
                    .map(|relative| (index, root, relative))
            })
            // The most specific root owns the path; declaration order breaks a
            // depth tie, so a workspace root keeps the bound it declared.
            .max_by_key(|(index, root, _)| {
                (root.components().count(), std::cmp::Reverse(*index))
            })
            .map(|(_, root, relative)| (root.as_path(), relative.to_path_buf()))
    }

    /// Resolves `input` against `cwd` and the frozen roots.
    ///
    /// A relative input joins the canonical `cwd` when that cwd is inside a
    /// root, otherwise the primary root. An absolute input is used as is. The
    /// candidate is normalized lexically, then canonicalized; a missing
    /// candidate is checked through its nearest existing ancestor, so a path
    /// behind an escaping parent reports [`FsError::PathEscaped`] rather than
    /// [`FsError::NotFound`].
    pub fn resolve(&self, cwd: &Path, input: &str) -> Result<ResolvedPath, FsError> {
        self.resolve_read(cwd, input, false)
    }

    /// Resolves `input` for a read, optionally allowing a canonical path
    /// outside every frozen root (spec 309 §2.1).
    ///
    /// With `allow_external` false this is identical to [`Self::resolve`].
    /// With it true a canonical path is accepted wherever it lives, and a
    /// missing path reports [`FsError::NotFound`] instead of `PathEscaped`
    /// when its nearest existing ancestor exists. Hard denies (credentials,
    /// data roots, system directories, sensitive names) stay at the gate.
    pub fn resolve_read(
        &self,
        cwd: &Path,
        input: &str,
        allow_external: bool,
    ) -> Result<ResolvedPath, FsError> {
        let candidate = self.normalized_candidate(cwd, input)?;

        match fs::canonicalize(&candidate) {
            Ok(canonical) if allow_external || self.contains(&canonical) => Ok(ResolvedPath {
                canonical,
                exists: true,
            }),
            Ok(_) => Err(FsError::PathEscaped {
                path: input.to_owned(),
            }),
            Err(error) => self.failure(input, &candidate, &error, allow_external),
        }
    }

    /// Resolves a write target against `cwd` and the frozen roots.
    ///
    /// Unlike [`FsRoots::resolve`], a missing target is allowed: the nearest
    /// existing ancestor is canonicalized and the missing suffix is appended
    /// lexically, so the caller can create the parents and then write. This
    /// method never creates or modifies anything; it only stats and
    /// canonicalizes.
    ///
    /// Resolution order follows spec 50 §3.1: a final symlink resolves to its
    /// canonical target (a broken link is [`FsError::InvalidParams`]); an
    /// existing entry must be a regular file and live in a `read_write` root;
    /// a missing target must have a regular missing suffix, a directory
    /// ancestor, and a `read_write` owning root. Directories, FIFOs, sockets,
    /// and devices are always [`FsError::InvalidParams`].
    pub fn resolve_write(&self, cwd: &Path, input: &str) -> Result<WriteTarget, FsError> {
        let candidate = self.write_candidate(cwd, input)?;

        match fs::symlink_metadata(&candidate) {
            Ok(metadata) => {
                let canonical = match fs::canonicalize(&candidate) {
                    Ok(canonical) => canonical,
                    Err(error) if metadata.file_type().is_symlink() => {
                        return Err(symlink_failure(input, &error));
                    }
                    Err(error) => return Err(self.io_failure(input, &error)),
                };
                self.classify_existing(input, canonical)
            }
            Err(error)
                if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) =>
            {
                self.classify_missing_write(input, &candidate)
            }
            Err(error) => Err(self.io_failure(input, &error)),
        }
    }

    /// Creates the missing parent directories of `target`.
    ///
    /// Each directory is created outermost first beneath a `cap-std` handle for
    /// `target.root`, so an intermediate component swapped for a symlink that
    /// points outside the root is refused instead of created. Each created
    /// directory is then canonicalized, rechecked against the owning root and
    /// its `read_write` mode, and required to be a directory. A failure leaves
    /// the target file untouched and maps to [`FsError::Forbidden`] for
    /// permission errors, [`FsError::PathEscaped`] for a containment failure,
    /// and [`FsError::WriteFailed`] for any other I/O error.
    ///
    /// # Errors and caller paths
    ///
    /// [`FsError`] documents the caller-supplied path in error details. This
    /// method only receives the resolved [`WriteTarget`], whose frozen shape
    /// does not retain the original input string, so errors carry the absolute
    /// directory path beneath the owning root instead. The tool layer can
    /// substitute the raw argument when it renders the failure.
    pub fn ensure_parent_dirs(&self, target: &WriteTarget) -> Result<(), FsError> {
        let root_dir = Dir::open_ambient_dir(&target.root, ambient_authority())
            .map_err(|error| self.mkdir_failure(&target.root, &error))?;
        for dir in &target.missing_dirs {
            let relative = dir
                .strip_prefix(&target.root)
                .map_err(|_| FsError::PathEscaped {
                    path: dir.to_string_lossy().into_owned(),
                })?;
            match root_dir.create_dir(relative) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => return Err(self.mkdir_failure(dir, &error)),
            }

            let canonical =
                fs::canonicalize(dir).map_err(|error| self.mkdir_failure(dir, &error))?;
            let Some((owner, _)) = self.root_and_relative(&canonical) else {
                return Err(FsError::PathEscaped {
                    path: canonical.to_string_lossy().into_owned(),
                });
            };
            if self.root_mode(owner) != Some(RootMode::Rw) {
                return Err(FsError::Forbidden {
                    path: canonical.to_string_lossy().into_owned(),
                });
            }
            let metadata =
                fs::metadata(&canonical).map_err(|error| self.mkdir_failure(dir, &error))?;
            if !metadata.is_dir() {
                return Err(FsError::invalid_params(
                    "path",
                    "an existing entry on the parent path is not a directory",
                ));
            }
        }
        Ok(())
    }

    /// Builds the normalized absolute candidate shared by read and write
    /// resolution: NUL rejection, the empty-root rejection, cwd or primary
    /// base selection, and lexical normalization.
    fn normalized_candidate(&self, cwd: &Path, input: &str) -> Result<PathBuf, FsError> {
        if input.contains('\0') {
            return Err(FsError::invalid_params("path", "must not contain NUL"));
        }
        if self.roots.is_empty() {
            return Err(FsError::PathEscaped {
                path: input.to_owned(),
            });
        }

        let raw = Path::new(input);
        let candidate = if raw.is_absolute() {
            normalize(raw)
        } else {
            let base = self.resolve_base(cwd);
            normalize(&base.join(raw))
        };
        Ok(candidate)
    }

    /// Builds the write candidate and rejects a missing suffix that still
    /// carries `..`.
    ///
    /// A candidate that keeps `..` after normalization climbs above the
    /// filesystem root, so it can never be inside a root. Spec 50 §3.1 allows
    /// only ordinary names in the missing suffix.
    fn write_candidate(&self, cwd: &Path, input: &str) -> Result<PathBuf, FsError> {
        let candidate = self.normalized_candidate(cwd, input)?;
        if candidate
            .components()
            .any(|component| component == Component::ParentDir)
        {
            return Err(FsError::PathEscaped {
                path: input.to_owned(),
            });
        }
        Ok(candidate)
    }

    /// Classifies an existing catalog entry: regular file in a `read_write`
    /// root, otherwise `InvalidParams`, `Forbidden`, or `PathEscaped`.
    fn classify_existing(&self, input: &str, canonical: PathBuf) -> Result<WriteTarget, FsError> {
        let metadata = fs::metadata(&canonical).map_err(|error| self.io_failure(input, &error))?;
        if !metadata.is_file() {
            return Err(FsError::invalid_params(
                "path",
                "must be a regular file, not a directory or special file",
            ));
        }

        let Some((root, _)) = self.root_and_relative(&canonical) else {
            return Err(FsError::PathEscaped {
                path: input.to_owned(),
            });
        };
        if self.root_mode(root) != Some(RootMode::Rw) {
            return Err(FsError::Forbidden {
                path: input.to_owned(),
            });
        }
        let parent = canonical
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| FsError::invalid_params("path", "must name a file below a root"))?;
        Ok(WriteTarget {
            canonical,
            parent,
            exists: true,
            root: root.to_path_buf(),
            missing_dirs: Vec::new(),
        })
    }

    /// Classifies a missing target through its nearest existing ancestor.
    fn classify_missing_write(
        &self,
        input: &str,
        candidate: &Path,
    ) -> Result<WriteTarget, FsError> {
        let parent = candidate.parent().ok_or_else(|| FsError::PathEscaped {
            path: input.to_owned(),
        })?;
        let file_name = candidate.file_name().ok_or_else(|| FsError::PathEscaped {
            path: input.to_owned(),
        })?;

        // `file_name` never yields `.` or `..`, but keep the check explicit:
        // spec 50 §3.1 allows only ordinary names in the missing suffix.
        if file_name == "." || file_name == ".." {
            return Err(FsError::PathEscaped {
                path: input.to_owned(),
            });
        }

        let mut missing_names = Vec::new();
        let mut cursor = Some(parent);
        let ancestor = loop {
            let dir = cursor.ok_or_else(|| FsError::PathEscaped {
                path: input.to_owned(),
            })?;
            match fs::canonicalize(dir) {
                Ok(canonical) => break canonical,
                Err(error)
                    if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) =>
                {
                    // An entry that exists here but cannot be canonicalized is
                    // a broken symlink. It is never created through.
                    if fs::symlink_metadata(dir).is_ok() {
                        return Err(FsError::invalid_params(
                            "path",
                            "must not resolve through a symbolic link with a missing target",
                        ));
                    }
                    let name = dir.file_name().ok_or_else(|| FsError::PathEscaped {
                        path: input.to_owned(),
                    })?;
                    if name == "." || name == ".." {
                        return Err(FsError::PathEscaped {
                            path: input.to_owned(),
                        });
                    }
                    missing_names.push(name.to_os_string());
                    cursor = dir.parent();
                }
                Err(error) => return Err(self.io_failure(input, &error)),
            }
        };

        let metadata = fs::metadata(&ancestor).map_err(|error| self.io_failure(input, &error))?;
        if !metadata.is_dir() {
            return Err(FsError::invalid_params(
                "path",
                "must have an existing directory as its parent",
            ));
        }

        let Some((root, _)) = self.root_and_relative(&ancestor) else {
            return Err(FsError::PathEscaped {
                path: input.to_owned(),
            });
        };
        if self.root_mode(root) != Some(RootMode::Rw) {
            return Err(FsError::Forbidden {
                path: input.to_owned(),
            });
        }
        let root = root.to_path_buf();

        let mut missing_dirs = Vec::with_capacity(missing_names.len());
        let mut dir = ancestor;
        for name in missing_names.iter().rev() {
            dir.push(name);
            missing_dirs.push(dir.clone());
        }
        Ok(WriteTarget {
            canonical: dir.join(file_name),
            parent: dir,
            exists: false,
            root,
            missing_dirs,
        })
    }

    /// The configured mode of the canonical root `canonical_root`.
    fn root_mode(&self, canonical_root: &Path) -> Option<RootMode> {
        self.canonical
            .iter()
            .position(|root| root == canonical_root)
            .and_then(|index| self.roots.get(index))
            .map(|root| root.mode)
    }

    /// Maps an I/O error during resolution to the normalized failure.
    fn io_failure(&self, input: &str, error: &std::io::Error) -> FsError {
        if error.kind() == ErrorKind::PermissionDenied {
            FsError::Forbidden {
                path: input.to_owned(),
            }
        } else {
            FsError::Io {
                path: input.to_owned(),
                detail: error.to_string(),
            }
        }
    }

    /// Maps a failed `mkdir` to the normalized failure.
    fn mkdir_failure(&self, dir: &Path, error: &std::io::Error) -> FsError {
        if is_capability_escape(error) {
            return FsError::PathEscaped {
                path: dir.to_string_lossy().into_owned(),
            };
        }
        match error.kind() {
            ErrorKind::PermissionDenied => FsError::Forbidden {
                path: dir.to_string_lossy().into_owned(),
            },
            _ => FsError::WriteFailed {
                path: dir.to_string_lossy().into_owned(),
                phase: "mkdir".to_owned(),
            },
        }
    }

    /// The base a relative input joins: the canonical cwd when it is inside a
    /// root, otherwise the primary root.
    fn resolve_base(&self, cwd: &Path) -> PathBuf {
        if let Ok(canonical) = fs::canonicalize(cwd)
            && self.contains(&canonical)
        {
            return canonical;
        }
        self.primary()
            .map_or_else(|| self.canonical[0].clone(), Path::to_path_buf)
    }

    /// Maps a failed canonicalization to the normalized failure.
    fn failure(
        &self,
        input: &str,
        candidate: &Path,
        error: &std::io::Error,
        allow_external: bool,
    ) -> Result<ResolvedPath, FsError> {
        match error.kind() {
            std::io::ErrorKind::NotFound => self.classify_missing(input, candidate, allow_external),
            std::io::ErrorKind::PermissionDenied => Err(FsError::Forbidden {
                path: input.to_owned(),
            }),
            _ => Err(FsError::Io {
                path: input.to_owned(),
                detail: error.to_string(),
            }),
        }
    }

    /// Classifies a missing candidate through its nearest existing ancestor.
    fn classify_missing(
        &self,
        input: &str,
        candidate: &Path,
        allow_external: bool,
    ) -> Result<ResolvedPath, FsError> {
        let inside = allow_external
            || nearest_existing(candidate).is_some_and(|ancestor| self.contains(&ancestor));
        if inside {
            Err(FsError::NotFound {
                path: input.to_owned(),
            })
        } else {
            Err(FsError::PathEscaped {
                path: input.to_owned(),
            })
        }
    }
}

/// Canonicalizes the nearest existing ancestor of `path`.
fn nearest_existing(path: &Path) -> Option<PathBuf> {
    let mut current = path.parent();
    while let Some(candidate) = current {
        if let Ok(canonical) = fs::canonicalize(candidate) {
            return Some(canonical);
        }
        current = candidate.parent();
    }
    None
}

/// Maps a failed canonicalization of a final symlink to the normalized error.
///
/// A broken link is [`FsError::InvalidParams`]: the write must not replace the
/// link with a regular file, and must not treat it as a missing target.
fn symlink_failure(input: &str, error: &std::io::Error) -> FsError {
    match error.kind() {
        ErrorKind::NotFound => {
            FsError::invalid_params("path", "must not be a symbolic link with a missing target")
        }
        ErrorKind::PermissionDenied => FsError::Forbidden {
            path: input.to_owned(),
        },
        _ => FsError::Io {
            path: input.to_owned(),
            detail: error.to_string(),
        },
    }
}

/// Whether `error` is `cap-std` refusing a path that left the capability root.
///
/// `cap-std` reports an escape as [`ErrorKind::PermissionDenied`] with a fixed
/// message, so the message is the only way to tell a swap-induced escape from
/// a real permission denial.
fn is_capability_escape(error: &std::io::Error) -> bool {
    error.kind() == ErrorKind::PermissionDenied
        && error.to_string().contains("outside of the filesystem")
}

/// Normalizes `.` and `..` lexically without touching the filesystem.
///
/// A `..` that would climb above an absolute root is retained, so the later
/// canonicalize check rejects the escape instead of silently clamping it.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                _ => out.push(".."),
            },
            other => out.push(other.as_os_str()),
        }
    }
    out
}
