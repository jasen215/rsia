//! Creation of the data-root directory tree.
//!
//! [`ensure_dirs`] is the only place that creates the layout. It creates exactly
//! the directories [`DataPaths::directories`] lists and never the three file
//! paths, so a startup that stops after this step leaves no half-built database.
//!
//! One exception is the registry's internal-workspace registration: it creates
//! `<root>/workspaces/<id>` on demand because the root must be canonicalized
//! before the reserved-root check. That directory is still `0700`.

use std::fmt;
use std::path::Path;

#[cfg(unix)]
use super::ROOT_DIR_MODE;
use super::fs::{FsKind, FsProbe, PlatformFs, SystemProbe, deepest_existing_ancestor};
use super::{DataPaths, LayoutError};

/// A condition `ensure_dirs` repaired nothing for but must report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutWarning {
    /// The root already existed with permission bits wider than `0700`.
    ///
    /// The existing mode is reported rather than narrowed: another user may
    /// have chosen it deliberately, and silently chmoding a directory this
    /// process did not create is a surprise.
    PermissiveRoot { mode: u32 },
}

impl fmt::Display for LayoutWarning {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissiveRoot { mode } => write!(
                formatter,
                "data root {mode:04o} is wider than 0700; leaving it unchanged"
            ),
        }
    }
}

/// Create the root and every child directory with mode `0700`.
///
/// An existing directory is accepted unchanged, so the call is idempotent. The
/// root is examined only when it already existed; a root this call created is
/// `0700` by construction and produces no warning.
pub fn ensure_dirs(paths: &DataPaths) -> Result<Vec<LayoutWarning>, LayoutError> {
    let existed = paths.root.is_dir();
    PlatformFs::create_dir_private(&paths.root)?;
    for path in paths.directories().into_iter().skip(1) {
        PlatformFs::create_dir_private(path)?;
    }
    root_warnings(paths, existed)
}

/// Refuse a data root on a network filesystem.
///
/// The root's deepest existing ancestor is the directory the mount table is
/// asked about: a root that does not exist yet inherits the filesystem of the
/// directory that will hold it. That ancestor is canonicalized first, because a
/// root reached through a symlink sits on the filesystem that holds the link's
/// target, not on the one that holds the link: `~/data -> /mnt/nfs/rsia` must be
/// refused even though `~` is local. A path that cannot be canonicalized (a
/// dangling link, a parent without search permission) is probed lexically, which
/// is all that is left to ask about. [`FsKind::Local`] and [`FsKind::Unknown`]
/// both pass, because refusing an unrecognized type would lock out a platform
/// whose mount table this build cannot read.
pub fn ensure_local_filesystem<F: FsProbe>(root: &Path, probe: &F) -> Result<(), LayoutError> {
    let ancestor = deepest_existing_ancestor(root)?;
    let probed = std::fs::canonicalize(&ancestor).unwrap_or(ancestor);
    match probe.kind(&probed) {
        FsKind::Network => Err(LayoutError::UnsupportedFilesystem {
            path: probed,
            kind: FsKind::Network,
        }),
        FsKind::Local | FsKind::Unknown => Ok(()),
    }
}

/// Refuse a data root on a network filesystem, using the platform's own probe.
pub fn ensure_local_filesystem_with_default(root: &Path) -> Result<(), LayoutError> {
    ensure_local_filesystem(root, &SystemProbe)
}

/// Report a pre-existing root wider than `0700`.
#[cfg(unix)]
fn root_warnings(paths: &DataPaths, existed: bool) -> Result<Vec<LayoutWarning>, LayoutError> {
    if !existed {
        return Ok(Vec::new());
    }
    let mode = PlatformFs::mode(&paths.root)?;
    if mode & !ROOT_DIR_MODE == 0 {
        return Ok(Vec::new());
    }
    Ok(vec![LayoutWarning::PermissiveRoot { mode }])
}

/// Windows has no POSIX permission bits to widen.
#[cfg(not(unix))]
fn root_warnings(_paths: &DataPaths, _existed: bool) -> Result<Vec<LayoutWarning>, LayoutError> {
    Ok(Vec::new())
}
