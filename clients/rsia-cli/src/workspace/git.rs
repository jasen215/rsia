//! Git-root discovery for the resolver's fourth step (spec 40 §3).

use std::path::{Path, PathBuf};

/// The canonical directory holding the first `.git` entry at or above `cwd`.
///
/// `.git` may be a directory or a file (a worktree or submodule pointer). This
/// does not shell out to git.
#[must_use]
pub fn git_root(cwd: &Path) -> Option<PathBuf> {
    for directory in cwd.ancestors() {
        if directory.join(".git").exists() {
            return Some(
                std::fs::canonicalize(directory).unwrap_or_else(|_| directory.to_path_buf()),
            );
        }
    }
    None
}
