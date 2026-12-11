//! The platform's directory and file primitives.
//!
//! [`PlatformFs`] is the only writer of the data root: every directory it
//! creates is private, and every file it writes lands atomically through a
//! sibling temporary file. The atomic write replaces the file contents by
//! rename; syncing the parent directory afterwards is best-effort, so crash
//! durability of the directory entry itself is not guaranteed.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use crate::paths::{FILE_MODE, ROOT_DIR_MODE};
use crate::paths::{LayoutError, io_error};

/// Distinguishes temporary files written by this process.
///
/// The process id alone is not enough: two threads writing one destination
/// would share a temporary inode, and the slower rename could publish a file
/// that is a mix of both writes.
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// The platform's directory and file primitives, restricted to what the data
/// root needs.
pub struct PlatformFs;

impl PlatformFs {
    /// Create a private directory at `path`.
    ///
    /// One directory only: the parent must already exist. An existing directory
    /// is accepted unchanged, so its mode is never narrowed. A path occupied by
    /// anything else is [`LayoutError::PathIsNotDirectory`].
    pub fn create_dir_private(path: &Path) -> Result<(), LayoutError> {
        match fs::metadata(path) {
            Ok(metadata) => {
                if metadata.is_dir() {
                    return Ok(());
                }
                return Err(LayoutError::PathIsNotDirectory {
                    path: path.to_path_buf(),
                });
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(path, error)),
        }
        create_private_dir(path)
    }

    /// Replace `path` with `bytes`, atomically.
    ///
    /// The bytes go to `.<file name>.tmp.<pid>.<n>` in the destination
    /// directory, where `<n>` is a process-wide counter, so two writers in one
    /// process never share a temporary file. The bytes are flushed to disk and
    /// renamed over the destination. The destination directory must already
    /// exist. The temporary file is removed on every failure path.
    ///
    /// The rename atomically replaces the destination's contents, so a reader
    /// never observes a partial file. The parent directory is synced after the
    /// rename on a best-effort basis and a sync failure is not reported: a
    /// failed write is only one whose bytes or rename failed. This means crash
    /// durability of the directory entry is not guaranteed; a crash immediately
    /// after a successful return may lose the rename, though never expose a
    /// partially written file.
    pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), LayoutError> {
        let parent = path.parent().ok_or_else(|| LayoutError::Io {
            path: path.to_path_buf(),
            detail: "path has no parent directory".to_owned(),
        })?;
        let file_name = path
            .file_name()
            .ok_or_else(|| LayoutError::Io {
                path: path.to_path_buf(),
                detail: "path has no file name".to_owned(),
            })?
            .to_string_lossy()
            .into_owned();
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp = parent.join(format!(
            ".{file_name}.tmp.{}.{sequence}",
            std::process::id()
        ));

        match write_temp(&temp, bytes) {
            Ok(()) => {}
            Err(error) => {
                remove_if_present(&temp);
                return Err(io_error(&temp, error));
            }
        }
        if let Err(error) = rename(&temp, path) {
            remove_if_present(&temp);
            return Err(io_error(path, error));
        }
        // The rename already replaced the destination. A directory fsync
        // failure can only weaken crash durability, not the current contents,
        // so it is not reported as a failed write: callers that keep an
        // in-memory mirror must not diverge from the file that now exists.
        let _ = sync_dir(parent);
        Ok(())
    }

    /// The permission bits of `path`, masked to `0o777`.
    #[cfg(unix)]
    pub fn mode(path: &Path) -> Result<u32, LayoutError> {
        use std::os::unix::fs::PermissionsExt;

        let metadata = fs::metadata(path).map_err(|error| io_error(path, error))?;
        Ok(metadata.permissions().mode() & 0o777)
    }

    /// Narrow the permission bits of `path` to `mode`.
    ///
    /// Windows has no POSIX mode bits, so it accepts this and changes nothing.
    #[cfg(unix)]
    pub fn set_permissions(path: &Path, mode: u32) -> Result<(), LayoutError> {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|error| io_error(path, error))
    }

    /// Narrow the permission bits of `path` to `mode`.
    ///
    /// Windows has no POSIX mode bits, so it accepts this and changes nothing.
    #[cfg(not(unix))]
    pub fn set_permissions(_path: &Path, _mode: u32) -> Result<(), LayoutError> {
        Ok(())
    }
}

/// Create `path` and every missing ancestor, privately from the moment each
/// exists.
///
/// Ancestors are visited root first so each parent exists before its child is
/// created. An already existing directory is accepted unchanged: the data root
/// and the directories beneath it are usually created at startup, and this
/// helper must not fail merely because the caller's parent already exists.
pub(crate) fn create_dir_all_private(path: &Path) -> Result<(), LayoutError> {
    let mut ancestors: Vec<&Path> = path.ancestors().collect();
    ancestors.reverse();
    for ancestor in ancestors {
        PlatformFs::create_dir_private(ancestor)?;
    }
    Ok(())
}

/// Open, fill, and flush the temporary file.
fn write_temp(temp: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(FILE_MODE);
    }
    let mut file = options.open(temp)?;
    // `mode` only applies when the file is created. A temporary file left by a
    // crashed process keeps its own mode through `truncate`, so restate it here.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        file.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
    }
    file.write_all(bytes)?;
    file.sync_all()
}

/// Rename `from` over `to`.
#[cfg(not(windows))]
fn rename(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

/// Rename `from` over `to`, retrying while Windows reports the destination busy.
#[cfg(windows)]
fn rename(from: &Path, to: &Path) -> io::Result<()> {
    let mut last = None;
    for attempt in 0..5 {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(error) => {
                last = Some(error);
                if attempt < 4 {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("rename failed without an error")))
}

/// Flush a directory entry to disk so the rename survives a crash.
#[cfg(unix)]
pub(crate) fn sync_dir(path: &Path) -> io::Result<()> {
    fs::File::open(path)?.sync_all()
}

/// Directory entry durability is not portable here.
#[cfg(not(unix))]
pub(crate) fn sync_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Remove a temporary file, ignoring a file that is already gone.
fn remove_if_present(path: &Path) {
    // The write already failed; a leftover temporary file is not worth
    // replacing the reported error with.
    let _ = fs::remove_file(path);
}

/// Create one directory whose mode is private from the moment it exists.
///
/// `DirBuilderExt::mode` is only the mode requested at creation: the process
/// umask is subtracted from it, so `umask 0177` turns `0700` into `0600`, a
/// directory without search permission that every later step would fail in.
/// The mode is therefore restated after creation, the way `write_atomic`
/// restates a file's mode.
#[cfg(unix)]
fn create_private_dir(path: &Path) -> Result<(), LayoutError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    fs::DirBuilder::new()
        .mode(ROOT_DIR_MODE)
        .create(path)
        .map_err(|error| io_error(path, error))?;
    if let Err(error) = fs::set_permissions(path, fs::Permissions::from_mode(ROOT_DIR_MODE)) {
        // Do not leave a directory behind that this call could not secure: a
        // later call would take it for a pre-existing root and accept it
        // unchanged, reporting no warning about it.
        let _ = fs::remove_dir(path);
        return Err(io_error(path, error));
    }
    Ok(())
}

/// Windows has no POSIX creation mode, and stable `std` exposes no portable way
/// to restate one: `fs::Permissions` carries only the read-only flag
/// (`Permissions::set_readonly`) and no ACL editing, so this branch creates the
/// directory and leaves its permissions alone. It inherits the ACL of the
/// directory that holds it, which is the recorded deviation for AC-4; per-user
/// ACL narrowing needs a Windows-specific crate and the Windows CI that feature
/// 19 defers to v2.
#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> Result<(), LayoutError> {
    fs::create_dir(path).map_err(|error| io_error(path, error))
}

#[cfg(test)]
mod tests {
    use super::PlatformFs;

    #[test]
    fn concurrent_writes_to_one_destination_never_tear() {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let target = Arc::new(dir.path().join("state.json"));
        let handles: Vec<_> = (0..8)
            .map(|index| {
                let target = Arc::clone(&target);
                std::thread::spawn(move || {
                    let payload = vec![b'a' + index; 64 * 1024];
                    PlatformFs::write_atomic(&target, &payload).unwrap();
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }

        let written = std::fs::read(&*target).unwrap();
        assert_eq!(written.len(), 64 * 1024);
        assert!(
            written.iter().all(|byte| *byte == written[0]),
            "the final file mixes two writers"
        );
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");
    }
}
