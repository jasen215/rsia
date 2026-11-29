//! The single-instance daemon lock.
//!
//! Feature 19 allows one daemon per data root. The lock is an advisory file
//! lock on `daemon.lock`, taken with `flock` on Unix. The file is never
//! removed: removing it while another process holds it would let a third
//! process lock the new inode and run a second daemon.
//!
//! The file contents are a [`LockInfo`] record so a refused starter can report
//! which process holds the lock without opening the socket.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(unix)]
use super::FILE_MODE;
use super::{DataPaths, LAYOUT_VERSION, now_millis};

/// What the lock holder writes into `daemon.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockInfo {
    /// Process id of the holder.
    pub pid: u32,
    /// When the holder started, in Unix milliseconds.
    pub started_at: i64,
    /// Version of the holding binary.
    pub version: String,
    /// The socket the holder is bound to.
    pub socket: PathBuf,
    /// The layout version the holder wrote.
    pub layout_version: u32,
}

impl LockInfo {
    /// Describe the current process as the lock holder.
    fn for_current_process(paths: &DataPaths) -> Self {
        Self {
            pid: std::process::id(),
            started_at: now_millis(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            socket: paths.socket.clone(),
            layout_version: LAYOUT_VERSION,
        }
    }
}

/// An acquired lock. Dropping it releases the lock and nothing else.
#[derive(Debug)]
pub struct LockGuard {
    file: File,
    info: LockInfo,
}

impl LockGuard {
    /// The record this guard wrote into the lock file.
    pub fn info(&self) -> &LockInfo {
        &self.info
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs4::FileExt::unlock(&self.file);
    }
}

/// Failure to acquire or read the lock.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LockError {
    /// Another process holds the lock. `info` is `None` when the holder's
    /// record cannot be parsed.
    #[error("the daemon lock at {} is held by another process", path.display())]
    Held {
        info: Option<LockInfo>,
        path: PathBuf,
    },
    /// The lock file exists but does not contain a valid record.
    #[error("the lock file at {} is corrupt", path.display())]
    Corrupt { path: PathBuf },
    /// The lock file cannot be read or written.
    #[error("permission denied: {}", path.display())]
    PermissionDenied { path: PathBuf },
    /// Any other I/O failure.
    #[error("i/o error at {}: {detail}", path.display())]
    Io { path: PathBuf, detail: String },
}

impl LockError {
    /// The process exit code for this error.
    ///
    /// A held lock is a normal refusing state, so it has its own code; every
    /// other failure is generic.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Held { .. } => 6,
            _ => 1,
        }
    }
}

/// Take the lock, or report the current holder.
///
/// Each call opens its own file descriptor: an advisory lock belongs to the
/// open file description, so a second acquisition from the same process is
/// refused exactly like one from another process.
///
/// A refused call touches nothing but the read side: the holder's file is not
/// written, truncated, or re-chmoded, because its owner is still using it.
pub fn acquire_lock(paths: &DataPaths) -> Result<LockGuard, LockError> {
    let path = &paths.lock;
    let mut file = open_lock_file(path)?;
    match fs4::FileExt::try_lock(&file) {
        Ok(()) => {}
        Err(fs4::TryLockError::WouldBlock) => {
            let info = read_holder_record(&mut file);
            return Err(LockError::Held {
                info,
                path: path.clone(),
            });
        }
        Err(fs4::TryLockError::Error(error)) => return Err(lock_error(path, error)),
    }

    // Only the holder narrows the file. Doing this before `try_lock` would
    // touch the holder's file on a refused call, and could turn a `Held` into
    // a permission error.
    narrow_to_private(&file, path)?;

    let info = LockInfo::for_current_process(paths);
    let bytes = serde_json::to_vec(&info).map_err(|error| LockError::Io {
        path: path.clone(),
        detail: error.to_string(),
    })?;
    write_record(&mut file, &bytes).map_err(|error| lock_error(path, error))?;
    Ok(LockGuard { file, info })
}

/// Read the lock record without taking the lock.
///
/// A missing or empty file is `Ok(None)`; unparsable content is
/// [`LockError::Corrupt`].
pub fn read_lock(paths: &DataPaths) -> Result<Option<LockInfo>, LockError> {
    let path = &paths.lock;
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(lock_error(path, error)),
    };
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| LockError::Corrupt { path: path.clone() })
}

/// Open the lock file read-write, creating it private if it is missing.
fn open_lock_file(path: &Path) -> Result<File, LockError> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(FILE_MODE);
    }
    options.open(path).map_err(|error| lock_error(path, error))
}

/// Restate the private mode on the file this process has just locked.
///
/// `OpenOptions::mode` only applies when the file is created, so a lock file
/// left at a looser mode by an older build would stay readable while it names
/// the process and socket that hold the root.
#[cfg(unix)]
fn narrow_to_private(file: &File, path: &Path) -> Result<(), LockError> {
    use std::os::unix::fs::PermissionsExt;

    file.set_permissions(fs::Permissions::from_mode(FILE_MODE))
        .map_err(|error| lock_error(path, error))
}

/// Windows has no POSIX mode to restate.
#[cfg(not(unix))]
fn narrow_to_private(_file: &File, _path: &Path) -> Result<(), LockError> {
    Ok(())
}

/// Parse the record another process wrote, or `None` if it is unusable.
fn read_holder_record(file: &mut File) -> Option<LockInfo> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Replace the lock file contents with `bytes` and flush them to disk.
fn write_record(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Map an I/O failure at `path` to a [`LockError`].
fn lock_error(path: &Path, error: io::Error) -> LockError {
    if error.kind() == io::ErrorKind::PermissionDenied {
        return LockError::PermissionDenied {
            path: path.to_path_buf(),
        };
    }
    LockError::Io {
        path: path.to_path_buf(),
        detail: error.to_string(),
    }
}
