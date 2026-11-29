//! The atomic commit protocol shared by `fs.write` and `fs.edit`
//! (spec 50 §3.4).
//!
//! The new content is written to a temp file in the target's parent directory,
//! fsynced, and renamed over the target. The old content stays visible until
//! the rename, and any failure before it leaves the old file untouched and
//! removes the temp.

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};

use super::super::error::FsError;
use super::super::path::WriteTarget;
use super::super::platform::FileStamp;
use super::super::types::WriteOperation;

/// How many distinct temp names one create tries before giving up.
const TEMP_NAME_ATTEMPTS: u32 = 8;

/// One commit request: the resolved target, the exact bytes, and the hashes
/// used for the no-op short circuit and the stamp recheck.
#[derive(Debug)]
pub struct CommitRequest<'a> {
    /// The target resolved by [`crate::tools::fs::FsRoots::resolve_write`].
    pub target: &'a WriteTarget,
    /// The exact bytes to commit.
    pub bytes: &'a [u8],
    /// The hash of [`CommitRequest::bytes`].
    pub new_hash: &'a str,
    /// The hash of the target's current content, when it was read.
    pub current_hash: Option<&'a str>,
    /// The stamp taken before the write started; `None` means the target did
    /// not exist.
    pub stamp: Option<FileStamp>,
}

/// What a successful commit did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitOutcome {
    /// `Unchanged`, `Create`, or `Update`.
    pub operation: WriteOperation,
    /// The bytes committed; zero for [`WriteOperation::Unchanged`].
    pub bytes_written: usize,
    /// Whether the directory fsync was skipped or failed.
    pub durability_degraded: bool,
}

/// Test and production seams inside a commit.
///
/// The hooks observe the state between the protocol's steps. They cannot abort
/// a commit; a panic in a hook propagates to the caller.
pub trait CommitHooks: Send + Sync {
    /// Runs before the parent directory is rechecked and the temp is created.
    fn before_temp_create(&self, _target: &Path) {}

    /// Runs after the temp is written and fsynced, before the rechecks.
    fn after_temp_written(&self, _target: &Path) {}

    /// Runs after the target recheck, immediately before the rename.
    fn before_rename(&self, _target: &Path) {}
}

/// A [`CommitHooks`] implementation that does nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoCommitHooks;

impl CommitHooks for NoCommitHooks {}

/// Commits `request` through a temp file and an atomic rename.
///
/// The short circuit on an identical hash returns [`WriteOperation::Unchanged`]
/// before any temp file or hook runs. Every failure before the rename removes
/// the temp and leaves the old target in place. A failed directory fsync after
/// the rename is reported through `durability_degraded` instead of an error.
///
/// # Errors
///
/// Returns [`FsError::PathEscaped`] when the parent is swapped away from its
/// resolved path, [`FsError::StaleRead`] when the target changed after its
/// stamp, [`FsError::StorageFull`] when the temp cannot be created for lack of
/// space, [`FsError::TargetBusy`] when a Windows rename exhausts its retries,
/// and [`FsError::WriteFailed`] for any other failed phase.
pub fn commit(
    request: CommitRequest<'_>,
    hooks: &dyn CommitHooks,
) -> Result<CommitOutcome, FsError> {
    let target = request.target;
    let path = display(target);

    if request.current_hash == Some(request.new_hash) {
        return Ok(CommitOutcome {
            operation: WriteOperation::Unchanged,
            bytes_written: 0,
            durability_degraded: false,
        });
    }

    hooks.before_temp_create(&target.canonical);

    recheck_parent(target)?;
    let dir = Dir::open_ambient_dir(&target.parent, ambient_authority())
        .map_err(|error| temp_create_failure(&path, &error))?;

    let (name, mut file) = create_temp(&dir, target, &path)?;
    let mut guard = TempGuard::new(&dir, name.clone(), path.clone());

    file.write_all(request.bytes)
        .map_err(|_| write_failure(&path, "temp_write"))?;
    file.sync_all()
        .map_err(|_| write_failure(&path, "temp_fsync"))?;

    // Restore the old mode after the data is in the file: writing clears the
    // setuid and setgid bits, so setting them at create time would not keep an
    // update's mode intact. A create keeps the umask-derived mode.
    #[cfg(unix)]
    if let Some(stamp) = request.stamp.as_ref() {
        use cap_std::fs::{Permissions, PermissionsExt as _};
        file.set_permissions(Permissions::from_mode(stamp.mode() & 0o7777))
            .map_err(|_| write_failure(&path, "temp_mode"))?;
    }

    drop(file);

    hooks.after_temp_written(&target.canonical);

    recheck_parent(target)?;
    recheck_target(target, request.stamp.as_ref(), &path)?;

    hooks.before_rename(&target.canonical);

    rename_bounded(&target.parent.join(&name), &target.canonical, &path)?;
    guard.defuse();

    Ok(CommitOutcome {
        operation: if request.stamp.is_none() {
            WriteOperation::Create
        } else {
            WriteOperation::Update
        },
        bytes_written: request.bytes.len(),
        durability_degraded: fsync_parent(&target.parent),
    })
}

/// The canonical target path as the error details carry it.
fn display(target: &WriteTarget) -> String {
    target.canonical.to_string_lossy().into_owned()
}

/// Re-canonicalizes the parent and requires it to still be the resolved
/// directory, inside the owning root.
fn recheck_parent(target: &WriteTarget) -> Result<(), FsError> {
    let escaped = || FsError::PathEscaped {
        path: display(target),
    };
    let canonical = fs::canonicalize(&target.parent).map_err(|_| escaped())?;
    if canonical != target.parent || !canonical.starts_with(&target.root) {
        return Err(escaped());
    }
    Ok(())
}

/// Confirms the target still matches the stamp taken before the write.
///
/// A missing target with no stamp is still missing and proceeds. Anything else
/// that cannot be confirmed unchanged fails closed as [`FsError::StaleRead`].
fn recheck_target(
    target: &WriteTarget,
    stamp: Option<&FileStamp>,
    path: &str,
) -> Result<(), FsError> {
    let stale = || FsError::StaleRead {
        path: path.to_owned(),
        current_hash: None,
    };
    match stamp {
        None => match FileStamp::from_path(&target.canonical) {
            Ok(_) => Err(stale()),
            Err(error) if missing(&error) => Ok(()),
            Err(_) => Err(stale()),
        },
        Some(old) => match FileStamp::from_path(&target.canonical) {
            Ok(current) if current == *old => Ok(()),
            Ok(_) | Err(_) => Err(stale()),
        },
    }
}

/// Whether `error` means the path does not exist.
fn missing(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// Creates `name` in the parent directory handle with exclusive create.
fn create_temp(
    dir: &Dir,
    target: &WriteTarget,
    path: &str,
) -> Result<(PathBuf, cap_std::fs::File), FsError> {
    let file_name = target
        .canonical
        .file_name()
        .ok_or_else(|| write_failure(path, "temp_create"))?;

    for _ in 0..TEMP_NAME_ATTEMPTS {
        let mut name = file_name.to_os_string();
        name.push(format!(".rsia-{}.tmp", temp_suffix()));

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            // Updates get their exact old mode after the write; a create keeps
            // the umask-sensitive 0o666.
            options.mode(0o666);
        }

        match dir.open_with(&name, &options) {
            Ok(file) => {
                return Ok((PathBuf::from(name), file));
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(temp_create_failure(path, &error)),
        }
    }

    Err(write_failure(path, "temp_create"))
}

/// Maps a failed temp creation to the normalized failure.
fn temp_create_failure(path: &str, error: &io::Error) -> FsError {
    if is_storage_full(error) {
        FsError::StorageFull {
            path: path.to_owned(),
        }
    } else {
        write_failure(path, "temp_create")
    }
}

/// Whether the create failed because the filesystem is out of space.
#[cfg(unix)]
fn is_storage_full(error: &io::Error) -> bool {
    // ENOSPC
    error.raw_os_error() == Some(28)
}

/// Whether the create failed because the filesystem is out of space.
#[cfg(windows)]
fn is_storage_full(error: &io::Error) -> bool {
    // ERROR_HANDLE_DISK_FULL, ERROR_DISK_FULL
    matches!(error.raw_os_error(), Some(39 | 112))
}

/// Builds a [`FsError::WriteFailed`] for `phase`.
fn write_failure(path: &str, phase: &str) -> FsError {
    FsError::WriteFailed {
        path: path.to_owned(),
        phase: phase.to_owned(),
    }
}

/// Removes the temp through the open parent directory handle unless the rename
/// succeeded.
///
/// Removing through the handle, not the path, keeps cleanup correct when the
/// parent is renamed during the commit.
struct TempGuard<'a> {
    dir: &'a Dir,
    name: PathBuf,
    path: String,
    armed: bool,
}

impl<'a> TempGuard<'a> {
    fn new(dir: &'a Dir, name: PathBuf, path: String) -> Self {
        Self {
            dir,
            name,
            path,
            armed: true,
        }
    }

    fn defuse(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Err(error) = self.dir.remove_file(&self.name) {
            tracing::warn!(
                path = %self.path,
                error = %error,
                "failed to remove the write temp file"
            );
        }
    }
}

/// The outcome of a bounded rename, before it is mapped to [`FsError`].
enum RenameFailure {
    /// Windows reported the target as locked through every retry.
    #[cfg_attr(not(windows), allow(dead_code))]
    Busy,
    /// Any other rename failure.
    Other,
}

/// Renames `temp` over `target`.
#[cfg(not(windows))]
fn rename_bounded(temp: &Path, target: &Path, path: &str) -> Result<(), FsError> {
    fs::rename(temp, target).map_err(|_| rename_error(RenameFailure::Other, path))
}

/// Renames `temp` over `target`, retrying transient Windows sharing errors
/// with exponential backoff.
///
/// Standard `rename` has no `MOVEFILE_WRITE_THROUGH`, so a dangling directory
/// entry is possible; the parent fsync is skipped on Windows and
/// `durability_degraded` is always reported.
#[cfg(windows)]
fn rename_bounded(temp: &Path, target: &Path, path: &str) -> Result<(), FsError> {
    let mut delay = Duration::from_millis(1);
    for attempt in 0..=super::super::types::WINDOWS_RENAME_RETRY_LIMIT {
        match fs::rename(temp, target) {
            Ok(()) => return Ok(()),
            Err(error) if is_transient_rename(&error) => {
                if attempt == super::super::types::WINDOWS_RENAME_RETRY_LIMIT {
                    return Err(rename_error(RenameFailure::Busy, path));
                }
                std::thread::sleep(delay);
                delay = delay.saturating_mul(2);
            }
            Err(_) => return Err(rename_error(RenameFailure::Other, path)),
        }
    }
    Err(rename_error(RenameFailure::Busy, path))
}

/// Whether a Windows rename failed because the target is momentarily busy.
#[cfg(windows)]
fn is_transient_rename(error: &io::Error) -> bool {
    // ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, ERROR_BUSY
    matches!(error.raw_os_error(), Some(5 | 32 | 170))
        || error.kind() == io::ErrorKind::PermissionDenied
}

/// Maps a rename failure to the normalized error.
fn rename_error(failure: RenameFailure, path: &str) -> FsError {
    match failure {
        RenameFailure::Busy => FsError::TargetBusy {
            path: path.to_owned(),
        },
        RenameFailure::Other => write_failure(path, "rename"),
    }
}

/// Fsyncs the parent directory; `true` means durability is degraded.
#[cfg(unix)]
fn fsync_parent(parent: &Path) -> bool {
    match fs::File::open(parent) {
        Ok(dir) => dir.sync_all().is_err(),
        Err(_) => true,
    }
}

/// Windows has no directory fsync, so durability is always degraded.
#[cfg(not(unix))]
fn fsync_parent(_parent: &Path) -> bool {
    true
}

/// A counter making temp names unique within one process.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Sixteen lowercase hex digits derived from the process id, the clock, and a
/// process-local counter.
fn temp_suffix() -> String {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    hasher.write_u128(nanos);
    hasher.write_u64(TEMP_COUNTER.fetch_add(1, Ordering::Relaxed));
    format!("{:016x}", hasher.finish())
}
