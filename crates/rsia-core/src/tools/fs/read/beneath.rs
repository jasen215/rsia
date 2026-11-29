//! Capability-rooted opens for `fs.read` (spec 49 §3.1-§3.2).
//!
//! A path is resolved once, before the read, and its canonical form decides
//! which workspace root owns it. The open then starts from that root's
//! directory handle and resolves the component-wise relative path beneath it
//! with `cap-std`. Intermediate components cannot be swapped for a symlink
//! that points outside the root: resolution refuses the escape, and the bytes
//! that are scanned come from the handle the resolution returned, never from a
//! second open by path.

use std::fs::File;
use std::io;
use std::path::Path;

use cap_std::ambient_authority;
use cap_std::fs::Dir;
use rsia_extension::CancelToken;

use crate::tools::fs::error::FsError;
use crate::tools::fs::platform::FileStamp;

use super::engine::{self, Attempt, Failure};
use super::{ReadHooks, ReadOutcome, ReadRequest};

/// Reads `relative` beneath the capability root `root`.
///
/// `relative` must be the component-wise path produced by
/// [`crate::tools::fs::FsRoots::root_and_relative`], so `parent` components are
/// already gone. `request.path` is only used for diagnostics; no filesystem
/// call reads it.
///
/// # Errors
///
/// Same as [`super::read_file`]. A path component that changed into a symlink
/// leading outside `root` is refused before any content is read.
pub fn read_file_beneath(
    root: &Path,
    relative: &Path,
    request: &ReadRequest,
    cancel: &CancelToken,
) -> Result<ReadOutcome, FsError> {
    super::validate_range(request)?;
    let hooks = ReadHooks {
        after_identity: &noop_identity,
        after_chunk: &noop_chunk,
    };
    match attempt(root, relative, request, cancel, &hooks) {
        Ok(outcome) => Ok(outcome),
        Err(Failure::Fatal(error)) => Err(error),
        Err(Failure::Unstable) => match attempt(root, relative, request, cancel, &hooks) {
            Ok(outcome) => Ok(outcome),
            Err(Failure::Fatal(error)) => Err(error),
            Err(Failure::Unstable) => Err(engine::unstable(&request.path)),
        },
    }
}

fn attempt(
    root: &Path,
    relative: &Path,
    request: &ReadRequest,
    cancel: &CancelToken,
    hooks: &ReadHooks<'_>,
) -> Attempt<ReadOutcome> {
    let file = open_beneath(root, relative)?;
    let stamp = FileStamp::from_file(&file)
        .map_err(|error| Failure::Fatal(resolution_failure(root, relative, &error)))?;
    engine::read_open_handle(file, stamp, request, cancel, hooks)
}

/// Opens `relative` through a directory handle for `root`.
///
/// The handle is the identity: there is no separate pre-open stat that could
/// describe a different file than the one opened. The non-blocking flag keeps a
/// named pipe from parking the call; the handle is rejected as non-regular
/// right after the open.
fn open_beneath(root: &Path, relative: &Path) -> Attempt<File> {
    // An empty relative path names the root itself, which is always a
    // directory. `cap-std` reports that as ENOENT, so reject it here where the
    // failure still means what spec 49 §3.2 requires: a directory is not a
    // regular file.
    if relative.as_os_str().is_empty() {
        return Err(Failure::Fatal(engine::non_regular()));
    }
    let dir = Dir::open_ambient_dir(root, ambient_authority())
        .map_err(|error| Failure::Fatal(resolution_failure(root, relative, &error)))?;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;

        options.custom_flags(NONBLOCK_FLAG);
    }
    let file = dir
        .open_with(relative, &options)
        .map_err(|error| Failure::Fatal(resolution_failure(root, relative, &error)))?
        .into_std();
    let metadata = file
        .metadata()
        .map_err(|error| Failure::Fatal(resolution_failure(root, relative, &error)))?;
    if !metadata.file_type().is_file() {
        return Err(Failure::Fatal(engine::non_regular()));
    }
    Ok(file)
}

/// Maps a capability resolution failure.
///
/// Only "missing" and "denied" keep their narrow meaning. Every other
/// resolution failure, including a directory where a file was expected, a
/// symlink loop, and a cross-device move, is reported as an escape: the path
/// the caller resolved is no longer the path the kernel would open, so no
/// content may be returned.
fn resolution_failure(root: &Path, relative: &Path, error: &io::Error) -> FsError {
    let path = root.join(relative).display().to_string();
    match error.kind() {
        io::ErrorKind::NotFound => FsError::NotFound { path },
        io::ErrorKind::PermissionDenied => FsError::Forbidden { path },
        _ => FsError::PathEscaped { path },
    }
}

fn noop_identity() {}

fn noop_chunk(_: u64) {}

#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
const NONBLOCK_FLAG: i32 = 0o4000; // O_NONBLOCK
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
const NONBLOCK_FLAG: i32 = 0x0004; // O_NONBLOCK

#[cfg(test)]
mod tests {
    use std::path::Path;

    use rsia_extension::CancelToken;

    use super::read_file_beneath;
    use crate::tools::fs::FsError;
    use crate::tools::fs::read::ReadRequest;

    fn request(path: &Path) -> ReadRequest {
        ReadRequest {
            path: path.to_path_buf(),
            start_line: None,
            end_line: None,
            range_requested: false,
            max_capture_bytes: 256 * 1024,
        }
    }

    #[test]
    fn an_empty_relative_path_is_a_directory_read() {
        let root = tempfile::tempdir().unwrap();
        let err = read_file_beneath(
            root.path(),
            Path::new(""),
            &request(root.path()),
            &CancelToken::new(),
        )
        .unwrap_err();
        assert!(
            matches!(err, FsError::InvalidParams { ref field, .. } if field == "path"),
            "unexpected {err:?}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn a_swapped_intermediate_symlink_never_reaches_outside_content() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("sub")).unwrap();
        std::fs::write(root.path().join("sub/file"), b"inside").unwrap();
        std::fs::write(outside.path().join("file"), b"outside").unwrap();

        // The swap happens before the call, so resolution is deterministic.
        std::fs::remove_dir_all(root.path().join("sub")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("sub")).unwrap();

        let canonical = std::fs::canonicalize(root.path().join("sub/file")).unwrap();
        let err = read_file_beneath(
            root.path(),
            Path::new("sub/file"),
            &request(&canonical),
            &CancelToken::new(),
        )
        .unwrap_err();
        assert!(
            matches!(err, FsError::PathEscaped { .. } | FsError::Forbidden { .. }),
            "unexpected {err:?}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn a_swapped_final_symlink_never_reaches_outside_content() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("file"), b"outside").unwrap();
        std::os::unix::fs::symlink(outside.path().join("file"), root.path().join("link")).unwrap();

        let path = root.path().join("link");
        let err = read_file_beneath(
            root.path(),
            Path::new("link"),
            &request(&path),
            &CancelToken::new(),
        )
        .unwrap_err();
        assert!(
            matches!(err, FsError::PathEscaped { .. } | FsError::Forbidden { .. }),
            "unexpected {err:?}"
        );
    }
}
