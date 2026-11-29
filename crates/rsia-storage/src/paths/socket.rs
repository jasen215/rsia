//! Socket path validation and single-instance socket preparation.
//!
//! The daemon binds its control socket under `run/`. A crashed process leaves
//! the socket file behind, and `bind` then fails on a path that exists, so
//! startup has to tell a live socket from a stale one without ever deleting
//! something it did not create. [`prepare_socket`] does exactly that: it removes
//! a socket nobody is listening on and refuses every other occupant.

use std::path::Path;

use super::fs::PlatformFs;
#[cfg(unix)]
use super::io_error;
use super::{LayoutError, SOCKET_MODE};

/// The longest socket path this platform accepts, in bytes.
///
/// A Unix `sun_path` is 104 bytes on macOS, and the trailing NUL is part of
/// that budget, so a path may be at most 103 bytes. Linux allows 108 with the
/// same arithmetic; the smaller limit is the portable one.
pub const MAX_SOCKET_PATH_BYTES: usize = 103;

/// What was found at the socket path by [`prepare_socket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketState {
    /// Nothing is at the path. Binding may proceed.
    Absent,
    /// A socket was at the path with no listener, and has been removed.
    Stale,
    /// A process is listening at the path. Nothing was removed.
    Live,
}

/// Reject a socket path that cannot be bound on this platform.
///
/// The check is on the encoded byte length, not the character count, because
/// the limit is a byte array in the kernel.
#[cfg(unix)]
pub fn check_socket_path(path: &Path) -> Result<(), LayoutError> {
    let len = path.as_os_str().len();
    if len > MAX_SOCKET_PATH_BYTES {
        return Err(LayoutError::SocketPathTooLong {
            len,
            max: MAX_SOCKET_PATH_BYTES,
        });
    }
    Ok(())
}

/// Reject a socket path that cannot be bound on this platform.
///
/// Windows has no `sun_path`, so there is no length to check here.
#[cfg(not(unix))]
pub fn check_socket_path(_path: &Path) -> Result<(), LayoutError> {
    Ok(())
}

/// Make the socket path bindable, removing a socket left by a dead process.
///
/// [`SocketState::Stale`] is the only state in which this function deletes
/// anything. A path occupied by a regular file, a directory, or a symlink is
/// [`LayoutError::SocketPathOccupied`] and is left untouched, because deleting
/// it would destroy data this process never created.
#[cfg(unix)]
pub fn prepare_socket(path: &Path) -> Result<SocketState, LayoutError> {
    use std::io;
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::UnixStream;

    check_socket_path(path)?;
    // One `symlink_metadata` covers both "nothing here" and "not a socket",
    // and it does not follow a symlink: a link to a socket, or a dangling link,
    // is an occupant to refuse rather than a socket to connect through.
    // `Path::exists` cannot do this, because it follows links and reports a
    // dangling one as absent.
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(SocketState::Absent);
        }
        Err(error) => return Err(io_error(path, error)),
    };
    if !metadata.file_type().is_socket() {
        return Err(LayoutError::SocketPathOccupied {
            path: path.to_path_buf(),
        });
    }
    match UnixStream::connect(path) {
        Ok(_) => Ok(SocketState::Live),
        // The socket vanished between the check and the connect.
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(SocketState::Absent),
        // The socket file has no listener: the owner is gone.
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
            std::fs::remove_file(path).map_err(|error| io_error(path, error))?;
            Ok(SocketState::Stale)
        }
        Err(error) => Err(io_error(path, error)),
    }
}

/// Make the socket path bindable, removing a socket left by a dead process.
///
/// Windows uses an AF_UNIX socket plus a loopback-TCP fallback with a one-time
/// token; both belong to feature 25, so until then any occupant is refused.
#[cfg(not(unix))]
pub fn prepare_socket(path: &Path) -> Result<SocketState, LayoutError> {
    check_socket_path(path)?;
    if path.exists() {
        return Err(LayoutError::SocketPathOccupied {
            path: path.to_path_buf(),
        });
    }
    Ok(SocketState::Absent)
}

/// Restrict the socket file to its owner.
pub fn set_socket_permissions(path: &Path) -> Result<(), LayoutError> {
    PlatformFs::set_permissions(path, SOCKET_MODE)
}
