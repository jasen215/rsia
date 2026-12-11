//! The single data root: resolution, permissions, layout metadata, lock, socket.
//!
//! Feature 19 pins every artifact under one root (`~/.rsia` on Unix,
//! `%LOCALAPPDATA%\rsia` on Windows) so an upgrade cannot split configuration
//! and data across `~/.config` and `~/.local/share`.
//!
//! [`DataPaths`] is a published interface. Features 20, 21, and 25 consume it,
//! so renaming a field is a breaking change; add a field instead. Removal
//! happens only when a contract change schedules it, as with `agents` in spec
//! 34.2.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

mod ensure;
pub mod fs;

mod layout;
mod lock;
mod resolve;
mod socket;

pub use ensure::{
    LayoutWarning, ensure_dirs, ensure_local_filesystem, ensure_local_filesystem_with_default,
};
pub use fs::{FsKind, FsProbe, PlatformFs, SystemProbe};
pub use layout::{
    LAYOUT_META_FILE, LayoutMeta, LayoutStatus, check_or_migrate, check_or_migrate_at,
    read_layout_meta, write_layout_meta,
};
pub use lock::{LockError, LockGuard, LockInfo, acquire_lock, read_lock};
pub use resolve::{resolve, resolve_with};
pub use socket::{
    MAX_SOCKET_PATH_BYTES, SocketState, check_socket_path, prepare_socket, set_socket_permissions,
};

/// Mode for the root and every directory created below it on POSIX.
pub const ROOT_DIR_MODE: u32 = 0o700;

/// Mode for a regular file the storage layer writes, on POSIX.
///
/// Every file under the root is private to its owner: a temporary file, the
/// lock record, and the layout stamp all name paths and processes the daemon
/// owns.
pub(crate) const FILE_MODE: u32 = 0o600;

/// Mode for the socket file on POSIX. A socket is a file, so it is no more
/// readable than the records beside it.
pub const SOCKET_MODE: u32 = FILE_MODE;

/// The layout version this binary writes and understands.
pub const LAYOUT_VERSION: u32 = 2;

/// Every path the storage layer writes, resolved under one root.
///
/// Field order is the publication order of the contract; [`Self::directories`]
/// follows it. Three fields are files (`db`, `lock`, `socket`); the other
/// eighteen, `root` included, are directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataPaths {
    pub root: PathBuf,
    pub db: PathBuf,
    pub lock: PathBuf,
    pub socket: PathBuf,
    pub sessions: PathBuf,
    pub blobs: PathBuf,
    pub snapshots: PathBuf,
    pub workspaces: PathBuf,
    pub presets: PathBuf,
    pub skills: PathBuf,
    pub cache: PathBuf,
    pub tmp: PathBuf,
    pub run: PathBuf,
    pub state: PathBuf,
    pub cron: PathBuf,
    pub runtime: PathBuf,
    pub logs: PathBuf,
    pub backups: PathBuf,
    pub quarantine: PathBuf,
    pub modules: PathBuf,
    pub lab: PathBuf,
}

impl DataPaths {
    /// Every directory in this layout, `root` first, then declaration order.
    pub fn directories(&self) -> Vec<&Path> {
        let mut directories = Vec::with_capacity(18);
        directories.push(self.root.as_path());
        directories.extend([
            self.sessions.as_path(),
            self.blobs.as_path(),
            self.snapshots.as_path(),
            self.workspaces.as_path(),
            self.presets.as_path(),
            self.skills.as_path(),
            self.cache.as_path(),
            self.tmp.as_path(),
            self.run.as_path(),
            self.state.as_path(),
            self.cron.as_path(),
            self.runtime.as_path(),
            self.logs.as_path(),
            self.backups.as_path(),
            self.quarantine.as_path(),
            self.modules.as_path(),
            self.lab.as_path(),
        ]);
        directories
    }

    /// The workspace list document: `workspaces/workspace_list.json`.
    pub fn workspace_list(&self) -> PathBuf {
        self.workspaces.join("workspace_list.json")
    }

    /// The workspace write authorization document:
    /// `state/workspace_write_authorizations.json`.
    pub fn workspace_write_authorizations(&self) -> PathBuf {
        self.state.join("workspace_write_authorizations.json")
    }

    /// The directory a workspace owns: `workspaces/<id>`.
    ///
    /// The workspace id is the directory name; every content file and
    /// subdirectory the workspace owns is composed from this path.
    pub fn workspace_dir(&self, id: rsia_protocol::WorkspaceId) -> PathBuf {
        self.workspaces.join(id.to_string())
    }

    /// The workspace's soul document: `workspaces/<id>/SOUL.md`.
    pub fn workspace_soul(&self, id: rsia_protocol::WorkspaceId) -> PathBuf {
        self.workspace_dir(id).join("SOUL.md")
    }

    /// The workspace's memory document: `workspaces/<id>/MEMORY.md`.
    pub fn workspace_memory(&self, id: rsia_protocol::WorkspaceId) -> PathBuf {
        self.workspace_dir(id).join("MEMORY.md")
    }

    /// The skill directory a workspace owns.
    ///
    /// The workspace id is the directory name; the layout is the one the
    /// daemon's skill cache and turn start both read.
    pub fn workspace_skills(&self, id: rsia_protocol::WorkspaceId) -> PathBuf {
        self.workspace_dir(id).join("skills")
    }

    /// Build the layout for a normalized root and socket.
    pub(crate) fn at(root: PathBuf, socket: PathBuf) -> Self {
        Self {
            db: root.join("rsia.db"),
            lock: root.join("daemon.lock"),
            socket,
            sessions: root.join("sessions"),
            blobs: root.join("blobs"),
            snapshots: root.join("snapshots"),
            workspaces: root.join("workspaces"),
            presets: root.join("presets"),
            skills: root.join("skills"),
            cache: root.join("cache"),
            tmp: root.join("tmp"),
            run: root.join("run"),
            state: root.join("state"),
            cron: root.join("cron"),
            runtime: root.join("runtime"),
            logs: root.join("logs"),
            backups: root.join("backups"),
            quarantine: root.join("quarantine"),
            modules: root.join("modules"),
            lab: root.join("lab"),
            root,
        }
    }
}

/// Which platform's path rules apply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Platform {
    /// POSIX rules: the root is a dot directory under the home directory.
    #[default]
    Unix,
    /// Windows rules: the root lives under local application data.
    Windows,
}

/// The environment path resolution depends on, captured so tests can inject it.
#[derive(Debug, Clone, Default)]
pub struct PlatformEnv {
    pub platform: Platform,
    pub home: Option<PathBuf>,
    pub local_app_data: Option<PathBuf>,
    pub rsia_home: Option<PathBuf>,
}

impl PlatformEnv {
    /// Read the current process environment.
    pub fn from_process() -> Self {
        Self {
            platform: if cfg!(windows) {
                Platform::Windows
            } else {
                Platform::Unix
            },
            home: home_dir(),
            local_app_data: local_app_data_dir(),
            rsia_home: std::env::var_os("RSIA_HOME").map(PathBuf::from),
        }
    }
}

/// The environment variable that names the home directory on this platform.
#[cfg(windows)]
const HOME_VARIABLE: &str = "USERPROFILE";
#[cfg(not(windows))]
const HOME_VARIABLE: &str = "HOME";

/// The home directory from the environment.
///
/// `HOME` on Unix and `USERPROFILE` on Windows, the two variables
/// `std::env::home_dir` reads. That function is still deprecated at the
/// workspace's minimum supported Rust version, so calling it would fail an
/// MSRV build under `-D warnings`; the variable is read directly instead.
///
/// The account database is not consulted: an unset variable answers `None` and
/// resolution reports [`LayoutError::NoBaseDirectory`] rather than guessing.
fn home_dir() -> Option<PathBuf> {
    env_path(HOME_VARIABLE)
}

/// The local application data directory, `%LOCALAPPDATA%` on Windows.
///
/// Unix resolves the root from the home directory, so this answers `None`
/// there. The platform crate that would also answer it, `directories`, depends
/// on `option-ext`, whose MPL-2.0 license is outside the allow list in
/// `deny.toml`, so the two variables this needs are read directly.
fn local_app_data_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        env_path("LOCALAPPDATA")
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// A directory named by an environment variable, with an empty value read as
/// unset: `VAR=` is a common way to spell "not configured".
fn env_path(variable: &str) -> Option<PathBuf> {
    non_empty_path(std::env::var_os(variable))
}

/// Turn an optional variable value into a path, treating an empty value as
/// unset.
fn non_empty_path(value: Option<OsString>) -> Option<PathBuf> {
    value.filter(|value| !value.is_empty()).map(PathBuf::from)
}

/// The current time in Unix milliseconds, saturating at `i64::MAX`.
///
/// Both the layout backup stamp and the lock record are wall-clock
/// milliseconds, and neither may fail on a clock set before the epoch.
fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

/// Map an I/O failure at `path` to a [`LayoutError`].
///
/// Every module that touches the tree reports failures this way, so the
/// permission case is spelled once.
fn io_error(path: &Path, error: io::Error) -> LayoutError {
    if error.kind() == io::ErrorKind::PermissionDenied {
        return LayoutError::PermissionDenied {
            path: path.to_path_buf(),
        };
    }
    LayoutError::Io {
        path: path.to_path_buf(),
        detail: error.to_string(),
    }
}

/// Command-line overrides for the resolved paths.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overrides {
    pub root: Option<PathBuf>,
    pub socket: Option<PathBuf>,
}

/// Failure to resolve, prepare, or validate the data root.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LayoutError {
    #[error("path must be absolute: {}", path.display())]
    RelativePath { path: PathBuf },
    #[error("path must not contain `..`: {}", path.display())]
    ParentEscape { path: PathBuf },
    #[error("cannot determine the home or local application data directory")]
    NoBaseDirectory,
    #[error("permission denied: {}", path.display())]
    PermissionDenied { path: PathBuf },
    #[error("i/o error at {}: {detail}", path.display())]
    Io { path: PathBuf, detail: String },
    #[error("expected a directory at {}", path.display())]
    PathIsNotDirectory { path: PathBuf },
    #[error("unsupported {kind} filesystem at {}", path.display())]
    UnsupportedFilesystem { path: PathBuf, kind: FsKind },
    #[error("layout version {found} is newer than the supported version {supported}")]
    LayoutTooNew { found: u32, supported: u32 },
    #[error("layout metadata is corrupt: {detail}")]
    LayoutMetaCorrupt { detail: String },
    #[error("socket path is {len} bytes, the maximum is {max}")]
    SocketPathTooLong { len: usize, max: usize },
    #[error("socket path is occupied by a non-socket file: {}", path.display())]
    SocketPathOccupied { path: PathBuf },
}

impl LayoutError {
    /// The process exit code for this error.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::RelativePath { .. } | Self::ParentEscape { .. } => 2,
            _ => 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::non_empty_path;

    #[test]
    fn an_empty_directory_variable_is_treated_as_unset() {
        assert_eq!(non_empty_path(None), None);
        assert_eq!(non_empty_path(Some(OsString::new())), None);
        assert_eq!(
            non_empty_path(Some(OsString::from("/home/u"))),
            Some(PathBuf::from("/home/u"))
        );
    }
}
