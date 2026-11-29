//! File identity and post-read stability stamps (spec 49 §3.2).
//!
//! The identity detects a path being replaced between the pre-open check and
//! the handle check. The stamp detects a rewrite during the read. Unix uses
//! `dev`/`ino` and nanosecond times; Windows uses `same-file` handles and the
//! 100 ns metadata clocks.

use std::fs::{File, Metadata};
use std::io;
use std::path::Path;

/// Identifies one file independently of its path.
///
/// Two identities compare equal only when they name the same filesystem
/// object: `dev`/`ino` on Unix, a volume serial plus file index on Windows.
#[derive(Debug, PartialEq, Eq)]
pub struct FileIdentity(sys::PlatformIdentity);

/// The metadata snapshot compared before and after one read.
#[derive(Debug, PartialEq, Eq)]
pub struct FileStamp {
    /// The file's identity.
    pub identity: FileIdentity,
    /// The file size in bytes.
    pub size: u64,
    /// The modification time in platform units: nanoseconds on Unix, 100 ns
    /// ticks on Windows.
    pub mtime: i128,
    /// The change time on Unix and creation time on Windows, in the same
    /// platform units as [`FileStamp::mtime`].
    pub ctime: i128,
    /// The Unix permission bits, including the file type. Windows always
    /// reports 0.
    pub mode: u32,
}

impl FileIdentity {
    /// Reads the identity of the file a path currently names.
    ///
    /// # Errors
    ///
    /// Returns the underlying metadata or handle error.
    pub fn from_path(path: &Path) -> io::Result<Self> {
        sys::PlatformIdentity::from_path(path).map(Self)
    }

    /// Reads the identity of an open file handle.
    ///
    /// # Errors
    ///
    /// Returns the underlying metadata or handle error.
    pub fn from_file(file: &File) -> io::Result<Self> {
        sys::PlatformIdentity::from_file(file).map(Self)
    }
}

impl FileStamp {
    /// Reads a stamp for a path without following a final symbolic link.
    ///
    /// # Errors
    ///
    /// Returns the underlying metadata error. A non-regular file, including a
    /// symbolic link, is an [`io::ErrorKind::InvalidInput`] error.
    pub fn from_path(path: &Path) -> io::Result<Self> {
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        let identity = FileIdentity::from_path(path)?;
        Ok(Self::from_metadata(&metadata, identity))
    }

    /// Reads a stamp for an open file handle.
    ///
    /// # Errors
    ///
    /// Returns the underlying metadata or handle error.
    pub fn from_file(file: &File) -> io::Result<Self> {
        let metadata = file.metadata()?;
        let identity = FileIdentity::from_file(file)?;
        Ok(Self::from_metadata(&metadata, identity))
    }

    /// The Unix permission bits, including the file type; 0 on Windows.
    #[must_use]
    pub const fn mode(&self) -> u32 {
        self.mode
    }

    fn from_metadata(metadata: &Metadata, identity: FileIdentity) -> Self {
        let (mtime, ctime) = sys::times(metadata);
        Self {
            identity,
            size: sys::size(metadata),
            mtime,
            ctime,
            mode: sys::mode(metadata),
        }
    }
}

#[cfg(unix)]
mod sys {
    use std::fs::File;
    use std::io;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    pub(super) type PlatformIdentity = Identity;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct Identity {
        dev: u64,
        ino: u64,
    }

    impl Identity {
        pub(super) fn from_path(path: &Path) -> io::Result<Self> {
            let metadata = std::fs::symlink_metadata(path)?;
            if !metadata.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "not a regular file",
                ));
            }
            Ok(Self::from_metadata(&metadata))
        }

        pub(super) fn from_file(file: &File) -> io::Result<Self> {
            Ok(Self::from_metadata(&file.metadata()?))
        }

        fn from_metadata(metadata: &std::fs::Metadata) -> Self {
            Self {
                dev: metadata.dev(),
                ino: metadata.ino(),
            }
        }
    }

    pub(super) fn times(metadata: &std::fs::Metadata) -> (i128, i128) {
        (
            time(metadata.mtime(), metadata.mtime_nsec()),
            time(metadata.ctime(), metadata.ctime_nsec()),
        )
    }

    fn time(seconds: i64, nanos: i64) -> i128 {
        i128::from(seconds) * 1_000_000_000 + i128::from(nanos)
    }

    pub(super) fn size(metadata: &std::fs::Metadata) -> u64 {
        metadata.len()
    }

    pub(super) fn mode(metadata: &std::fs::Metadata) -> u32 {
        metadata.mode()
    }
}

#[cfg(windows)]
mod sys {
    use std::fs::File;
    use std::io;
    use std::os::windows::fs::MetadataExt;
    use std::path::Path;

    pub(super) type PlatformIdentity = Identity;

    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct Identity(same_file::Handle);

    impl Identity {
        pub(super) fn from_path(path: &Path) -> io::Result<Self> {
            same_file::Handle::from_path(path).map(Self)
        }

        pub(super) fn from_file(file: &File) -> io::Result<Self> {
            // `Handle::from_file` takes ownership, so the descriptor is cloned.
            same_file::Handle::from_file(file.try_clone()?).map(Self)
        }
    }

    pub(super) fn times(metadata: &std::fs::Metadata) -> (i128, i128) {
        (
            i128::from(metadata.last_write_time()),
            i128::from(metadata.creation_time()),
        )
    }

    pub(super) fn size(metadata: &std::fs::Metadata) -> u64 {
        metadata.file_size()
    }

    pub(super) fn mode(_metadata: &std::fs::Metadata) -> u32 {
        0
    }
}
