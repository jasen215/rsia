//! Filesystem-kind classification for the data root.
//!
//! Feature 19 refuses to start on a network mount, because SQLite and the lock
//! file are unsafe there. The mount table reports a filesystem type string per
//! mount point; [`classify`] maps that string to a coarse [`FsKind`].

use std::fmt;
#[cfg(target_os = "linux")]
use std::fs;
use std::path::{Path, PathBuf};

use crate::paths::LayoutError;

/// The coarse kind of a filesystem backing the data root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    /// A local disk. Startup is allowed.
    Local,
    /// A network mount. Startup is refused.
    Network,
    /// Not recognized. Startup is allowed, because an unknown type fails open.
    Unknown,
}

impl fmt::Display for FsKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Local => "local",
            Self::Network => "network",
            Self::Unknown => "unknown",
        };
        formatter.write_str(name)
    }
}

/// Classify a mount filesystem type string.
///
/// The comparison is case-insensitive and ignores surrounding whitespace. An
/// empty name is [`FsKind::Unknown`]; every name outside the network set is
/// [`FsKind::Local`].
pub fn classify(fs_type: &str) -> FsKind {
    let name = fs_type.trim().to_ascii_lowercase();
    if name.is_empty() {
        return FsKind::Unknown;
    }
    const NETWORK: &[&str] = &[
        "nfs",
        "nfs4",
        "cifs",
        "smb",
        "smbfs",
        "afpfs",
        "webdav",
        "davfs",
        "sshfs",
        "fuse.sshfs",
        "9p",
        "glusterfs",
        "ceph",
        "rclone",
        "fuse.rclone",
        "ncpfs",
        "afs",
        "coda",
    ];
    if NETWORK.contains(&name.as_str()) {
        FsKind::Network
    } else {
        FsKind::Local
    }
}

/// The platform's answer to "what filesystem backs this path".
///
/// The data root must not live on a network mount, but the mechanism that
/// answers the question differs per platform and cannot run in a unit test, so
/// [`ensure_local_filesystem`](super::super::ensure_local_filesystem) takes a
/// probe.
pub trait FsProbe {
    /// The coarse kind of the filesystem backing `path`.
    fn kind(&self, path: &Path) -> FsKind;
}

/// The probe a running daemon uses: the kernel's own view of the mount table.
pub struct SystemProbe;

impl FsProbe for SystemProbe {
    /// Read `/proc/self/mounts` and classify the longest mount covering `path`.
    #[cfg(target_os = "linux")]
    fn kind(&self, path: &Path) -> FsKind {
        match fs::read_to_string("/proc/self/mounts") {
            Ok(mounts) => match fs_type_from_mounts(&mounts, path) {
                Some(fs_type) => classify(&fs_type),
                None => FsKind::Unknown,
            },
            Err(_) => FsKind::Unknown,
        }
    }

    /// Ask `sysinfo` for the mounted disks and classify the longest mount
    /// covering `path`.
    #[cfg(target_os = "macos")]
    fn kind(&self, path: &Path) -> FsKind {
        let disks = sysinfo::Disks::new_with_refreshed_list();
        let disks = disks.list().iter().map(|disk| (disk.mount_point(), disk));
        match longest_cover(disks, path) {
            Some(disk) => classify(&disk.file_system().to_string_lossy()),
            None => FsKind::Unknown,
        }
    }

    /// Every other target answers "unknown", which lets startup proceed.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn kind(&self, _path: &Path) -> FsKind {
        FsKind::Unknown
    }
}

/// The filesystem type of the longest mount point covering `path`.
///
/// Accepts both mount-table shapes: the Linux `/proc/self/mounts` layout
/// `device mount-point fstype options dump pass` and the BSD/macOS layout
/// `<name> on <mount-point> (<fstype>, <options>...)`, which is recognized by a
/// literal `on` in the second field. Lines that match neither shape are ignored.
pub fn fs_type_from_mounts(mounts: &str, path: &Path) -> Option<String> {
    let mounts = mounts
        .lines()
        .filter_map(parse_mount_line)
        .map(|(mount_point, fs_type)| (Path::new(mount_point), fs_type));
    longest_cover(mounts, path).map(str::to_owned)
}

/// The payload of the longest mount point covering `path`.
///
/// A mount point covers `path` when it is a prefix of `path` by whole path
/// components, so `/mnt/nfs` covers `/mnt/nfs/a` but not `/mnt/nfsx`. The
/// longest covering mount point wins; on a tie the last candidate wins, as it
/// does for a later mount.
fn longest_cover<'a, T>(mounts: impl Iterator<Item = (&'a Path, T)>, path: &Path) -> Option<T> {
    let mut best: Option<(usize, T)> = None;
    for (mount_point, value) in mounts {
        if !path.starts_with(mount_point) {
            continue;
        }
        let depth = mount_point.components().count();
        if best
            .as_ref()
            .is_none_or(|(best_depth, _)| depth >= *best_depth)
        {
            best = Some((depth, value));
        }
    }
    best.map(|(_, value)| value)
}

/// The mount point and filesystem type of one mount-table line.
fn parse_mount_line(line: &str) -> Option<(&str, &str)> {
    let mut fields = line.split_whitespace();
    // The device, or the server and share of a network mount.
    fields.next()?;
    let second = fields.next()?;
    // BSD/macOS: `//server/share on /Volumes/share (smbfs, nodev)`.
    if second == "on" {
        let mount_point = fields.next()?;
        let field = fields.next()?;
        let fs_type = field.strip_prefix('(').unwrap_or(field);
        return Some((mount_point, fs_type.trim_end_matches([',', ')'])));
    }
    // Linux: `nfs4 /mnt/nfs nfs4 rw 0 0`.
    let fs_type = fields.next()?;
    Some((second, fs_type))
}

/// The deepest ancestor of `path` that is an existing directory.
///
/// The filesystem question is asked of a directory that exists: an unmounted
/// volume leaves a path whose own metadata cannot be read, and `ancestors()`
/// always ends at a root that can.
pub(in crate::paths) fn deepest_existing_ancestor(path: &Path) -> Result<PathBuf, LayoutError> {
    path.ancestors()
        .find(|ancestor| ancestor.is_dir())
        .map(Path::to_path_buf)
        .ok_or_else(|| LayoutError::Io {
            path: path.to_path_buf(),
            detail: "no ancestor directory exists".to_owned(),
        })
}

#[cfg(test)]
mod tests {
    use super::{FsKind, classify};

    #[test]
    fn network_filesystems_are_recognized() {
        for name in [
            "nfs",
            "nfs4",
            "cifs",
            "smb",
            "smbfs",
            "afpfs",
            "webdav",
            "davfs",
            "sshfs",
            "fuse.sshfs",
            "9p",
            "glusterfs",
            "ceph",
            "rclone",
            "fuse.rclone",
            "ncpfs",
            "afs",
            "coda",
        ] {
            assert_eq!(classify(name), FsKind::Network, "{name}");
        }
    }

    #[test]
    fn local_filesystems_are_recognized() {
        for name in [
            "apfs", "hfs", "ext4", "xfs", "btrfs", "zfs", "tmpfs", "overlay",
        ] {
            assert_eq!(classify(name), FsKind::Local, "{name}");
        }
        assert_eq!(classify("NFS4"), FsKind::Network);
        assert_eq!(classify("apfs "), FsKind::Local);
    }

    #[test]
    fn an_empty_or_unknown_name_is_unknown() {
        assert_eq!(classify(""), FsKind::Unknown);
        assert_eq!(classify("   "), FsKind::Unknown);
    }
}
