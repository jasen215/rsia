#![allow(dead_code, unused_imports)]
use crate::support;

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use rsia_storage::paths::fs::{FsKind, FsProbe, fs_type_from_mounts};
use rsia_storage::paths::{LayoutError, ensure_local_filesystem};
use support::temp_dir;

struct FakeProbe {
    kind: FsKind,
    seen: RefCell<Vec<PathBuf>>,
}

impl FakeProbe {
    fn new(kind: FsKind) -> Self {
        Self {
            kind,
            seen: RefCell::new(Vec::new()),
        }
    }
}

impl FsProbe for FakeProbe {
    fn kind(&self, path: &Path) -> FsKind {
        self.seen.borrow_mut().push(path.to_path_buf());
        self.kind
    }
}

/// The probe is asked about the canonical form of the directory, because a
/// symlinked root sits on the mount that holds the link's target.
fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).expect("canonicalize")
}

#[test]
fn ac7_a_network_root_is_refused() {
    let dir = temp_dir();
    let root = dir.path().join("root");
    let probe = FakeProbe::new(FsKind::Network);

    let error = ensure_local_filesystem(&root, &probe).unwrap_err();
    assert_eq!(
        error,
        LayoutError::UnsupportedFilesystem {
            path: canonical(dir.path()),
            kind: FsKind::Network
        }
    );
    assert_eq!(error.exit_code(), 1);
}

#[test]
fn a_local_root_is_allowed() {
    let dir = temp_dir();
    assert_eq!(
        ensure_local_filesystem(&dir.path().join("root"), &FakeProbe::new(FsKind::Local)),
        Ok(())
    );
}

#[test]
fn an_unknown_kind_fails_open() {
    let dir = temp_dir();
    assert_eq!(
        ensure_local_filesystem(&dir.path().join("root"), &FakeProbe::new(FsKind::Unknown)),
        Ok(())
    );
}

#[test]
fn the_probe_sees_the_deepest_existing_ancestor() {
    let dir = temp_dir();
    let deep = dir.path().join("a").join("b").join("c");
    let probe = FakeProbe::new(FsKind::Local);
    ensure_local_filesystem(&deep, &probe).unwrap();
    assert_eq!(probe.seen.borrow().as_slice(), &[canonical(dir.path())]);
}

#[cfg(unix)]
#[test]
fn a_root_reached_through_a_symlink_is_probed_at_its_target() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir();
    let target = dir.path().join("mnt");
    std::fs::create_dir(&target).unwrap();
    let link = dir.path().join("link");
    symlink(&target, &link).unwrap();

    // The deepest existing ancestor of `<link>/root` is `<link>` itself. Probed
    // lexically it would answer for the local directory that holds the link, so
    // a link onto a network mount would be allowed; the canonical target is the
    // directory the mount table has to be asked about.
    let probe = FakeProbe::new(FsKind::Network);
    let error = ensure_local_filesystem(&link.join("root"), &probe).unwrap_err();
    assert_eq!(
        error,
        LayoutError::UnsupportedFilesystem {
            path: canonical(&target),
            kind: FsKind::Network
        }
    );
    assert_ne!(canonical(&target), link, "the link path is not the target");
    assert_eq!(probe.seen.borrow().as_slice(), &[canonical(&target)]);
}

#[test]
fn the_longest_mount_point_wins() {
    let mounts = "\
/dev/disk1 on / (apfs, local, journaled)
//server/share on /Volumes/share (smbfs, nodev)
nfs4 /mnt/nfs nfs4 rw 0 0
";
    assert_eq!(
        fs_type_from_mounts(mounts, Path::new("/mnt/nfs/a/b")),
        Some("nfs4".into())
    );
    assert_eq!(
        fs_type_from_mounts(mounts, Path::new("/Volumes/share/x")),
        Some("smbfs".into())
    );
    assert_eq!(
        fs_type_from_mounts(mounts, Path::new("/Users/u/.rsia")),
        Some("apfs".into())
    );
}

#[test]
fn a_mount_table_with_no_match_returns_none() {
    assert_eq!(fs_type_from_mounts("", Path::new("/nowhere")), None);
}
