#![allow(dead_code, unused_imports)]
use crate::support;

use std::fs;
use std::sync::Arc;

use rsia_core::tools::fs::{FsError, FsListArgs, ListRequest, execute_fs_list, list_directory};
use rsia_extension::{CancelToken, Limits};
use rsia_protocol::ToolCallId;
use support::fs::{MemoryStore, config, ctx};

fn request(root: &std::path::Path) -> ListRequest {
    ListRequest {
        root: root.to_path_buf(),
        depth: 1,
        include_hidden: false,
        max_capture_bytes: 256 * 1024,
    }
}

#[test]
fn depth_one_lists_direct_children_directories_first() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("b.txt"), b"bb").unwrap();
    fs::write(tmp.path().join("a.txt"), b"a").unwrap();
    fs::create_dir(tmp.path().join("zdir")).unwrap();
    let out = list_directory(&request(tmp.path())).unwrap();
    assert_eq!(out.text, "dir\tzdir/\nfile\ta.txt\t1\nfile\tb.txt\t2\n");
}

#[test]
fn depth_two_descends_and_applies_the_ignore_set() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("sub/.git")).unwrap();
    fs::create_dir_all(tmp.path().join("sub/node_modules")).unwrap();
    fs::create_dir_all(tmp.path().join("sub/.rsia")).unwrap();
    fs::write(tmp.path().join("sub/keep.txt"), b"k").unwrap();
    let mut req = request(tmp.path());
    req.depth = 2;
    let out = list_directory(&req).unwrap();
    assert_eq!(out.text, "dir\tsub/\nfile\tsub/keep.txt\t1\n");
}

#[test]
fn hidden_names_are_skipped_unless_requested_but_the_ignore_set_stays() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join(".git")).unwrap();
    fs::write(tmp.path().join(".hidden"), b"h").unwrap();
    fs::write(tmp.path().join("shown"), b"s").unwrap();
    let mut req = request(tmp.path());
    req.include_hidden = true;
    let out = list_directory(&req).unwrap();
    assert_eq!(out.text, "file\t.hidden\t1\nfile\tshown\t1\n");
    assert!(!out.text.contains(".git"));
}

#[test]
#[cfg(unix)]
fn a_symlink_is_listed_as_a_link_with_its_own_length_and_not_followed() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("target"), b"0123456789").unwrap();
    std::os::unix::fs::symlink("target", tmp.path().join("link")).unwrap();
    let out = list_directory(&request(tmp.path())).unwrap();
    assert!(out.text.contains("symlink\tlink\n"));
}

#[test]
// Apple filesystems reject invalid UTF-8 byte names, so the fixture cannot
// be created there; the skip/count path is still exercised on other Unices.
#[cfg(all(unix, not(target_vendor = "apple")))]
fn an_invalid_utf8_name_is_skipped_and_counted() {
    use std::os::unix::ffi::OsStrExt;
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("ok"), b"k").unwrap();
    fs::write(
        tmp.path().join(std::ffi::OsStr::from_bytes(b"bad\xff")),
        b"x",
    )
    .unwrap();
    let out = list_directory(&request(tmp.path())).unwrap();
    assert_eq!(out.text, "file\tok\t1\n# skipped_non_utf8=1 unreadable=0\n");
}

#[test]
fn more_than_two_hundred_entries_stop_at_the_limit() {
    let tmp = tempfile::tempdir().unwrap();
    for i in 0..205 {
        fs::write(tmp.path().join(format!("f{i:03}")), b"x").unwrap();
    }
    let out = list_directory(&request(tmp.path())).unwrap();
    assert_eq!(out.text.lines().count(), 200);
    assert!(out.capture.capture_truncated);
    assert_eq!(out.capture.edge, rsia_extension::CaptureEdge::Head);
    assert!(!out.capture.bytes_seen_exact);
    assert!(out.capture.digest_partial);
}

#[test]
fn list_output_goes_through_46_and_marks_capture_truncation() {
    let tmp = tempfile::tempdir().unwrap();
    for i in 0..205 {
        fs::write(tmp.path().join(format!("f{i:03}")), b"x").unwrap();
    }
    let cfg = config(tmp.path(), Arc::new(MemoryStore::default()));
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let args = FsListArgs {
        path: None,
        depth: None,
        include_hidden: None,
        reason: None,
    };
    let out = execute_fs_list(&cfg, ToolCallId::new(), &args, &ctx(&limits, &cancel)).unwrap();
    assert!(out.output.contains("[truncated"));
    let meta = out.output_meta.unwrap();
    assert!(meta.capture_truncated);
    assert_eq!(meta.lines_kept, 0);
    assert_eq!(meta.next_start_line, None);
}

#[test]
fn byte_ceiling_never_emits_a_partial_line() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("aaaaaaaa"), b"x").unwrap();
    fs::write(tmp.path().join("bbbbbbbb"), b"x").unwrap();
    let mut req = request(tmp.path());
    req.max_capture_bytes = 20;
    let out = list_directory(&req).unwrap();
    assert_eq!(out.text.lines().count(), 1);
    assert!(out.text.ends_with('\n'));
    assert!(out.capture.capture_truncated);
}

#[cfg(unix)]
fn running_as_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|stdout| stdout.trim().parse::<u32>().ok())
        == Some(0)
}

#[test]
#[cfg(unix)]
fn unreadable_subdir_is_listed_but_not_descended() {
    use std::os::unix::fs::PermissionsExt;
    // A privileged process ignores the directory mode; nothing to observe.
    if running_as_root() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let locked = tmp.path().join("locked");
    fs::create_dir(&locked).unwrap();
    fs::write(locked.join("secret"), b"x").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let mut req = request(tmp.path());
    req.depth = 2;
    let out = list_directory(&req).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        out.text,
        "dir\tlocked/\n# skipped_non_utf8=0 unreadable=1\n"
    );
}

#[test]
#[cfg(unix)]
fn an_unreadable_root_is_forbidden() {
    use std::os::unix::fs::PermissionsExt;
    // A privileged process ignores the directory mode; nothing to observe.
    if running_as_root() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o000)).unwrap();
    let err = list_directory(&request(&root)).unwrap_err();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(err, FsError::Forbidden { .. }));
}
