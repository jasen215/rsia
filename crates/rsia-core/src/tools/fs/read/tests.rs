use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use sha2::{Digest, Sha256};

use rsia_extension::CancelToken;

use super::engine::hex;
use super::{ReadHooks, ReadRequest, read_file_with_hooks};
use crate::tools::fs::FsError;

fn request(path: &std::path::Path) -> ReadRequest {
    ReadRequest {
        path: path.to_path_buf(),
        start_line: None,
        end_line: None,
        range_requested: false,
        max_capture_bytes: 256 * 1024,
    }
}

fn hooks<'a>(after_identity: &'a dyn Fn(), after_chunk: &'a dyn Fn(u64)) -> ReadHooks<'a> {
    ReadHooks {
        after_identity,
        after_chunk,
    }
}

#[test]
fn replaced_between_identity_and_open_is_path_escaped() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    let replacement = tmp.path().join("b.txt");
    std::fs::write(&path, b"original").unwrap();
    std::fs::write(&replacement, b"replacement").unwrap();

    let read = AtomicBool::new(false);
    let identity = || {
        std::fs::rename(&replacement, &path).unwrap();
    };
    let chunk = |_: u64| read.store(true, Ordering::SeqCst);
    let err = read_file_with_hooks(
        &request(&path),
        &CancelToken::new(),
        &hooks(&identity, &chunk),
    )
    .unwrap_err();
    assert!(matches!(err, FsError::PathEscaped { .. }));
    assert!(!read.load(Ordering::SeqCst));
}

#[test]
#[cfg(unix)]
fn a_symlink_swapped_in_after_identity_is_path_escaped() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    let other = tmp.path().join("b.txt");
    std::fs::write(&path, b"original").unwrap();
    std::fs::write(&other, b"outside").unwrap();

    let read = AtomicBool::new(false);
    let identity = || {
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
    };
    let chunk = |_: u64| read.store(true, Ordering::SeqCst);
    let err = read_file_with_hooks(
        &request(&path),
        &CancelToken::new(),
        &hooks(&identity, &chunk),
    )
    .unwrap_err();
    assert!(matches!(err, FsError::PathEscaped { .. }));
    assert!(!read.load(Ordering::SeqCst));
}

#[test]
fn a_change_during_read_retries_once() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    let first = vec![b'a'; 300 * 1024];
    let second = vec![b'b'; 300 * 1024 + 7];
    std::fs::write(&path, &first).unwrap();

    let calls = AtomicUsize::new(0);
    let target = path.clone();
    let replacement = second.clone();
    let chunk = move |_: u64| {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            std::fs::write(&target, &replacement).unwrap();
        }
    };
    let out =
        read_file_with_hooks(&request(&path), &CancelToken::new(), &hooks(&|| {}, &chunk)).unwrap();
    assert_eq!(out.file_bytes, second.len() as u64);
    assert_eq!(out.content_hash, hex(&Sha256::digest(&second)));
    assert_eq!(out.raw, second[..256 * 1024]);
}

#[test]
fn two_changes_during_read_return_read_unstable() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    std::fs::write(&path, vec![b'a'; 300 * 1024]).unwrap();

    let calls = AtomicUsize::new(0);
    let target = path.clone();
    let chunk = move |_: u64| {
        let call = calls.fetch_add(1, Ordering::SeqCst);
        // Shrinking by one byte each time keeps EOF reachable while making
        // every post-read stamp differ from the one taken before the read.
        std::fs::write(&target, vec![b'x'; 300 * 1024 - call]).unwrap();
    };
    let err = read_file_with_hooks(&request(&path), &CancelToken::new(), &hooks(&|| {}, &chunk))
        .unwrap_err();
    assert!(matches!(err, FsError::ReadUnstable { .. }));
}

#[test]
fn cancel_after_the_first_chunk_returns_cancelled() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    std::fs::write(&path, vec![b'a'; 300 * 1024]).unwrap();

    let token = CancelToken::new();
    let pending = token.clone();
    let chunk = move |_: u64| pending.cancel();
    let err = read_file_with_hooks(&request(&path), &token, &hooks(&|| {}, &chunk)).unwrap_err();
    assert!(matches!(err, FsError::Cancelled));
}

#[test]
fn last_line_without_newline_is_counted_and_selectable() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    std::fs::write(&path, b"one\ntwo\nthree").unwrap();
    let mut req = request(&path);
    req.start_line = Some(3);
    req.range_requested = true;
    let out = read_file_with_hooks(&req, &CancelToken::new(), &hooks(&|| {}, &|_| {})).unwrap();
    assert_eq!(out.total_lines, 3);
    assert_eq!(out.raw, b"three");
    assert_eq!(out.selection.unwrap().end_line, 3);
}
