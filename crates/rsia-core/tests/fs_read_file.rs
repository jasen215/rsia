#![allow(dead_code, unused_imports)]
use rsia_core::tools::fs::{FsError, ReadRequest, digest_current, read_file};
use rsia_extension::CancelToken;

fn request(path: &std::path::Path) -> ReadRequest {
    ReadRequest {
        path: path.to_path_buf(),
        start_line: None,
        end_line: None,
        range_requested: false,
        max_capture_bytes: 256 * 1024,
    }
}

#[test]
fn a_whole_read_counts_lines_hashes_the_file_and_captures_it() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    std::fs::write(&path, b"alpha\nbeta\n").unwrap();
    let out = read_file(&request(&path), &CancelToken::new()).unwrap();
    assert_eq!(out.total_lines, 2);
    assert_eq!(out.file_bytes, 11);
    assert_eq!(out.raw, b"alpha\nbeta\n");
    assert!(out.selection.is_none());
    assert_eq!(out.capture.bytes_seen, 11);
    assert!(out.capture.bytes_seen_exact);
    assert!(!out.capture.capture_truncated);
    assert_eq!(
        out.content_hash,
        "e49c81e2d2f84e259d40e2fb8192f3bcd198b355184845d76d8f58807d0d78ee"
    );
}

#[test]
fn last_line_without_newline_is_counted_and_selectable() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    std::fs::write(&path, b"one\ntwo\nthree").unwrap();
    let mut req = request(&path);
    req.start_line = Some(3);
    req.range_requested = true;
    let out = read_file(&req, &CancelToken::new()).unwrap();
    assert_eq!(out.total_lines, 3);
    assert_eq!(out.raw, b"three");
    assert_eq!(out.selection.unwrap().end_line, 3);
}

#[test]
fn digest_current_matches_the_read_hash() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    std::fs::write(&path, b"alpha\nbeta\n").unwrap();
    let out = read_file(&request(&path), &CancelToken::new()).unwrap();
    assert_eq!(digest_current(&path).unwrap(), out.content_hash);
}

#[test]
fn a_range_read_keeps_whole_file_hash_and_total_lines() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    std::fs::write(&path, b"1\n2\n3\n4\n").unwrap();
    let mut req = request(&path);
    req.start_line = Some(2);
    req.end_line = Some(3);
    req.range_requested = true;
    let out = read_file(&req, &CancelToken::new()).unwrap();
    assert_eq!(out.raw, b"2\n3\n");
    assert_eq!(out.total_lines, 4);
    assert_eq!(out.selection.unwrap().start_line, 2);
    assert_eq!(out.capture.bytes_seen, 4);
    assert!(out.capture.bytes_seen_exact);
}

#[test]
fn an_overlong_end_line_is_clamped() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    std::fs::write(&path, b"1\n2\n3").unwrap();
    let mut req = request(&path);
    req.start_line = Some(2);
    req.end_line = Some(99);
    req.range_requested = true;
    let out = read_file(&req, &CancelToken::new()).unwrap();
    assert_eq!(out.selection.unwrap().end_line, 3);
    assert_eq!(out.raw, b"2\n3");
}

#[test]
fn a_start_beyond_the_file_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    std::fs::write(&path, b"1\n2\n").unwrap();
    let mut req = request(&path);
    req.start_line = Some(5);
    req.range_requested = true;
    let err = read_file(&req, &CancelToken::new()).unwrap_err();
    assert!(matches!(err, FsError::InvalidParams { .. }));
}

#[test]
fn a_png_is_binary_with_a_fixed_summary_media_type() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.png");
    std::fs::write(&path, b"\x89PNG\r\n\x1a\n").unwrap();
    let out = read_file(&request(&path), &CancelToken::new()).unwrap();
    assert!(out.raw.is_empty());
    assert_eq!(out.binary.unwrap().media_type, "image/png");
    assert_eq!(out.content_hash.len(), 64);
}

#[test]
fn a_nul_in_the_sniff_window_marks_an_unknown_extension_binary() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.bin");
    std::fs::write(&path, b"abc\0def").unwrap();
    let out = read_file(&request(&path), &CancelToken::new()).unwrap();
    assert!(out.binary.is_some());
}

#[test]
fn binary_plus_a_range_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.png");
    std::fs::write(&path, b"\x89PNG\r\n\x1a\n").unwrap();
    let mut req = request(&path);
    req.start_line = Some(1);
    req.range_requested = true;
    let err = read_file(&req, &CancelToken::new()).unwrap_err();
    assert!(matches!(err, FsError::InvalidParams { .. }));
}

#[test]
fn capture_stops_at_the_ceiling_but_bytes_seen_is_the_whole_file() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    std::fs::write(&path, vec![b'a'; 300 * 1024]).unwrap();
    let out = read_file(&request(&path), &CancelToken::new()).unwrap();
    assert_eq!(out.raw.len(), 256 * 1024);
    assert_eq!(out.capture.bytes_seen, 300 * 1024);
    assert!(out.capture.bytes_seen_exact);
    assert!(out.capture.capture_truncated);
    assert_eq!(out.capture.edge, rsia_extension::CaptureEdge::Head);
    assert_eq!(
        out.capture.digest_scope,
        rsia_extension::DigestScope::CapturedStream
    );
}

#[test]
#[cfg(unix)]
fn a_fifo_is_rejected_without_blocking() {
    use std::os::unix::fs::FileTypeExt;
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("pipe");
    nix_like_mkfifo(&path);
    assert!(
        std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_fifo()
    );
    let err = read_file(&request(&path), &CancelToken::new()).unwrap_err();
    assert!(matches!(err, FsError::InvalidParams { .. }));
}

#[cfg(unix)]
fn nix_like_mkfifo(path: &std::path::Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn a_directory_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    let err = read_file(&request(tmp.path()), &CancelToken::new()).unwrap_err();
    assert!(matches!(err, FsError::InvalidParams { .. }));
}

#[test]
#[cfg(unix)]
fn a_unix_socket_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("sock");
    let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let err = read_file(&request(&path), &CancelToken::new()).unwrap_err();
    assert!(matches!(err, FsError::InvalidParams { .. }));
}

#[test]
fn cancellation_before_the_first_chunk_returns_cancelled() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    std::fs::write(&path, vec![b'a'; 1024]).unwrap();
    let token = CancelToken::new();
    token.cancel();
    let err = read_file(&request(&path), &token).unwrap_err();
    assert!(matches!(err, FsError::Cancelled));
}
