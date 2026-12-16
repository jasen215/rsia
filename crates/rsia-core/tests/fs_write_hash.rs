#![allow(dead_code, unused_imports)]
//! Streaming hash and whole-file read for `fs.write` / `fs.edit` (spec 50 §3.3).

use std::sync::atomic::{AtomicUsize, Ordering};

use rsia_core::tools::fs::{
    FsError, WholeFile, WholeHooks, hash_bytes, line_count, read_whole_file_hashed,
    read_whole_file_hashed_with_hooks,
};
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn hash_bytes_matches_a_known_sha256() {
    assert_eq!(
        hash_bytes(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn line_count_matches_the_read_engine_rule() {
    assert_eq!(line_count(b""), 0);
    assert_eq!(line_count(b"a"), 1);
    assert_eq!(line_count(b"a\n"), 1);
    assert_eq!(line_count(b"a\nb"), 2);
    assert_eq!(line_count(b"\n\n"), 2);
}

#[test]
fn a_whole_file_read_hashes_and_returns_the_same_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("big.txt");
    // 200 KiB spans several WRITE_HASH_BUFFER_BYTES (64 KiB) chunks.
    let content: Vec<u8> = (0..200 * 1024)
        .map(|index| b'a' + (index % 26) as u8)
        .collect();
    std::fs::write(&path, &content).unwrap();

    let whole: WholeFile = read_whole_file_hashed(&path, 1024 * 1024).unwrap();

    assert_eq!(whole.hash, sha256_hex(&content));
    assert_eq!(whole.bytes, content);
    assert_eq!(whole.stamp.size, content.len() as u64);
}

#[test]
fn a_file_over_the_limit_is_invalid_params_with_the_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("five.txt");
    std::fs::write(&path, b"12345").unwrap();

    let error = read_whole_file_hashed(&path, 4).unwrap_err();

    match error {
        FsError::InvalidParams {
            field,
            message,
            details,
        } => {
            assert_eq!(field, "path");
            assert_eq!(message, "file exceeds the edit ceiling");
            assert_eq!(details["max_bytes"], 4);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn a_non_regular_file_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();

    let error = read_whole_file_hashed(tmp.path(), 1024).unwrap_err();

    match error {
        FsError::InvalidParams { field, .. } => assert_eq!(field, "path"),
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn one_change_during_the_read_retries_and_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("moving.txt");
    std::fs::write(&path, b"first version\n").unwrap();
    let final_content = b"second version, longer\n";

    let attempts = AtomicUsize::new(0);
    let hooks = WholeHooks {
        after_open: &|| {
            if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                std::fs::write(&path, final_content).unwrap();
            }
        },
    };

    let whole = read_whole_file_hashed_with_hooks(&path, 1024 * 1024, &hooks).unwrap();

    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(whole.bytes, final_content);
    assert_eq!(whole.hash, sha256_hex(final_content));
    assert_eq!(whole.stamp.size, final_content.len() as u64);
}

#[test]
fn two_changes_during_the_read_return_stale_read() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("churning.txt");
    std::fs::write(&path, b"zero\n").unwrap();

    let attempts = AtomicUsize::new(0);
    let hooks = WholeHooks {
        after_open: &|| {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            let content = if attempt == 0 {
                b"one, longer\n".as_slice()
            } else {
                b"two, longer still\n".as_slice()
            };
            std::fs::write(&path, content).unwrap();
        },
    };

    let error = read_whole_file_hashed_with_hooks(&path, 1024 * 1024, &hooks).unwrap_err();

    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    match error {
        FsError::StaleRead {
            path: reported,
            current_hash,
        } => {
            assert_eq!(reported, path.display().to_string());
            assert_eq!(current_hash, None);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}
