#![allow(dead_code, unused_imports)]
use rsia_storage::blob::BlobStore;
use rsia_storage::paths::{DataPaths, Overrides, Platform, PlatformEnv, resolve_with};

fn paths() -> (tempfile::TempDir, DataPaths) {
    let temp = tempfile::tempdir().unwrap();
    let overrides = Overrides {
        root: Some(temp.path().to_path_buf()),
        socket: None,
    };
    let env = PlatformEnv {
        platform: Platform::Unix,
        home: None,
        local_app_data: None,
        rsia_home: None,
    };
    (temp, resolve_with(&overrides, &env).unwrap())
}

#[test]
fn put_is_content_addressed_and_deduplicates() {
    let (_temp, paths) = paths();
    let store = BlobStore::new(paths.clone());
    let first = store.put(b"hello").unwrap();
    let second = store.put(b"hello").unwrap();
    assert_eq!(first, second);
    assert_eq!(store.get(&first).unwrap(), b"hello");
    assert_eq!(store.hashes().unwrap(), vec![first]);
}

#[test]
fn get_reports_a_missing_blob() {
    let (_temp, paths) = paths();
    let store = BlobStore::new(paths);
    let hash = rsia_core::context::blob_of(b"absent");
    assert!(matches!(
        store.get(&hash),
        Err(rsia_core::StorageError::BlobNotFound { .. })
    ));
}

#[test]
fn get_rejects_a_corrupt_blob() {
    let (_temp, paths) = paths();
    let store = BlobStore::new(paths.clone());
    let hash = store.put(b"hello").unwrap();
    let hex = hash.as_str();
    std::fs::write(paths.blobs.join(&hex[..2]).join(hex), b"tampered").unwrap();
    assert!(matches!(
        store.get(&hash),
        Err(rsia_core::StorageError::BlobCorrupt { .. })
    ));
}

#[test]
fn hashes_lists_only_blob_files() {
    let (_temp, paths) = paths();
    let store = BlobStore::new(paths.clone());
    let hash = store.put(b"hello").unwrap();
    let dir = paths.blobs.join(&hash.as_str()[..2]);
    std::fs::write(dir.join("not-a-hash"), b"x").unwrap();
    assert_eq!(store.hashes().unwrap(), vec![hash]);
}

#[test]
fn delete_removes_only_the_named_blob() {
    let (_temp, paths) = paths();
    let store = BlobStore::new(paths);
    let first = store.put(b"one").unwrap();
    let second = store.put(b"two").unwrap();
    assert!(store.delete(&first).unwrap());
    assert!(!store.delete(&first).unwrap());
    assert!(store.get(&first).is_err());
    assert_eq!(store.get(&second).unwrap(), b"two");
}
