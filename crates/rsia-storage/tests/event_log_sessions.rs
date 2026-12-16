#![allow(dead_code, unused_imports)]
//! Coverage for listing the sessions present under an event log's root.
//!
//! The daemon's startup path must not scan directories itself, so the store
//! exposes the on-disk session set as a sorted, validated list.

#[test]
fn sessions_on_disk_lists_only_valid_directories_in_order() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("sessions");
    std::fs::create_dir_all(root.join("01JCE7Y8Z6QK4M2N8V3T5B9X1C")).unwrap();
    std::fs::create_dir_all(root.join("01JCE7Y8Z6QK4M2N8V3T5B9X1B")).unwrap();
    std::fs::create_dir_all(root.join("not-a-session")).unwrap();
    std::fs::write(root.join("file"), b"x").unwrap();
    let store = rsia_storage::JsonlEventStore::open(&root);
    let ids: Vec<String> = store
        .sessions_on_disk()
        .unwrap()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        ids,
        ["01JCE7Y8Z6QK4M2N8V3T5B9X1B", "01JCE7Y8Z6QK4M2N8V3T5B9X1C"]
    );
}

#[test]
fn a_missing_sessions_root_is_empty() {
    let temp = tempfile::tempdir().unwrap();
    let store = rsia_storage::JsonlEventStore::open(temp.path().join("absent"));
    assert!(store.sessions_on_disk().unwrap().is_empty());
}
