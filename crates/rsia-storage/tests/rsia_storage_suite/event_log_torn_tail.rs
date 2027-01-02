#![allow(dead_code, unused_imports)]
use crate::support;

use std::fs;
use std::path::{Path, PathBuf};

use rsia_core::{EventStore, StorageError};
use support::events::{reset, session, store};
use support::temp_dir;

fn session_dir(root: &Path) -> PathBuf {
    root.join(session().to_string())
}

#[test]
fn append_after_a_torn_tail_is_refused_and_writes_nothing() {
    let dir = temp_dir();
    let store = store(dir.path());
    store.append(reset(1)).unwrap();
    store.append(reset(2)).unwrap();
    let path = session_dir(dir.path()).join("events-000001.jsonl");
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(b"{\"id\":\"partial");
    fs::write(&path, bytes.clone()).unwrap();

    let error = store.append(reset(3)).unwrap_err();
    assert_eq!(error, StorageError::TornTail { path: path.clone() });
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn truncate_torn_tail_restores_appendability() {
    let dir = temp_dir();
    let store = store(dir.path());
    store.append(reset(1)).unwrap();
    store.append(reset(2)).unwrap();
    let path = session_dir(dir.path()).join("events-000001.jsonl");
    let mut bytes = fs::read(&path).unwrap();
    let clean_len = bytes.len();
    bytes.extend_from_slice(b"{\"id\":\"partial");
    fs::write(&path, bytes).unwrap();

    assert!(store.truncate_torn_tail(session()).unwrap());
    assert_eq!(fs::metadata(&path).unwrap().len(), clean_len as u64);
    assert!(!store.truncate_torn_tail(session()).unwrap());
    assert_eq!(store.append(reset(3)).unwrap(), 3);
    assert_eq!(store.read_from(session(), 1, 10).unwrap().len(), 3);
}

#[test]
fn a_fresh_session_has_nothing_to_truncate() {
    let dir = temp_dir();
    let store = store(dir.path());
    assert!(!store.truncate_torn_tail(session()).unwrap());
}
