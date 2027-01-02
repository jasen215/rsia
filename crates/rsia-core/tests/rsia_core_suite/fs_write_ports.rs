#![allow(dead_code, unused_imports)]
//! The write-path ports: per-file locks and the lease contract (spec 50).

use crate::support;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rsia_core::tools::fs::{WriteLease, WriteLocks};
use rsia_protocol::{SessionId, Timestamp, WorkspaceId};
use support::fs::RecordingLease;

#[test]
fn the_same_path_returns_the_same_lock_handle() {
    let locks = WriteLocks::new();
    let path = Path::new("/ws/a.txt");
    assert!(Arc::ptr_eq(&locks.handle(path), &locks.handle(path)));
}

#[test]
fn different_paths_return_different_lock_handles() {
    let locks = WriteLocks::new();
    let first = locks.handle(Path::new("/ws/a.txt"));
    let second = locks.handle(Path::new("/ws/b.txt"));
    assert!(!Arc::ptr_eq(&first, &second));
}

#[test]
fn two_threads_on_one_handle_never_overlap() {
    let locks = WriteLocks::new();
    let handle = locks.handle(Path::new("/ws/a.txt"));
    let current = Arc::new(AtomicUsize::new(0));
    let max = Arc::new(AtomicUsize::new(0));

    let mut threads = Vec::new();
    for _ in 0..4 {
        let handle = Arc::clone(&handle);
        let current = Arc::clone(&current);
        let max = Arc::clone(&max);
        threads.push(std::thread::spawn(move || {
            let guard = handle.lock().unwrap();
            let now = current.fetch_add(1, Ordering::SeqCst) + 1;
            max.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(5));
            current.fetch_sub(1, Ordering::SeqCst);
            drop(guard);
        }));
    }
    for thread in threads {
        thread.join().unwrap();
    }

    assert_eq!(max.load(Ordering::SeqCst), 1);
    assert_eq!(current.load(Ordering::SeqCst), 0);
}

#[test]
fn a_test_lease_can_report_a_holder_and_expiry() {
    let holder = SessionId::new();
    let expected_expiry = Timestamp::from_millis(9_000);
    let lease = RecordingLease::denying(Some(holder), Some(expected_expiry));
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let session = SessionId::new();

    let failure = lease.acquire(workspace.clone(), None, session).unwrap_err();

    match failure {
        rsia_core::tools::fs::LeaseError::Busy {
            holder_session_id,
            expires_at,
        } => {
            assert_eq!(holder_session_id, Some(holder));
            assert_eq!(expires_at, Some(expected_expiry));
        }
        other => panic!("expected a busy lease, got {other:?}"),
    }
    assert_eq!(lease.acquired(), vec![(workspace, None, session)]);
}
