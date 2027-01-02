#![allow(dead_code, unused_imports)]
//! Terminal restore guard: idempotent, drop-driven, panic-safe.

use rsia_tui::RestoreGuard;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn restore_is_called_once_and_repeats_are_idempotent() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let mut guard = RestoreGuard::new(move || {
        counter.fetch_add(1, Ordering::SeqCst);
    });
    guard.restore();
    guard.restore();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn dropping_an_unrestored_guard_calls_restore() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    {
        let _guard = RestoreGuard::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        });
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn a_panic_path_restores_once_and_leaves_no_raw_mode() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = RestoreGuard::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        panic!("simulated render failure");
    }));
    assert!(result.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
