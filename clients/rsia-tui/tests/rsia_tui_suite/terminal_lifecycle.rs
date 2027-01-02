#![allow(dead_code, unused_imports)]
//! Terminal lifecycle: restore once on drop, panic, and process exit.
//!
//! Restore hooks are process-global, so the two hook tests serialise on a
//! local mutex. nextest already gives each test its own process; the mutex
//! keeps the suite correct under a plain `cargo test` too, where every test
//! shares one process.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use rsia_tui::{RestoreGuard, install_panic_hook, restore_process_terminal};

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn counting(calls: Arc<AtomicUsize>) -> impl Fn() + Send + Sync + 'static {
    move || {
        calls.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn drop_and_explicit_restore_run_once() {
    let calls = Arc::new(AtomicUsize::new(0));
    {
        let mut guard = RestoreGuard::new(counting(Arc::clone(&calls)));
        guard.restore();
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn the_panic_hook_restores_exactly_once() {
    let _serial = serial();
    let calls = Arc::new(AtomicUsize::new(0));
    install_panic_hook(counting(Arc::clone(&calls)));
    let result = std::panic::catch_unwind(|| panic!("boom"));
    assert!(result.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn process_exit_restores_exactly_once() {
    let _serial = serial();
    let calls = Arc::new(AtomicUsize::new(0));
    install_panic_hook(counting(Arc::clone(&calls)));
    restore_process_terminal();
    restore_process_terminal();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
