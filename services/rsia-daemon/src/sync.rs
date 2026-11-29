//! One mutex-locking convention for the crate.
//!
//! A poisoned lock means a previous holder panicked; every mutex here guards a
//! value that is still usable, so the daemon recovers the guard instead of
//! spreading the panic.

use std::sync::{Mutex, MutexGuard};

/// Lock `slot`, recovering the guard when the mutex is poisoned.
pub(crate) fn lock<T>(slot: &Mutex<T>) -> MutexGuard<'_, T> {
    slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}
