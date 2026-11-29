//! A bounded runner for backend calls that may block indefinitely (spec 33 §3).

use std::sync::mpsc;
use std::time::Duration;

/// The upper bound on a single keychain read.
pub const KEYCHAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Runs `work` on a detached thread and waits at most `timeout` for it.
///
/// Returns `None` when the call times out or panics. A blocked platform call
/// cannot be cancelled, so the thread is abandoned instead, which keeps a
/// locked or hung backend from stalling the caller.
pub fn run_bounded<T: Send + 'static>(
    timeout: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        // A send failure means the receiver already timed out; ignore it.
        let _ = sender.send(work());
    });
    receiver.recv_timeout(timeout).ok()
}
