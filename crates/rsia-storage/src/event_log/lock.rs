//! The in-process half of the per-session write lock.
//!
//! Threads sharing one store serialize on a mutex and condvar; processes
//! serialize on the `events.lock` file in [`super::append`]. Both are taken
//! by `append` before it reads or writes the log.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::sync::MutexGuard;

use rsia_core::StorageError;
use rsia_protocol::SessionId;

use super::JsonlEventStore;
use super::segment::{SessionLayout, io_error};

/// Releases the advisory file lock on drop, on every return path.
pub(super) struct Unlock(pub(super) File);

impl Drop for Unlock {
    fn drop(&mut self) {
        let _ = fs4::FileExt::unlock(&self.0);
    }
}

/// Open and exclusively lock the session's advisory lock file.
pub(super) fn open_lock_file(layout: &SessionLayout<'_>) -> Result<File, StorageError> {
    let path = layout.lock_path();
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(&path)
        .map_err(|error| io_error(&path, error))?;
    fs4::FileExt::lock(&file).map_err(|error| io_error(&path, error))?;
    Ok(file)
}

/// Holds one session's in-process lock until dropped.
pub(super) struct SessionLock<'a> {
    locked: MutexGuard<'a, HashSet<SessionId>>,
    condvar: &'a std::sync::Condvar,
    session: SessionId,
}

impl Drop for SessionLock<'_> {
    fn drop(&mut self) {
        self.locked.remove(&self.session);
        self.condvar.notify_all();
    }
}

impl JsonlEventStore {
    /// Wait until no other thread in this store writes `session`.
    pub(super) fn lock_session(&self, session: SessionId) -> Result<SessionLock<'_>, StorageError> {
        let poisoned = || StorageError::Lock {
            detail: "session lock poisoned".to_owned(),
        };
        let mut locked = self.locked.lock().map_err(|_| poisoned())?;
        while locked.contains(&session) {
            locked = self.condvar.wait(locked).map_err(|_| poisoned())?;
        }
        locked.insert(session);
        Ok(SessionLock {
            locked,
            condvar: &self.condvar,
            session,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use rsia_protocol::SessionId;

    use super::JsonlEventStore;

    #[test]
    fn one_session_has_one_writer_at_a_time() {
        let store = Arc::new(JsonlEventStore::open(std::env::temp_dir()));
        let session = SessionId::new();
        let inside = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let store = Arc::clone(&store);
                let inside = Arc::clone(&inside);
                let peak = Arc::clone(&peak);
                std::thread::spawn(move || {
                    let _guard = store.lock_session(session).unwrap();
                    let now = inside.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(10));
                    inside.fetch_sub(1, Ordering::SeqCst);
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(peak.load(Ordering::SeqCst), 1);
    }
}
