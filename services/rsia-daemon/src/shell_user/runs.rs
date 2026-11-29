//! The per-connection single-flight registry for user shell runs (spec 147).

use std::sync::Mutex;
use std::time::Duration;

use rsia_extension::CancelToken;
use rsia_protocol::UserShellRunId;
use tokio::task::JoinHandle;

use crate::sync::lock;

/// How long a closing connection waits for a cancelled run before aborting it.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// One connection's at-most-one active user shell run.
pub struct UserShellRuns {
    slot: Mutex<Option<ActiveUserShell>>,
}

struct ActiveUserShell {
    run_id: UserShellRunId,
    cancel: CancelToken,
    handle: Option<JoinHandle<()>>,
}

impl UserShellRuns {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            slot: Mutex::new(None),
        }
    }

    /// Takes the slot for `run_id`, or reports the running command.
    pub fn reserve(&self, run_id: UserShellRunId, cancel: CancelToken) -> bool {
        let mut slot = lock(&self.slot);
        if slot.is_some() {
            return false;
        }
        *slot = Some(ActiveUserShell {
            run_id,
            cancel,
            handle: None,
        });
        true
    }

    /// Records the task handle for a reserved run.
    pub fn attach(&self, run_id: UserShellRunId, handle: JoinHandle<()>) {
        let mut slot = lock(&self.slot);
        match slot.as_mut() {
            Some(active) if active.run_id == run_id => active.handle = Some(handle),
            // The connection shut the run down between reserve and attach;
            // abort instead of detaching a task that must not outlive it.
            _ => handle.abort(),
        }
    }

    /// Cancels the run named by `run_id`, reporting whether it was active.
    pub fn cancel(&self, run_id: UserShellRunId) -> bool {
        let slot = lock(&self.slot);
        let Some(active) = slot.as_ref() else {
            return false;
        };
        if active.run_id != run_id {
            return false;
        }
        active.cancel.cancel();
        true
    }

    /// Releases the slot when `run_id` still owns it.
    pub fn finish(&self, run_id: UserShellRunId) -> bool {
        let mut slot = lock(&self.slot);
        if slot.as_ref().is_some_and(|active| active.run_id == run_id) {
            slot.take();
            return true;
        }
        false
    }

    /// Cancels and joins the active run, aborting it after a short grace.
    pub async fn shutdown(&self) {
        let Some(mut active) = lock(&self.slot).take() else {
            return;
        };
        active.cancel.cancel();
        if let Some(mut handle) = active.handle.take()
            && tokio::time::timeout(SHUTDOWN_GRACE, &mut handle)
                .await
                .is_err()
        {
            handle.abort();
        }
    }
}

impl Default for UserShellRuns {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    #[tokio::test]
    async fn attaching_after_the_slot_is_gone_aborts_the_task() {
        let runs = UserShellRuns::new();
        let run_id = UserShellRunId::new();
        assert!(runs.reserve(run_id, CancelToken::new()));
        assert!(runs.finish(run_id));

        let ran = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&ran);
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            flag.store(true, Ordering::SeqCst);
        });
        runs.attach(run_id, handle);

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!ran.load(Ordering::SeqCst));
    }
}
