//! Shared state and status transitions for the resume driver.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rsia_protocol::{NotificationEnvelope, SessionId};
use tokio::sync::{mpsc, watch};

use crate::resume::pending::PendingSet;
use crate::resume::types::{ReplayWindow, ResumeOptions, ResumeStatus};

pub(crate) struct Core {
    pub session_id: SessionId,
    pub options: ResumeOptions,
    pub close_timeout: std::time::Duration,
    pub request_timeout: std::time::Duration,
    /// Status and the closed flag share one lock so `close` and a racing status
    /// write cannot interleave (see `set_status`/`mark_closed`).
    pub status: Mutex<StatusCell>,
    pub status_tx: watch::Sender<ResumeStatus>,
    pub closed_tx: watch::Sender<bool>,
    /// The latest attachment's replay window, published when the client parses
    /// `attachment.opened` (which it does not forward to consumers).
    pub replay_tx: watch::Sender<Option<ReplayWindow>>,
    /// The merged event stream's sender. `None` after shutdown, which closes
    /// `ResumeEvents` for good.
    pub events_tx: Mutex<Option<mpsc::Sender<NotificationEnvelope>>>,
    pub pending: Mutex<PendingSet>,
    pub last_seq: AtomicU64,
    pub epoch: AtomicU64,
    pub active: AtomicUsize,
    /// Per-client jitter seed so a herd of clients does not back off in
    /// lockstep. Derived from the session id and the clock at construction.
    pub backoff_seed: u64,
}

impl Core {
    pub fn set_status(&self, status: ResumeStatus) {
        let mut cell = self.status.lock().unwrap();
        // A racing driver path must not resurrect a non-`Closed` status after
        // `close` published it. Check, write, and publish under one lock: a
        // `send_replace` after the unlock could otherwise land after
        // `mark_closed`'s `Closed`, leaving watchers on a stale value.
        if cell.closed && status != ResumeStatus::Closed {
            return;
        }
        cell.status = status.clone();
        self.status_tx.send_replace(status);
    }

    /// Publish `Closed` atomically with respect to every status write.
    pub fn mark_closed(&self) {
        let mut cell = self.status.lock().unwrap();
        cell.closed = true;
        cell.status = ResumeStatus::Closed;
        self.status_tx.send_replace(ResumeStatus::Closed);
        drop(cell);
        self.replay_tx.send_replace(None);
        self.closed_tx.send_replace(true);
    }

    pub fn status_now(&self) -> ResumeStatus {
        self.status.lock().unwrap().status.clone()
    }

    pub fn active_guard(self: &Arc<Self>) -> ActiveGuard {
        self.active.fetch_add(1, Ordering::SeqCst);
        ActiveGuard {
            core: Arc::clone(self),
        }
    }
}

pub(crate) struct StatusCell {
    pub status: ResumeStatus,
    pub closed: bool,
}

impl StatusCell {
    pub fn new(status: ResumeStatus) -> Self {
        Self {
            status,
            closed: false,
        }
    }
}

pub(crate) struct ActiveGuard {
    core: Arc<Core>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.core.active.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize};
    use std::time::Duration;

    use rsia_protocol::SessionId;
    use tokio::sync::{mpsc, watch};

    use super::{Core, StatusCell};
    use crate::resume::pending::PendingSet;
    use crate::{ResumeOptions, ResumeStatus};

    fn core() -> Arc<Core> {
        let (events_tx, _rx) = mpsc::channel(1);
        let (status_tx, _) = watch::channel(ResumeStatus::Attached);
        let (closed_tx, _closed_rx) = watch::channel(false);
        let (replay_tx, _) = watch::channel(None);
        Arc::new(Core {
            session_id: SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
            options: ResumeOptions::default(),
            close_timeout: Duration::from_secs(1),
            request_timeout: Duration::from_secs(1),
            status: std::sync::Mutex::new(StatusCell::new(ResumeStatus::Attached)),
            status_tx,
            closed_tx,
            replay_tx,
            events_tx: std::sync::Mutex::new(Some(events_tx)),
            pending: std::sync::Mutex::new(PendingSet::default()),
            last_seq: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
            active: AtomicUsize::new(0),
            backoff_seed: 0,
        })
    }

    #[tokio::test]
    async fn a_status_write_after_close_is_ignored() {
        let core = core();
        core.mark_closed();
        assert_eq!(core.status_now(), ResumeStatus::Closed);
        core.set_status(ResumeStatus::Reconnecting {
            attempt: 1,
            next_delay: Duration::from_secs(1),
        });
        assert_eq!(core.status_now(), ResumeStatus::Closed);

        core.set_status(ResumeStatus::Failed {
            reason: "late failure".to_string(),
        });
        assert_eq!(core.status_now(), ResumeStatus::Closed);
        // `Closed` remains writable and still reaches watchers.
        let mut status = core.status_tx.subscribe();
        core.set_status(ResumeStatus::Closed);
        status.changed().await.unwrap();
        assert_eq!(*status.borrow(), ResumeStatus::Closed);
    }
}
