//! Connection activity bookkeeping.
//!
//! A connection is idle only when it has no in-flight request and no open
//! attachment. The idle timeout reads that state, so an attachment that keeps
//! receiving notifications is never reaped for not sending frames.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use crate::sync::lock;

/// The shared counters and wakeup handle for one connection.
///
/// Counters are atomic so the request path and the reaper task never contend
/// on a lock; only the two activity timestamps sit behind a mutex.
pub struct ConnectionActivity {
    in_flight: AtomicUsize,
    attachments: AtomicUsize,
    last_frame: Mutex<Instant>,
    last_change: Mutex<Instant>,
    notify: Arc<Notify>,
}

impl ConnectionActivity {
    /// A connection with no in-flight request and no attachment.
    pub fn new() -> Arc<Self> {
        let now = Instant::now();
        Arc::new(Self {
            in_flight: AtomicUsize::new(0),
            attachments: AtomicUsize::new(0),
            last_frame: Mutex::new(now),
            last_change: Mutex::new(now),
            notify: Arc::new(Notify::new()),
        })
    }

    /// Record that a frame arrived, even one that started no request.
    pub fn touch_frame(&self) {
        *lock(&self.last_frame) = Instant::now();
        self.notify.notify_one();
    }

    /// Increment the in-flight count; the returned guard decrements it.
    ///
    /// Takes `&Arc<Self>` because the guard keeps the activity alive until the
    /// request it tracks finishes.
    pub fn request_started(self: &Arc<Self>) -> InFlight {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        self.record_change();
        InFlight {
            activity: Arc::clone(self),
        }
    }

    /// Mark one attachment as open.
    ///
    /// Crate-visible on purpose: only [`ConnectionContext`][crate::router::ConnectionContext]
    /// holds the matching [`ConnectionSlots`] ledger, so a handler cannot move
    /// this counter without the slot it accounts for.
    pub(crate) fn attachment_opened(&self) {
        self.attachments.fetch_add(1, Ordering::AcqRel);
        self.record_change();
    }

    /// Mark one attachment as closed; see [`attachment_opened`](Self::attachment_opened).
    pub(crate) fn attachment_closed(&self) {
        decrement(&self.attachments);
        self.record_change();
    }

    /// Whether the connection has nothing that outlives the current frame.
    ///
    /// The connection loop must create the [`notify`](Self::notify)`()`
    /// `.notified()` future *before* calling this, then recheck after the wake;
    /// otherwise a change between the check and the wait is only seen on the
    /// next timeout.
    pub fn is_idle(&self) -> bool {
        self.in_flight.load(Ordering::Acquire) == 0 && self.attachments.load(Ordering::Acquire) == 0
    }

    /// When the idle timeout expires, counted from the last activity.
    ///
    /// This is a snapshot: recompute it after every wake instead of waiting on
    /// a deadline captured before the connection became busy.
    pub fn idle_deadline(&self, timeout: Duration) -> Instant {
        let last_frame = *lock(&self.last_frame);
        let last_change = *lock(&self.last_change);
        last_frame.max(last_change) + timeout
    }

    /// The wakeup handle the idle reaper waits on.
    pub fn notify(&self) -> Arc<Notify> {
        Arc::clone(&self.notify)
    }

    fn record_change(&self) {
        *lock(&self.last_change) = Instant::now();
        self.notify.notify_one();
    }

    fn request_finished(&self) {
        decrement(&self.in_flight);
        self.record_change();
    }
}

/// One in-flight request. Dropping it releases the activity count.
pub struct InFlight {
    activity: Arc<ConnectionActivity>,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.activity.request_finished();
    }
}

/// Decrement without wrapping when the counter is already zero.
// `fetch_update` is deprecated in newer Rust, but its replacement `try_update` is stable only since 1.95, above this workspace's 1.85 MSRV.
#[allow(deprecated)]
fn decrement(counter: &AtomicUsize) {
    let _ = counter.fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
        value.checked_sub(1)
    });
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use rsia_protocol::{ConnectionSlots, ErrorCode, MAX_ACTIVE_ATTACHMENTS_PER_CONNECTION};

    use super::*;

    #[tokio::test]
    async fn in_flight_and_attachments_make_a_connection_busy() {
        let activity = ConnectionActivity::new();
        assert!(activity.is_idle());
        let guard = activity.request_started();
        assert!(!activity.is_idle());
        drop(guard);
        assert!(activity.is_idle());
        activity.attachment_opened();
        assert!(!activity.is_idle());
        activity.attachment_closed();
        assert!(activity.is_idle());
    }

    #[test]
    fn an_attachment_ledger_refuses_the_ninth_slot() {
        let mut slots = ConnectionSlots::new(MAX_ACTIVE_ATTACHMENTS_PER_CONNECTION);
        for _ in 0..8 {
            slots.try_acquire().unwrap();
        }
        assert_eq!(slots.try_acquire().unwrap_err().code, ErrorCode::Conflict_);
    }

    #[test]
    fn distinct_connections_have_distinct_notify_handles() {
        let first = ConnectionActivity::new();
        let second = ConnectionActivity::new();
        assert!(!Arc::ptr_eq(&first.notify(), &second.notify()));
        assert!(Arc::ptr_eq(&first.notify(), &first.notify()));
    }

    #[test]
    fn idle_deadline_follows_the_last_activity_not_the_start() {
        let activity = ConnectionActivity::new();
        let timeout = Duration::from_secs(30);
        let started = activity.idle_deadline(timeout);

        // Advance the clock, then record activity. The deadline must move with
        // the activity instead of staying pinned to the start instant.
        std::thread::sleep(Duration::from_millis(1));
        let guard = activity.request_started();
        let after_start = activity.idle_deadline(timeout);
        assert!(after_start > started);
        drop(guard);
        let after_finish = activity.idle_deadline(timeout);
        assert!(after_finish >= after_start);
        assert!(after_finish > started);
    }

    /// Register a waiter, apply one activity change, and require the wake.
    async fn wakes<T>(
        activity: &Arc<ConnectionActivity>,
        change: impl FnOnce(&Arc<ConnectionActivity>) -> T,
    ) -> T {
        let notify = activity.notify();
        let notified = notify.notified();
        let changed = change(activity);
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("an activity change must wake the idle reaper");
        changed
    }

    #[tokio::test]
    async fn every_activity_change_wakes_the_reaper() {
        let activity = ConnectionActivity::new();
        wakes(&activity, |activity| activity.touch_frame()).await;

        let activity = ConnectionActivity::new();
        let guard = wakes(&activity, |activity| activity.request_started()).await;
        drop(guard);

        let activity = ConnectionActivity::new();
        wakes(&activity, |activity| activity.attachment_opened()).await;
    }

    #[tokio::test]
    async fn a_wakeup_before_the_waiter_registers_is_not_lost() {
        let activity = ConnectionActivity::new();
        activity.touch_frame();
        let notify = activity.notify();
        let notified = notify.notified();
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("notify_one stores a permit for a later waiter");
    }
}
