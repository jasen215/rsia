//! Cancellation token shared with the kernel (feature 39).
//!
//! A token is a clonable flag plus a waker list. `cancel` is idempotent: the
//! first call flips the flag and wakes every waiter; later calls do nothing.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

/// One registered waiter: a stable slot id and the waker to wake.
type Registration = (u64, Waker);

#[derive(Debug, Default)]
struct CancelInner {
    cancelled: AtomicBool,
    next_slot: AtomicU64,
    wakers: Mutex<Vec<Registration>>,
}

impl CancelInner {
    fn wakers(&self) -> MutexGuard<'_, Vec<Registration>> {
        // A panic elsewhere must not poison cancellation; the flag and the
        // waker list stay consistent, so recovering the guard is safe.
        self.wakers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Allocates the slot id owned by one `CancelFuture`.
    fn next_slot(&self) -> u64 {
        self.next_slot.fetch_add(1, Ordering::Relaxed)
    }

    /// Removes one slot so a dropped future leaves no waker behind.
    fn deregister(&self, slot: u64) {
        self.wakers().retain(|(id, _)| *id != slot);
    }
}

/// A clonable flag that aborts in-flight calls.
///
/// Clones share one flag: cancelling any clone cancels every clone.
#[derive(Clone, Debug, Default)]
pub struct CancelToken {
    inner: Arc<CancelInner>,
}

impl CancelToken {
    /// Creates a token that is not yet cancelled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels the call and wakes every waiter. Repeat calls are no-ops.
    pub fn cancel(&self) {
        if self.inner.cancelled.swap(true, Ordering::AcqRel) {
            return;
        }
        // Drain under the lock, then wake outside it: a waker may re-enter the
        // token, and holding the lock while it runs would deadlock.
        let wakers = std::mem::take(&mut *self.inner.wakers());
        for (_, waker) in wakers {
            waker.wake();
        }
    }

    /// Reports whether the call has been cancelled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    /// Resolves once the call is cancelled, immediately if it already is.
    #[must_use]
    pub fn cancelled(&self) -> CancelFuture<'_> {
        CancelFuture {
            inner: &self.inner,
            slot: None,
        }
    }
}

/// The future returned by [`CancelToken::cancelled`].
///
/// The future owns a registration slot in the token's waker list. Dropping it
/// without cancellation removes that slot, so a race loser or a call that
/// finishes first does not retain its executor waker for the token's lifetime.
#[derive(Debug)]
pub struct CancelFuture<'a> {
    inner: &'a CancelInner,
    slot: Option<u64>,
}

impl Future for CancelFuture<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.inner.cancelled.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        let slot = match this.slot {
            Some(slot) => slot,
            None => {
                let slot = this.inner.next_slot();
                this.slot = Some(slot);
                slot
            }
        };
        {
            let mut wakers = this.inner.wakers();
            // Re-polling updates this future's own slot rather than adding one.
            if let Some(entry) = wakers.iter_mut().find(|(id, _)| *id == slot) {
                entry.1 = cx.waker().clone();
            } else {
                wakers.push((slot, cx.waker().clone()));
            }
        }
        // Re-check after registration: a cancel that landed between the first
        // check and the push drained the list before this waker existed, so the
        // entry just added has to go.
        if this.inner.cancelled.load(Ordering::Acquire) {
            this.inner.deregister(slot);
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

impl Drop for CancelFuture<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            self.inner.deregister(slot);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Weak};
    use std::task::{Context, Poll, Wake, Waker};

    use super::CancelToken;

    /// A waker whose allocation we can watch, so waker retention is observable.
    struct CountingWaker {
        woken: Arc<AtomicBool>,
    }

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.woken.store(true, Ordering::SeqCst);
        }
    }

    fn counting_waker() -> (Waker, Weak<AtomicBool>) {
        let woken = Arc::new(AtomicBool::new(false));
        let weak = Arc::downgrade(&woken);
        (Waker::from(Arc::new(CountingWaker { woken })), weak)
    }

    fn poll_once(future: &mut crate::cancel::CancelFuture<'_>, waker: &Waker) -> Poll<()> {
        let mut cx = Context::from_waker(waker);
        Pin::new(future).poll(&mut cx)
    }

    #[test]
    fn dropping_an_uncancelled_future_deregisters_its_waker() {
        let token = CancelToken::new();
        let (waker, weak) = counting_waker();
        {
            let mut future = token.cancelled();
            assert!(poll_once(&mut future, &waker).is_pending());
            assert_eq!(token.inner.wakers().len(), 1);
            assert!(weak.upgrade().is_some());
        }
        // The local waker is still alive: only the token's entry is gone.
        assert!(weak.upgrade().is_some());
        assert!(token.inner.wakers().is_empty());
        drop(waker);
        assert!(weak.upgrade().is_none(), "executor waker retained");
    }

    #[test]
    fn repeated_polls_keep_a_single_registration() {
        let token = CancelToken::new();
        let (waker, _weak) = counting_waker();
        let mut future = token.cancelled();
        assert!(poll_once(&mut future, &waker).is_pending());
        assert!(poll_once(&mut future, &waker).is_pending());
        assert_eq!(token.inner.wakers().len(), 1);
    }

    #[test]
    fn a_cancelled_token_resolves_without_registering() {
        let token = CancelToken::new();
        token.cancel();
        let (waker, weak) = counting_waker();
        let mut future = token.cancelled();
        assert!(poll_once(&mut future, &waker).is_ready());
        assert!(token.inner.wakers().is_empty());
        drop(future);
        drop(waker);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn double_cancel_is_a_no_op() {
        let token = CancelToken::new();
        let (waker, weak) = counting_waker();
        let mut future = token.cancelled();
        assert!(poll_once(&mut future, &waker).is_pending());
        token.cancel();
        token.cancel();
        assert!(token.is_cancelled());
        assert!(weak.upgrade().is_some_and(|w| w.load(Ordering::SeqCst)));
        assert!(poll_once(&mut future, &waker).is_ready());
        assert!(token.inner.wakers().is_empty());
    }
}
