//! The async wrapper around the pure delta buffer (spec 38 rule 4).
//!
//! A provider pushes deltas through [`DeltaSink`], which is synchronous and
//! must never block, must never consult the client, and must never fail the
//! turn. Every push lands in the buffer under one short-lived lock and then
//! wakes the turn loop; the loop alone decides when a frame goes out, using its
//! own `DELTA_FLUSH_MS` timer and [`TurnSink::pending_bytes`].
//!
//! The sink holds no timer. It also never closes because a client is slow:
//! only cancellation closes it, and only cancellation makes a push fail.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use rsia_core::turn::{DeltaBuffer, DeltaFrame};
use rsia_extension::{CancelToken, DeltaSink, SinkClosed, ToolCallDelta};
use tokio::sync::Notify;

use std::sync::{MutexGuard, PoisonError};

/// Lock `slot`, recovering the guard when the mutex is poisoned.
fn lock<T>(slot: &Mutex<T>) -> MutexGuard<'_, T> {
    slot.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The sink side of one turn's streamed output.
///
/// `Send + Sync` and internally synchronised, so the provider task and the turn
/// loop share it without a channel: the provider pushes, the loop awaits
/// [`Changed`](TurnSink::changed) and drains frames.
#[derive(Debug)]
pub struct TurnSink {
    buffer: Mutex<DeltaBuffer>,
    /// Wakes the turn loop after every push, so it can re-evaluate its timer.
    notify: Notify,
    /// Set by [`close_cancelled`](TurnSink::close_cancelled).
    closed: AtomicBool,
    cancel: CancelToken,
}

impl TurnSink {
    /// A sink with an empty buffer, bound to the turn's cancellation token.
    ///
    /// A token that is already cancelled closes the sink immediately: pushes
    /// made after cancellation are rejected even before the loop observes it.
    #[must_use]
    pub fn new(cancel: CancelToken) -> Self {
        let closed = AtomicBool::new(cancel.is_cancelled());
        Self {
            buffer: Mutex::new(DeltaBuffer::new()),
            notify: Notify::new(),
            closed,
            cancel,
        }
    }

    /// Resolves once any push, reasoning push, or close has happened.
    ///
    /// It resolves at most once per notification; a loop that drains several
    /// frames in one wakeup calls this again to wait for the next one. A
    /// notification delivered before the call stores a permit, so the next
    /// `changed` returns immediately instead of missing the wakeup.
    pub async fn changed(&self) {
        self.notify.notified().await;
    }

    /// Emits all pending text as one frame, or `None` when nothing is pending.
    ///
    /// The lock is released before the frame is returned, so the provider is
    /// never held up by a loop that is handing the frame to the notifier.
    pub fn take_frame(&self) -> Option<DeltaFrame> {
        lock(&self.buffer).take_frame()
    }

    /// Closes the sink for the provider after a cancellation.
    ///
    /// Buffer contents stay readable: the loop still frames and persists what
    /// arrived before the cancellation. The close takes the buffer lock, so it
    /// is linearized against a push in flight: a push either completes before
    /// the close and its text is kept, or observes the close and fails.
    pub fn close_cancelled(&self) {
        {
            let _buffer = lock(&self.buffer);
            self.closed.store(true, Ordering::Release);
        }
        self.notify.notify_one();
    }

    /// Whether the sink no longer accepts pushes.
    ///
    /// True after [`close_cancelled`](Self::close_cancelled) or once the turn's
    /// cancellation token is triggered, so a provider that keeps streaming in
    /// the gap before the loop notices still gets a closed sink.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.cancel.is_cancelled()
    }

    /// The full accumulated visible text, for termination checks and partial
    /// messages.
    #[must_use]
    pub fn visible_text(&self) -> String {
        lock(&self.buffer).visible_text().to_owned()
    }

    /// The full accumulated reasoning text, used only for partial messages.
    #[must_use]
    pub fn reasoning_text(&self) -> String {
        lock(&self.buffer).reasoning_text().to_owned()
    }

    /// The byte length of the not-yet-framed text.
    ///
    /// The loop compares this with `DELTA_FLUSH_BYTES` to decide whether a
    /// wakeup should emit a frame immediately instead of waiting for the next
    /// `DELTA_FLUSH_MS` tick.
    #[must_use]
    pub fn pending_bytes(&self) -> usize {
        lock(&self.buffer).pending_bytes()
    }

    /// Whether the visible accumulator stopped at the output ceiling.
    #[must_use]
    pub fn truncated(&self) -> bool {
        lock(&self.buffer).truncated()
    }

    /// Runs one push against the buffer and wakes the loop.
    ///
    /// The notification always fires: the loop needs to wake for the 50 ms
    /// timer as well as for the byte threshold.
    ///
    /// The close flag is re-read after the buffer lock is taken, never inside
    /// an await, so a close that won the lock first cannot be overtaken by a
    /// push that only cleared the pre-lock check.
    fn push(&self, append: impl FnOnce(&mut DeltaBuffer)) -> Result<(), SinkClosed> {
        {
            let mut buffer = lock(&self.buffer);
            if self.is_cancelled() {
                return Err(SinkClosed::Cancelled);
            }
            append(&mut buffer);
        }
        self.notify.notify_one();
        Ok(())
    }
}

impl DeltaSink for TurnSink {
    fn text(&self, delta: &str) -> Result<(), SinkClosed> {
        self.push(|buffer| {
            buffer.push_text(delta);
        })
    }

    fn reasoning(&self, delta: &str) -> Result<(), SinkClosed> {
        self.push(|buffer| {
            buffer.push_reasoning(delta);
        })
    }

    /// Accepted and discarded: a v1 turn sends no tools, so a provider that
    /// streams a call must not be stopped by it (p44 replaces this).
    fn tool_call(&self, _delta: &ToolCallDelta) -> Result<(), SinkClosed> {
        Ok(())
    }
}
