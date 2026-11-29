//! The bounded local event queue and cooperative batching.
//!
//! The daemon's merged stream feeds one forwarding task that copies envelopes
//! into a bounded local queue. When the queue is full the forwarding task waits,
//! so `ResumeOptions::event_capacity` backpressure reaches the daemon instead of
//! being absorbed by an unbounded buffer (spec 60.0 AC-19).
//!
//! The renderer never consumes a burst one event at a time: [`EventQueue::next_batch`]
//! takes one awaited event and then drains up to [`BATCH_MAX`] more within
//! [`BATCH_BUDGET`], keeping a redraw cheap while a backlog is being caught up.

use std::time::Duration;

use rsia_client::ResumeEvents;
use rsia_protocol::NotificationEnvelope;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// How many envelopes the local queue holds before the forwarder waits.
pub const LOCAL_QUEUE_CAPACITY: usize = 1024;
/// Above this depth the client is catching up and may coalesce redraws.
pub const CATCH_UP_THRESHOLD: usize = 512;
/// The most envelopes one batch may deliver.
pub const BATCH_MAX: usize = 64;
/// The longest one batch may keep draining.
pub const BATCH_BUDGET: Duration = Duration::from_millis(4);

/// A bounded local stream of session envelopes.
pub struct EventQueue {
    rx: mpsc::Receiver<NotificationEnvelope>,
    forward: Option<JoinHandle<()>>,
}

impl EventQueue {
    /// Starts the single forwarding task over a resumed event stream.
    ///
    /// The task awaits `recv` and then `send`, so a full local queue makes it
    /// wait rather than grow: the daemon keeps its own configured capacity.
    pub fn spawn(mut events: ResumeEvents) -> Self {
        let (tx, rx) = mpsc::channel(LOCAL_QUEUE_CAPACITY);
        let forward = tokio::spawn(async move {
            while let Ok(envelope) = events.recv().await {
                if tx.send(envelope).await.is_err() {
                    break;
                }
            }
        });
        Self {
            rx,
            forward: Some(forward),
        }
    }

    /// Wraps an already-built receiver, for tests and embedded callers.
    pub fn from_receiver(rx: mpsc::Receiver<NotificationEnvelope>) -> Self {
        Self { rx, forward: None }
    }

    /// How many envelopes are waiting locally.
    pub fn depth(&self) -> usize {
        self.rx.len()
    }

    /// Whether the local backlog has grown past the catch-up threshold.
    pub fn catching_up(&self) -> bool {
        self.depth() > CATCH_UP_THRESHOLD
    }

    /// Awaits one envelope, then drains up to [`BATCH_MAX`] within [`BATCH_BUDGET`].
    ///
    /// Returns `None` once the stream is closed and drained.
    pub async fn next_batch(&mut self) -> Option<Vec<NotificationEnvelope>> {
        let first = self.rx.recv().await?;
        let deadline = Instant::now() + BATCH_BUDGET;
        let mut batch = Vec::with_capacity(BATCH_MAX);
        batch.push(first);
        while batch.len() < BATCH_MAX && Instant::now() < deadline {
            match self.rx.try_recv() {
                Ok(envelope) => batch.push(envelope),
                Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected) => {
                    break;
                }
            }
        }
        Some(batch)
    }
}

impl Drop for EventQueue {
    fn drop(&mut self) {
        if let Some(forward) = self.forward.take() {
            forward.abort();
        }
    }
}
