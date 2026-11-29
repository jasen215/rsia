//! Public data types for resume and idempotent resend.

use std::time::Duration;

use rsia_protocol::{IdempotencyKey, SessionId, Timestamp};
use serde_json::Value;

use crate::{ClientError, ConnectOptions, Transport};

/// How to build a fresh transport for every connection attempt.
pub struct ReconnectPlan {
    /// `Transport` is consumed by `Client::connect`; each attempt calls this
    /// again. It may fail, which counts as a failed attempt.
    pub make_transport: Box<dyn FnMut() -> Result<Transport, ClientError> + Send>,
    /// Passed to `Client::connect` unchanged.
    pub connect: ConnectOptions,
}

/// One command whose result the caller still waits for.
#[derive(Debug, Clone)]
pub struct PendingRequest {
    /// The wire method name, for example `turn.start`.
    pub method: String,
    /// Includes the caller's `request_id` and the key written by `request`.
    pub params: Value,
    /// The key resent with the request; `None` makes a sent request
    /// unresentable.
    pub idempotency_key: Option<IdempotencyKey>,
    /// p30's `sent`: `write_all` had returned success.
    pub sent: bool,
    /// Time of the first successful send; the idempotency window starts here.
    pub sent_at: Option<Timestamp>,
}

/// A snapshot of one session's resume position.
#[derive(Debug, Clone)]
pub struct ResumeState {
    /// The session whose event stream is resumed.
    pub session_id: SessionId,
    /// The highest session event `seq` already delivered.
    pub last_seq: u64,
    /// Requests still awaiting a reply, restored across a client restart.
    pub pending: Vec<PendingRequest>,
}

/// How the last attach or reconnect ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeOutcome {
    /// Continued from `last_seq + 1`.
    Resumed,
    /// The log was collected: `last_seq` and the dedupe set were cleared and
    /// the stream replays from `from_seq`; consumers rebuild their projection.
    Replayed {
        /// First `seq` the consumer will receive in the new replay.
        from_seq: u64,
    },
}

/// The replay window reported by the latest `attachment.opened`.
///
/// The client filters that control notification out of `ResumeEvents`, so
/// this is the only way a projection learns how far a replay goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayWindow {
    /// First `seq` the replay covers; `1` means the consumer must clear its
    /// projection and rebuild it from this replay (spec 60.8 §3.7 rule 5).
    pub from_seq: u64,
    /// Highest `seq` the replay covers; `0` when nothing was replayed.
    pub replayed_through: u64,
    /// The daemon's snapshot tail when the attachment opened.
    pub snapshot_tail: u64,
}

/// The connection and resume state exposed to the TUI and CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeStatus {
    /// The first connection is still being established.
    Connecting,
    /// The session is attached and events are flowing.
    Attached,
    /// An automatic reconnect is scheduled.
    Reconnecting {
        /// The 1-based attempt number that is about to run.
        attempt: u32,
        /// How long until that attempt starts.
        next_delay: Duration,
    },
    /// The reconnect budget is exhausted; a manual `reconnect` may retry.
    Failed {
        /// Why the episode stopped.
        reason: String,
    },
    /// `close` has run; no reconnect follows.
    Closed,
}

/// Limits for connecting and reconnecting.
#[derive(Debug, Clone, PartialEq)]
pub struct ResumeOptions {
    /// Attempts for the first connect; `None` means unlimited.
    pub initial_max_attempts: Option<u32>,
    /// Attempts per reconnect episode; `None` means unlimited.
    pub reconnect_max_attempts: Option<u32>,
    /// Wall-clock budget for one reconnect episode.
    pub reconnect_window: Duration,
    /// Delay before attempt 1; doubles per attempt up to `max_delay`.
    pub base_delay: Duration,
    /// Upper bound on any single backoff delay.
    pub max_delay: Duration,
    /// Jitter ratio in `0.0..=1.0`; `NaN` is treated as `0.0`.
    pub jitter: f64,
    /// How long a connection must last before the attempt counter resets.
    pub stable_after: Duration,
    /// Budget for one connect + attach handshake.
    pub attempt_timeout: Duration,
    /// Capacity of the merged `ResumeEvents` channel.
    pub event_capacity: usize,
}

impl Default for ResumeOptions {
    fn default() -> Self {
        Self {
            initial_max_attempts: Some(1),
            reconnect_max_attempts: Some(6),
            reconnect_window: Duration::from_secs(120),
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(32),
            jitter: 0.2,
            stable_after: Duration::from_secs(5),
            attempt_timeout: Duration::from_secs(10),
            event_capacity: 1024,
        }
    }
}

impl ResumeOptions {
    /// Clamp the public knobs into the range the driver can honour.
    ///
    /// - `event_capacity` is at least `1`: a zero-capacity channel would make
    ///   every `send` rendezvous, and a zero-capacity dedupe window disables
    ///   deduplication entirely.
    /// - `max_delay` is at least `base_delay`, so attempt 1 yields `base_delay`
    ///   instead of being capped below it.
    ///
    /// Durations cannot be negative, so no other field needs adjusting. `jitter`
    /// is normalized once where it is consumed, in `Backoff::with_seed`.
    pub(crate) fn sanitized(mut self) -> Self {
        self.event_capacity = self.event_capacity.max(1);
        if self.max_delay < self.base_delay {
            self.max_delay = self.base_delay;
        }
        self
    }
}
