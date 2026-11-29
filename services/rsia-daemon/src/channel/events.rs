//! The channel event hub (spec 110 §3.3).
//!
//! The daemon announces every committed session event to one [`EventAnnouncer`]
//! chain. The channel runtime needs the same stream but must not block the
//! append path, so the hub buffers events announced before its first subscriber
//! and then fans them out through a bounded broadcast channel.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use rsia_protocol::Event;
use tokio::sync::broadcast;

use crate::announce::EventAnnouncer;
use crate::sync::lock;

/// The number of events the hub buffers before the first subscriber, and the
/// broadcast capacity after.
pub const EVENT_BUFFER: usize = 256;

/// The process-wide channel event fan-out.
///
/// Cloning is cheap; every clone shares the same sender and buffer.
#[derive(Clone, Default)]
pub struct ChannelEventHub {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    /// Installed by the first subscriber. The channel runtime subscribes
    /// during `start`, so an event announced earlier is buffered instead of
    /// lost.
    sender: Mutex<Option<broadcast::Sender<Event>>>,
    /// Events announced before the sender existed, oldest first.
    buffer: Mutex<VecDeque<Event>>,
}

impl ChannelEventHub {
    /// A hub with no subscriber yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Subscribe to every event announced from now on.
    ///
    /// The first call drains the pre-subscription buffer into the broadcast
    /// channel, so no event is lost between startup and the event loop.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        let mut sender = lock(&self.inner.sender);
        let sender = sender.get_or_insert_with(|| broadcast::channel(EVENT_BUFFER).0);
        let receiver = sender.subscribe();
        let mut buffer = lock(&self.inner.buffer);
        while let Some(event) = buffer.pop_front() {
            // A broadcast send fails only when no receiver is connected; the
            // receiver created above is alive, so this is a programming
            // invariant rather than a runtime condition.
            let _ = sender.send(event);
        }
        receiver
    }
}

impl EventAnnouncer for ChannelEventHub {
    fn announce(&self, event: &Event) {
        let sender = lock(&self.inner.sender);
        match sender.as_ref() {
            Some(sender) => {
                // A lagging subscriber loses this event: no recovery path
                // rebuilds the reply a dropped `TurnEnd` owed.
                let _ = sender.send(event.clone());
            }
            None => {
                let mut buffer = lock(&self.inner.buffer);
                if buffer.len() == EVENT_BUFFER {
                    buffer.pop_front();
                }
                buffer.push_back(event.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{
        Event, EventId, SessionEvent, SessionId, Timestamp, TurnEndReason, TurnId,
    };

    use super::{ChannelEventHub, EVENT_BUFFER};
    use crate::announce::EventAnnouncer;

    fn event(seq: u64) -> Event {
        Event {
            id: EventId::new(),
            session_id: SessionId::new(),
            seq,
            event: SessionEvent::TurnEnd {
                turn_id: TurnId::new(),
                reason: TurnEndReason::Cancelled,
                output_message_id: None,
                finish_reason: None,
                usage: None,
                error_code: None,
                abort_cause: None,
            },
            causation_id: None,
            correlation_id: None,
            turn_context_id: None,
            created_at: Timestamp::from_millis(0),
        }
    }

    #[tokio::test]
    async fn events_announced_before_subscribe_are_drained() {
        let hub = ChannelEventHub::new();
        hub.announce(&event(1));
        hub.announce(&event(2));

        let mut receiver = hub.subscribe();
        assert_eq!(receiver.recv().await.expect("the first event").seq, 1);
        assert_eq!(receiver.recv().await.expect("the second event").seq, 2);
    }

    #[tokio::test]
    async fn the_buffer_keeps_the_newest_events() {
        let hub = ChannelEventHub::new();
        for seq in 0..=(EVENT_BUFFER as u64 + 1) {
            hub.announce(&event(seq));
        }

        let mut receiver = hub.subscribe();
        assert_eq!(receiver.recv().await.expect("the first kept event").seq, 2);
    }
}
