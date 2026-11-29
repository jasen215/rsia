//! The turn-end announcer the observer pump drains (spec 130 §4.2).
//!
//! The writer calls [`EventAnnouncer::announce`] while it holds the session's
//! append lock, so this type only copies the fields the scheduler needs into an
//! unbounded queue and returns; settlement happens on the pump task.

use std::sync::Arc;

use rsia_protocol::{Event, SessionEvent};
use tokio::sync::mpsc;

use crate::announce::EventAnnouncer;

use super::delivery::TurnEndNotice;

/// Forwards only `SessionEvent::TurnEnd` to the cron observer pump.
pub struct CronEventAnnouncer {
    events: mpsc::UnboundedSender<TurnEndNotice>,
}

impl CronEventAnnouncer {
    /// An announcer over `events`.
    #[must_use]
    pub fn new(events: mpsc::UnboundedSender<TurnEndNotice>) -> Self {
        Self { events }
    }

    /// One channel and its announcer, for the startup fan-out and the service.
    #[must_use]
    pub fn channel() -> (Arc<Self>, mpsc::UnboundedReceiver<TurnEndNotice>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Arc::new(Self::new(tx)), rx)
    }
}

impl EventAnnouncer for CronEventAnnouncer {
    fn announce(&self, event: &Event) {
        if let SessionEvent::TurnEnd {
            turn_id,
            reason,
            output_message_id,
            error_code,
            ..
        } = &event.event
        {
            // A closed receiver means the service is shutting down; dropping
            // the notice must never fail the append.
            let _ = self.events.send(TurnEndNotice {
                session_id: event.session_id,
                turn_id: *turn_id,
                reason: *reason,
                error_code: *error_code,
                output_message_id: *output_message_id,
            });
        }
    }
}
