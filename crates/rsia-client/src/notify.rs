//! Notification subscriptions over the connection's broadcast channel.

use rsia_protocol::{NotificationEnvelope, SessionId};
use tokio::sync::broadcast;

/// Why a notification read did not return an envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotificationError {
    /// The subscriber fell behind; the oldest `skipped` notifications are gone.
    /// The stream remains usable.
    #[error("subscriber lagged, skipped {skipped}")]
    Lagged {
        /// How many notifications were dropped.
        skipped: u64,
    },
    /// The connection ended or the client closed, after the queued
    /// notifications were drained.
    #[error("notification stream closed")]
    Closed,
}

/// One subscriber's view of the connection's notifications.
pub struct NotificationStream {
    rx: broadcast::Receiver<NotificationEnvelope>,
    filter: Option<SessionId>,
}

impl NotificationStream {
    pub(crate) fn new(
        rx: broadcast::Receiver<NotificationEnvelope>,
        filter: Option<SessionId>,
    ) -> Self {
        Self { rx, filter }
    }

    /// Wait for the next notification this subscription accepts.
    ///
    /// Daemon and agent notifications carry no `session_id` and are always
    /// delivered, even to a session-scoped subscription.
    pub async fn recv(&mut self) -> Result<NotificationEnvelope, NotificationError> {
        loop {
            match self.rx.recv().await {
                Ok(envelope) => {
                    if let (Some(filter), Some(session)) = (self.filter, envelope.session_id)
                        && session != filter
                    {
                        continue;
                    }
                    return Ok(envelope);
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    return Err(NotificationError::Lagged { skipped });
                }
                Err(broadcast::error::RecvError::Closed) => {
                    return Err(NotificationError::Closed);
                }
            }
        }
    }
}
