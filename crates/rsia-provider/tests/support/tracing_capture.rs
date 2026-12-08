//! A minimal `tracing` capture for tests.
//!
//! The provider crate reports usage clamping through `tracing::warn!`, which
//! only becomes observable once a subscriber is installed. This layer records
//! every event message and its field names so a test can assert that a clamp
//! was logged (spec 59.1 AC-3), without pulling in a formatting subscriber.

use std::sync::{Arc, Mutex};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

/// The messages one capture observed, in emission order.
#[derive(Debug, Default)]
pub struct Captured {
    events: Mutex<Vec<String>>,
}

impl Captured {
    /// A fresh capture.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Every message captured so far.
    pub fn messages(&self) -> Vec<String> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether any captured message contains `needle`.
    pub fn contains(&self, needle: &str) -> bool {
        self.messages().iter().any(|line| line.contains(needle))
    }

    /// Runs `body` with this capture installed as the default subscriber.
    ///
    /// A thread-local default keeps concurrent tests from observing each
    /// other's events.
    pub fn scope<T>(self: &Arc<Self>, body: impl FnOnce() -> T) -> T {
        let subscriber = CaptureSubscriber {
            captured: Arc::clone(self),
        };
        tracing::subscriber::with_default(subscriber, body)
    }
}

struct CaptureSubscriber {
    captured: Arc<Captured>,
}

impl Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        if let Some(message) = visitor.message {
            self.captured
                .events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(message);
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[derive(Default)]
struct MessageVisitor {
    message: Option<String>,
}

impl Visit for MessageVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        }
    }
}
