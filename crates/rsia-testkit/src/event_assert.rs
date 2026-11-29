//! Exact event-kind sequence assertions.

#![expect(
    clippy::panic,
    reason = "an assertion helper reports a failed expectation by panicking; that is its contract"
)]

use rsia_core::EventStore;
use rsia_protocol::{EventKind, SessionId};

const READ_LIMIT: usize = 10_001;
const ASSERT_LIMIT: usize = 10_000;

/// Reads a session log and asserts its kinds equal `expected`.
///
/// # Panics
///
/// Panics with the session, first differing index, expected and actual kinds,
/// and the actual event's `seq`.
pub fn check_event_sequence<S: EventStore + ?Sized>(
    store: &S,
    session: SessionId,
    expected: &[EventKind],
) {
    let events = store
        .read_from(session, 1, READ_LIMIT)
        .unwrap_or_else(|error| panic!("failed to read session {session} events: {error}"));

    if events.len() > ASSERT_LIMIT {
        panic!("session {session} has more than {ASSERT_LIMIT} events; split the assertion");
    }

    let actual: Vec<EventKind> = events.iter().map(|event| event.event.kind()).collect();

    if let Some(index) = actual
        .iter()
        .zip(expected.iter())
        .position(|(actual, expected)| actual != expected)
    {
        panic!(
            "session {session}: event kind mismatch at index {index} (seq {}): expected {:?}, got {:?}; full sequence: {actual:?}",
            events[index].seq, expected[index], actual[index]
        );
    }

    if actual.len() > expected.len() {
        let index = expected.len();
        panic!(
            "session {session}: unexpected extra event at index {index} (seq {}): got {:?}; full sequence: {actual:?}",
            events[index].seq, actual[index]
        );
    }

    if expected.len() > actual.len() {
        let index = actual.len();
        panic!(
            "session {session}: missing event at index {index}: expected {:?}; full sequence: {actual:?}",
            expected[index]
        );
    }
}

/// Asserts the exact `EventKind` sequence of a session log.
#[macro_export]
macro_rules! assert_event_sequence {
    ($store:expr, $session:expr, [$($kind:expr),* $(,)?]) => {{
        $crate::__private::check_event_sequence($store, $session, &[$($kind),*]);
    }};
}
