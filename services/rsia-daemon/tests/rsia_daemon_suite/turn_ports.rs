#![allow(dead_code, unused_imports)]
//! Adapter behavior required by spec 44.2 §3.3 and the plan's Task 2.

use crate::support;

use rsia_daemon::turn::{DaemonEventSink, DaemonLogSink, DaemonSessionStore};
use rsia_protocol::SessionEvent;
use rsia_runtime::{TurnEventSink, TurnLog, TurnSessionStore};
use support::turn_fixture::TurnFixture;

fn fixture() -> TurnFixture {
    TurnFixture::new(Vec::new(), "seed")
}

#[tokio::test]
async fn event_sink_assigns_contiguous_seq_and_persists() {
    let fixture = fixture();
    let sink = DaemonEventSink::new(fixture.writer.as_ref());
    let next_seq = fixture
        .events()
        .last()
        .map_or(1, |event| event.seq.saturating_add(1));
    sink.start(fixture.session_id, fixture.build.context.id(), next_seq);

    let first = sink
        .append(SessionEvent::Custom {
            kind: "turn_ports.test".to_owned(),
            payload: serde_json::json!({"n": 1}),
            display: false,
        })
        .expect("the first append succeeds");
    let second = sink
        .append(SessionEvent::Custom {
            kind: "turn_ports.test".to_owned(),
            payload: serde_json::json!({"n": 2}),
            display: false,
        })
        .expect("the second append succeeds");

    assert_eq!(first.seq, next_seq);
    assert_eq!(second.seq, next_seq + 1);
    assert_eq!(
        fixture
            .events()
            .iter()
            .filter(|event| {
                matches!(&event.event, SessionEvent::Custom { kind, .. } if kind == "turn_ports.test")
            })
            .count(),
        2
    );
}

#[tokio::test]
async fn session_store_reads_pages_and_updates_the_sessions_row() {
    let fixture = fixture();
    let store = DaemonSessionStore::new(fixture.store.as_ref(), &fixture.index, &fixture.log);

    let read = store
        .read_from(fixture.session_id, 0, 4096)
        .expect("the log reads");
    assert_eq!(read.len(), fixture.events().len());

    let seq = 42;
    store
        .record_turn_end(
            fixture.session_id,
            fixture.build.context.turn_id(),
            seq,
            fixture.clock.now(),
        )
        .expect("the row write succeeds");
    let stored: i64 = fixture.index.with_connection(|conn| {
        conn.query_row(
            "SELECT last_seq FROM sessions WHERE id = ?1",
            rusqlite::params![fixture.session_id.to_string()],
            |row| row.get(0),
        )
        .expect("the session row exists")
    });
    assert_eq!(u64::try_from(stored).expect("the row is non-negative"), seq);
}

#[tokio::test]
async fn log_sink_scrubs_registered_secret() {
    let fixture = fixture();
    let scrubber = rsia_provider::secret::SecretScrubber::new();
    scrubber.register(&rsia_extension::SecretValue::new("super-secret-token"));
    let sink = DaemonLogSink::new(&fixture.log, &scrubber);
    sink.line("turn.test token=super-secret-token done");
    fixture.log.flush();

    let text = std::fs::read_to_string(fixture.log.path()).expect("the log file reads");
    assert!(!text.contains("super-secret-token"));
    assert!(
        text.to_ascii_lowercase().contains("redacted"),
        "log text: {text}"
    );
}
