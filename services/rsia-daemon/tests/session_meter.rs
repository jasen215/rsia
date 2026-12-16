#![allow(dead_code, unused_imports)]
//! p59 §3/§5: the daemon Session meter, its idempotent fold, and its rebuild.

use std::sync::Arc;

use rsia_core::turn::{Clock, SessionMeter, SessionUsage};
use rsia_daemon::DaemonLog;
use rsia_daemon::turn::SessionMeterService;
use rsia_protocol::{Budget, SessionId, Timestamp, TurnId, TurnUsage};
use rsia_storage::SqliteIndex;

struct FixedClock(Timestamp);

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

fn usage(tokens_in: u64, estimated: bool) -> TurnUsage {
    TurnUsage {
        budget: Budget {
            tokens_in,
            wall_time_ms: 500,
            ..Budget::default()
        },
        cache_read_tokens: None,
        cache_write_tokens: None,
        reasoning_tokens: None,
        attempts: 0,
        estimated,
    }
}

fn service(index: Arc<SqliteIndex>) -> SessionMeterService {
    let path = std::env::temp_dir().join(format!("rsia-p59-meter-{}", TurnId::new()));
    let log = Arc::new(DaemonLog::open(&path).unwrap());
    SessionMeterService::new(
        index,
        Arc::new(FixedClock(Timestamp::from_millis(10_000))),
        log,
    )
}

#[test]
fn observing_the_same_turn_twice_replaces_it() {
    let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
    let meter = service(Arc::clone(&index));
    let session = SessionId::new();
    let turn = TurnId::new();
    assert!(meter.observe_turn_end(session, turn, &usage(10, false)));
    assert!(meter.observe_turn_end(session, turn, &usage(10, true)));
    let total = meter.usage(session);
    assert_eq!(total.budget.tokens_in, 10);
    assert_eq!(total.completed_turns, 1);
    assert_eq!(total.estimated_turns, 1, "the replacement's flag wins");
}

#[test]
fn a_new_meter_rebuilds_from_the_turns_table() {
    let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
    let session = SessionId::new();
    {
        let meter = service(Arc::clone(&index));
        meter.observe_turn_end(session, TurnId::new(), &usage(10, false));
        meter.observe_turn_end(session, TurnId::new(), &usage(20, true));
    }
    let reopened = service(Arc::clone(&index));
    let total = reopened.usage(session);
    assert_eq!(total.budget.tokens_in, 30);
    assert_eq!(total.completed_turns, 2);
    assert_eq!(total.estimated_turns, 1);
    assert!(!total.degraded);
}

#[test]
fn an_unknown_session_is_zero_and_creates_no_row() {
    let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
    let meter = service(Arc::clone(&index));
    assert_eq!(meter.usage(SessionId::new()), SessionUsage::default());
    let rows: i64 = index.with_connection(|conn| {
        conn.query_row("SELECT count(*) FROM turns", [], |row| row.get(0))
            .unwrap()
    });
    assert_eq!(rows, 0);
}

#[test]
fn a_new_session_starts_at_zero_and_does_not_inherit() {
    let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
    let meter = service(Arc::clone(&index));
    let parent = SessionId::new();
    let fork = SessionId::new();
    meter.observe_turn_end(parent, TurnId::new(), &usage(90, false));
    assert_eq!(meter.usage(parent).budget.tokens_in, 90);
    assert_eq!(
        meter.usage(fork),
        SessionUsage::default(),
        "a fork starts at zero"
    );
    assert_eq!(
        meter.usage(parent).budget.tokens_in,
        90,
        "the parent is unchanged"
    );
}

#[test]
fn a_write_failure_keeps_the_value_in_memory_and_returns_false() {
    let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
    index.with_connection(|conn| conn.execute("DROP TABLE turns", []).unwrap());
    let meter = service(Arc::clone(&index));
    let session = SessionId::new();
    assert!(!meter.observe_turn_end(session, TurnId::new(), &usage(42, false)));
    assert_eq!(meter.usage(session).budget.tokens_in, 42);
}

#[test]
fn a_degraded_marker_is_visible_and_scoped_to_the_session() {
    let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
    let meter = service(Arc::clone(&index));
    let broken = SessionId::new();
    meter.mark_degraded(broken);
    assert!(meter.usage(broken).degraded);
    assert!(!meter.usage(SessionId::new()).degraded);
}

#[test]
fn a_degraded_session_still_loads_its_persisted_turns() {
    let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
    let session = SessionId::new();
    {
        let meter = service(Arc::clone(&index));
        meter.observe_turn_end(session, TurnId::new(), &usage(10, false));
        meter.observe_turn_end(session, TurnId::new(), &usage(20, false));
    }
    let reopened = service(Arc::clone(&index));
    reopened.mark_degraded(session);
    let total = reopened.usage(session);
    assert_eq!(total.budget.tokens_in, 30, "the rows still load");
    assert!(total.degraded);
}
