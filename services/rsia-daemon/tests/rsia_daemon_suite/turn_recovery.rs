#![allow(dead_code, unused_imports)]
//! Startup recovery closes a turn the previous process left open (spec 38 §3,
//! AC-5 and AC-13).
//!
//! Recovery reads every session log, appends exactly one `turn.end` to each
//! open turn, and updates the `sessions` row. It never rewrites a closed turn
//! and a second run appends nothing, so a restart after a crash is safe to
//! repeat.

use std::fs::OpenOptions;
use std::io::Write;

use rsia_core::EventStore;
use rsia_core::turn::Clock;
use rsia_daemon::DaemonLog;
use rsia_daemon::turn::{RecoveredTurn, recover_running_turns};
use rsia_protocol::{
    ContentBlock, ErrorCode, Event, EventId, MessageId, MessageRole, MessageSource, SessionEvent,
    SessionHeader, SessionId, SessionMessage, Timestamp, TurnContextId, TurnEndReason, TurnId,
};
use rsia_storage::{JsonlEventStore, SqliteIndex};
use tempfile::TempDir;

const CLOCK_MILLIS: i64 = 1_760_000_000_000;

/// A clock frozen at one instant, so the appended rows are assertable.
#[derive(Debug, Clone, Copy)]
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(CLOCK_MILLIS)
    }
}

struct Fixture {
    _temp: TempDir,
    store: JsonlEventStore,
    index: SqliteIndex,
    log: DaemonLog,
    session: SessionId,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("temporary root");
        let store = JsonlEventStore::open(temp.path().join("sessions"));
        let index = SqliteIndex::open(temp.path().join("rsia.db")).expect("index");
        let log = DaemonLog::open(&temp.path().join("logs")).expect("daemon log");
        let session = SessionId::new();
        Self {
            _temp: temp,
            store,
            index,
            log,
            session,
        }
    }

    fn new_session(&self) -> SessionId {
        SessionId::new()
    }

    /// Insert the `sessions` row the import would have written.
    fn seed_row(&self, session: SessionId, last_seq: u64, at: i64) {
        self.index
            .with_connection(|connection| {
                connection.execute(
                    "INSERT INTO sessions \
                     (id, status, last_seq, created_at, last_active_at) \
                     VALUES (?1, 'active', ?2, ?3, ?3)",
                    rusqlite::params![session.to_string(), last_seq as i64, at],
                )
            })
            .expect("seed the sessions row");
    }

    /// Read back `(last_seq, last_active_at)` from one `sessions` row.
    fn row(&self, session: SessionId) -> (u64, i64) {
        self.index.with_connection(|connection| {
            connection
                .query_row(
                    "SELECT last_seq, last_active_at FROM sessions WHERE id = ?1",
                    rusqlite::params![session.to_string()],
                    |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)?)),
                )
                .expect("read the sessions row")
        })
    }

    fn append(
        &self,
        session: SessionId,
        seq: u64,
        event: SessionEvent,
        turn_context_id: Option<TurnContextId>,
    ) -> Event {
        let event = Event {
            id: EventId::new(),
            session_id: session,
            seq,
            event,
            causation_id: None,
            correlation_id: None,
            turn_context_id,
            created_at: Timestamp::from_millis(seq as i64),
        };
        let stored = self.store.append(event.clone()).expect("append");
        assert_eq!(stored, seq, "the store numbers the appended event");
        event
    }

    fn events(&self, session: SessionId) -> Vec<Event> {
        self.store
            .read_from(session, 1, 1024)
            .expect("read the log")
    }

    /// Create a session directory with no segment, as an empty log.
    fn empty_log(&self, session: SessionId) {
        std::fs::create_dir_all(self.store.sessions_root().join(session.to_string()))
            .expect("create the session directory");
    }

    /// Append one raw line, which the store can write only as a known event.
    fn write_raw(&self, session: SessionId, text: &str) {
        let directory = self.store.sessions_root().join(session.to_string());
        std::fs::create_dir_all(&directory).expect("create the session directory");
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(directory.join("events-000001.jsonl"))
            .expect("open the segment");
        file.write_all(text.as_bytes()).expect("write the raw line");
    }

    /// Append an unknown variant, which a newer writer could have produced.
    fn write_unknown(&self, session: SessionId, seq: u64) {
        self.write_raw(
            session,
            &format!("{{\"event\":{{\"future\":{{}}}},\"seq\":{seq}}}\n"),
        );
    }

    fn recover(&self) -> Vec<RecoveredTurn> {
        recover_running_turns(&self.store, &self.index, &FixedClock, &self.log).expect("recovery")
    }

    fn log_text(&self) -> String {
        self.log.flush();
        std::fs::read_to_string(self.log.path()).expect("read the daemon log")
    }
}

fn message(id: MessageId, role: MessageRole) -> SessionMessage {
    SessionMessage::new(
        id,
        role,
        vec![ContentBlock::Text {
            text: "hello".into(),
        }],
        MessageSource {
            producer: "client".into(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(1),
    )
    .expect("valid message")
}

fn turn_start(turn_id: TurnId) -> SessionEvent {
    SessionEvent::TurnStart {
        turn_id,
        input_message_id: MessageId::new(),
    }
}

fn header(session: SessionId) -> SessionEvent {
    SessionEvent::Header(SessionHeader {
        id: session,
        format_version: 1,
        created_at: Timestamp::from_millis(1),
        cwd: None,
        parent_session_id: None,
        delegation_depth: 0,
        origin: "test".into(),
        agent_id: None,
        workspace_id: None,
        workspace_generation: None,
        preset_id: None,
        preset_generation: None,
        security_profile: None,
    })
}

fn context_built(turn_id: TurnId) -> SessionEvent {
    SessionEvent::ContextBuilt {
        turn_id,
        model_call_index: 0,
        context_hash: "context".into(),
        system_prompt_hash: "system".into(),
        snapshot_hash: None,
        tokens_estimated: 0,
        segments: Vec::new(),
        truncated: Vec::new(),
        tool_table_tokens: None,
        truncated_total: None,
        deduped: Vec::new(),
        skill_skipped: Vec::new(),
        model_context_window: None,
        model_input_limit: None,
        model_output_reservation: None,
        model_window_source: None,
        model_input_source: None,
        model_limit_source: None,
        estimate_ratio: None,
        estimate_factor: None,
        fallback: None,
        observed_above_window: None,
        catalog_status: None,
        model_capability_vision_source: None,
        history_first_seq: None,
        history_last_seq: None,
        history_entry_count: None,
        history_wire_message_count: None,
        history_prefix_hash: None,
        prefix_state: None,
    }
}

fn turn_end(turn_id: TurnId, reason: TurnEndReason) -> SessionEvent {
    SessionEvent::TurnEnd {
        turn_id,
        reason,
        output_message_id: None,
        finish_reason: None,
        usage: None,
        error_code: match reason {
            TurnEndReason::Failed => Some(ErrorCode::InternalError),
            _ => None,
        },
        abort_cause: None,
    }
}

fn appended_turn_ends(events: &[Event]) -> Vec<&Event> {
    events
        .iter()
        .filter(|event| matches!(&event.event, SessionEvent::TurnEnd { .. }))
        .collect()
}

#[test]
fn an_open_turn_gets_one_failed_turn_end_and_a_contiguous_seq() {
    let fixture = Fixture::new();
    let turn_id = TurnId::new();
    let context_id = TurnContextId::new();
    fixture.append(
        fixture.session,
        1,
        SessionEvent::Message(message(MessageId::new(), MessageRole::User)),
        None,
    );
    fixture.append(fixture.session, 2, turn_start(turn_id), Some(context_id));

    let recovered = fixture.recover();

    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].session_id, fixture.session);
    assert_eq!(recovered[0].turn_id, turn_id);
    assert_eq!(recovered[0].seq, 3);
    let events = fixture.events(fixture.session);
    assert_eq!(events.len(), 3, "exactly one event is appended");
    let appended = events.last().expect("the appended event");
    assert_eq!(appended.seq, 3, "the sequence continues the log");
    assert_eq!(appended.turn_context_id, Some(context_id));
    match &appended.event {
        SessionEvent::TurnEnd {
            turn_id: ended,
            reason,
            output_message_id,
            finish_reason,
            usage,
            error_code,
            abort_cause,
        } => {
            assert_eq!(*ended, turn_id);
            assert_eq!(*reason, TurnEndReason::Failed);
            assert_eq!(*output_message_id, None, "no assistant message exists");
            assert_eq!(*finish_reason, None);
            assert_eq!(*usage, None);
            assert_eq!(*error_code, Some(ErrorCode::InternalError));
            assert_eq!(*abort_cause, None);
        }
        other => panic!("expected turn.end, got {other:?}"),
    }
    assert!(
        fixture.log_text().contains("turn.session_row_missing"),
        "a missing row is logged: {}",
        fixture.log_text()
    );
}

#[test]
fn recovery_never_replays_a_continuation_prompt() {
    let fixture = Fixture::new();
    let turn_id = TurnId::new();
    let assistant = MessageId::new();
    fixture.append(
        fixture.session,
        1,
        SessionEvent::Message(message(MessageId::new(), MessageRole::User)),
        None,
    );
    fixture.append(fixture.session, 2, turn_start(turn_id), None);
    fixture.append(
        fixture.session,
        3,
        SessionEvent::Message(
            SessionMessage::new(
                assistant,
                MessageRole::Assistant,
                vec![ContentBlock::Reasoning {
                    text: "thinking".into(),
                    signature: None,
                }],
                MessageSource {
                    producer: "provider:sequence".into(),
                    form: None,
                },
                None,
                false,
                Timestamp::from_millis(3),
            )
            .expect("the reasoning-only message is valid"),
        ),
        None,
    );
    let before = fixture.events(fixture.session);

    let recovered = fixture.recover();

    assert_eq!(recovered.len(), 1);
    let after = fixture.events(fixture.session);
    let ended: Vec<&Event> = after
        .iter()
        .filter(|event| matches!(event.event, SessionEvent::TurnEnd { .. }))
        .collect();
    assert_eq!(ended.len(), 1, "exactly one turn.end is appended");
    match &ended[0].event {
        SessionEvent::TurnEnd {
            reason,
            output_message_id,
            ..
        } => {
            assert_eq!(*reason, TurnEndReason::Failed);
            assert_eq!(*output_message_id, Some(assistant));
        }
        _ => unreachable!("filtered to turn.end"),
    }

    let messages_before: Vec<&Event> = before
        .iter()
        .filter(|event| matches!(event.event, SessionEvent::Message(_)))
        .collect();
    let messages_after: Vec<&Event> = after
        .iter()
        .filter(|event| matches!(event.event, SessionEvent::Message(_)))
        .collect();
    assert_eq!(
        messages_before.len(),
        messages_after.len(),
        "recovery writes no message"
    );
    for event in &after {
        if let SessionEvent::Message(message) = &event.event {
            assert_ne!(message.source.producer, "kernel:continuation");
            assert!(
                !message.content.iter().any(|block| matches!(
                    block,
                    ContentBlock::Text { text } if text.contains("System reminder")
                )),
                "no prompt text is replayed"
            );
        }
    }
}

#[test]
fn a_partial_turn_with_an_assistant_message_points_at_it() {
    let fixture = Fixture::new();
    let turn_id = TurnId::new();
    let first = MessageId::new();
    let last = MessageId::new();
    fixture.append(
        fixture.session,
        1,
        SessionEvent::Message(message(MessageId::new(), MessageRole::User)),
        None,
    );
    fixture.append(fixture.session, 2, turn_start(turn_id), None);
    fixture.append(
        fixture.session,
        3,
        SessionEvent::Message(message(first, MessageRole::Assistant)),
        None,
    );
    fixture.append(
        fixture.session,
        4,
        SessionEvent::Message(message(last, MessageRole::Assistant)),
        None,
    );

    let recovered = fixture.recover();

    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].seq, 5);
    let events = fixture.events(fixture.session);
    let appended = events.last().expect("the appended event");
    assert_eq!(appended.seq, 5);
    match &appended.event {
        SessionEvent::TurnEnd {
            output_message_id, ..
        } => assert_eq!(*output_message_id, Some(last), "the last assistant message"),
        other => panic!("expected turn.end, got {other:?}"),
    }
}

#[test]
fn an_assistant_message_follows_the_last_context_built_turn() {
    let fixture = Fixture::new();
    let first = TurnId::new();
    let second = TurnId::new();
    let first_context = TurnContextId::new();
    let second_context = TurnContextId::new();
    let assistant = MessageId::new();
    fixture.append(fixture.session, 1, turn_start(first), Some(first_context));
    fixture.append(fixture.session, 2, turn_start(second), Some(second_context));
    fixture.append(
        fixture.session,
        3,
        context_built(first),
        Some(first_context),
    );
    fixture.append(
        fixture.session,
        4,
        SessionEvent::Message(message(assistant, MessageRole::Assistant)),
        Some(first_context),
    );

    let recovered = fixture.recover();

    assert_eq!(recovered.len(), 2);
    let events = fixture.events(fixture.session);
    let ends = appended_turn_ends(&events);
    assert_eq!(ends.len(), 2, "one turn.end per open turn");
    let first_end = ends[0];
    let second_end = ends[1];
    assert_eq!(first_end.turn_context_id, Some(first_context));
    assert_eq!(second_end.turn_context_id, Some(second_context));
    match (&first_end.event, &second_end.event) {
        (
            SessionEvent::TurnEnd {
                turn_id: first_ended,
                output_message_id: first_output,
                ..
            },
            SessionEvent::TurnEnd {
                turn_id: second_ended,
                output_message_id: second_output,
                ..
            },
        ) => {
            assert_eq!(*first_ended, first);
            assert_eq!(
                *first_output,
                Some(assistant),
                "the anchored turn receives the assistant message"
            );
            assert_eq!(*second_ended, second);
            assert_eq!(*second_output, None);
        }
        other => panic!("expected two turn.end events, got {other:?}"),
    }
}

#[test]
fn recovery_updates_the_session_row_and_is_idempotent() {
    let fixture = Fixture::new();
    fixture.seed_row(fixture.session, 1, CLOCK_MILLIS - 5_000);
    let turn_id = TurnId::new();
    fixture.append(
        fixture.session,
        1,
        SessionEvent::Message(message(MessageId::new(), MessageRole::User)),
        None,
    );
    fixture.append(fixture.session, 2, turn_start(turn_id), None);

    let recovered = fixture.recover();

    assert_eq!(recovered.len(), 1);
    assert_eq!(fixture.row(fixture.session), (3, CLOCK_MILLIS));

    let second = fixture.recover();

    assert!(second.is_empty(), "a second run appends nothing");
    assert_eq!(
        fixture.events(fixture.session).len(),
        3,
        "the log keeps one turn.end"
    );
    assert_eq!(fixture.row(fixture.session), (3, CLOCK_MILLIS));
}

#[test]
fn a_closed_turn_is_untouched() {
    let fixture = Fixture::new();
    fixture.seed_row(fixture.session, 2, CLOCK_MILLIS - 5_000);
    let turn_id = TurnId::new();
    fixture.append(
        fixture.session,
        1,
        SessionEvent::Message(message(MessageId::new(), MessageRole::User)),
        None,
    );
    fixture.append(fixture.session, 2, turn_start(turn_id), None);
    let closed = fixture.append(
        fixture.session,
        3,
        turn_end(turn_id, TurnEndReason::Completed),
        None,
    );

    let recovered = fixture.recover();

    assert!(recovered.is_empty());
    let events = fixture.events(fixture.session);
    assert_eq!(events.len(), 3, "no event is appended");
    assert_eq!(events.last(), Some(&closed), "the closed turn is unchanged");
    assert_eq!(fixture.row(fixture.session), (2, CLOCK_MILLIS - 5_000));
}

#[test]
fn an_empty_log_appends_nothing() {
    let fixture = Fixture::new();
    fixture.empty_log(fixture.session);

    let recovered = fixture.recover();

    assert!(recovered.is_empty());
    assert!(fixture.events(fixture.session).is_empty());
}

#[test]
fn a_header_only_log_appends_nothing() {
    let fixture = Fixture::new();
    let session = fixture.session;
    fixture.append(session, 1, header(session), None);

    let recovered = fixture.recover();

    assert!(recovered.is_empty());
    assert_eq!(fixture.events(session).len(), 1);
}

#[test]
fn an_unknown_variant_only_log_appends_nothing() {
    let fixture = Fixture::new();
    let session = fixture.session;
    fixture.write_unknown(session, 1);
    let before = std::fs::read(
        fixture
            .store
            .sessions_root()
            .join(session.to_string())
            .join("events-000001.jsonl"),
    )
    .expect("read the segment");

    let recovered = fixture.recover();

    assert!(recovered.is_empty());
    let after = std::fs::read(
        fixture
            .store
            .sessions_root()
            .join(session.to_string())
            .join("events-000001.jsonl"),
    )
    .expect("read the segment");
    assert_eq!(before, after, "the unknown line is left alone");
}

#[test]
fn an_unknown_variant_tail_moves_the_appended_seq_to_the_store_tail() {
    let fixture = Fixture::new();
    let session = fixture.session;
    let turn_id = TurnId::new();
    fixture.append(session, 1, turn_start(turn_id), None);
    // A newer writer left an unknown variant at seq 2. `read_from` never sees
    // it, but the store's append expects seq 3.
    fixture.write_unknown(session, 2);

    let recovered = fixture.recover();

    assert_eq!(recovered.len(), 1);
    assert_eq!(
        recovered[0].seq, 3,
        "the append follows the store's true tail"
    );
    let reopened = JsonlEventStore::open(fixture.store.sessions_root().to_path_buf());
    let events = reopened
        .read_from(session, 1, 1024)
        .expect("the log still parses");
    assert_eq!(
        events.iter().map(|event| event.seq).collect::<Vec<_>>(),
        vec![1, 3]
    );
    assert!(matches!(
        events.last().map(|event| &event.event),
        Some(SessionEvent::TurnEnd { .. })
    ));
}

#[test]
fn two_open_turns_in_one_session_each_get_one_turn_end() {
    let fixture = Fixture::new();
    let session = fixture.session;
    let first = TurnId::new();
    let second = TurnId::new();
    let first_context = TurnContextId::new();
    let second_context = TurnContextId::new();
    fixture.append(session, 1, turn_start(first), Some(first_context));
    fixture.append(session, 2, turn_start(second), Some(second_context));

    let recovered = fixture.recover();

    assert_eq!(recovered.len(), 2);
    assert_eq!(recovered[0].turn_id, first);
    assert_eq!(recovered[0].seq, 3);
    assert_eq!(recovered[1].turn_id, second);
    assert_eq!(recovered[1].seq, 4);
    let events = fixture.events(session);
    let ends = appended_turn_ends(&events);
    assert_eq!(ends.len(), 2, "one turn.end per open turn");
    assert_eq!(ends[0].turn_context_id, Some(first_context));
    assert_eq!(ends[1].turn_context_id, Some(second_context));
}

#[test]
fn two_sessions_each_close_their_open_turn() {
    let fixture = Fixture::new();
    let first_session = fixture.session;
    let second_session = fixture.new_session();
    let first_turn = TurnId::new();
    let second_turn = TurnId::new();
    let first_context = TurnContextId::new();
    let second_context = TurnContextId::new();
    fixture.append(
        first_session,
        1,
        turn_start(first_turn),
        Some(first_context),
    );
    fixture.append(
        second_session,
        1,
        turn_start(second_turn),
        Some(second_context),
    );

    let recovered = fixture.recover();

    assert_eq!(recovered.len(), 2);
    let mut sessions: Vec<SessionId> = recovered
        .iter()
        .map(|turn| turn.session_id)
        .collect::<Vec<_>>();
    sessions.sort_unstable();
    let mut expected = vec![first_session, second_session];
    expected.sort_unstable();
    assert_eq!(sessions, expected);

    for (session, turn, context) in [
        (first_session, first_turn, first_context),
        (second_session, second_turn, second_context),
    ] {
        let events = fixture.events(session);
        let ends = appended_turn_ends(&events);
        assert_eq!(ends.len(), 1, "one turn.end per open turn");
        assert_eq!(ends[0].turn_context_id, Some(context));
        match &ends[0].event {
            SessionEvent::TurnEnd { turn_id, .. } => assert_eq!(*turn_id, turn),
            other => panic!("expected turn.end, got {other:?}"),
        }
    }
}
