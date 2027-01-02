#![allow(dead_code, unused_imports)]
//! The per-session stale follow-up state in the daemon todo store (spec 57).

use std::sync::{Arc, Mutex};

use rsia_core::todo::{TodoFollowUp, TodoItem, TodoStatus};
use rsia_core::tools::todo::{todo_updated_payload, todo_write_output};
use rsia_core::turn::SystemClock;
use rsia_core::{EventStore, StorageError};
use rsia_daemon::{SessionEventWriter, TodoWriteStore};
use rsia_protocol::{Event, EventId, SessionEvent, SessionId, TurnEndReason};

#[derive(Default)]
struct MemoryStore {
    events: Mutex<Vec<Event>>,
}

impl EventStore for MemoryStore {
    fn append(&self, event: Event) -> Result<u64, StorageError> {
        let mut events = self.events.lock().expect("memory store lock");
        let last = events
            .iter()
            .filter(|stored| stored.session_id == event.session_id)
            .map(|stored| stored.seq)
            .max()
            .unwrap_or(0);
        let next = last.saturating_add(1);
        if event.seq != next {
            return Err(StorageError::EventLogGap {
                last_seq: last,
                seq: event.seq,
            });
        }
        let seq = event.seq;
        events.push(event);
        Ok(seq)
    }

    fn read_from(
        &self,
        session: SessionId,
        seq: u64,
        limit: usize,
    ) -> Result<Vec<Event>, StorageError> {
        Ok(self
            .events
            .lock()
            .expect("memory store lock")
            .iter()
            .filter(|event| event.session_id == session && event.seq >= seq)
            .take(limit)
            .cloned()
            .collect())
    }
}

fn store() -> (
    Arc<TodoWriteStore>,
    Arc<MemoryStore>,
    Arc<SessionEventWriter>,
) {
    let events = Arc::new(MemoryStore::default());
    let writer = Arc::new(SessionEventWriter::new(
        Arc::clone(&events) as Arc<dyn EventStore>,
        Arc::new(SystemClock),
    ));
    let todos = Arc::new(TodoWriteStore::new(
        Arc::clone(&events) as Arc<dyn EventStore>,
        Arc::clone(&writer),
    ));
    (todos, events, writer)
}

fn append_todo(
    writer: &SessionEventWriter,
    session: SessionId,
    version: u64,
    content: &str,
) -> EventId {
    let output = todo_write_output(
        version,
        vec![TodoItem {
            content: content.into(),
            status: TodoStatus::Pending,
        }],
    );
    writer
        .append(
            session,
            None,
            SessionEvent::Custom {
                kind: "todo.updated".into(),
                payload: todo_updated_payload(&output),
                display: false,
            },
        )
        .expect("todo event")
        .event_id
}

fn append_rewind(writer: &SessionEventWriter, session: SessionId, target: EventId) {
    writer
        .append(
            session,
            None,
            SessionEvent::Rewind {
                to_event_id: target,
            },
        )
        .expect("rewind event");
}

fn poke(incomplete: usize) -> TodoFollowUp {
    TodoFollowUp::Poke {
        message: format!(
            "[auto] You have {incomplete} incomplete todos. Continue working, or update the todo tool."
        ),
    }
}

#[test]
fn two_sessions_keep_independent_keys_and_counts() {
    let (todos, _events, writer) = store();
    let first = SessionId::new();
    let second = SessionId::new();

    append_todo(&writer, first, 1, "one");
    append_todo(&writer, second, 1, "one");

    assert_eq!(
        todos
            .decide_follow_up(first, TurnEndReason::Completed, false)
            .expect("first decision"),
        poke(1)
    );
    assert_eq!(
        todos
            .decide_follow_up(second, TurnEndReason::Completed, false)
            .expect("second decision"),
        poke(1)
    );

    assert_eq!(
        todos
            .decide_follow_up(first, TurnEndReason::Completed, false)
            .expect("repeated list"),
        TodoFollowUp::None
    );

    append_todo(&writer, second, 2, "two");
    assert_eq!(
        todos
            .decide_follow_up(second, TurnEndReason::Completed, false)
            .expect("new key"),
        poke(1)
    );
    assert_eq!(
        todos
            .decide_follow_up(first, TurnEndReason::Completed, false)
            .expect("the first session is still unchanged"),
        TodoFollowUp::None
    );
}

#[test]
fn a_user_turn_resets_the_cycle() {
    let (todos, _events, writer) = store();
    let session = SessionId::new();

    append_todo(&writer, session, 1, "one");

    assert_eq!(
        todos
            .decide_follow_up(session, TurnEndReason::Completed, true)
            .expect("first user turn"),
        poke(1)
    );
    assert_eq!(
        todos
            .decide_follow_up(session, TurnEndReason::Completed, true)
            .expect("second user turn"),
        poke(1)
    );
}

#[test]
fn a_non_completed_turn_clears_the_cycle() {
    let (todos, _events, writer) = store();
    let session = SessionId::new();

    append_todo(&writer, session, 1, "one");

    assert_eq!(
        todos
            .decide_follow_up(session, TurnEndReason::Completed, false)
            .expect("completed turn"),
        poke(1)
    );
    assert_eq!(
        todos
            .decide_follow_up(session, TurnEndReason::Failed, false)
            .expect("failed turn"),
        TodoFollowUp::None
    );
    assert_eq!(
        todos
            .decide_follow_up(session, TurnEndReason::Completed, false)
            .expect("completed turn after the failure"),
        poke(1)
    );
}

#[test]
fn a_rewind_clears_the_cycle() {
    let (todos, _events, writer) = store();
    let session = SessionId::new();

    let target = append_todo(&writer, session, 1, "one");

    assert_eq!(
        todos
            .decide_follow_up(session, TurnEndReason::Completed, false)
            .expect("completed turn"),
        poke(1)
    );
    assert_eq!(
        todos
            .decide_follow_up(session, TurnEndReason::Completed, false)
            .expect("unchanged list"),
        TodoFollowUp::None
    );

    append_rewind(&writer, session, target);

    assert_eq!(
        todos
            .decide_follow_up(session, TurnEndReason::Completed, false)
            .expect("the rewind cleared the cycle"),
        poke(1)
    );
    assert_eq!(
        todos
            .decide_follow_up(session, TurnEndReason::Completed, false)
            .expect("the same rewind does not clear twice"),
        TodoFollowUp::None
    );
}

#[test]
fn clear_follow_up_forgets_one_session_only() {
    let (todos, _events, writer) = store();
    let first = SessionId::new();
    let second = SessionId::new();

    append_todo(&writer, first, 1, "one");
    append_todo(&writer, second, 1, "one");

    assert_eq!(
        todos
            .decide_follow_up(first, TurnEndReason::Completed, false)
            .expect("first decision"),
        poke(1)
    );
    assert_eq!(
        todos
            .decide_follow_up(second, TurnEndReason::Completed, false)
            .expect("second decision"),
        poke(1)
    );

    todos.clear_follow_up(first);

    assert_eq!(
        todos
            .decide_follow_up(first, TurnEndReason::Completed, false)
            .expect("the cleared session pokes again"),
        poke(1)
    );
    assert_eq!(
        todos
            .decide_follow_up(second, TurnEndReason::Completed, false)
            .expect("the other session keeps its key"),
        TodoFollowUp::None
    );
}
