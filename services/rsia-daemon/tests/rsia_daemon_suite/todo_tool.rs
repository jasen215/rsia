#![allow(dead_code, unused_imports)]
//! The session-scoped `todo_write` store and tool result contract (spec 56).

use std::sync::mpsc;
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use rsia_core::todo::{TodoItem, TodoStatus, project_todos};
use rsia_core::tools::todo::{TodoRejectedReason, todo_updated_payload, todo_write_output};
use rsia_core::turn::SystemClock;
use rsia_core::{EventStore, StorageError};
use rsia_daemon::{DaemonLog, SessionEventWriter, TodoTool, TodoWriteStore};
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolId};
use rsia_protocol::{AgentId, Event, SessionEvent, SessionId, ToolCallId, TurnContextId, TurnId};
use serde_json::{Value, json};

#[derive(Default)]
struct MemoryStore {
    events: Mutex<Vec<Event>>,
}

impl MemoryStore {
    fn all(&self, session: SessionId) -> Vec<Event> {
        self.events
            .lock()
            .expect("memory store lock")
            .iter()
            .filter(|event| event.session_id == session)
            .cloned()
            .collect()
    }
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

struct Gate {
    session: SessionId,
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}

#[derive(Default)]
struct GatedStore {
    inner: MemoryStore,
    gate: Mutex<Option<Gate>>,
}

impl GatedStore {
    fn block_first_read(
        &self,
        session: SessionId,
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    ) {
        *self.gate.lock().expect("gate lock") = Some(Gate {
            session,
            entered,
            release,
        });
    }
}

impl EventStore for GatedStore {
    fn append(&self, event: Event) -> Result<u64, StorageError> {
        self.inner.append(event)
    }

    fn read_from(
        &self,
        session: SessionId,
        seq: u64,
        limit: usize,
    ) -> Result<Vec<Event>, StorageError> {
        let gate = {
            let mut guard = self.gate.lock().expect("gate lock");
            if guard.as_ref().is_some_and(|gate| gate.session == session) {
                guard.take()
            } else {
                None
            }
        };
        if let Some(gate) = gate {
            gate.entered.send(()).expect("the test waits for entry");
            gate.release.recv().expect("the test releases the read");
        }
        self.inner.read_from(session, seq, limit)
    }
}

struct Rig {
    store: Arc<MemoryStore>,
    writer: Arc<SessionEventWriter>,
    todos: Arc<TodoWriteStore>,
    log: Arc<DaemonLog>,
    _temp: tempfile::TempDir,
}

fn rig() -> Rig {
    let store = Arc::new(MemoryStore::default());
    let writer = Arc::new(SessionEventWriter::new(
        Arc::clone(&store) as Arc<dyn EventStore>,
        Arc::new(SystemClock),
    ));
    let todos = Arc::new(TodoWriteStore::new(
        Arc::clone(&store) as Arc<dyn EventStore>,
        Arc::clone(&writer),
    ));
    let temp = tempfile::tempdir().expect("temp data root");
    let log = Arc::new(DaemonLog::open(&temp.path().join("logs")).expect("daemon log"));
    Rig {
        store,
        writer,
        todos,
        log,
        _temp: temp,
    }
}

fn tool(rig: &Rig, session: SessionId) -> TodoTool {
    TodoTool::new(
        Arc::clone(&rig.todos),
        session,
        AgentId::parse("agent-a").unwrap(),
        TurnContextId::new(),
        Arc::clone(&rig.log),
    )
}

fn item(content: &str, status: TodoStatus) -> TodoItem {
    TodoItem {
        content: content.into(),
        status,
    }
}

fn call(items: serde_json::Value) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new("todo.write").expect("todo.write id"),
        json!({ "todos": items }),
    )
}

fn one(content: &str, status: &str) -> serde_json::Value {
    json!([{ "content": content, "status": status }])
}

fn execute(tool: &TodoTool, call: ToolCall, in_turn: bool) -> rsia_extension::ToolResult {
    let limits = Limits::new(u64::MAX, 0);
    let cancel = CancelToken::new();
    let turn = in_turn.then(TurnId::new);
    let ctx = CallCtx::new(turn, Some(call.id), &limits, &cancel);
    tool.execute(call, &ctx).expect("the store call runs")
}

fn body(result: &rsia_extension::ToolResult) -> Value {
    serde_json::from_str(&result.output).expect("the result body is JSON")
}

#[test]
fn the_first_write_is_version_one_and_the_second_replaces_the_first() {
    let rig = rig();
    let session = SessionId::new();
    let tool = tool(&rig, session);

    let first = execute(&tool, call(one("one", "pending")), true);
    assert!(!first.is_error, "{}", first.output);
    assert_eq!(body(&first)["version"], 1);

    let second = execute(&tool, call(one("two", "in_progress")), true);
    assert!(!second.is_error, "{}", second.output);
    let second = body(&second);
    assert_eq!(second["version"], 2);
    assert_eq!(second["item_count"], 1);
    assert_eq!(second["todos"][0]["content"], "two");

    let list = project_todos(&rig.store.all(session));
    assert_eq!(list.version, 2);
    assert_eq!(list.items, vec![item("two", TodoStatus::InProgress)]);
}

#[test]
fn the_event_carries_the_frozen_payload_and_display_false() {
    let rig = rig();
    let session = SessionId::new();
    let tool = tool(&rig, session);

    execute(&tool, call(one("one", "in_progress")), true);
    let events = rig.store.all(session);
    assert_eq!(events.len(), 1);
    let SessionEvent::Custom {
        kind,
        payload,
        display,
    } = &events[0].event
    else {
        panic!("the write appends a Custom event");
    };
    assert_eq!(kind, "todo.updated");
    assert!(!display, "the event stays out of the surface projection");
    assert_eq!(payload["version"], 1);
    assert_eq!(payload["item_count"], 1);
    assert_eq!(
        payload["todos"],
        json!([{"content":"one","status":"in_progress"}])
    );
    assert_eq!(
        payload["fingerprint"],
        rsia_core::todo::todo_fingerprint(&[item("one", TodoStatus::InProgress)])
    );
}

#[test]
fn an_identical_fingerprint_is_a_noop() {
    let rig = rig();
    let session = SessionId::new();
    let tool = tool(&rig, session);

    let first = execute(&tool, call(one("one", "pending")), true);
    let second = execute(&tool, call(one("one", "pending")), true);
    assert_eq!(body(&first)["version"], 1);
    assert_eq!(body(&second)["version"], 1);
    assert_eq!(rig.store.all(session).len(), 1, "no second event");
}

#[test]
fn invalid_input_never_appends_or_increments() {
    let rig = rig();
    let session = SessionId::new();
    let tool = tool(&rig, session);

    let rejected = execute(
        &tool,
        call(json!([
            { "content": "one", "status": "in_progress" },
            { "content": "two", "status": "in_progress" }
        ])),
        true,
    );
    assert!(rejected.is_error);
    let rejected = body(&rejected);
    assert_eq!(rejected["reason"], "multiple_in_progress");
    assert!(rig.store.all(session).is_empty());

    let accepted = execute(&tool, call(one("one", "pending")), true);
    assert_eq!(body(&accepted)["version"], 1);
}

#[test]
fn an_empty_list_clears_the_projection() {
    let rig = rig();
    let session = SessionId::new();
    let tool = tool(&rig, session);

    execute(&tool, call(one("one", "pending")), true);
    let cleared = execute(&tool, call(json!([])), true);
    let cleared = body(&cleared);
    assert_eq!(cleared["version"], 2);
    assert_eq!(cleared["item_count"], 0);
    assert!(project_todos(&rig.store.all(session)).items.is_empty());
}

#[test]
fn a_write_after_a_rewind_uses_the_target_version() {
    let rig = rig();
    let session = SessionId::new();
    let tool = tool(&rig, session);

    let first = rig
        .writer
        .append(
            session,
            None,
            SessionEvent::Custom {
                kind: "todo.updated".into(),
                payload: todo_updated_payload(&todo_write_output(
                    1,
                    vec![item("one", TodoStatus::Pending)],
                )),
                display: false,
            },
        )
        .expect("first event");
    rig.writer
        .append(
            session,
            None,
            SessionEvent::Custom {
                kind: "todo.updated".into(),
                payload: todo_updated_payload(&todo_write_output(
                    2,
                    vec![item("discarded", TodoStatus::Pending)],
                )),
                display: false,
            },
        )
        .expect("discarded event");
    rig.writer
        .append(
            session,
            None,
            SessionEvent::Rewind {
                to_event_id: first.event_id,
            },
        )
        .expect("rewind event");

    let written = execute(&tool, call(one("fresh", "pending")), true);
    let written = body(&written);
    assert_eq!(written["version"], 2, "target version plus one");

    let list = project_todos(&rig.store.all(session));
    assert_eq!(list.version, 2);
    assert_eq!(list.items, vec![item("fresh", TodoStatus::Pending)]);
}

#[test]
fn outside_turn_is_a_tool_error_result_without_side_effects() {
    let rig = rig();
    let session = SessionId::new();
    let tool = tool(&rig, session);

    let result = execute(&tool, call(one("one", "pending")), false);
    assert!(result.is_error);
    let rejected = body(&result);
    assert_eq!(rejected["reason"], "outside_turn");
    assert!(rig.store.all(session).is_empty());
}

#[test]
fn parallel_sessions_keep_separate_lists_and_both_start_at_version_one() {
    let rig = rig();
    let first_session = SessionId::new();
    let second_session = SessionId::new();
    let first_tool = tool(&rig, first_session);
    let second_tool = tool(&rig, second_session);
    let barrier = Arc::new(Barrier::new(2));

    let (first_v1, second_v1) = std::thread::scope(|scope| {
        let first_barrier = Arc::clone(&barrier);
        let first = scope.spawn(move || {
            first_barrier.wait();
            let mut first_version = None;
            for count in 1..=10 {
                let items: Vec<Value> = (0..count)
                    .map(|index| json!({ "content": format!("a{index}"), "status": "pending" }))
                    .collect();
                let version = body(&execute(&first_tool, call(json!(items)), true))["version"]
                    .as_u64()
                    .expect("version");
                first_version.get_or_insert(version);
            }
            first_version.expect("at least one write")
        });
        let second_barrier = Arc::clone(&barrier);
        let second = scope.spawn(move || {
            second_barrier.wait();
            let mut second_version = None;
            for count in 1..=10 {
                let items: Vec<Value> = (0..count)
                    .map(|index| json!({ "content": format!("b{index}"), "status": "pending" }))
                    .collect();
                let version = body(&execute(&second_tool, call(json!(items)), true))["version"]
                    .as_u64()
                    .expect("version");
                second_version.get_or_insert(version);
            }
            second_version.expect("at least one write")
        });
        (
            first.join().expect("first thread"),
            second.join().expect("second thread"),
        )
    });

    assert_eq!(first_v1, 1);
    assert_eq!(second_v1, 1);
    let first = rig.todos.current(first_session).expect("first projection");
    let second = rig
        .todos
        .current(second_session)
        .expect("second projection");
    assert_eq!(first.items.len(), 10);
    assert_eq!(second.items.len(), 10);
    assert!(first.items.iter().all(|item| item.content.starts_with('a')));
    assert!(
        second
            .items
            .iter()
            .all(|item| item.content.starts_with('b'))
    );
}

#[test]
fn a_blocked_session_read_does_not_block_another_session() {
    let store = Arc::new(GatedStore::default());
    let writer = Arc::new(SessionEventWriter::new(
        Arc::clone(&store) as Arc<dyn EventStore>,
        Arc::new(SystemClock),
    ));
    let todos = Arc::new(TodoWriteStore::new(
        Arc::clone(&store) as Arc<dyn EventStore>,
        Arc::clone(&writer),
    ));
    let temp = tempfile::tempdir().expect("temp data root");
    let log = Arc::new(DaemonLog::open(&temp.path().join("logs")).expect("daemon log"));
    let first_session = SessionId::new();
    let second_session = SessionId::new();
    let first_tool = TodoTool::new(
        Arc::clone(&todos),
        first_session,
        AgentId::parse("agent-a").unwrap(),
        TurnContextId::new(),
        Arc::clone(&log),
    );
    let second_tool = TodoTool::new(
        Arc::clone(&todos),
        second_session,
        AgentId::parse("agent-a").unwrap(),
        TurnContextId::new(),
        Arc::clone(&log),
    );

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    store.block_first_read(first_session, entered_tx, release_rx);

    let first = std::thread::spawn(move || execute(&first_tool, call(one("one", "pending")), true));
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the first session reached its projection read");

    let (done_tx, done_rx) = mpsc::channel();
    let second = std::thread::spawn(move || {
        let result = execute(&second_tool, call(one("two", "pending")), true);
        done_tx
            .send(body(&result)["version"].as_u64())
            .expect("done");
    });
    let second_version = done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the second session is not blocked by the first session's read");
    assert_eq!(second_version, Some(1));

    release_tx.send(()).expect("release the first read");
    let first = first.join().expect("first thread");
    assert_eq!(body(&first)["version"], 1);
    second.join().expect("second thread");
}

#[test]
fn audit_lines_carry_every_attribution_field() {
    let rig = rig();
    let first_session = SessionId::new();
    let second_session = SessionId::new();
    let first = tool(&rig, first_session);
    let second = tool(&rig, second_session);

    execute(&first, call(one("same", "pending")), true);
    execute(&second, call(one("same", "pending")), true);
    rig.log.flush();

    let text = std::fs::read_to_string(rig.log.path()).expect("the daemon log is readable");
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("todo.write session_id="))
        .collect();
    assert_eq!(lines.len(), 2, "{text}");
    for (line, session) in lines.iter().zip([first_session, second_session]) {
        assert!(line.contains(&format!("session_id={session}")), "{line}");
        assert!(line.contains("version=1"), "{line}");
        assert!(line.contains("item_count=1"), "{line}");
        assert!(line.contains("tool_call_id="), "{line}");
        assert!(line.contains("turn_id="), "{line}");
        assert!(line.contains("agent_id="), "{line}");
        assert!(line.contains("fingerprint="), "{line}");
    }
    assert!(
        !rig.store.all(first_session).is_empty() && !rig.store.all(second_session).is_empty(),
        "both sessions wrote their own event"
    );
}

#[test]
fn a_rejection_body_omits_an_absent_index() {
    let rig = rig();
    let tool = tool(&rig, SessionId::new());
    let rejected = execute(
        &tool,
        call(json!([
            { "content": "one", "status": "in_progress" },
            { "content": "two", "status": "in_progress" }
        ])),
        true,
    );
    let value = body(&rejected);
    assert_eq!(value["reason"], "multiple_in_progress");
    assert!(value.get("index").is_none());
    assert_eq!(
        serde_json::to_value(TodoRejectedReason::OutsideTurn).unwrap(),
        json!("outside_turn")
    );
}
