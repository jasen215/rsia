#![allow(dead_code, unused_imports)]
use rsia_core::todo::{TodoStatus, active_only, project_todos};
use rsia_protocol::{Event, EventId, SessionEvent, SessionId, Timestamp};
use serde_json::json;

/// One session shared by the fixtures, the way real callers load one session's
/// log. A fresh id per event would be a different session per event.
fn session() -> SessionId {
    static SESSION: std::sync::OnceLock<SessionId> = std::sync::OnceLock::new();
    *SESSION.get_or_init(SessionId::new)
}

fn todo_event(seq: u64, version: u64, items: serde_json::Value) -> Event {
    Event::new(
        EventId::new(),
        session(),
        seq,
        SessionEvent::Custom {
            kind: "todo.updated".into(),
            payload: json!({ "version": version, "todos": items }),
            display: false,
        },
        None,
        None,
        Timestamp::from_millis(1_793_232_000_000),
    )
    .unwrap()
}

fn rewind(seq: u64, to_event_id: EventId) -> Event {
    Event::new(
        EventId::new(),
        session(),
        seq,
        SessionEvent::Rewind { to_event_id },
        None,
        None,
        Timestamp::from_millis(1_793_232_000_000),
    )
    .unwrap()
}

#[test]
fn the_last_update_wins_and_only_active_items_are_returned() {
    let events = vec![
        todo_event(
            1,
            1,
            json!([
                {"content":"one","status":"pending"},
                {"content":"two","status":"completed"}
            ]),
        ),
        todo_event(
            2,
            2,
            json!([
                {"content":"one","status":"in_progress"},
                {"content":"three","status":"pending"}
            ]),
        ),
    ];
    let list = project_todos(&events);
    assert_eq!(list.version, 2);
    assert_eq!(list.items.len(), 2);
    let active = active_only(&list);
    assert_eq!(active.len(), 2);
    assert!(active.iter().all(|i| i.status != TodoStatus::Completed));
}

#[test]
fn a_rewind_rolls_the_projection_back() {
    let first = todo_event(1, 1, json!([{"content":"one","status":"pending"}]));
    let target = first.id;
    let events = vec![
        first,
        todo_event(2, 2, json!([{"content":"two","status":"pending"}])),
        rewind(3, target),
    ];
    let list = project_todos(&events);
    assert_eq!(list.version, 1);
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].content, "one");
}

#[test]
fn writes_after_a_rewind_apply_to_the_new_branch() {
    let first = todo_event(1, 1, json!([{"content":"one","status":"pending"}]));
    let target = first.id;
    let events = vec![
        first,
        todo_event(2, 2, json!([{"content":"discarded","status":"pending"}])),
        rewind(3, target),
        todo_event(4, 2, json!([{"content":"fresh","status":"pending"}])),
    ];
    let list = project_todos(&events);
    assert_eq!(list.version, 2);
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].content, "fresh");
}

#[test]
fn a_malformed_update_is_skipped_without_losing_the_previous_list() {
    let mut bad = todo_event(2, 2, json!([]));
    if let SessionEvent::Custom { payload, .. } = &mut bad.event {
        *payload = json!({"version":"not-a-number"});
    }
    let list = project_todos(&[
        todo_event(1, 1, json!([{"content":"one","status":"pending"}])),
        bad,
    ]);
    assert_eq!(list.version, 1);
    assert_eq!(list.items.len(), 1);
}

#[test]
fn the_fingerprint_is_stable_and_content_sensitive() {
    let list = project_todos(&[todo_event(
        1,
        1,
        json!([{"content":"one","status":"pending"}]),
    )]);
    let again = project_todos(&[todo_event(
        1,
        1,
        json!([{"content":"one","status":"pending"}]),
    )]);
    assert_eq!(list.fingerprint, again.fingerprint);
    let changed = project_todos(&[todo_event(
        1,
        1,
        json!([{"content":"two","status":"pending"}]),
    )]);
    assert_ne!(list.fingerprint, changed.fingerprint);
}

#[test]
fn active_only_keeps_pending_and_in_progress_in_order() {
    let list = project_todos(&[todo_event(
        1,
        1,
        json!([
            {"content":"one","status":"cancelled"},
            {"content":"two","status":"pending"},
            {"content":"three","status":"completed"},
            {"content":"four","status":"in_progress"}
        ]),
    )]);
    let active = active_only(&list);
    let contents: Vec<&str> = active.iter().map(|item| item.content.as_str()).collect();
    assert_eq!(contents, ["two", "four"]);
    let statuses: Vec<TodoStatus> = active.iter().map(|item| item.status).collect();
    assert_eq!(statuses, [TodoStatus::Pending, TodoStatus::InProgress]);
}

#[test]
fn the_fingerprint_matches_a_known_sha256_vector() {
    let list = project_todos(&[todo_event(
        1,
        1,
        json!([
            {"content":"one","status":"pending"},
            {"content":"two","status":"in_progress"}
        ]),
    )]);
    assert_eq!(
        list.fingerprint,
        "a0871ce906c8f68dc4431db9d49711d8d739a11d149862d0d92034beb7783077"
    );
}

#[test]
fn the_fingerprint_depends_on_item_order() {
    let forward = project_todos(&[todo_event(
        1,
        1,
        json!([
            {"content":"one","status":"pending"},
            {"content":"two","status":"in_progress"}
        ]),
    )]);
    let reversed = project_todos(&[todo_event(
        1,
        1,
        json!([
            {"content":"two","status":"in_progress"},
            {"content":"one","status":"pending"}
        ]),
    )]);
    assert_ne!(forward.fingerprint, reversed.fingerprint);
}

#[test]
fn an_empty_log_projects_an_empty_list() {
    let list = project_todos(&[]);
    assert_eq!(list.version, 0);
    assert!(list.items.is_empty());
    assert_eq!(
        list.fingerprint,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn a_rewind_to_an_unknown_event_is_skipped() {
    let first = todo_event(1, 1, json!([{"content":"one","status":"pending"}]));
    let events = vec![
        first,
        rewind(2, EventId::new()),
        todo_event(3, 2, json!([{"content":"two","status":"pending"}])),
    ];
    let list = project_todos(&events);
    assert_eq!(list.version, 2);
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].content, "two");
}

#[test]
fn events_from_another_session_are_ignored() {
    let mut foreign = todo_event(2, 1, json!([{"content":"other","status":"pending"}]));
    foreign.session_id = SessionId::new();
    let list = project_todos(&[
        todo_event(1, 1, json!([{"content":"mine","status":"pending"}])),
        foreign,
    ]);
    assert_eq!(list.version, 1);
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].content, "mine");
}

#[test]
fn a_foreign_rewind_cannot_roll_back_a_session() {
    let first = todo_event(1, 1, json!([{"content":"one","status":"pending"}]));
    let first_id = first.id;
    let mut foreign_rewind = rewind(3, first_id);
    foreign_rewind.session_id = SessionId::new();
    let list = project_todos(&[
        first,
        todo_event(2, 2, json!([{"content":"two","status":"pending"}])),
        foreign_rewind,
    ]);
    assert_eq!(list.version, 2);
    assert_eq!(list.items[0].content, "two");
}

#[test]
fn many_rewinds_to_the_previous_write_project_in_one_pass() {
    // 5,000 write-then-rewind pairs. Replaying the prefix per rewind is
    // exponential here, so this doubles as the regression for spec 57 rule 2.
    let mut events = Vec::new();
    let mut seq = 1;
    let mut last = None;
    for n in 1..=5_000 {
        let write = todo_event(
            seq,
            n,
            json!([{"content": format!("item {n}"), "status":"pending"}]),
        );
        let target = write.id;
        events.push(write);
        seq += 1;
        events.push(rewind(seq, target));
        seq += 1;
        last = Some(n);
    }
    let list = project_todos(&events);
    assert_eq!(list.version, last.unwrap());
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].content, "item 5000");
}

#[test]
fn a_rewind_to_a_discarded_write_restores_that_checkpoint() {
    let first = todo_event(1, 1, json!([{"content":"one","status":"pending"}]));
    let second_id = EventId::new();
    let second = Event::new(
        second_id,
        session(),
        2,
        SessionEvent::Custom {
            kind: "todo.updated".into(),
            payload: json!({"version": 2, "todos":[{"content":"two","status":"pending"}]}),
            display: false,
        },
        None,
        None,
        Timestamp::from_millis(1_793_232_000_000),
    )
    .unwrap();
    let first_id = first.id;
    let events = vec![
        first,
        second,
        rewind(3, first_id),
        // The write at seq 2 was discarded by the first rewind, but rewinds
        // are absolute jumps, so targeting it is allowed.
        rewind(4, second_id),
    ];
    let list = project_todos(&events);
    assert_eq!(list.version, 2);
    assert_eq!(list.items[0].content, "two");
}

#[test]
fn projection_is_pure() {
    let events = vec![todo_event(
        1,
        1,
        json!([{"content":"one","status":"pending"}]),
    )];
    assert_eq!(project_todos(&events), project_todos(&events));
}

#[test]
fn historical_shapes_are_accepted_verbatim() {
    let mut items: Vec<serde_json::Value> = (0..33)
        .map(|i| json!({"content": format!("item {i}"), "status": "pending"}))
        .collect();
    items[0] = json!({"content":"item 0","status":"in_progress"});
    items[1] = json!({"content":"item 1","status":"in_progress"});
    items.push(json!({"content":"item 0","status":"pending"}));
    let list = project_todos(&[todo_event(1, 1, json!(items))]);
    assert_eq!(list.items.len(), 34);
    assert_eq!(
        list.items
            .iter()
            .filter(|item| item.status == TodoStatus::InProgress)
            .count(),
        2
    );
}

#[test]
fn a_thousand_write_rewind_pairs_project_within_the_budget() {
    let mut events = Vec::new();
    let mut seq = 1;
    for n in 1..=1_000 {
        let write = todo_event(
            seq,
            n,
            json!([{"content": format!("item {n}"), "status":"pending"}]),
        );
        let target = write.id;
        events.push(write);
        seq += 1;
        events.push(rewind(seq, target));
        seq += 1;
    }
    let started = std::time::Instant::now();
    let list = project_todos(&events);
    assert!(started.elapsed() < std::time::Duration::from_millis(100));
    assert_eq!(list.version, 1_000);
    assert_eq!(list.items[0].content, "item 1000");
}
