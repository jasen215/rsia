#![allow(dead_code, unused_imports)]
//! 87.2 startup recovery for interrupted children (spec 87.2 §3.7; AC-22).
//!
//! The test builds the exact state a crash leaves: an active child session with
//! a durable `turn.start` and no `turn.end`, then runs the startup recovery over
//! the real store and registry.

#![cfg(unix)]

use crate::support;

use rsia_core::EventStore as _;
use rsia_core::turn::SystemClock;
use rsia_daemon::subagent::recover_interrupted_children;
use rsia_protocol::{
    ClientId, Event, SessionEvent, SessionId, TASK_RESULT_KIND, TaskId, TurnId, UlidId,
};
use rsia_storage::registry::{CreateSubagentSession, Registry};
use rsia_testkit::ScriptedTurn;
use support::method_fixture::Fixture;

fn read_log(fixture: &Fixture, session: SessionId) -> Vec<Event> {
    let mut events = Vec::new();
    let mut from = 0;
    loop {
        let page = fixture
            .store
            .read_from(session, from, 4096)
            .expect("read the log");
        if page.is_empty() {
            return events;
        }
        from = page
            .last()
            .map_or(from, |event| event.seq.saturating_add(1));
        events.extend(page);
    }
}

#[test]
fn startup_marks_unfinished_children_interrupted() {
    let fixture = Fixture::new(Vec::<ScriptedTurn>::new());
    let parent = fixture
        .registry
        .get_session(fixture.session)
        .expect("parent row");
    let child = fixture
        .registry
        .create_subagent_session(CreateSubagentSession {
            parent_session_id: fixture.session,
            agent_id: parent.agent_id,
            workspace_id: parent.workspace_id,
            workspace_generation: parent.workspace_generation,
            cwd: None,
            client_id: ClientId::new(),
            preset_id: parent.preset_id,
        })
        .expect("child session")
        .session_id;
    fixture.append_event(
        child,
        2,
        SessionEvent::TurnStart {
            turn_id: TurnId::new(),
            input_message_id: rsia_protocol::MessageId::new(),
        },
    );

    let marked = recover_interrupted_children(
        fixture.registry.as_ref(),
        &fixture.store,
        &fixture.index,
        &SystemClock,
        &fixture.runtime.log,
    )
    .expect("recovery succeeds");
    assert_eq!(marked, 1);

    assert!(
        fixture
            .registry
            .active_child_sessions()
            .expect("active children")
            .is_empty(),
        "the child is no longer active"
    );
    assert_eq!(
        fixture
            .registry
            .get_session(child)
            .expect("child row")
            .status,
        rsia_core::domain::SessionStatus::Archived
    );

    let result = read_log(&fixture, child)
        .into_iter()
        .find_map(|event| match event.event {
            SessionEvent::Custom {
                kind,
                payload,
                display,
            } if kind == TASK_RESULT_KIND => {
                assert!(!display, "recovery results are not rendered");
                Some(payload)
            }
            _ => None,
        })
        .expect("task.result");
    assert_eq!(result["status"], "blocked");
    assert_eq!(result["reason"], "interrupted");
    assert_eq!(result["result"]["status"], "blocked");
    assert_eq!(result["result"]["reason"], "interrupted");
    assert_eq!(
        result["task_id"],
        serde_json::json!(TaskId::from_ulid(child.into_inner()))
    );

    // A second pass has nothing left to mark.
    let again = recover_interrupted_children(
        fixture.registry.as_ref(),
        &fixture.store,
        &fixture.index,
        &SystemClock,
        &fixture.runtime.log,
    )
    .expect("recovery is idempotent");
    assert_eq!(again, 0);
}
