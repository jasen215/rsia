#![allow(dead_code, unused_imports)]
//! Append-only model calls and the 95% emergency waterline (spec 35.1).

#![cfg(unix)]

use crate::support;

use rsia_protocol::{Event, MessageRole, SessionEvent};
use rsia_testkit::ScriptedTurn;
use support::turn_fixture::TurnFixture;

fn context_builts(events: &[Event]) -> Vec<&SessionEvent> {
    events
        .iter()
        .filter_map(|event| match &event.event {
            built @ SessionEvent::ContextBuilt { .. } => Some(built),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_history_below_the_waterline_is_never_trimmed() {
    let long = "message ".repeat(200);
    let mut fixture = TurnFixture::new(
        vec![ScriptedTurn::Text {
            chunks: vec!["ok".into()],
            delay: None,
        }],
        "seed",
    );
    for _ in 0..20 {
        fixture.append_message(MessageRole::Assistant, &long);
        fixture.append_message(MessageRole::User, "continue");
    }
    let next = fixture.advance(vec!["/work (rw, primary)".into()], "current");
    fixture.run(next).await.expect("the turn runs");
    let events = fixture.events();
    let built = context_builts(&events);
    assert!(!built.is_empty());
    assert!(built.iter().all(|event| match event {
        SessionEvent::ContextBuilt { truncated, .. } => {
            !truncated
                .iter()
                .any(|record| record.reason == "emergency_overflow")
        }
        _ => unreachable!(),
    }));
}

#[tokio::test]
async fn a_history_at_the_waterline_trims_whole_groups_once() {
    let long = "x".repeat(4_000);
    let mut fixture = TurnFixture::new(
        vec![ScriptedTurn::Text {
            chunks: vec!["ok".into()],
            delay: None,
        }],
        "seed",
    );
    for _ in 0..40 {
        fixture.append_message(MessageRole::Assistant, &long);
        fixture.append_message(MessageRole::User, &long);
    }
    let next = fixture.advance(vec!["/work (rw, primary)".into()], "current");
    // The total must be large enough that the builtin tool table fits its
    // quarter share (spec 44 §3.3.1): `shell_exec` grew with
    // `wait_for_previous` (spec 52.8 §3 rule 6) and the session parameters and
    // default-handoff paragraph (52.1, 52.4), and `shell.session` grew with
    // the key and paste parameters (spec 52.5 §3 rule 9), so the fixture
    // budget keeps the history far past the waterline while leaving the tool
    // table its quarter.
    let fixture = fixture.with_context_budget_total(30_000);
    fixture.run(next).await.expect("the turn runs");
    let events = fixture.events();
    let built = context_builts(&events);
    let trimmed: Vec<_> = built
        .iter()
        .filter_map(|event| match event {
            SessionEvent::ContextBuilt { truncated, .. } => truncated
                .iter()
                .find(|record| record.reason == "emergency_overflow")
                .map(|record| (event, record)),
            _ => None,
        })
        .collect();
    assert!(!trimmed.is_empty(), "the emergency path must run");
    assert!(trimmed.iter().all(|(_, record)| record.kept_seqs.is_some()));
}

#[tokio::test]
async fn the_first_call_is_unknown_then_the_next_call_is_extended() {
    let mut fixture = TurnFixture::new(
        vec![
            ScriptedTurn::Text {
                chunks: vec!["one".into()],
                delay: None,
            },
            ScriptedTurn::Text {
                chunks: vec!["two".into()],
                delay: None,
            },
        ],
        "goal",
    );
    fixture
        .run(fixture.input_message_id)
        .await
        .expect("the first turn runs");
    let next = fixture.advance(vec!["/work (rw, primary)".into()], "");
    fixture.run(next).await.expect("the second turn runs");
    let events = fixture.events();
    let states: Vec<_> = context_builts(&events)
        .into_iter()
        .filter_map(|event| match event {
            SessionEvent::ContextBuilt { prefix_state, .. } => prefix_state.clone(),
            _ => None,
        })
        .collect();
    assert_eq!(states.first().map(String::as_str), Some("unknown"));
    assert!(states.iter().skip(1).all(|state| state == "extended"));
    assert!(!events.iter().any(|event| matches!(
        &event.event,
        SessionEvent::Custom { kind, .. } if kind == "context.prefix_changed"
    )));
}

#[tokio::test]
async fn the_first_call_after_compaction_is_unknown_without_a_diagnostic() {
    let mut fixture = TurnFixture::new(
        vec![ScriptedTurn::Text {
            chunks: vec!["ok".into()],
            delay: None,
        }],
        "old",
    )
    .with_compaction_rule_only();
    fixture.append_message(MessageRole::Assistant, &"filler ".repeat(10_000));
    fixture.append_message(MessageRole::User, "current question");
    let next = fixture.advance(vec![], "hello");
    fixture.run(next).await.expect("the turn runs");

    let events = fixture.events();
    let compact_seq = events
        .iter()
        .find(|event| matches!(&event.event, SessionEvent::Compaction { .. }))
        .expect("the boundary compaction ran")
        .seq;
    let first_after = events
        .iter()
        .find(|event| {
            event.seq > compact_seq && matches!(&event.event, SessionEvent::ContextBuilt { .. })
        })
        .expect("a call was built after the compaction");
    let SessionEvent::ContextBuilt { prefix_state, .. } = &first_after.event else {
        unreachable!()
    };
    assert_eq!(prefix_state.as_deref(), Some("unknown"));
    assert!(!events.iter().any(|event| matches!(
        &event.event,
        SessionEvent::Custom { kind, .. } if kind == "context.prefix_changed"
    )));
}
