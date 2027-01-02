#![allow(dead_code, unused_imports)]
//! End-to-end agent memory through the real method layer (spec 128 §4,
//! AC-1, AC-2).

#![cfg(unix)]

use crate::support;

use std::time::Duration;

use rsia_daemon::{Handler, RequestMeta};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{ContentBlock, ContextForm, MessageRole, SessionMessage, ToolCallId};
use rsia_testkit::ScriptedTurn;
use serde_json::json;
use support::method_fixture::{Fixture, user_message};
use tokio::time::timeout;

/// Starts one turn and waits for `turn.finished`.
async fn run_to_end(fixture: &mut Fixture) {
    let handler = fixture.handler();
    let (params, _) = user_message("remember this");
    handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start is served");

    fixture.notification("turn.started").await;
    timeout(Duration::from_secs(30), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open until turn.finished");
            if notice.method == "turn.finished" {
                break;
            }
        }
    })
    .await
    .expect("the turn finishes in time");
}

/// Every text block of the Snapshot-form messages, concatenated.
fn snapshot_text(messages: &[SessionMessage]) -> String {
    messages
        .iter()
        .filter(|message| message.source.form == Some(ContextForm::Snapshot))
        .flat_map(|message| message.content.iter())
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

fn add(content: &str) -> ScriptedTurn {
    ScriptedTurn::ToolCalls(vec![ToolCall::new(
        ToolCallId::new(),
        ToolId::new("memory_write").expect("a non-empty tool id"),
        json!({"action": "add", "content": content}),
    )])
}

fn text(body: &str) -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec![body.into()],
        delay: None,
    }
}

#[tokio::test]
async fn a_tool_write_injects_on_the_next_turn_and_not_within_the_same_turn() {
    // One ScriptedTurn per model call: turn 1 uses three, turn 2 one.
    let mut fixture = Fixture::new(vec![add("alpha"), add("beta"), text("done"), text("ok")]);

    // Turn 1: both writes land on disk.
    run_to_end(&mut fixture).await;
    let path = fixture.memory_path();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "alpha\nbeta\n");

    // AC-2: rounds 2 and 3 of turn 1 carry no memory snapshot text.
    let requests = &fixture
        .scripted
        .as_ref()
        .expect("the fixture serves a scripted provider")
        .calls();
    assert_eq!(requests.len(), 3, "three model calls in turn 1");
    for call in &requests[1..3] {
        let snapshot = snapshot_text(&call.messages);
        assert!(!snapshot.contains("# Workspace memory"), "{snapshot}");
        assert!(!snapshot.contains("alpha"), "{snapshot}");
        assert!(!snapshot.contains("beta"), "{snapshot}");
    }

    // AC-1: turn 2's first request carries both entries in one snapshot.
    run_to_end(&mut fixture).await;
    let requests = &fixture
        .scripted
        .as_ref()
        .expect("the fixture serves a scripted provider")
        .calls();
    assert_eq!(requests.len(), 4, "turn 2 adds one model call");
    let snapshot = snapshot_text(&requests[3].messages);
    assert!(snapshot.contains("# Workspace memory"), "{snapshot}");
    assert!(snapshot.contains("alpha"), "{snapshot}");
    assert!(snapshot.contains("beta"), "{snapshot}");

    let context = fixture.latest_turn_context();
    assert_eq!(context.memory_scope(), Some(&fixture.workspace));
}

#[tokio::test]
async fn an_ephemeral_workspace_has_no_memory_and_refuses_writes() {
    let mut fixture = Fixture::new_with_ephemeral_workspace(vec![add("alpha"), text("done")]);
    assert!(fixture.workspace.is_ephemeral());
    run_to_end(&mut fixture).await;

    assert_eq!(fixture.latest_turn_context().memory_scope(), None);

    let requests = &fixture
        .scripted
        .as_ref()
        .expect("the fixture serves a scripted provider")
        .calls();
    assert_eq!(requests.len(), 2, "one tool call and one answer");
    for call in requests {
        assert!(
            !snapshot_text(&call.messages).contains("# Workspace memory"),
            "an ephemeral turn injects no memory segment"
        );
    }

    let tool_text: String = requests[1]
        .messages
        .iter()
        .filter(|message| message.role == MessageRole::Tool)
        .flat_map(|message| message.content.iter())
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    // An ephemeral workspace is untrusted, but trust no longer narrows the
    // execution profile, so the memory tool is visible. The write is refused
    // because an ephemeral turn's `memory_scope` is `None`.
    assert!(tool_text.contains("forbidden"), "{tool_text}");

    let path = fixture.memory_path();
    assert!(!path.exists(), "a refused write creates no memory file");
}
