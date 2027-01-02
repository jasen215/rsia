//! Internal workspace write layers through the real turn path
//! (spec 26.1 §3 rule 5, §7 AC-3).

#![cfg(unix)]
#![allow(dead_code)]

use crate::support;

use std::path::PathBuf;
use std::time::Duration;

use rsia_daemon::{ConnectionContext, Handler, RequestMeta};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{
    ContentBlock, MessageRole, SessionEvent, SessionMessage, ToolCallId, WorkspaceId,
};
use rsia_storage::registry::Registry;
use rsia_testkit::ScriptedTurn;
use serde_json::{Value, json};
use support::method_fixture::{Fixture, user_message};
use tokio::time::timeout;

fn tool_call(name: &str, args: Value) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new(name).expect("a non-empty tool id"),
        args,
    )
}

fn tool_turn(call: ToolCall) -> Vec<ScriptedTurn> {
    vec![
        ScriptedTurn::ToolCalls(vec![call]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]
}

fn workspace_root(fixture: &Fixture) -> PathBuf {
    fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace resolves")
        .primary_root
}

fn tool_messages(fixture: &Fixture) -> Vec<SessionMessage> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message) if message.role == MessageRole::Tool => Some(message),
            _ => None,
        })
        .collect()
}

fn tool_body(message: &SessionMessage) -> Value {
    let text = message
        .content
        .iter()
        .find_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .expect("a tool message carries text");
    serde_json::from_str(text).expect("a tool result is JSON")
}

async fn run_turn(fixture: &mut Fixture, conn: &ConnectionContext, text: &str) {
    let (params, _) = user_message(text);
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), conn)
        .await
        .expect("the turn starts");
    timeout(Duration::from_secs(20), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            if notice.method == "turn.finished" {
                return;
            }
        }
    })
    .await
    .expect("the turn finishes");
}

#[tokio::test]
async fn a_write_inside_the_bound_internal_root_is_allowed() {
    let call = tool_call(
        "fs_write",
        json!({ "path": "note.txt", "content": "hello\n" }),
    );
    let mut fixture = Fixture::new_with_internal_workspace(tool_turn(call));
    let conn = fixture.conn();
    assert_eq!(
        fixture.workspace,
        WorkspaceId::parse("article").expect("id")
    );
    let root = workspace_root(&fixture);

    run_turn(&mut fixture, &conn, "write it").await;
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 1);
    let body = tool_body(&tools[0]);
    assert!(body.get("error").is_none(), "{body}");
    assert_eq!(
        std::fs::read_to_string(root.join("note.txt")).expect("the written file"),
        "hello\n"
    );
}

#[tokio::test]
async fn an_outside_write_needs_approval_and_another_data_root_path_is_refused() {
    let outside = tempfile::Builder::new()
        .prefix("rsia-internal-outside-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let escape = outside.path().join("escape.txt");
    let outside_call = tool_call(
        "fs_write",
        json!({
            "path": escape.display().to_string(),
            "content": "escaped\n",
        }),
    );
    let data_call = tool_call(
        "fs_write",
        json!({ "path": "../../config.toml", "content": "owned = true\n" }),
    );
    let mut turns = tool_turn(outside_call);
    turns.extend(tool_turn(data_call));

    let mut fixture = Fixture::new_with_internal_workspace(turns);
    let config_before =
        std::fs::read(fixture.paths.root.join("config.toml")).expect("the fixture config");
    let conn = fixture.conn();

    run_turn(&mut fixture, &conn, "escape").await;
    let denied = tool_messages(&fixture);
    assert_eq!(denied.len(), 1);
    let body = tool_body(&denied[0]);
    assert_eq!(body["error"]["code"], json!("approval_denied"), "{body}");
    assert_eq!(
        body["error"]["details"]["reason"],
        json!("no_approver"),
        "{body}"
    );
    assert!(!escape.exists());

    run_turn(&mut fixture, &conn, "config").await;
    let refused = tool_messages(&fixture);
    assert_eq!(refused.len(), 2);
    let body = tool_body(&refused[1]);
    assert_eq!(body["error"]["code"], json!("path_escaped"), "{body}");
    assert_eq!(
        std::fs::read(fixture.paths.root.join("config.toml")).expect("the fixture config"),
        config_before
    );
}
