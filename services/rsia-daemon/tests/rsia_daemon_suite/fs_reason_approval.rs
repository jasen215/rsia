#![allow(dead_code, unused_imports)]
//! The fs `reason` note on the approval card, end to end (spec 301.1 §7).

#![cfg(unix)]

use crate::support;

use std::time::Duration;

use rsia_daemon::{ConnectionContext, Handler, RequestMeta};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{
    ApprovalId, ContentBlock, MessageRole, Notification, PathAccess, PermissionEffect,
    PermissionMatcherView, PermissionScope, RulesAddParams, SessionEvent, SessionMessage,
    ToolCallId,
};
use rsia_testkit::ScriptedTurn;
use serde_json::{Value, json};
use support::method_fixture::{Fixture, user_message};
use tokio::time::timeout;

const PREFIX: &str = " Model note: ";
const REASON: &str = "Need the deployment note to answer the user";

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

async fn accepting_conn(fixture: &Fixture) -> ConnectionContext {
    let conn = fixture.conn();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the connection accepts approvals");
    conn
}

async fn next_method(fixture: &mut Fixture, method: &str) -> Notification {
    timeout(Duration::from_secs(20), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            if notice.method == method {
                return notice;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {method} notification within 20s"))
}

async fn drain_until(fixture: &mut Fixture, method: &str) -> Vec<Notification> {
    let mut seen = Vec::new();
    timeout(Duration::from_secs(20), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            let done = notice.method == method;
            seen.push(notice);
            if done {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {method} notification within 20s"));
    seen
}

async fn respond(
    fixture: &Fixture,
    conn: &ConnectionContext,
    approval_id: ApprovalId,
    decision: &str,
) -> Result<Value, rsia_protocol::ErrorObject> {
    fixture
        .approval_respond_handler()
        .handle(
            json!({ "approval_id": approval_id, "decision": decision }),
            &RequestMeta::default(),
            conn,
        )
        .await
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

fn message_text(message: &SessionMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

fn add_allow_read_rule(fixture: &Fixture, path: &std::path::Path) {
    fixture
        .runtime
        .permissions
        .add(
            Some(fixture.workspace.clone()),
            RulesAddParams {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::Path {
                    path: path.display().to_string(),
                    access: PathAccess::Read,
                },
                note: None,
                expires_at: None,
            },
        )
        .expect("the rule is storable");
}

#[tokio::test]
async fn an_external_read_reason_appears_only_on_the_approval_card() {
    let outside = tempfile::Builder::new()
        .prefix("rsia-reason-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let note = outside.path().join("note.txt");
    std::fs::write(&note, "top-secret-content\n").expect("the external file");
    let call = tool_call(
        "fs_read",
        json!({ "path": note.display().to_string(), "reason": REASON }),
    );
    let mut fixture = Fixture::new(tool_turn(call));
    let conn = accepting_conn(&fixture).await;

    let (params, _) = user_message("read outside");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let payload = &requested.params["payload"];
    let summary = payload["summary"].as_str().expect("a summary");
    assert!(summary.contains(&format!("{PREFIX}{REASON}")), "{payload}");
    let canonical = std::fs::canonicalize(&note).expect("the canonical path");
    assert_eq!(payload["display"]["action"], "read_file", "{payload}");
    assert_eq!(
        payload["display"]["target"],
        canonical.display().to_string(),
        "{payload}"
    );
    let approval_id: ApprovalId =
        serde_json::from_value(payload["approval_id"].clone()).expect("an approval id");
    respond(&fixture, &conn, approval_id, "allow")
        .await
        .expect("the allow is accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log");
    assert!(log.contains("approval.audit event=request"), "{log}");
    assert!(
        !log.contains(REASON),
        "the audit lines never carry the model note: {log}"
    );
    let approvals: Vec<String> = fixture
        .events()
        .into_iter()
        .filter(|event| matches!(event.event, SessionEvent::Approval { .. }))
        .map(|event| serde_json::to_string(&event).expect("serializable event"))
        .collect();
    assert!(!approvals.is_empty());
    for event in &approvals {
        assert!(
            !event.contains(REASON),
            "the approval history never carries it: {event}"
        );
    }
}

#[tokio::test]
async fn a_force_write_reason_appears_on_the_approval_card() {
    let data = support::temp_root();
    let workspace = tempfile::Builder::new()
        .prefix("rsia-reason-ws-")
        .tempdir_in("/tmp")
        .expect("a workspace root");
    std::fs::write(workspace.path().join("force.txt"), "old\n").expect("the workspace file");
    let target = workspace.path().join("force.txt");
    let call = tool_call(
        "fs_write",
        json!({
            "path": target.display().to_string(),
            "content": "new\n",
            "force_write": true,
            "reason": "replace the generated file",
        }),
    );
    let mut fixture = Fixture::new_with_paths(tool_turn(call), &data, &workspace);
    let conn = accepting_conn(&fixture).await;

    let (params, _) = user_message("write it");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let payload = &requested.params["payload"];
    let summary = payload["summary"].as_str().expect("a summary");
    assert!(summary.contains("force write"), "{payload}");
    assert!(
        summary.contains(&format!("{PREFIX}replace the generated file")),
        "{payload}"
    );
    assert_eq!(payload["display"]["action"], "write_file", "{payload}");
    let approval_id: ApprovalId =
        serde_json::from_value(payload["approval_id"].clone()).expect("an approval id");
    respond(&fixture, &conn, approval_id, "deny")
        .await
        .expect("the deny is accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;
}

#[tokio::test]
async fn an_allow_rule_covered_fs_call_with_reason_never_prompts() {
    let outside = tempfile::Builder::new()
        .prefix("rsia-reason-allowed-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let note = outside.path().join("note.txt");
    std::fs::write(&note, "allowed content\n").expect("the external file");
    let call = tool_call(
        "fs_read",
        json!({ "path": note.display().to_string(), "reason": "already allowed" }),
    );
    let mut fixture = Fixture::new(tool_turn(call));
    let canonical = std::fs::canonicalize(outside.path()).expect("the canonical directory");
    add_allow_read_rule(&fixture, &canonical);
    let conn = accepting_conn(&fixture).await;

    let (params, _) = user_message("read it");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");
    let notices = drain_until(&mut fixture, "turn.finished").await;
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested"),
        "an allow rule answers the call"
    );
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 1);
    assert!(!tools[0].is_error);
    let text = message_text(&tools[0]);
    assert!(!text.contains("Model note"), "{text}");
}
