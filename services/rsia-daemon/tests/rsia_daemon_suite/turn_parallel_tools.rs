#![allow(dead_code, unused_imports)]
//! Concurrent tool segments end to end (spec 44.4 §4, AC-1 to AC-6).
//!
//! The scripted provider asks for several calls in one batch and the real
//! tooling admits them; these tests pin the notice order, the model-order
//! commit, the barrier around a write, the budget stop, and the single gate
//! evaluation per admitted call.

#![cfg(unix)]

use crate::support;

use rsia_core::turn::Meter as _;
use rsia_daemon::{Handler as _, RequestMeta};
use rsia_protocol::{
    ApprovalId, ContentBlock, MessageRole, Notification, PathAccess, PermissionEffect,
    PermissionMatcherView, PermissionScope, RulesAddParams, SessionEvent, ToolCallId,
    TurnEndReason,
};
use rsia_testkit::ScriptedTurn;
use serde_json::json;
use support::method_fixture::Fixture;
use support::turn_flow::{
    end_reason, last_turn_events, read_to_finish, read_until, start_turn, tool_body, tool_call,
    tool_messages,
};

const READ_CALL_ARGS: &str = "hello.txt";

fn text_turn() -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec!["done".into()],
        delay: None,
    }
}

/// Writes `body` to `name` under the fixture's workspace root.
fn write_workspace_file(fixture: &Fixture, name: &str, body: &str) {
    std::fs::write(fixture.write_target(name), body).expect("the workspace file is writable");
}

/// The `tool_call_id` of one tool notice.
fn notice_call_id(notice: &Notification) -> ToolCallId {
    serde_json::from_value(notice.params["payload"]["tool_call_id"].clone())
        .expect("a tool call id")
}

/// The `tool_call_id` of every `tool.result` notice, in arrival order.
fn result_ids(notices: &[Notification]) -> Vec<ToolCallId> {
    notices
        .iter()
        .filter(|notice| notice.method == "tool.result")
        .map(notice_call_id)
        .collect()
}

/// The `(method, tool_call_id)` pairs of every tool notice, in arrival order.
fn tool_notice_order(notices: &[Notification]) -> Vec<(&str, ToolCallId)> {
    notices
        .iter()
        .filter(|notice| notice.method == "tool.call" || notice.method == "tool.result")
        .map(|notice| (notice.method.as_str(), notice_call_id(notice)))
        .collect()
}

/// Counts the `allowed` and `request` audit lines the daemon logged.
fn audit_counts(fixture: &Fixture) -> (usize, usize) {
    let log = log_lines(fixture).join("\n");
    let count = |event: &str| log.lines().filter(|line| line.contains(event)).count();
    (
        count("approval.audit event=allowed"),
        count("approval.audit event=request"),
    )
}

fn log_lines(fixture: &Fixture) -> Vec<String> {
    fixture.runtime.log.flush();
    std::fs::read_to_string(fixture.runtime.log.path())
        .expect("the daemon log")
        .lines()
        .map(str::to_owned)
        .collect()
}

#[tokio::test]
async fn two_reads_are_admitted_before_either_result() {
    let first = tool_call("fs_read", json!({ "path": "a.txt" }));
    let second = tool_call("fs_read", json!({ "path": "b.txt" }));
    let ids = [first.id, second.id];
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![first, second]),
        text_turn(),
    ]);
    write_workspace_file(&fixture, "a.txt", "alpha\n");
    write_workspace_file(&fixture, "b.txt", "beta\n");

    start_turn(&fixture, "read both").await;
    let notices = read_to_finish(&mut fixture).await;

    let methods: Vec<&str> = tool_notice_order(&notices)
        .iter()
        .map(|(method, _)| *method)
        .collect();
    assert_eq!(
        methods,
        ["tool.call", "tool.call", "tool.result", "tool.result"],
        "both reads are admitted before either result is durable"
    );
    assert_eq!(result_ids(&notices), ids, "results commit in model order");
    for notice in notices
        .iter()
        .filter(|notice| notice.method == "tool.result")
    {
        assert_eq!(notice.params["payload"]["status"], json!("ok"));
    }
}

#[tokio::test]
async fn three_reads_commit_in_model_order_with_contiguous_seq() {
    let calls = [
        tool_call("fs_read", json!({ "path": "one.txt" })),
        tool_call("fs_read", json!({ "path": "two.txt" })),
        tool_call("fs_read", json!({ "path": "three.txt" })),
    ];
    let ids: Vec<ToolCallId> = calls.iter().map(|call| call.id).collect();
    let mut fixture = Fixture::new(vec![ScriptedTurn::ToolCalls(calls.to_vec()), text_turn()]);
    write_workspace_file(&fixture, "one.txt", "one\n");
    write_workspace_file(&fixture, "two.txt", "two\n");
    write_workspace_file(&fixture, "three.txt", "three\n");

    start_turn(&fixture, "read three").await;
    let notices = read_to_finish(&mut fixture).await;

    assert_eq!(
        result_ids(&notices),
        ids,
        "tool.result follows the model order"
    );

    let events = last_turn_events(&fixture);
    let message_ids: Vec<ToolCallId> = tool_messages(&events)
        .iter()
        .filter_map(|message| message.tool_call_id)
        .collect();
    assert_eq!(
        message_ids, ids,
        "role=Tool messages follow the model order"
    );

    let seqs: Vec<u64> = events.iter().map(|event| event.seq).collect();
    assert!(
        seqs.windows(2).all(|pair| pair[1] == pair[0] + 1),
        "the segment's events carry contiguous seqs: {seqs:?}"
    );

    let provider = fixture
        .scripted
        .as_ref()
        .expect("the fixture serves a scripted provider");
    let calls_seen = provider.calls();
    assert!(calls_seen.len() >= 2, "the tool round has a follow-up call");
    let rebuilt: Vec<ToolCallId> = calls_seen[1]
        .messages
        .iter()
        .filter(|message| message.role == MessageRole::Tool)
        .filter_map(|message| message.tool_call_id)
        .collect();
    assert_eq!(
        rebuilt, ids,
        "the next request carries the results in order"
    );
}

#[tokio::test]
async fn a_write_barrier_splits_the_batch_into_two_segments() {
    let target = "barrier.txt";
    let read_first = tool_call("fs_read", json!({ "path": READ_CALL_ARGS }));
    let forced = tool_call(
        "fs_write",
        json!({ "path": target, "content": "after\n", "force_write": true }),
    );
    let read_last = tool_call("fs_read", json!({ "path": READ_CALL_ARGS }));
    let ids = [read_first.id, forced.id, read_last.id];
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![read_first, forced, read_last]),
        text_turn(),
    ]);
    write_workspace_file(&fixture, READ_CALL_ARGS, "hello from the workspace\n");
    std::fs::write(fixture.write_target(target), "before\n")
        .expect("the force_write target exists");

    let conn = fixture.conn();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({ "accepts": ["approval"] }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the connection accepts approvals");

    start_turn(&fixture, "read, write, read").await;
    let requested = read_until(&mut fixture, "approval.requested").await;
    let request = requested.last().expect("the forced write asks");
    let approval_id: ApprovalId =
        serde_json::from_value(request.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    fixture
        .approval_respond_handler()
        .handle(
            json!({ "approval_id": approval_id, "decision": "allow" }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the allowance is accepted");
    let rest = read_to_finish(&mut fixture).await;

    let mut notices = requested;
    notices.extend(rest);
    let order = tool_notice_order(&notices);
    let methods: Vec<&str> = order.iter().map(|(method, _)| *method).collect();
    assert_eq!(
        methods,
        [
            "tool.call",
            "tool.result",
            "tool.call",
            "tool.result",
            "tool.call",
            "tool.result"
        ],
        "the write is a barrier: the first segment converges before it starts and the last read waits for it"
    );
    let ordered_ids: Vec<ToolCallId> = order.iter().map(|(_, id)| *id).collect();
    assert_eq!(
        ordered_ids,
        [ids[0], ids[0], ids[1], ids[1], ids[2], ids[2]],
        "each notice pairs with its own call in model order"
    );
    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 3);
    assert!(!tools[0].is_error);
    assert!(!tools[1].is_error, "{}", tool_body(&tools[1]));
    assert!(!tools[2].is_error);
    assert_eq!(
        std::fs::read_to_string(fixture.write_target(target)).expect("the target stays"),
        "after\n"
    );
}

#[tokio::test]
async fn a_tool_calls_budget_stops_refill_and_pairs_the_rest() {
    let calls = [
        tool_call("fs_read", json!({ "path": "a.txt" })),
        tool_call("fs_read", json!({ "path": "b.txt" })),
        tool_call("fs_read", json!({ "path": "c.txt" })),
    ];
    let ids: Vec<ToolCallId> = calls.iter().map(|call| call.id).collect();
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(calls.to_vec()),
        ScriptedTurn::Text {
            chunks: vec!["never served".into()],
            delay: None,
        },
    ]);
    write_workspace_file(&fixture, "a.txt", "a\n");
    write_workspace_file(&fixture, "b.txt", "b\n");
    write_workspace_file(&fixture, "c.txt", "c\n");
    fixture.set_agent_budget("tool_calls: 2");

    let turn_id = start_turn(&fixture, "read three").await;
    read_to_finish(&mut fixture).await;

    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 3, "every call is paired");
    for (message, id) in tools.iter().zip(&ids) {
        assert_eq!(message.tool_call_id, Some(*id));
    }
    assert!(!tools[0].is_error);
    assert!(!tools[1].is_error);
    assert!(tools[2].is_error, "the third call is a placeholder");
    let body = tool_body(&tools[2]);
    assert_eq!(body["error"]["code"], json!("budget_exceeded"));
    assert_eq!(body["error"]["details"]["reason"], json!("tool_calls"));

    assert_eq!(end_reason(&events).0, TurnEndReason::BudgetExceeded);
    assert_eq!(
        fixture.runtime.meter.usage(turn_id).budget.tool_calls,
        2,
        "only the two charged dispatches count against the budget"
    );

    let assistant_ids: Vec<ToolCallId> = events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::Message(message) if message.role == MessageRole::Assistant => Some(
                message
                    .content
                    .iter()
                    .filter_map(|block| match block {
                        ContentBlock::ToolCall { id, .. } => Some(*id),
                        _ => None,
                    })
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(assistant_ids, ids, "the replayed log has no dangling call");
}

#[tokio::test]
async fn an_allowed_segment_writes_one_allowed_line_per_call() {
    // An allow rule covers both reads, so each admitted call is evaluated
    // once at admission and writes exactly one allowed line.
    let outside = tempfile::Builder::new()
        .prefix("rsia-44-4-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let outside = std::fs::canonicalize(outside.path()).expect("a canonical external dir");
    std::fs::write(outside.join("one.txt"), "one\n").expect("the external file");
    std::fs::write(outside.join("two.txt"), "two\n").expect("the external file");
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![
            tool_call(
                "fs_read",
                json!({ "path": outside.join("one.txt").display().to_string() }),
            ),
            tool_call(
                "fs_read",
                json!({ "path": outside.join("two.txt").display().to_string() }),
            ),
        ]),
        text_turn(),
    ]);
    fixture
        .runtime
        .permissions
        .add(
            Some(fixture.workspace.clone()),
            RulesAddParams {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::Path {
                    path: outside.display().to_string(),
                    access: PathAccess::Read,
                },
                note: None,
                expires_at: None,
            },
        )
        .expect("the external read rule is storable");

    start_turn(&fixture, "read outside twice").await;
    read_to_finish(&mut fixture).await;

    let (allowed, requests) = audit_counts(&fixture);
    assert_eq!(allowed, 2, "one allowed line per admitted call");
    assert_eq!(requests, 0, "the rule covers both calls");
}

#[tokio::test]
async fn a_barrier_re_evaluation_writes_no_allowed_line() {
    // An external read with no rule needs approval, so the whitelisted call
    // gets no pool slot: the serial path evaluates it once more and neither
    // pass writes an allowed line.
    let outside = tempfile::Builder::new()
        .prefix("rsia-44-4-ask-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let outside = std::fs::canonicalize(outside.path()).expect("a canonical external dir");
    std::fs::write(outside.join("asked.txt"), "asked\n").expect("the external file");
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![
            tool_call(
                "fs_read",
                json!({ "path": outside.join("asked.txt").display().to_string() }),
            ),
            tool_call("fs_read", json!({ "path": READ_CALL_ARGS })),
        ]),
        text_turn(),
    ]);
    write_workspace_file(&fixture, READ_CALL_ARGS, "hello from the workspace\n");
    let conn = fixture.conn();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({ "accepts": ["approval"] }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the connection accepts approvals");

    start_turn(&fixture, "read outside and inside").await;
    let requested = read_until(&mut fixture, "approval.requested").await;
    let request = requested.last().expect("the external read asks");
    let approval_id: ApprovalId =
        serde_json::from_value(request.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    fixture
        .approval_respond_handler()
        .handle(
            json!({ "approval_id": approval_id, "decision": "allow" }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the allowance is accepted");
    read_to_finish(&mut fixture).await;

    let (allowed, requests) = audit_counts(&fixture);
    assert_eq!(allowed, 0, "the barrier path writes no allowed line");
    assert_eq!(requests, 1, "one approval request");

    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 2);
    assert!(!tools[0].is_error, "{}", tool_body(&tools[0]));
    assert!(!tools[1].is_error, "{}", tool_body(&tools[1]));
}
