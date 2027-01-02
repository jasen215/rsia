#![allow(dead_code, unused_imports)]
//! Concurrent admission end to end for `shell.exec` (spec 52.8 §2.1, §3, §4).
//!
//! The scripted provider asks for shell calls in one batch and the real
//! tooling admits them: independent safe calls share one segment, a call whose
//! criteria fail (or whose fact is missing) is a `Serial` barrier whose frozen
//! pre-approval is reused without a second evaluation.

#![cfg(unix)]

use crate::support;

use rsia_daemon::{Handler as _, RequestMeta};
use rsia_protocol::{
    ApprovalId, Notification, PermissionEffect, PermissionMatcherView, PermissionScope,
    RulesAddParams, ToolCallId, TurnEndReason,
};
use rsia_testkit::ScriptedTurn;
use serde_json::json;
use support::method_fixture::Fixture;
use support::turn_flow::{
    end_reason, last_turn_events, read_to_finish, read_until, start_turn, tool_body, tool_call,
    tool_messages,
};

fn text_turn() -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec!["done".into()],
        delay: None,
    }
}

fn notice_call_id(notice: &Notification) -> ToolCallId {
    serde_json::from_value(notice.params["payload"]["tool_call_id"].clone())
        .expect("a tool call id")
}

fn result_ids(notices: &[Notification]) -> Vec<ToolCallId> {
    notices
        .iter()
        .filter(|notice| notice.method == "tool.result")
        .map(notice_call_id)
        .collect()
}

fn tool_notice_order(notices: &[Notification]) -> Vec<(&str, ToolCallId)> {
    notices
        .iter()
        .filter(|notice| notice.method == "tool.call" || notice.method == "tool.result")
        .map(|notice| (notice.method.as_str(), notice_call_id(notice)))
        .collect()
}

fn log_lines(fixture: &Fixture) -> Vec<String> {
    fixture.runtime.log.flush();
    std::fs::read_to_string(fixture.runtime.log.path())
        .expect("the daemon log")
        .lines()
        .map(str::to_owned)
        .collect()
}

fn audit_counts(fixture: &Fixture) -> (usize, usize) {
    let log = log_lines(fixture).join("\n");
    let count = |event: &str| log.lines().filter(|line| line.contains(event)).count();
    (
        count("approval.audit event=allowed"),
        count("approval.audit event=request"),
    )
}

/// One line's index in the daemon log.
fn log_position(fixture: &Fixture, needle: &str) -> Option<usize> {
    log_lines(fixture)
        .iter()
        .position(|line| line.contains(needle))
}

/// Adds one project-scope allow rule for a command prefix.
fn allow_shell_prefix(fixture: &Fixture, argv: &[&str]) {
    fixture
        .runtime
        .permissions
        .add(
            Some(fixture.workspace.clone()),
            RulesAddParams {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::CommandPrefix {
                    argv: argv.iter().map(|token| (*token).to_owned()).collect(),
                },
                note: None,
                expires_at: None,
            },
        )
        .expect("the shell allow rule is storable");
}

#[tokio::test]
async fn e01_two_safe_shell_calls_are_admitted_before_either_result() {
    let first = tool_call("shell_exec", json!({"argv": ["echo", "one"]}));
    let second = tool_call("shell_exec", json!({"argv": ["echo", "two"]}));
    let ids = [first.id, second.id];
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![first, second]),
        text_turn(),
    ]);

    start_turn(&fixture, "run two safe commands").await;
    let notices = read_to_finish(&mut fixture).await;

    let methods: Vec<&str> = tool_notice_order(&notices)
        .iter()
        .map(|(method, _)| *method)
        .collect();
    assert_eq!(
        methods,
        ["tool.call", "tool.call", "tool.result", "tool.result"],
        "both safe shell calls are admitted before either result is durable"
    );
    assert_eq!(result_ids(&notices), ids, "results commit in model order");

    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 2, "both calls are paired");
    let message_ids: Vec<ToolCallId> = tools
        .iter()
        .filter_map(|message| message.tool_call_id)
        .collect();
    assert_eq!(
        message_ids, ids,
        "role=Tool messages follow the model order"
    );
    assert_eq!(end_reason(&events).0, TurnEndReason::Completed);
}

#[tokio::test]
async fn e02_wait_for_previous_keeps_the_call_an_exclusive_barrier() {
    let first = tool_call("shell_exec", json!({"argv": ["ls", "."]}));
    let second = tool_call(
        "shell_exec",
        json!({"argv": ["ls", "."], "wait_for_previous": true}),
    );
    let ids = [first.id, second.id];
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![first, second]),
        text_turn(),
    ]);

    start_turn(&fixture, "list twice with a dependency").await;
    let notices = read_to_finish(&mut fixture).await;

    let order = tool_notice_order(&notices);
    let methods: Vec<&str> = order.iter().map(|(method, _)| *method).collect();
    assert_eq!(
        methods,
        ["tool.call", "tool.result", "tool.call", "tool.result"],
        "the dependent call waits for the earlier call to settle"
    );
    assert_eq!(result_ids(&notices), ids);

    let admitted = log_position(&fixture, "tool.admission_barrier reason=dependency")
        .expect("the barrier admission is logged");
    let converged =
        log_position(&fixture, "tool.segment_converged").expect("the convergence is logged");
    assert!(
        admitted < converged,
        "the barrier is admitted before the earlier segment converges"
    );
}

#[tokio::test]
async fn e03_a_non_safe_shell_call_is_an_exclusive_barrier() {
    let first = tool_call("shell_exec", json!({"argv": ["ls", "."]}));
    let second = tool_call("shell_exec", json!({"argv": ["touch", "marker.txt"]}));
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![first, second]),
        text_turn(),
    ]);

    start_turn(&fixture, "list then write").await;
    let notices = read_to_finish(&mut fixture).await;
    let methods: Vec<&str> = tool_notice_order(&notices)
        .iter()
        .map(|(method, _)| *method)
        .collect();
    assert_eq!(
        methods,
        ["tool.call", "tool.result", "tool.call", "tool.result"],
        "the bounded write is an exclusive barrier"
    );
    assert!(
        log_position(&fixture, "tool.admission_barrier reason=not_safe").is_some(),
        "the barrier reason is logged"
    );
}

#[tokio::test]
async fn e04_an_escalated_shell_call_is_an_exclusive_barrier() {
    let first = tool_call("shell_exec", json!({"argv": ["ls", "."]}));
    let second = tool_call(
        "shell_exec",
        json!({"argv": ["ls", "."], "escalate": {"root": ".", "access": "read"}}),
    );
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![first, second]),
        text_turn(),
    ]);

    start_turn(&fixture, "list then escalate").await;
    let notices = read_to_finish(&mut fixture).await;
    let methods: Vec<&str> = tool_notice_order(&notices)
        .iter()
        .map(|(method, _)| *method)
        .collect();
    assert_eq!(
        methods,
        ["tool.call", "tool.result", "tool.call", "tool.result"],
        "an escalated call never shares a segment"
    );
}

#[tokio::test]
async fn e05_a_shell_call_that_needs_approval_is_a_barrier_without_an_allowed_line() {
    let first = tool_call("shell_exec", json!({"argv": ["ls", "."]}));
    let second = tool_call("shell_exec", json!({"argv": ["rm", "-rf", "gone"]}));
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![first, second]),
        text_turn(),
    ]);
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

    start_turn(&fixture, "list then delete").await;
    let requested = read_until(&mut fixture, "approval.requested").await;
    let request = requested.last().expect("the delete asks");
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
}

#[tokio::test]
async fn e06_a_rule_allowed_barrier_shell_call_writes_one_allowed_line() {
    let call = tool_call(
        "shell_exec",
        json!({"argv": ["ls", "."], "wait_for_previous": true}),
    );
    let mut fixture = Fixture::new(vec![ScriptedTurn::ToolCalls(vec![call]), text_turn()]);
    allow_shell_prefix(&fixture, &["ls"]);

    start_turn(&fixture, "list once after a rule").await;
    read_to_finish(&mut fixture).await;

    let (allowed, requests) = audit_counts(&fixture);
    assert_eq!(
        allowed, 1,
        "the frozen pre-approval is reused, so the rule writes one allowed line"
    );
    assert_eq!(requests, 0, "the rule covers the call");
    let barrier = log_position(&fixture, "tool.admission_barrier reason=dependency")
        .expect("the serial barrier is logged");
    let allowed_line =
        log_position(&fixture, "approval.audit event=allowed").expect("the allowed line is logged");
    let converged = log_position(&fixture, "tool.segment_converged")
        .expect("the segment convergence is logged");
    assert!(
        allowed_line < converged && barrier < converged,
        "the admission audit precedes the segment convergence and its dispatch"
    );

    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 1, "the call is paired");
}

#[tokio::test]
async fn e07_a_budget_stop_after_serial_admission_keeps_one_allowed_line() {
    // The first call has no rule and writes no `allowed` line; the barrier is
    // rule-allowed at admission, so the one `allowed` line belongs to the call
    // the budget stop then skips with a placeholder (spec 52.8 §3 rule 7).
    let first = tool_call("shell_exec", json!({"argv": ["echo", "hi"]}));
    let second = tool_call(
        "shell_exec",
        json!({"argv": ["ls", "."], "wait_for_previous": true}),
    );
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![first, second]),
        text_turn(),
    ]);
    allow_shell_prefix(&fixture, &["ls"]);
    fixture.set_agent_budget("tool_calls: 1");

    start_turn(&fixture, "one charged call then a barrier").await;
    read_to_finish(&mut fixture).await;

    let (allowed, requests) = audit_counts(&fixture);
    assert_eq!(
        allowed, 1,
        "the admission line of the skipped barrier is kept and not rewritten"
    );
    assert_eq!(requests, 0, "the rule covers the call");

    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 2, "both calls are paired");
    assert!(tools[1].is_error, "the barrier call is a placeholder");
    let body = tool_body(&tools[1]);
    assert_eq!(body["error"]["code"], json!("budget_exceeded"));
    assert_eq!(body["error"]["details"]["reason"], json!("tool_calls"));
    assert_eq!(end_reason(&events).0, TurnEndReason::BudgetExceeded);
}

#[tokio::test]
async fn e08_a_cancel_after_serial_admission_pairs_the_rest() {
    // A scripted provider cannot be stopped between the barrier admission and
    // its dispatch, so the cancel lands on the provider call after the batch.
    // The barrier still runs once and keeps the one `allowed` line its
    // admission wrote.
    let call = tool_call(
        "shell_exec",
        json!({"argv": ["ls", "."], "wait_for_previous": true}),
    );
    let id = call.id;
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![call]),
        ScriptedTurn::TextThenHang {
            chunks: vec!["never finished".into()],
        },
    ]);
    allow_shell_prefix(&fixture, &["ls"]);

    let turn_id = start_turn(&fixture, "list then cancel").await;
    read_until(&mut fixture, "tool.result").await;
    let receipt = fixture
        .cancel_handler()
        .handle(
            json!({ "turn_id": turn_id }),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect("turn.cancel is served");
    assert_eq!(
        receipt,
        json!({ "accepted": true, "idempotent_replay": false })
    );
    let notices = read_to_finish(&mut fixture).await;
    assert_eq!(
        notices
            .last()
            .expect("turn.finished closes the stream")
            .params["payload"]["reason"],
        json!("cancelled")
    );

    let (allowed, requests) = audit_counts(&fixture);
    assert_eq!(allowed, 1, "the admission line survives the cancel");
    assert_eq!(requests, 0, "the rule covers the call");

    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 1, "no call is left unpaired");
    assert_eq!(tools[0].tool_call_id, Some(id));
    assert_eq!(end_reason(&events).0, TurnEndReason::Cancelled);
}

#[tokio::test]
async fn e10_a_failing_sibling_does_not_cancel_the_other_shell_call() {
    let failing = tool_call(
        "shell_exec",
        json!({"argv": ["ls", "/definitely-missing-52-8"]}),
    );
    let sibling = tool_call("shell_exec", json!({"argv": ["echo", "ok"]}));
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![failing, sibling]),
        text_turn(),
    ]);

    start_turn(&fixture, "one failing sibling").await;
    let notices = read_to_finish(&mut fixture).await;
    assert_eq!(result_ids(&notices).len(), 2, "both calls return a result");
    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(
        tools.len(),
        2,
        "the failing call did not cancel its sibling"
    );
    assert_eq!(
        end_reason(&events).0,
        TurnEndReason::Completed,
        "the turn is not cancelled"
    );
}

#[tokio::test]
async fn e11_a_refused_shell_call_writes_one_blocked_line() {
    // Admission runs the shell precondition once and carries the refusal to
    // the serial path (spec 52.8 §3 rule 7), so the call is not evaluated a
    // second time and the `Blocked` audit line is written once.
    let sibling = tool_call("shell_exec", json!({"argv": ["echo", "ok"]}));
    let denied = tool_call("shell_exec", json!({"argv": ["rm", "-rf", "/"]}));
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![sibling, denied]),
        text_turn(),
    ]);

    start_turn(&fixture, "one hardline refusal").await;
    read_to_finish(&mut fixture).await;

    let blocked = log_lines(&fixture)
        .iter()
        .filter(|line| line.contains("shell.audit kind=Blocked"))
        .count();
    assert_eq!(blocked, 1, "the refusal is audited once");
    let (allowed, requests) = audit_counts(&fixture);
    assert_eq!(allowed, 0, "a refused call is never allowed");
    assert_eq!(requests, 0, "a hardline refusal never prompts");

    let events = last_turn_events(&fixture);
    let tools = tool_messages(&events);
    assert_eq!(tools.len(), 2, "both calls are paired");
    assert!(tools[1].is_error, "the denied call reports a refusal");
}
