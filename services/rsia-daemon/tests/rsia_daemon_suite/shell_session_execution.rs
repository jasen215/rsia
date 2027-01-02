#![allow(dead_code, unused_imports)]
#![cfg(unix)]
//! Process sessions end to end through one turn's tooling (spec 52.1 §3
//! rules 4, 6 to 9, 13, 14; D-01 to D-08).
//!
//! The harness drives the real [`build_turn_tooling`] over the host backend,
//! so the gate, the policy hook, the precondition, the dispatch, and the
//! turn's session manager are the production ones.

use crate::support;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_core::config::DeploymentConfig;
use rsia_core::tools::shell::TerminationReason;
use rsia_core::tools::shell::session::SESSION_NOTICE_PRODUCER;
use rsia_core::turn::AbortCell;
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{
    ApprovalPolicy, ContentBlock, ContextForm, MessageRole, SessionEvent, SessionMessage,
    ToolCallId,
};
use serde_json::{Value, json};
use support::session_harness::{
    Harness, audit_lines, call_tool, deployment_from, executed, failed, gated_command,
    host_deployment, invocation, open_gate, open_pty, parent_builtin_specs,
    parent_builtin_specs_with, process_alive, read_hex_until, running_id, sleeper, wait_for_output,
    wait_until_alive, wait_until_gone, write_requests,
};
use support::turn_fixture::TurnFixture;

#[tokio::test]
async fn a_running_handoff_reads_and_waits_through_shell_session() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    let handoff = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": "printf one; sleep 2; printf two", "yield_ms": 300}),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    assert!(
        handoff.output.ends_with(
            " is running. Do not poll it, and do not start another command for the same result."
        ),
        "{}",
        handoff.output
    );
    assert!(!handoff.output.contains("Exit code:"), "{}", handoff.output);
    let id = running_id(&handoff.output);

    let listed = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(!listed.is_error, "{}", listed.output);
    assert!(listed.output.contains(&id), "{}", listed.output);
    assert!(
        listed.output.contains("Sessions: 1/8 active"),
        "{}",
        listed.output
    );

    let waited = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "wait", "session_id": id, "timeout_ms": 5_000}),
    )
    .await;
    assert!(!waited.is_error, "{}", waited.output);
    assert!(waited.output.contains("two"), "{}", waited.output);
    assert!(
        waited.output.contains("Wait returned: exited after "),
        "{}",
        waited.output
    );
    assert!(!waited.output.contains("Exit code:"), "{}", waited.output);
    let _ = abort;
}

#[tokio::test]
async fn turn_end_kills_the_turn_sessions() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let handoff = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": sleeper("turn-end", 247), "yield_ms": 0}),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 1/8 active"),
        "{}",
        list.output
    );
    wait_until_alive(&harness.workspace(), "turn-end", Duration::from_secs(5)).await;

    tooling.shutdown_sessions(TerminationReason::Killed).await;
    wait_until_gone(&harness.workspace(), "turn-end", Duration::from_secs(5)).await;
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 0/8 active"),
        "{}",
        list.output
    );
}

#[tokio::test]
async fn turn_cancel_and_estop_kill_the_turn_sessions() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let handoff = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": sleeper("turn-cancel", 249), "yield_ms": 0}),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    wait_until_alive(&harness.workspace(), "turn-cancel", Duration::from_secs(5)).await;

    // Cancel and estop both call the same turn-end shutdown with `Cancelled`.
    tooling
        .shutdown_sessions(TerminationReason::Cancelled)
        .await;
    wait_until_gone(&harness.workspace(), "turn-cancel", Duration::from_secs(5)).await;
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 0/8 active"),
        "{}",
        list.output
    );
}

#[tokio::test]
async fn session_limit_refuses_the_third_session_with_closeable_ids() {
    let harness = Harness::new(deployment_from("[shell]\nsession_max_active = 2\n"));
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let mut ids = Vec::new();
    for (name, secs) in [("limit-one", 251), ("limit-two", 253)] {
        let handoff = call_tool(
            &tooling,
            ctx,
            "shell_exec",
            json!({"command": sleeper(name, secs), "yield_ms": 0}),
        )
        .await;
        assert!(!handoff.is_error, "{}", handoff.output);
        ids.push(running_id(&handoff.output));
        wait_until_alive(&harness.workspace(), name, Duration::from_secs(5)).await;
    }

    let third = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": sleeper("limit-three", 255), "yield_ms": 0}),
    )
    .await;
    assert!(third.is_error, "{}", third.output);
    let envelope: Value = serde_json::from_str(&third.output).expect("the envelope is JSON");
    assert_eq!(envelope["error"]["code"], "session_limit");
    let mut listed: Vec<String> = envelope["error"]["details"]["sessions"]
        .as_array()
        .expect("the closeable ids are listed")
        .iter()
        .map(|value| value.as_str().expect("an id string").to_owned())
        .collect();
    listed.sort();
    let mut expected = ids.clone();
    expected.sort();
    assert_eq!(listed, expected);
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 2/2 active"),
        "{}",
        list.output
    );
    assert!(!process_alive(&harness.workspace(), "limit-three"));

    tooling.shutdown_sessions(TerminationReason::Killed).await;
    wait_until_gone(&harness.workspace(), "limit-one", Duration::from_secs(5)).await;
    wait_until_gone(&harness.workspace(), "limit-two", Duration::from_secs(5)).await;
}

#[tokio::test]
async fn explicit_timeout_kills_and_missing_timeout_does_not() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let timed_out = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": sleeper("timeout", 257), "yield_ms": 5_000, "timeout_ms": 200}),
    )
    .await;
    assert!(timed_out.is_error, "{}", timed_out.output);
    assert!(
        timed_out
            .output
            .contains("Command timed out and was terminated."),
        "{}",
        timed_out.output
    );
    assert!(
        timed_out.output.contains("Exit code: 124"),
        "{}",
        timed_out.output
    );
    assert!(
        !process_alive(&harness.workspace(), "timeout"),
        "the group is gone"
    );

    // Without an explicit timeout_ms the session has no hard deadline: the
    // 5 s window collects the natural exit.
    let natural = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": "sleep 1; printf done", "yield_ms": 5_000}),
    )
    .await;
    assert!(!natural.is_error, "{}", natural.output);
    assert!(natural.output.contains("done"), "{}", natural.output);
    assert!(
        !natural
            .output
            .contains("Command timed out and was terminated."),
        "{}",
        natural.output
    );
}

#[tokio::test]
async fn shell_session_and_shell_exec_reject_each_others_parameters() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;

    for args in [
        json!({"command": "true", "session_id": "ps-x"}),
        json!({"command": "true", "action": "list"}),
    ] {
        let id = tooling
            .resolve("shell_exec")
            .expect("shell.exec is visible");
        let call = ToolCall::new(ToolCallId::new(), id, args.clone());
        let error = tooling
            .validate(&call)
            .expect_err("shell.exec refuses session fields");
        assert!(
            matches!(error, rsia_extension::ToolError::InvalidParams { .. }),
            "{args}: {error:?}"
        );
    }
    let session_id = tooling
        .resolve("shell_session")
        .expect("shell.session is visible");
    let call = ToolCall::new(
        ToolCallId::new(),
        session_id,
        json!({"action": "list", "command": "true"}),
    );
    let error = tooling
        .validate(&call)
        .expect_err("shell.session refuses shell.exec fields");
    assert!(
        matches!(error, rsia_extension::ToolError::InvalidParams { .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn an_invalid_action_combination_writes_no_audit_and_changes_nothing() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let handoff = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": sleeper("invalid-action", 259), "yield_ms": 0}),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    wait_until_alive(
        &harness.workspace(),
        "invalid-action",
        Duration::from_secs(5),
    )
    .await;

    let log_before = std::fs::read_to_string(harness.fixture.log.path()).expect("the log reads");
    let audits_before = log_before
        .lines()
        .filter(|line| line.contains("shell.audit "))
        .count();

    let abort = AbortCell::new();
    let call = invocation(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "list", "session_id": "ps-x"}),
    );
    let failure = failed(tooling.invoke(&call, &abort).await);
    assert_eq!(failure.code, rsia_protocol::ErrorCode::InvalidParams);
    assert_eq!(failure.details["field"], json!("session_id"));

    let log_after = std::fs::read_to_string(harness.fixture.log.path()).expect("the log reads");
    let audits_after = log_after
        .lines()
        .filter(|line| line.contains("shell.audit "))
        .count();
    assert_eq!(audits_before, audits_after, "no audit line is written");
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 1/8 active"),
        "{}",
        list.output
    );

    tooling.shutdown_sessions(TerminationReason::Killed).await;
    wait_until_gone(
        &harness.workspace(),
        "invalid-action",
        Duration::from_secs(5),
    )
    .await;
}

#[tokio::test]
async fn session_mode_calls_never_spill() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let big = "i=0; while [ $i -lt 7000 ]; do echo aaaaaaaaaa; i=$((i+1)); done; printf tail";
    let handoff = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": big, "yield_ms": 900}),
    )
    .await;
    assert!(
        !handoff.output.contains(" spilling to "),
        "{}",
        handoff.output
    );
    assert!(
        !handoff.output.contains("spill"),
        "no spill line: {}",
        handoff.output
    );
    assert!(
        !harness.fixture.temp.root().join("tmp/spill").exists(),
        "no spill directory is created"
    );
    tooling.shutdown_sessions(TerminationReason::Killed).await;
}

fn budget_deployment(budget_ms: u64) -> DeploymentConfig {
    deployment_from(&format!("[shell]\nforeground_budget_ms = {budget_ms}\n"))
}

#[tokio::test]
async fn the_default_foreground_budget_hands_off_and_waits_through_shell_session() {
    let harness = Harness::with_options(
        budget_deployment(250),
        parent_builtin_specs_with(Some(250), false),
        true,
        Vec::new(),
    );
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let handoff = call_tool(&tooling, ctx, "shell_exec", json!({"command": "sleep 2"})).await;
    assert!(!handoff.is_error, "{}", handoff.output);
    assert!(
        handoff.output.ends_with(
            " is running. Do not poll it, and do not start another command for the same result."
        ),
        "{}",
        handoff.output
    );
    let id = running_id(&handoff.output);
    let waited = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "wait", "session_id": id, "timeout_ms": 5_000}),
    )
    .await;
    assert!(!waited.is_error, "{}", waited.output);
    assert!(
        waited.output.contains("Wait returned: exited after "),
        "{}",
        waited.output
    );

    // The default deployment states the default window in the description.
    let spec = tooling
        .specs
        .iter()
        .find(|spec| spec.id.as_str() == "shell.exec")
        .expect("shell.exec is visible");
    assert!(
        spec.description.contains("default window"),
        "{}",
        spec.description
    );
}

#[tokio::test]
async fn a_zero_budget_keeps_the_one_shot_result_and_omits_the_paragraph() {
    let harness = Harness::with_options(
        budget_deployment(0),
        parent_builtin_specs_with(None, false),
        true,
        Vec::new(),
    );
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let result = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": "printf done"}),
    )
    .await;
    assert!(!result.is_error, "{}", result.output);
    assert!(
        result.output.contains("=== stdout ==="),
        "{}",
        result.output
    );
    assert!(result.output.contains("done"), "{}", result.output);
    assert!(!result.output.contains("Session ps-"), "{}", result.output);
    let spec = tooling
        .specs
        .iter()
        .find(|spec| spec.id.as_str() == "shell.exec")
        .expect("shell.exec is visible");
    assert!(
        !spec.description.contains("default window"),
        "{}",
        spec.description
    );
}

#[tokio::test]
async fn a_window_exit_under_the_budget_releases_the_record_from_the_listing() {
    let harness = Harness::with_options(
        budget_deployment(250),
        parent_builtin_specs_with(Some(250), false),
        true,
        Vec::new(),
    );
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let result = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": "printf short"}),
    )
    .await;
    assert!(!result.is_error, "{}", result.output);
    assert!(
        result.output.contains("=== stdout ==="),
        "{}",
        result.output
    );
    assert!(!result.output.contains("Session ps-"), "{}", result.output);
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 0/8 active"),
        "{}",
        list.output
    );
}

#[tokio::test]
async fn a_non_local_turn_ignores_the_budget() {
    let harness = Harness::with_options(
        budget_deployment(250),
        parent_builtin_specs_with(Some(250), false),
        false,
        Vec::new(),
    );
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let result = call_tool(&tooling, ctx, "shell_exec", json!({"command": "sleep 1"})).await;
    // A non-local turn runs on the process backend, which the test
    // environment refuses; the point is that nothing was handed off.
    assert!(!result.output.contains("Session ps-"), "{}", result.output);
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 0/8 active"),
        "{}",
        list.output
    );
}

#[tokio::test]
async fn a_turn_without_visible_shell_session_ignores_the_budget() {
    let mut tools = parent_builtin_specs_with(Some(250), false);
    tools.retain(|spec| spec.id.as_str() != "shell.session");
    let excluded = vec![ToolId::new("shell.session").expect("id")];
    let harness = Harness::with_options(budget_deployment(250), tools, true, excluded);
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    // The command outlives the budget: a budget handoff would return at once
    // with a `Running` handle, so a completed one-shot result proves the
    // budget was ignored.
    let started = std::time::Instant::now();
    let result = call_tool(&tooling, ctx, "shell_exec", json!({"command": "sleep 1"})).await;
    assert!(!result.is_error, "{}", result.output);
    assert!(!result.output.contains("Session ps-"), "{}", result.output);
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(800),
        "the command ran to completion instead of handing off"
    );
    tooling.shutdown_sessions(TerminationReason::Killed).await;
}

#[tokio::test]
async fn a_custom_budget_hands_off_after_its_own_window() {
    let harness = Harness::with_options(
        budget_deployment(400),
        parent_builtin_specs_with(Some(400), false),
        true,
        Vec::new(),
    );
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let spec = tooling
        .specs
        .iter()
        .find(|spec| spec.id.as_str() == "shell.exec")
        .expect("shell.exec is visible");
    assert!(spec.description.contains("400 ms"), "{}", spec.description);
    assert!(
        !spec.description.contains("15000 ms"),
        "{}",
        spec.description
    );
    let handoff = call_tool(&tooling, ctx, "shell_exec", json!({"command": "sleep 2"})).await;
    assert!(!handoff.is_error, "{}", handoff.output);
    let id = running_id(&handoff.output);
    let waited = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "wait", "session_id": id, "timeout_ms": 5_000}),
    )
    .await;
    assert!(!waited.is_error, "{}", waited.output);
    assert!(
        waited.output.contains("Wait returned: exited after "),
        "{}",
        waited.output
    );
    tooling.shutdown_sessions(TerminationReason::Killed).await;
}

#[tokio::test]
async fn a_resident_session_survives_the_turn_and_is_usable_in_the_next_turn() {
    let harness = Harness::new(host_deployment());
    let first = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let handoff = call_tool(
        &first,
        ctx,
        "shell_exec",
        json!({"command": "sleep 30", "yield_ms": 0}),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    let id = running_id(&handoff.output);

    let resided = call_tool(
        &first,
        ctx,
        "shell_session",
        json!({"action": "reside", "session_id": id}),
    )
    .await;
    assert!(!resided.is_error, "{}", resided.output);
    assert!(
        resided
            .output
            .contains(&format!("Session {id} is resident until ")),
        "{}",
        resided.output
    );

    // The turn ends, whether it finished or was cancelled.
    first.shutdown_sessions(TerminationReason::Cancelled).await;
    drop(first);

    // The next turn's tooling shares the daemon registry and still sees it.
    let second = harness.build().await;
    let listed = call_tool(&second, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(!listed.is_error, "{}", listed.output);
    assert!(listed.output.contains(&id), "{}", listed.output);
    assert!(
        listed.output.contains(" resident until "),
        "{}",
        listed.output
    );

    let read = call_tool(
        &second,
        ctx,
        "shell_session",
        json!({"action": "read", "session_id": id}),
    )
    .await;
    assert!(!read.is_error, "{}", read.output);
    assert!(read.output.contains(" is running."), "{}", read.output);

    let killed = call_tool(
        &second,
        ctx,
        "shell_session",
        json!({"action": "kill", "session_id": id}),
    )
    .await;
    assert!(!killed.is_error, "{}", killed.output);
    assert!(
        killed.output.contains(" was terminated: killed."),
        "{}",
        killed.output
    );
}

#[tokio::test]
async fn a_non_resident_session_still_ends_with_its_turn() {
    let harness = Harness::new(host_deployment());
    let first = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let handoff = call_tool(
        &first,
        ctx,
        "shell_exec",
        json!({"command": "sleep 30", "yield_ms": 0}),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    let id = running_id(&handoff.output);
    first.shutdown_sessions(TerminationReason::Killed).await;
    drop(first);

    let second = harness.build().await;
    let listed = call_tool(&second, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(!listed.is_error, "{}", listed.output);
    assert!(!listed.output.contains(&id), "{}", listed.output);
    let read = call_tool(
        &second,
        ctx,
        "shell_session",
        json!({"action": "read", "session_id": id}),
    )
    .await;
    assert!(read.is_error, "{}", read.output);
    assert!(read.output.contains("not_found"), "{}", read.output);
}

/// Every completion notice the fixture's session log holds, in order.
fn notice_messages(fixture: &TurnFixture) -> Vec<SessionMessage> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message)
                if message.source.producer == SESSION_NOTICE_PRODUCER =>
            {
                Some(message)
            }
            _ => None,
        })
        .collect()
}

/// The text blocks of one notice message joined for assertions.
fn notice_text(message: &SessionMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn a_resident_session_ending_while_idle_hands_one_notice_to_the_next_turn() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let handoff = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": gated_command("idle-notice", "printf boom; exit 2"), "yield_ms": 0}),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    let id = running_id(&handoff.output);
    let resided = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "reside", "session_id": id}),
    )
    .await;
    assert!(!resided.is_error, "{}", resided.output);
    open_gate(&harness.workspace(), "idle-notice");
    tooling
        .shutdown_sessions(TerminationReason::Cancelled)
        .await;
    drop(tooling);

    let notices = harness.shell_sessions.notices().expect("notices are wired");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while notice_messages(&harness.fixture).is_empty() {
        notices.deliver_idle();
        assert!(
            std::time::Instant::now() < deadline,
            "the resident notice never arrived"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let messages = notice_messages(&harness.fixture);
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert_eq!(messages[0].role, MessageRole::User);
    assert_eq!(messages[0].source.producer, SESSION_NOTICE_PRODUCER);
    assert_eq!(messages[0].source.form, Some(ContextForm::Notice));
    let text = notice_text(&messages[0]);
    assert!(text.contains(&format!("Session {id} exited:2.")), "{text}");
    assert!(text.contains("Last output:\nboom"), "{text}");

    // A second idle delivery never repeats the notice.
    notices.deliver_idle();
    assert_eq!(notice_messages(&harness.fixture).len(), 1);
}

#[tokio::test]
async fn reading_the_terminal_state_in_the_next_turn_suppresses_the_notice() {
    let harness = Harness::new(host_deployment());
    let first = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let handoff = call_tool(
        &first,
        ctx,
        "shell_exec",
        json!({"command": gated_command("observed", "printf boom; exit 2"), "yield_ms": 0}),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    let id = running_id(&handoff.output);
    let resided = call_tool(
        &first,
        ctx,
        "shell_session",
        json!({"action": "reside", "session_id": id}),
    )
    .await;
    assert!(!resided.is_error, "{}", resided.output);
    open_gate(&harness.workspace(), "observed");
    first.shutdown_sessions(TerminationReason::Cancelled).await;
    drop(first);

    // The next turn waits for the end, which observes the terminal state.
    let second = harness.build().await;
    let waited = call_tool(
        &second,
        ctx,
        "shell_session",
        json!({"action": "wait", "session_id": id, "timeout_ms": 5_000}),
    )
    .await;
    assert!(!waited.is_error, "{}", waited.output);
    assert!(
        waited.output.contains("Wait returned: exited after "),
        "{}",
        waited.output
    );

    let notices = harness.shell_sessions.notices().expect("notices are wired");
    let owner = harness.fixture.session_id;
    notices.flush_after_turn(owner);
    notices.deliver_idle();
    assert!(
        notice_messages(&harness.fixture).is_empty(),
        "an observed terminal state must not notify"
    );
    second.shutdown_sessions(TerminationReason::Cancelled).await;
}

#[tokio::test]
async fn a_notice_waits_for_the_owners_open_turn_and_flushes_at_settlement() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let handoff = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": gated_command("late", "printf late; exit 1"), "yield_ms": 0}),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    let id = running_id(&handoff.output);
    let resided = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "reside", "session_id": id}),
    )
    .await;
    assert!(!resided.is_error, "{}", resided.output);
    open_gate(&harness.workspace(), "late");
    tooling
        .shutdown_sessions(TerminationReason::Cancelled)
        .await;
    drop(tooling);

    let owner = harness.fixture.session_id;
    let notices = harness.shell_sessions.notices().expect("notices are wired");
    let lease = harness.gate.begin(owner).expect("the gate is free");
    // While a turn holds the gate, the ended session delivers nothing.
    for _ in 0..100 {
        notices.deliver_idle();
        assert!(
            notice_messages(&harness.fixture).is_empty(),
            "a notice was delivered under an open turn"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(lease);

    // Settlement flushes the unobserved notice exactly once.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while notice_messages(&harness.fixture).is_empty() {
        notices.flush_after_turn(owner);
        assert!(
            std::time::Instant::now() < deadline,
            "settlement never flushed the notice"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let messages = notice_messages(&harness.fixture);
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert!(notice_text(&messages[0]).contains("Last output:\nlate"));
    notices.flush_after_turn(owner);
    notices.deliver_idle();
    assert_eq!(notice_messages(&harness.fixture).len(), 1);
}

fn sticky_deployment() -> DeploymentConfig {
    deployment_from("[shell]\nsticky_shell = true\n")
}

#[tokio::test]
async fn sticky_shell_reuse_persists_cd_and_export_without_a_session_record() {
    let harness = Harness::with_options(
        sticky_deployment(),
        parent_builtin_specs_with(Some(rsia_core::config::DEFAULT_FOREGROUND_BUDGET_MS), true),
        true,
        Vec::new(),
    );
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let spec = tooling
        .specs
        .iter()
        .find(|spec| spec.id.as_str() == "shell.exec")
        .expect("shell.exec is visible");
    assert!(
        spec.description
            .contains("Within one turn, cd, export, and an activated environment"),
        "{}",
        spec.description
    );

    let exported = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": "export STICKY_MARK=persisted"}),
    )
    .await;
    assert!(!exported.is_error, "{}", exported.output);

    // The approval hook and the execution path classify this call under the
    // same cwd, so the reused shell passes the gate.
    let read = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": "echo $STICKY_MARK"}),
    )
    .await;
    assert!(!read.is_error, "{}", read.output);
    assert!(read.output.contains("persisted"), "{}", read.output);

    // A sticky shell is not a `shell.session` record.
    let listed = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(!listed.is_error, "{}", listed.output);
    assert!(
        listed.output.contains("Sessions: 0/8 active"),
        "{}",
        listed.output
    );

    tooling.shutdown_sessions(TerminationReason::Killed).await;
    let fresh = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": "echo $STICKY_MARK"}),
    )
    .await;
    assert!(!fresh.is_error, "{}", fresh.output);
    assert!(
        !fresh.output.contains("persisted"),
        "the turn shutdown dropped the resident shell: {}",
        fresh.output
    );
}
