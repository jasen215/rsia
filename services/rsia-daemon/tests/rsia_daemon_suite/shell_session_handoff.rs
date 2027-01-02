#![allow(dead_code, unused_imports)]
#![cfg(unix)]
//! Subagent session handoff end to end through one turn's tooling (spec 52.9
//! §3 rules 1 to 10; AC-1, AC-3, AC-6).

use crate::support;

use std::time::Duration;

use rsia_core::tools::shell::TerminationReason;
use rsia_core::tools::shell::session::SessionStatus;
use rsia_protocol::{ContextForm, MessageRole, SessionId};
use serde_json::json;
use support::session_harness::{
    Harness, audit_lines, call_tool, gated_command, host_deployment, message_text, notice_messages,
    open_gate, running_id, wait_until_terminal,
};

/// Marks the harness's session as a registered subagent of `parent` and
/// inserts the parent's row (spec 52.9 §3 rule 2).
fn register_subagent(harness: &Harness, child: SessionId, parent: SessionId) {
    harness.fixture.index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO sessions (id, status, last_seq, created_at, last_active_at) \
                 VALUES (?1, 'active', 0, 1, 1)",
            rusqlite::params![parent.to_string()],
        )
        .expect("the parent row inserts");
        conn.execute(
            "UPDATE sessions SET origin = 'subagent', parent_session_id = ?1 WHERE id = ?2",
            rusqlite::params![parent.to_string(), child.to_string()],
        )
        .expect("the child row becomes a subagent");
    });
}

#[tokio::test]
async fn e01_e03_the_child_hands_off_and_the_parent_receives_the_notice_and_audit() {
    let harness = Harness::new(host_deployment());
    let child = harness.fixture.session_id;
    let parent = SessionId::new();
    register_subagent(&harness, child, parent);

    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let started = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": gated_command("handoff", "printf ready; exit 1"), "yield_ms": 0}),
    )
    .await;
    assert!(!started.is_error, "{}", started.output);
    let id = running_id(&started.output);

    let resided = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "reside", "session_id": id}),
    )
    .await;
    assert!(!resided.is_error, "{}", resided.output);

    let handed = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "handoff", "session_id": id, "data": "run the dev server"}),
    )
    .await;
    assert!(!handed.is_error, "{}", handed.output);
    assert_eq!(
        handed.output,
        format!(
            "Handed off session {id} to your parent agent. Your parent now owns it and will receive its completion; you can no longer use it. Mention the handoff in your final answer."
        )
    );
    assert!(
        !handed.output.contains(&parent.to_string()),
        "{}",
        handed.output
    );
    open_gate(&harness.workspace(), "handoff");

    // The child no longer sees the session; the parent's scope does.
    let listed = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(!listed.is_error, "{}", listed.output);
    assert!(!listed.output.contains(&id), "{}", listed.output);
    assert_eq!(listed.output, "Sessions: 0/8 active");
    let parent_scope = harness.shell_sessions.scope(parent);
    let (sessions, active, _) = parent_scope.list();
    assert_eq!(active, 1);
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, id);

    // The child turn ending leaves the handed-off session alive.
    tooling
        .shutdown_sessions(TerminationReason::Cancelled)
        .await;
    drop(tooling);
    let (handle, _) = parent_scope
        .read(&id, None, 65_536)
        .expect("the parent still sees it");
    assert!(
        matches!(
            handle.status,
            SessionStatus::Running | SessionStatus::Exited { .. }
        ),
        "{:?}",
        handle.status
    );
    wait_until_terminal(&parent_scope, &id).await;

    // The parent's log receives one notice carrying the purpose.
    let notices = harness.shell_sessions.notices().expect("notices are wired");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while notice_messages(&harness, parent).is_empty() {
        notices.deliver_idle();
        assert!(
            std::time::Instant::now() < deadline,
            "the handoff notice never arrived at the parent"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    notices.deliver_idle();
    let messages = notice_messages(&harness, parent);
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert_eq!(messages[0].role, MessageRole::User);
    assert_eq!(messages[0].source.form, Some(ContextForm::Notice));
    let text = message_text(&messages[0]);
    assert!(
        text.contains(
            "Handed off to you by a subagent before it finished. Purpose: run the dev server"
        ),
        "{text}"
    );
    assert!(
        notice_messages(&harness, child).is_empty(),
        "the child gets no notice"
    );

    // The audit log holds exactly one handed_off line with both owners and
    // the purpose.
    harness.fixture.log.flush();
    let lines: Vec<String> = audit_lines(&harness)
        .into_iter()
        .filter(|line| line.contains("lifecycle_action=handed_off"))
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    assert!(
        line.contains(&format!(
            "lifecycle_session={id} lifecycle_owner={parent} lifecycle_action=handed_off"
        )),
        "{line}"
    );
    assert!(
        line.contains(&format!(
            "lifecycle_from_owner={child} lifecycle_to_owner={parent} lifecycle_note=run the dev server"
        )),
        "{line}"
    );
}

#[tokio::test]
async fn p01_a_non_subagent_caller_is_refused_through_the_tools() {
    // A caller that is not a registered subagent is refused by the daemon's
    // lookup, leaving the session with the caller.
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let started = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": "sleep 30", "yield_ms": 0}),
    )
    .await;
    assert!(!started.is_error, "{}", started.output);
    let id = running_id(&started.output);

    let refused = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "handoff", "session_id": id, "data": "run it"}),
    )
    .await;
    assert!(refused.is_error, "{}", refused.output);
    assert!(refused.output.contains("forbidden"), "{}", refused.output);
    let listed = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(listed.output.contains(&id), "{}", listed.output);
    tooling.shutdown_sessions(TerminationReason::Killed).await;
}
