#![allow(dead_code, unused_imports)]
#![cfg(unix)]
use crate::support;

use std::sync::Arc;
use std::time::Duration;

use rsia_core::tools::policy::{
    ApprovalNotice, ApprovalRoute, ApprovalRouter, ApprovalSender, Responder, RouteError,
    ToolGateOutcome,
};
use rsia_core::tools::shell::TerminationReason;
use rsia_core::turn::AbortCell;
use rsia_daemon::approval::ApprovalHub;
use rsia_daemon::turn::TurnTooling;
use rsia_protocol::{
    AgentId, ApprovalDecidedPayload, ApprovalDecision, ApprovalRequestedPayload, SessionId,
};
use serde_json::json;
use support::session_harness::{
    ApprovingSender, Harness, SeenRequest, audit_lines, call_tool, deployment_from, failed,
    host_deployment, invocation, open_pty, parent_builtin_specs, read_hex_until, running_id,
    sleeper, wait_for_output, wait_until_alive, wait_until_gone, write_requests,
};

#[tokio::test]
async fn key_writes_drive_a_pty_session_and_are_approved_and_audited() {
    let harness = Harness::new_remembering(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let (id, handoff) = open_pty(
        &tooling,
        ctx,
        "stty raw -echo; printf ready; dd bs=1 count=9 2>/dev/null | od -An -tx1",
    )
    .await;
    wait_for_output(&tooling, ctx, &id, &handoff, "ready").await;

    // A normal-mode arrow key reaches the PTY as ESC[A.
    let written = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "write", "session_id": id, "keys": ["up"]}),
    )
    .await;
    assert!(!written.is_error, "{}", written.output);
    assert!(
        written.output.contains("Wrote 3 bytes."),
        "{}",
        written.output
    );
    assert!(
        written
            .output
            .contains(&format!("Session {id} is running.")),
        "{}",
        written.output
    );

    // The approval card names the session, the key, and paste=false, and
    // offers to remember the exact call.
    let requests = write_requests(&harness);
    assert_eq!(requests.len(), 1, "{requests:?}");
    let card = &requests[0];
    assert!(
        card.summary.starts_with("shell session write "),
        "{}",
        card.summary
    );
    assert!(
        card.summary.contains(&format!("session={id}")),
        "{}",
        card.summary
    );
    assert!(card.summary.contains("keys=up"), "{}", card.summary);
    assert!(card.summary.contains("paste=false"), "{}", card.summary);
    // No persistent rule suggestion is offered, so the card cannot offer to
    // remember a rule; the approval cache still keys on the exact arguments.
    assert_eq!(card.can_remember, Some(false));
    assert!(
        card.tool_id
            .as_deref()
            .is_some_and(|tool| tool.contains("shell")),
        "{:?}",
        card.tool_id
    );

    // The audit line carries the key names and the session id.
    let audits = audit_lines(&harness);
    let write_line = audits
        .iter()
        .find(|line| line.contains("kind=SessionWrite"))
        .unwrap_or_else(|| panic!("no SessionWrite audit line in {audits:?}"));
    assert!(
        write_line.contains(&format!("write_session={id}")),
        "{write_line}"
    );
    assert!(write_line.contains("write_text=-"), "{write_line}");
    assert!(write_line.contains("write_keys=up"), "{write_line}");
    assert!(write_line.contains("write_paste=false"), "{write_line}");
    assert!(
        write_line.contains("ruleset=rsia.shell.session.v1"),
        "{write_line}"
    );
    assert!(write_line.contains("approval=approved"), "{write_line}");

    // The identical call hits the remembered approval and writes again.
    let again = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "write", "session_id": id, "keys": ["up"]}),
    )
    .await;
    assert!(!again.is_error, "{}", again.output);
    assert!(again.output.contains("Wrote 3 bytes."), "{}", again.output);
    assert_eq!(
        write_requests(&harness).len(),
        1,
        "the same key sequence is cached"
    );

    // A different key sequence has a different approval key and asks again.
    let other = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "write", "session_id": id, "keys": ["down"]}),
    )
    .await;
    assert!(!other.is_error, "{}", other.output);
    let requests = write_requests(&harness);
    assert_eq!(requests.len(), 2, "a new key sequence asks again");
    assert!(
        requests[1].summary.contains("keys=down"),
        "{}",
        requests[1].summary
    );

    let bytes = read_hex_until(&tooling, ctx, &id, 9).await;
    assert_eq!(
        bytes,
        [0x1b, 0x5b, 0x41, 0x1b, 0x5b, 0x41, 0x1b, 0x5b, 0x42,],
        "the PTY received ESC[A, ESC[A, ESC[B"
    );

    tooling.shutdown_sessions(TerminationReason::Killed).await;
}

#[tokio::test]
async fn a_paste_write_is_wrapped_reported_and_audited() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let (id, handoff) = open_pty(
        &tooling,
        ctx,
        "printf '\\033[?2004h'; stty raw -echo; printf ready; dd bs=1 count=16 2>/dev/null | od -An -tx1",
    )
    .await;
    wait_for_output(&tooling, ctx, &id, &handoff, "ready").await;

    let written = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "write", "session_id": id, "text": "abc", "paste": true, "submit": true}),
    )
    .await;
    assert!(!written.is_error, "{}", written.output);
    assert!(
        written.output.contains("Wrote 16 bytes."),
        "{}",
        written.output
    );
    let bytes = read_hex_until(&tooling, ctx, &id, 16).await;
    assert_eq!(
        bytes,
        [
            0x1b, 0x5b, 0x32, 0x30, 0x30, 0x7e, 0x61, 0x62, 0x63, 0x1b, 0x5b, 0x32, 0x30, 0x31,
            0x7e, 0x0d,
        ],
        "the PTY received the wrapped paste and one CR"
    );

    let requests = write_requests(&harness);
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(
        requests[0].summary.contains("keys=-"),
        "{}",
        requests[0].summary
    );
    assert!(
        requests[0].summary.contains("paste=true"),
        "{}",
        requests[0].summary
    );
    assert!(
        requests[0].summary.contains("text=abc"),
        "{}",
        requests[0].summary
    );

    let audits = audit_lines(&harness);
    let write_line = audits
        .iter()
        .find(|line| line.contains("kind=SessionWrite"))
        .unwrap_or_else(|| panic!("no SessionWrite audit line in {audits:?}"));
    assert!(write_line.contains("write_text=abc"), "{write_line}");
    assert!(write_line.contains("write_keys=-"), "{write_line}");
    assert!(write_line.contains("write_paste=true"), "{write_line}");

    tooling.shutdown_sessions(TerminationReason::Killed).await;
}

#[tokio::test]
async fn refusing_errors_happen_before_approval_without_an_audit_line() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    // A pipe session refuses keys and paste before approval.
    let handoff = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": sleeper("refuse_pipe", 261), "yield_ms": 0}),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    let pipe_id = running_id(&handoff.output);
    wait_until_alive(&harness.workspace(), "refuse_pipe", Duration::from_secs(5)).await;

    // A PTY session without bracketed paste refuses paste before approval.
    let (pty_id, pty_handoff) = open_pty(&tooling, ctx, "printf ready; sleep 30").await;
    wait_for_output(&tooling, ctx, &pty_id, &pty_handoff, "ready").await;

    let audits_before = audit_lines(&harness).len();
    for (args, field) in [
        (
            json!({"action": "write", "session_id": pipe_id, "keys": ["up"]}),
            "keys",
        ),
        (
            json!({"action": "write", "session_id": pipe_id, "text": "x", "paste": true}),
            "paste",
        ),
        (
            json!({"action": "write", "session_id": pty_id, "text": "x", "paste": true}),
            "paste",
        ),
        (
            json!({"action": "write", "session_id": pty_id, "keys": ["enter"]}),
            "keys",
        ),
        (
            json!({"action": "write", "session_id": pty_id, "text": "a".repeat(8190), "keys": ["up"]}),
            "keys",
        ),
    ] {
        let abort = AbortCell::new();
        let call = invocation(&tooling, ctx, "shell_session", args);
        let failure = failed(tooling.invoke(&call, &abort).await);
        assert_eq!(failure.code, rsia_protocol::ErrorCode::InvalidParams);
        assert_eq!(failure.details["field"], json!(field));
    }
    assert!(
        write_requests(&harness).is_empty(),
        "no shell.session write approval prompt was shown"
    );
    assert_eq!(
        audit_lines(&harness).len(),
        audits_before,
        "no audit line was written"
    );

    // Both sessions are still there.
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 2/8 active"),
        "{}",
        list.output
    );

    tooling.shutdown_sessions(TerminationReason::Killed).await;
    wait_until_gone(&harness.workspace(), "refuse_pipe", Duration::from_secs(5)).await;
}

#[tokio::test]
async fn a_denied_approval_refuses_the_write_and_keeps_the_session() {
    // A sender that denies every request.
    struct DenyingSender {
        broker: Arc<std::sync::OnceLock<Arc<rsia_core::tools::policy::ApprovalBroker>>>,
        session_id: rsia_protocol::SessionId,
        agent_id: rsia_protocol::AgentId,
    }

    impl ApprovalSender for DenyingSender {
        fn send_requested(
            &self,
            _notice: ApprovalNotice,
            _route: &ApprovalRoute,
            payload: &ApprovalRequestedPayload,
        ) -> Result<(), RouteError> {
            // The session is opened with an ordinary shell prompt the operator
            // would allow; only the `shell.session` write is denied.
            let decision = if payload.summary.starts_with("shell session write ") {
                ApprovalDecision::Deny
            } else {
                ApprovalDecision::Allow
            };
            if let Some(broker) = self.broker.get() {
                let broker = Arc::clone(broker);
                let responder = Responder {
                    session_id: self.session_id,
                    agent_id: self.agent_id.clone(),
                };
                let approval_id = payload.approval_id;
                tokio::spawn(async move {
                    let _ = broker.respond(responder, approval_id, decision, false);
                });
            }
            Ok(())
        }

        fn send_decided(
            &self,
            _notice: ApprovalNotice,
            _route: &ApprovalRoute,
            _payload: &ApprovalDecidedPayload,
        ) {
        }
    }

    let mut harness = Harness::new(host_deployment());
    let fixture = &harness.fixture;
    let session_id = fixture.build.context.session_id();
    let agent_id = fixture.build.context.agent_id();
    let broker = Arc::new(std::sync::OnceLock::new());
    let router = Arc::new(ApprovalRouter::new());
    router.register_approver(session_id, 1);
    harness.approvals = Arc::new(ApprovalHub::new(
        router,
        Arc::new(DenyingSender {
            broker: Arc::clone(&broker),
            session_id,
            agent_id,
        }),
    ));
    let _ = broker.set(Arc::clone(harness.approvals.broker()));

    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let (id, handoff) = open_pty(&tooling, ctx, "printf ready; sleep 30").await;
    wait_for_output(&tooling, ctx, &id, &handoff, "ready").await;

    let abort = AbortCell::new();
    let call = invocation(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "write", "session_id": id, "keys": ["ctrl-c"]}),
    );
    let failure = failed(tooling.invoke(&call, &abort).await);
    assert_eq!(failure.code, rsia_protocol::ErrorCode::ApprovalDenied);
    assert!(
        !audit_lines(&harness)
            .iter()
            .any(|line| line.contains("kind=SessionWrite")),
        "a denied write writes no SessionWrite audit line"
    );
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 1/8 active"),
        "{}",
        list.output
    );
    assert!(
        list.output.contains("running") || list.output.contains(&id),
        "{}",
        list.output
    );

    tooling.shutdown_sessions(TerminationReason::Killed).await;
}
