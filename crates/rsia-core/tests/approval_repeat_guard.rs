#![allow(dead_code, unused_imports)]
//! Approval terminal repeat guard acceptance (spec 335): the per-turn table of
//! unanswered approval terminals, the fast-fail threshold, the zero-grant
//! boundary, and the stop-guidance messages.

mod support;

use std::task::Poll;
use std::time::Duration;

use rsia_core::context::turn_context::TurnContext;
use rsia_core::tools::policy::{
    ApprovalDenyReason, ApprovalNeed, ApprovalReason, DENIAL_MESSAGE, EXPIRED_MESSAGE,
    REPEAT_FAST_FAIL_THRESHOLD, REPEAT_GUARD_MESSAGE, Responder, ToolFailure, ToolGateOutcome,
    ToolInvocation, ToolPolicyHook, UNDECIDED_MESSAGE, approval_key, denial_message, repeat_key,
};
use rsia_core::turn::AbortCell;
use rsia_extension::{Capability, ToolCall, ToolSource};
use rsia_protocol::{ApprovalDecision, ErrorCode, ToolCallId};
use serde_json::json;
use support::gate_fixtures::{
    FakeDeps, RecordedRepeatGuardOutcome, fake_deps, invocation_with_caps, invocation_with_spec,
};
use support::policy::{register_followup, spec};
use support::poll_once;

fn force_write(path: &str) -> ToolInvocation<'static> {
    invocation_with_caps(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        rsia_protocol::ApprovalPolicy::Ask,
        json!({"path": path, "force_write": true}),
    )
}

/// Drives one call that must prompt, advances past the approval timeout, and
/// returns the timeout failure.
fn timeout(deps: &FakeDeps, inv: ToolInvocation<'static>) -> ToolFailure {
    let abort = AbortCell::new();
    let mut future = Box::pin(deps.call(inv, &abort));
    assert!(
        poll_once(&mut future).is_pending(),
        "the request must prompt the approver"
    );
    deps.clock.advance(Duration::from_secs(61));
    match poll_once(&mut future) {
        Poll::Ready(ToolGateOutcome::Failed(failure)) => failure,
        other => panic!("a timeout must fail the call, got {other:?}"),
    }
}

/// Drives one call that must complete synchronously without prompting.
fn fast_fail(deps: &FakeDeps, inv: ToolInvocation<'static>) -> ToolFailure {
    match deps.invoke(inv, &AbortCell::new()) {
        ToolGateOutcome::Failed(failure) => failure,
        other => panic!("the repeat guard must fail the call, got {other:?}"),
    }
}

fn expect_failed(outcome: ToolGateOutcome) -> ToolFailure {
    match outcome {
        ToolGateOutcome::Failed(failure) => failure,
        other => panic!("expected a failed outcome, got {other:?}"),
    }
}

fn error_object(failure: ToolFailure) -> serde_json::Value {
    let rendered = failure.into_tool_result(ToolCallId::new());
    let envelope: serde_json::Value =
        serde_json::from_str(&rendered.output).expect("a tool error envelope");
    envelope["error"].clone()
}

fn cacheable_write() -> ToolInvocation<'static> {
    let mut external = spec("wasm_write", 0, vec![Capability::FsWrite]);
    external.source = ToolSource::Wasm {
        module: rsia_extension::ModuleId::new("test-module").expect("a module id"),
    };
    invocation_with_spec(
        external,
        vec![Capability::FsRead, Capability::FsWrite],
        rsia_protocol::ApprovalPolicy::Ask,
    )
}

/// One answer stored for a followup lookup.
enum Followup {
    Denied(ApprovalDenyReason),
    Deny(Option<&'static str>),
    Allow,
}

fn store_followup(deps: &FakeDeps, inv: &ToolInvocation<'_>, answer: Followup) {
    let session = inv.ctx.session_id();
    let agent = inv.ctx.agent_id();
    let key = approval_key(inv.ctx, inv.policy, &inv.spec.id, &inv.call.args);
    let approval_id =
        register_followup(&deps.broker, session, agent.clone(), key, inv.ctx.turn_id());
    let responder = Responder {
        session_id: session,
        agent_id: agent,
    };
    match answer {
        Followup::Denied(reason) => {
            deps.broker
                .respond_denied(responder, approval_id, reason)
                .expect("the answer is accepted");
        }
        Followup::Deny(reason) => {
            deps.broker
                .respond_deny_with_reason(responder, approval_id, reason.map(str::to_owned))
                .expect("the answer is accepted");
        }
        Followup::Allow => {
            deps.broker
                .respond(responder, approval_id, ApprovalDecision::Allow, false)
                .expect("the answer is accepted");
        }
    }
}

/// A hook that always asks for `shell.exec`, so a call without `command` or
/// `argv` still reaches the gate's approval flow.
struct ShellAlwaysAsks;

impl ToolPolicyHook for ShellAlwaysAsks {
    fn approval_need(&self, call: &ToolCall, _ctx: &TurnContext) -> ApprovalNeed {
        if call.tool_id.as_str() == "shell.exec" {
            ApprovalNeed::Required {
                reason: ApprovalReason::new("shell_risk", "shell command needs approval")
                    .expect("a valid reason code"),
                rememberable: false,
            }
        } else {
            ApprovalNeed::NotRequired
        }
    }
}

#[test]
fn a_first_unanswered_terminal_counts_one_and_still_prompts() {
    let deps = fake_deps();
    let inv = force_write("/a");
    let first = timeout(&deps, inv.clone());
    assert_eq!(first.code, ErrorCode::ApprovalDenied);
    assert_eq!(first.details["reason"], "timeout");
    assert_eq!(first.message, EXPIRED_MESSAGE);
    assert_eq!(deps.observer.denied_facts().len(), 1);
    assert_eq!(deps.observer.requested_facts().len(), 1);

    let abort = AbortCell::new();
    let mut future = Box::pin(deps.call(inv, &abort));
    assert!(
        poll_once(&mut future).is_pending(),
        "one unanswered terminal does not reach the threshold"
    );
    assert_eq!(deps.observer.requested_facts().len(), 2);
    deps.clock.advance(Duration::from_secs(61));
    let Poll::Ready(ToolGateOutcome::Failed(second)) = poll_once(&mut future) else {
        panic!("the second timeout must fail the call");
    };
    assert_eq!(second.message, EXPIRED_MESSAGE);
    assert_eq!(deps.observer.denied_facts().len(), 2);
    assert!(
        deps.observer.repeat_guard_facts().is_empty(),
        "below the threshold the guard stays silent"
    );
}

#[test]
fn a_third_request_after_two_unanswered_terminals_fast_fails() {
    assert_eq!(REPEAT_FAST_FAIL_THRESHOLD, 2);
    let deps = fake_deps();
    let inv = force_write("/a");
    for _ in 0..2 {
        assert_eq!(timeout(&deps, inv.clone()).message, EXPIRED_MESSAGE);
    }
    assert_eq!(deps.observer.requested_facts().len(), 2);
    assert_eq!(deps.observer.denied_facts().len(), 2);

    let failure = fast_fail(&deps, inv.clone());
    assert_eq!(failure.code, ErrorCode::ApprovalDenied);
    assert_eq!(failure.message, REPEAT_GUARD_MESSAGE);
    assert_eq!(failure.details, json!({"reason": "timeout"}));
    assert_eq!(failure.remediation, None);
    assert_eq!(deps.observer.requested_facts().len(), 2, "no new request");
    assert_eq!(deps.observer.denied_facts().len(), 2, "no new terminal");
    assert_eq!(deps.dispatch.calls(), 0, "the tool never runs");
    assert_eq!(deps.gate.cache().len(), 0, "no approval cache entry");

    let facts = deps.observer.repeat_guard_facts();
    assert_eq!(facts.len(), 1, "{facts:?}");
    let fact = &facts[0];
    assert_eq!(fact.turn_id, inv.ctx.turn_id());
    assert_eq!(fact.tool_id, "fs.write");
    let RecordedRepeatGuardOutcome::FastFail { key_digest, count } = &fact.outcome else {
        panic!("a fast-fail fact, got {:?}", fact.outcome);
    };
    assert_eq!(key_digest.len(), 16);
    assert!(
        key_digest
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
    assert_eq!(*count, 2);
}

#[test]
fn a_real_decision_deletes_only_its_own_key() {
    let deps = fake_deps();
    let a = force_write("/a");
    let b = force_write("/b");

    assert_eq!(timeout(&deps, a.clone()).message, EXPIRED_MESSAGE);
    assert_eq!(timeout(&deps, b.clone()).message, EXPIRED_MESSAGE);

    // A real approval on A drops A's key and leaves B's count alone.
    deps.sender.answer_next(ApprovalDecision::Allow, false);
    assert!(matches!(
        deps.invoke(a.clone(), &AbortCell::new()),
        ToolGateOutcome::Executed(_)
    ));

    // A starts over at one; it is not fast-failed.
    let again_a = timeout(&deps, a.clone());
    assert_eq!(again_a.message, EXPIRED_MESSAGE);

    // B reaches the threshold and fast-fails on its next request.
    assert_eq!(timeout(&deps, b.clone()).message, EXPIRED_MESSAGE);
    let fast_b = fast_fail(&deps, b);
    assert_eq!(fast_b.message, REPEAT_GUARD_MESSAGE);
    assert_eq!(fast_b.details["reason"], "timeout");

    // A still prompts (its key starts over at one, not zero).
    let queued = timeout(&deps, a);
    assert_eq!(queued.message, EXPIRED_MESSAGE);

    // A real user denial also drops the key and keeps the 304 breaker.
    let deps = fake_deps();
    let inv = force_write("/c");
    assert_eq!(timeout(&deps, inv.clone()).message, EXPIRED_MESSAGE);
    deps.sender.answer_next(ApprovalDecision::Deny, false);
    let denied = expect_failed(deps.invoke(inv.clone(), &AbortCell::new()));
    assert_eq!(denied.message, denial_message(1, None));
    assert_eq!(denied.details["reason"], "denied");
    let after_deny = timeout(&deps, inv);
    assert_eq!(
        after_deny.message, EXPIRED_MESSAGE,
        "the denied key starts over instead of fast-failing"
    );
}

#[test]
fn two_turns_have_independent_tables() {
    let first_turn = fake_deps();
    let inv = force_write("/a");
    assert_eq!(timeout(&first_turn, inv.clone()).message, EXPIRED_MESSAGE);
    assert_eq!(timeout(&first_turn, inv.clone()).message, EXPIRED_MESSAGE);
    assert_eq!(
        fast_fail(&first_turn, inv.clone()).message,
        REPEAT_GUARD_MESSAGE
    );

    // A new ToolGate is a new turn: the same call starts from an empty table.
    let second_turn = fake_deps();
    let queued = timeout(&second_turn, inv);
    assert_eq!(queued.message, EXPIRED_MESSAGE);
    assert!(second_turn.observer.repeat_guard_facts().is_empty());
}

#[test]
fn two_unanswered_followups_reach_the_fast_fail() {
    let deps = fake_deps();
    let inv = cacheable_write();
    let abort = AbortCell::new();
    for _ in 0..2 {
        store_followup(&deps, &inv, Followup::Denied(ApprovalDenyReason::Timeout));
        let failure = expect_failed(deps.invoke(inv.clone(), &abort));
        assert_eq!(failure.message, EXPIRED_MESSAGE);
        assert_eq!(failure.details["reason"], "timeout");
    }
    assert_eq!(deps.observer.denied_facts().len(), 2);
    let failure = expect_failed(deps.invoke(inv.clone(), &abort));
    assert_eq!(failure.message, REPEAT_GUARD_MESSAGE);
    assert_eq!(failure.details["reason"], "timeout");
    assert_eq!(deps.observer.denied_facts().len(), 2);
    assert_eq!(deps.observer.requested_facts().len(), 0);
}

#[test]
fn a_followup_allow_drops_the_key() {
    let deps = fake_deps();
    let inv = cacheable_write();
    let abort = AbortCell::new();
    store_followup(
        &deps,
        &inv,
        Followup::Denied(ApprovalDenyReason::RouteFailed),
    );
    let failure = expect_failed(deps.invoke(inv.clone(), &abort));
    assert_eq!(failure.message, UNDECIDED_MESSAGE);
    store_followup(&deps, &inv, Followup::Allow);
    assert!(matches!(
        deps.invoke(inv.clone(), &abort),
        ToolGateOutcome::Executed(_)
    ));
    store_followup(&deps, &inv, Followup::Denied(ApprovalDenyReason::Timeout));
    let failure = expect_failed(deps.invoke(inv.clone(), &abort));
    assert_eq!(
        failure.message, EXPIRED_MESSAGE,
        "the allowed key starts over at one"
    );
    store_followup(&deps, &inv, Followup::Denied(ApprovalDenyReason::Timeout));
    let failure = expect_failed(deps.invoke(inv.clone(), &abort));
    assert_eq!(failure.message, EXPIRED_MESSAGE);
    let failure = expect_failed(deps.invoke(inv, &abort));
    assert_eq!(failure.message, REPEAT_GUARD_MESSAGE);
}

#[test]
fn a_followup_user_denial_drops_the_key() {
    let deps = fake_deps();
    let inv = cacheable_write();
    let abort = AbortCell::new();
    store_followup(&deps, &inv, Followup::Denied(ApprovalDenyReason::Timeout));
    let _ = expect_failed(deps.invoke(inv.clone(), &abort));
    store_followup(&deps, &inv, Followup::Deny(Some("do not write")));
    let denied = expect_failed(deps.invoke(inv.clone(), &abort));
    assert_eq!(denied.message, denial_message(1, Some("do not write")));
    store_followup(&deps, &inv, Followup::Denied(ApprovalDenyReason::Timeout));
    let failure = expect_failed(deps.invoke(inv, &abort));
    assert_eq!(failure.message, EXPIRED_MESSAGE);
}

#[test]
fn concurrent_same_key_requests_both_prompt() {
    let deps = fake_deps();
    let inv = force_write("/a");
    let abort_a = AbortCell::new();
    let abort_b = AbortCell::new();
    let mut first = Box::pin(deps.call(inv.clone(), &abort_a));
    let mut second = Box::pin(deps.call(inv.clone(), &abort_b));
    assert!(poll_once(&mut first).is_pending());
    assert!(poll_once(&mut second).is_pending());
    assert_eq!(
        deps.observer.requested_facts().len(),
        2,
        "both requests enter before any terminal"
    );

    deps.clock.advance(Duration::from_secs(61));
    assert!(matches!(
        poll_once(&mut first),
        Poll::Ready(ToolGateOutcome::Failed(_))
    ));
    assert!(matches!(
        poll_once(&mut second),
        Poll::Ready(ToolGateOutcome::Failed(_))
    ));
    assert_eq!(deps.observer.denied_facts().len(), 2);

    let failure = fast_fail(&deps, inv);
    assert_eq!(failure.message, REPEAT_GUARD_MESSAGE);
    let facts = deps.observer.repeat_guard_facts();
    assert_eq!(facts.len(), 1, "{facts:?}");
    let RecordedRepeatGuardOutcome::FastFail { count, .. } = &facts[0].outcome else {
        panic!("a fast-fail fact, got {:?}", facts[0].outcome);
    };
    assert_eq!(*count, 2);
}

#[test]
fn an_unkeyed_call_never_counts_and_still_waits() {
    assert_eq!(repeat_key("shell.exec", &json!({"argv": [1]})), None);
    let deps = fake_deps().with_hook(Box::new(ShellAlwaysAsks));
    let inv = invocation_with_caps(
        "shell.exec",
        vec![Capability::CodeExecute],
        vec![Capability::CodeExecute],
        rsia_protocol::ApprovalPolicy::Ask,
        json!({"cwd": "/work"}),
    );

    for _ in 0..3 {
        let failure = timeout(&deps, inv.clone());
        assert_eq!(failure.code, ErrorCode::ApprovalDenied);
        assert_eq!(failure.details["reason"], "timeout");
        assert_eq!(failure.message, EXPIRED_MESSAGE);
    }
    assert_eq!(
        deps.observer.requested_facts().len(),
        3,
        "an unkeyed call keeps prompting instead of fast-failing"
    );
    assert_eq!(deps.observer.denied_facts().len(), 3);
    let facts = deps.observer.repeat_guard_facts();
    assert_eq!(facts.len(), 3, "{facts:?}");
    for fact in &facts {
        assert_eq!(fact.tool_id, "shell.exec");
        assert_eq!(fact.outcome, RecordedRepeatGuardOutcome::Unkeyed);
    }
}

#[test]
fn the_messages_carry_stop_guidance_without_retry_wording() {
    // The exact goldens live in the `decision` unit tests; here the failed
    // calls prove the gate returns the same constants with the timeout shape.
    let deps = fake_deps();
    let inv = force_write("/a");
    let timed_out = timeout(&deps, inv.clone());
    timeout(&deps, inv.clone());
    let fast_failed = fast_fail(&deps, inv);

    assert_eq!(timed_out.message, EXPIRED_MESSAGE);
    assert_eq!(fast_failed.message, REPEAT_GUARD_MESSAGE);
    for failure in [timed_out, fast_failed] {
        assert_eq!(failure.code, ErrorCode::ApprovalDenied);
        assert_eq!(failure.remediation, None);
        for forbidden in ["retry", "The user did not approve", "cannot be widened"] {
            assert!(!failure.message.contains(forbidden), "{forbidden}");
        }
        assert!(
            failure
                .message
                .contains("Stop, or ask the user how to proceed")
        );
        assert!(failure.message.contains("not a decision by the user"));
        let body = error_object(failure);
        assert_eq!(body["details"], json!({"reason": "timeout"}));
        assert!(body.get("remediation").is_none(), "{body}");
    }
}

#[test]
fn the_approval_deny_reason_wire_set_is_unchanged() {
    let expected = [
        (ApprovalDenyReason::Denied, "denied"),
        (ApprovalDenyReason::Timeout, "timeout"),
        (ApprovalDenyReason::Cancelled, "cancelled"),
        (ApprovalDenyReason::NoApprover, "no_approver"),
        (ApprovalDenyReason::RouteFailed, "route_failed"),
        (ApprovalDenyReason::TooManyPending, "too_many_pending"),
        (ApprovalDenyReason::Estop, "estop"),
        (ApprovalDenyReason::Conflict, "conflict"),
    ];
    for (reason, wire) in expected {
        assert_eq!(reason.as_str(), wire);
        assert_eq!(
            serde_json::to_value(reason).expect("serializes"),
            json!(wire)
        );
        assert_closed(reason);
    }
    // Closed set: adding a variant breaks this exhaustive match.
    fn assert_closed(reason: ApprovalDenyReason) {
        match reason {
            ApprovalDenyReason::Denied
            | ApprovalDenyReason::Timeout
            | ApprovalDenyReason::Cancelled
            | ApprovalDenyReason::NoApprover
            | ApprovalDenyReason::RouteFailed
            | ApprovalDenyReason::TooManyPending
            | ApprovalDenyReason::Estop
            | ApprovalDenyReason::Conflict => {}
        }
    }
}

#[test]
fn shell_keys_use_command_identity_and_other_tools_canonical_json() {
    let command = repeat_key(
        "shell.exec",
        &json!({
            "command": "cargo nextest run -p rsia-core --test fs_provider",
            "cwd": "/a",
            "timeout_ms": 1,
        }),
    )
    .expect("a command key");
    let moved = repeat_key(
        "shell.exec",
        &json!({
            "command": "cargo nextest run -p rsia-core --test fs_provider",
            "cwd": "/b",
            "timeout_ms": 9000,
        }),
    )
    .expect("a command key");
    assert_eq!(command, moved);
    assert_eq!(
        command.identity,
        "cargo nextest run -p rsia-core --test fs_provider"
    );

    let first = repeat_key("fs.write", &json!({"a": 1, "b": 2})).expect("a key");
    let reordered = repeat_key("fs.write", &json!({"b": 2, "a": 1})).expect("a key");
    let other = repeat_key("fs.write", &json!({"a": 1})).expect("a key");
    assert_eq!(first, reordered);
    assert_ne!(first, other);
}
