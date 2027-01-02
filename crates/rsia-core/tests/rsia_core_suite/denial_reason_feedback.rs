#![allow(dead_code, unused_imports)]
//! Denial reason feedback: the rendered reason sentence and the shared
//! breaker/message path for the main and followup approval flows (spec 304).

use crate::support;

use rsia_core::tools::policy::{
    ApprovalDenyReason, BREAKER_MESSAGE, DENIAL_MESSAGE, EXPIRED_MESSAGE, REPEAT_GUARD_MESSAGE,
    Responder, ToolGateOutcome, ToolInvocation, UNDECIDED_MESSAGE, approval_key, denial_message,
};
use rsia_core::turn::AbortCell;
use rsia_extension::{Capability, ToolSource};
use rsia_protocol::{ApprovalDecision, ApprovalPolicy, ErrorCode, ToolCallId};
use serde_json::json;
use support::gate_fixtures::{FakeDeps, fake_deps, invocation_with_caps, invocation_with_spec};
use support::policy::{register_followup, spec};

fn force_write() -> ToolInvocation<'static> {
    invocation_with_caps(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
        json!({"path": "/a", "force_write": true}),
    )
}

/// A cacheable approval, so the gate computes the key the followup lookup uses.
fn cacheable_write() -> ToolInvocation<'static> {
    let mut external = spec("wasm_write", 0, vec![Capability::FsWrite]);
    external.source = ToolSource::Wasm {
        module: rsia_extension::ModuleId::new("test-module").expect("a module id"),
    };
    invocation_with_spec(
        external,
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
    )
}

/// One answer stored for a followup lookup.
enum FollowupAnswer<'a> {
    /// A user deny with an optional reason.
    Deny(Option<&'a str>),
    /// A user allow.
    Allow,
    /// A non-user denial reason.
    Denied(ApprovalDenyReason),
}

/// Registers a pending request for the invocation's key, ends its turn, and
/// stores `answer` as the followup decision.
fn record_followup(
    deps: &FakeDeps,
    inv: &ToolInvocation<'_>,
    answer: FollowupAnswer<'_>,
) -> rsia_protocol::ApprovalId {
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
        FollowupAnswer::Deny(reason) => {
            deps.broker
                .respond_deny_with_reason(responder, approval_id, reason.map(str::to_owned))
                .expect("the answer is accepted");
        }
        FollowupAnswer::Allow => {
            deps.broker
                .respond(responder, approval_id, ApprovalDecision::Allow, false)
                .expect("the answer is accepted");
        }
        FollowupAnswer::Denied(reason) => {
            deps.broker
                .respond_denied(responder, approval_id, reason)
                .expect("the answer is accepted");
        }
    }
    approval_id
}

#[test]
fn denial_message_without_a_reason_is_byte_identical_to_before() {
    for streak in 0..=3 {
        assert_eq!(denial_message(streak, None), DENIAL_MESSAGE);
    }
    for streak in 4..=8 {
        assert_eq!(
            denial_message(streak, None),
            format!("{DENIAL_MESSAGE}{BREAKER_MESSAGE}")
        );
    }
}

#[test]
fn denial_message_places_the_reason_before_the_breaker_note() {
    assert_eq!(
        denial_message(1, Some("do not delete the whole directory")),
        format!(
            "{DENIAL_MESSAGE} Reason given by the user: \"do not delete the whole directory\"."
        )
    );
    assert_eq!(
        denial_message(4, Some("do not delete the whole directory")),
        format!(
            "{DENIAL_MESSAGE} Reason given by the user: \"do not delete the whole directory\".{BREAKER_MESSAGE}"
        )
    );
}

#[test]
fn denial_message_normalizes_quotes_in_the_rendered_reason() {
    assert_eq!(
        denial_message(1, Some("stop \"rm\" now")),
        format!("{DENIAL_MESSAGE} Reason given by the user: \"stop 'rm' now\".")
    );
}

#[test]
fn a_tool_denial_with_a_reason_reaches_the_model_message() {
    let deps = fake_deps();
    deps.sender
        .answer_next_deny_with_reason("do not delete the whole directory");
    let outcome = deps.invoke(force_write(), &AbortCell::new());
    let ToolGateOutcome::Failed(failure) = outcome else {
        panic!("the denial must fail");
    };
    assert_eq!(failure.code, ErrorCode::ApprovalDenied);
    assert_eq!(failure.details["reason"], "denied");
    assert_eq!(
        failure.details.as_object().map(serde_json::Map::len),
        Some(1)
    );
    assert_eq!(
        failure.message,
        denial_message(1, Some("do not delete the whole directory"))
    );
    assert_eq!(deps.dispatch.calls(), 0);
}

#[test]
fn four_consecutive_denials_append_the_breaker_after_the_reason() {
    let deps = fake_deps();
    let abort = AbortCell::new();
    let inv = force_write();
    for expected in 1..=3 {
        deps.sender.answer_next_deny_with_reason("only delete dist");
        let ToolGateOutcome::Failed(failure) = deps.invoke(inv.clone(), &abort) else {
            panic!("the denial must fail");
        };
        assert_eq!(
            failure.message,
            denial_message(expected, Some("only delete dist"))
        );
    }

    deps.sender.answer_next_deny_with_reason("only delete dist");
    let ToolGateOutcome::Failed(failure) = deps.invoke(inv.clone(), &abort) else {
        panic!("the denial must fail");
    };
    assert_eq!(failure.message, denial_message(4, Some("only delete dist")));
    let reason_at = failure
        .message
        .find("Reason given by the user")
        .expect("the reason sentence is present");
    let breaker_at = failure
        .message
        .find("report the blocker")
        .expect("the breaker note is present");
    assert!(reason_at < breaker_at, "{}", failure.message);

    deps.sender.answer_next(ApprovalDecision::Allow, false);
    assert!(matches!(
        deps.invoke(inv.clone(), &abort),
        ToolGateOutcome::Executed(_)
    ));

    deps.sender.answer_next_deny_with_reason("only delete dist");
    let ToolGateOutcome::Failed(failure) = deps.invoke(inv, &abort) else {
        panic!("the final denial must fail");
    };
    assert_eq!(failure.message, denial_message(1, Some("only delete dist")));
    assert!(!failure.message.contains("report the blocker"));
}

#[test]
fn a_followup_denial_counts_and_renders_like_the_main_path() {
    let deps = fake_deps();
    let abort = AbortCell::new();
    let inv = cacheable_write();
    for expected in 1..=3 {
        record_followup(
            &deps,
            &inv,
            FollowupAnswer::Deny(Some("do not delete dist")),
        );
        let ToolGateOutcome::Failed(failure) = deps.invoke(inv.clone(), &abort) else {
            panic!("the denial must fail");
        };
        assert_eq!(
            failure.message,
            denial_message(expected, Some("do not delete dist"))
        );
        assert_eq!(failure.details["reason"], "denied");
    }

    record_followup(&deps, &inv, FollowupAnswer::Deny(None));
    let ToolGateOutcome::Failed(failure) = deps.invoke(inv, &abort) else {
        panic!("the denial must fail");
    };
    assert_eq!(failure.message, denial_message(4, None));
    assert!(failure.message.contains("report the blocker"));
}

#[test]
fn a_followup_allowed_resets_the_breaker() {
    let deps = fake_deps();
    let abort = AbortCell::new();
    let inv = cacheable_write();
    for expected in 1..=3 {
        record_followup(&deps, &inv, FollowupAnswer::Deny(None));
        let ToolGateOutcome::Failed(failure) = deps.invoke(inv.clone(), &abort) else {
            panic!("the denial must fail");
        };
        assert_eq!(failure.message, denial_message(expected, None));
    }

    record_followup(&deps, &inv, FollowupAnswer::Allow);
    assert!(matches!(
        deps.invoke(inv.clone(), &abort),
        ToolGateOutcome::Executed(_)
    ));

    record_followup(&deps, &inv, FollowupAnswer::Deny(None));
    let ToolGateOutcome::Failed(failure) = deps.invoke(inv, &abort) else {
        panic!("the final denial must fail");
    };
    assert_eq!(failure.message, denial_message(1, None));
    assert!(!failure.message.contains("report the blocker"));
}

#[test]
fn followup_denial_events_and_non_denied_reasons_keep_their_shape() {
    let deps = fake_deps();
    let abort = AbortCell::new();
    let inv = cacheable_write();

    let requested = record_followup(&deps, &inv, FollowupAnswer::Deny(None));
    let ToolGateOutcome::Failed(failure) = deps.invoke(inv.clone(), &abort) else {
        panic!("the denial must fail");
    };
    assert_eq!(failure.message, denial_message(1, None));
    let denied = deps.observer.denied_facts();
    assert_eq!(denied.len(), 1, "followup denial still emits its event");
    assert_eq!(denied[0].1, "denied");
    assert_ne!(
        denied[0].0, requested,
        "the followup event keeps minting a fresh approval id"
    );

    record_followup(
        &deps,
        &inv,
        FollowupAnswer::Denied(ApprovalDenyReason::Timeout),
    );
    let ToolGateOutcome::Failed(failure) = deps.invoke(inv.clone(), &abort) else {
        panic!("the timeout denial must fail");
    };
    assert_eq!(failure.message, EXPIRED_MESSAGE);
    assert_eq!(failure.details["reason"], "timeout");

    record_followup(
        &deps,
        &inv,
        FollowupAnswer::Denied(ApprovalDenyReason::RouteFailed),
    );
    let ToolGateOutcome::Failed(failure) = deps.invoke(inv.clone(), &abort) else {
        panic!("the route failure must fail");
    };
    assert_eq!(failure.message, UNDECIDED_MESSAGE);
    assert_eq!(failure.details["reason"], "route_failed");
    assert!(!failure.message.contains("The user did not approve"));

    record_followup(&deps, &inv, FollowupAnswer::Deny(Some("still one")));
    let ToolGateOutcome::Failed(failure) = deps.invoke(inv, &abort) else {
        panic!("the denial must fail");
    };
    assert_eq!(failure.message, denial_message(2, Some("still one")));
}

#[test]
fn the_main_path_user_denial_still_emits_no_denied_event() {
    let deps = fake_deps();
    deps.sender.answer_next_deny_with_reason("do not delete");
    let outcome = deps.invoke(force_write(), &AbortCell::new());
    assert!(matches!(outcome, ToolGateOutcome::Failed(_)));
    assert!(deps.observer.denied_facts().is_empty());
}

fn error_object(failure: rsia_core::tools::policy::ToolFailure) -> serde_json::Value {
    let rendered = failure.into_tool_result(ToolCallId::new());
    let envelope: serde_json::Value =
        serde_json::from_str(&rendered.output).expect("a tool error envelope");
    envelope["error"].clone()
}

#[test]
fn the_no_decision_reasons_use_the_undecided_message() {
    for reason in [
        ApprovalDenyReason::Cancelled,
        ApprovalDenyReason::NoApprover,
        ApprovalDenyReason::RouteFailed,
    ] {
        let deps = fake_deps();
        let abort = AbortCell::new();
        let inv = cacheable_write();
        record_followup(&deps, &inv, FollowupAnswer::Denied(reason));
        let ToolGateOutcome::Failed(failure) = deps.invoke(inv, &abort) else {
            panic!("{reason:?}: the no-decision refusal must fail the call");
        };
        assert_eq!(failure.code, ErrorCode::ApprovalDenied);
        assert_eq!(failure.details["reason"], reason.as_str());
        assert_eq!(failure.message, UNDECIDED_MESSAGE);
        assert_eq!(failure.remediation, None);
        for forbidden in ["The user did not approve", "cannot be widened", "escalate"] {
            assert!(!failure.message.contains(forbidden), "{forbidden}");
        }
        let body = error_object(failure);
        assert!(body.get("remediation").is_none(), "{body}");
        assert_eq!(body["details"]["reason"], reason.as_str());
    }
}

#[test]
fn a_user_denial_has_no_default_remediation() {
    let deps = fake_deps();
    deps.sender.answer_next_deny_with_reason("do not delete");
    let ToolGateOutcome::Failed(failure) = deps.invoke(force_write(), &AbortCell::new()) else {
        panic!("the user denial must fail the call");
    };
    assert_eq!(failure.code, ErrorCode::ApprovalDenied);
    assert_eq!(failure.details["reason"], "denied");
    assert_eq!(failure.message, denial_message(1, Some("do not delete")));
    assert_eq!(failure.remediation, None);
    for forbidden in ["cannot be widened", "escalate", "Ask the user to approve"] {
        assert!(!failure.message.contains(forbidden), "{forbidden}");
    }
    let body = error_object(failure);
    assert!(body.get("remediation").is_none(), "{body}");
}

#[test]
fn an_expired_approval_has_no_default_remediation() {
    let deps = fake_deps();
    let abort = AbortCell::new();
    let inv = cacheable_write();
    record_followup(
        &deps,
        &inv,
        FollowupAnswer::Denied(ApprovalDenyReason::Timeout),
    );
    let ToolGateOutcome::Failed(failure) = deps.invoke(inv, &abort) else {
        panic!("the expired approval must fail the call");
    };
    assert_eq!(failure.details["reason"], "timeout");
    assert_eq!(failure.message, EXPIRED_MESSAGE);
    assert_eq!(failure.remediation, None);
    assert!(!failure.message.contains("cannot be widened"));
    let body = error_object(failure);
    assert!(body.get("remediation").is_none(), "{body}");
}

#[test]
fn the_two_approval_states_use_different_messages() {
    assert_ne!(DENIAL_MESSAGE, UNDECIDED_MESSAGE);
    assert_ne!(EXPIRED_MESSAGE, UNDECIDED_MESSAGE);
    assert_ne!(DENIAL_MESSAGE, EXPIRED_MESSAGE);
    for text in [
        DENIAL_MESSAGE,
        EXPIRED_MESSAGE,
        UNDECIDED_MESSAGE,
        REPEAT_GUARD_MESSAGE,
    ] {
        for forbidden in [
            "cannot be widened",
            "escalate",
            "permission.request",
            "resend this exact command",
            "retry this exact call",
        ] {
            assert!(!text.contains(forbidden), "{forbidden} in {text}");
        }
    }
    for text in [EXPIRED_MESSAGE, UNDECIDED_MESSAGE, REPEAT_GUARD_MESSAGE] {
        for forbidden in ["retry", "ask whether to retry", "The user did not approve"] {
            assert!(!text.contains(forbidden), "{forbidden} in {text}");
        }
        assert!(
            text.contains("Stop, or ask the user how to proceed"),
            "every unanswered state carries stop guidance: {text}"
        );
    }
    assert!(DENIAL_MESSAGE.contains("Do not retry with a different command or tool"));
    assert!(REPEAT_GUARD_MESSAGE.contains("stopped waiting"));
}
