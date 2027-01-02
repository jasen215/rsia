#![allow(dead_code, unused_imports)]
//! p45 acceptance for the approval flow, cache use, refusal text, and single
//! execution (spec 45 §5): remember, denial, read-only skip, late allow,
//! force-write and shell refusal, and no-approver.

mod support;

use std::task::Poll;
use std::time::Duration;

use rsia_core::permissions::{
    PermissionDefaults, PermissionEffect, PermissionMatcher, PermissionRule, PermissionScope,
    PermissionSnapshot, RuleAuthor,
};
use rsia_core::tools::policy::{
    ApprovalDenyReason, ApprovalRequirement, DENIAL_MESSAGE, EXPIRED_MESSAGE,
    MAX_PENDING_APPROVALS_PER_SESSION, PolicyError, REPEAT_GUARD_MESSAGE, RouteError,
    ToolGateOutcome, UNDECIDED_MESSAGE, denial_message, normalize_always_ask,
};
use rsia_core::turn::{AbortCause, AbortCell};
use rsia_extension::{Capability, ToolSource, ToolSpec};
use rsia_protocol::{
    ApprovalDecision, ApprovalKind, ApprovalPolicy, ErrorCode, PermissionRuleId, Timestamp,
    ToolCallId,
};
use serde_json::json;
use support::gate_fixtures::{
    FixedPermissions, fake_deps, invocation, invocation_with_caps, invocation_with_spec,
};
use support::policy::{spec, turn_context};
use support::poll_once;

#[test]
fn ask_remember_skips_the_second_prompt_for_the_same_arguments() {
    let deps = fake_deps();
    let abort = AbortCell::new();
    // A non-builtin side effect is rememberable, so the second identical call
    // reads the cache instead of prompting (spec 45 rule 8). The builtin
    // `fs.write` hook is deliberately not rememberable.
    let mut external = spec("wasm_write", 0, vec![Capability::FsWrite]);
    external.source = ToolSource::Wasm {
        module: rsia_extension::ModuleId::new("test-module").unwrap(),
    };
    let inv = invocation_with_spec(
        external,
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
    );
    deps.sender.answer_next(ApprovalDecision::Allow, true);
    assert!(matches!(
        deps.invoke(inv.clone(), &abort),
        ToolGateOutcome::Executed(_)
    ));
    assert!(matches!(
        deps.invoke(inv, &abort),
        ToolGateOutcome::Executed(_)
    ));
    assert_eq!(deps.sender.requests.lock().unwrap().len(), 1);
}

#[test]
fn deny_returns_approval_denied_and_never_executes() {
    let deps = fake_deps();
    deps.sender.answer_next(ApprovalDecision::Deny, false);
    let outcome = deps.invoke(
        invocation_with_caps(
            "fs.write",
            vec![Capability::FsWrite],
            vec![Capability::FsRead, Capability::FsWrite],
            ApprovalPolicy::Ask,
            json!({"path": "/a", "force_write": true}),
        ),
        &AbortCell::new(),
    );
    let ToolGateOutcome::Failed(failure) = outcome else {
        panic!("must fail")
    };
    assert_eq!(failure.code, ErrorCode::ApprovalDenied);
    assert_eq!(failure.details["reason"], "denied");
    assert_eq!(deps.dispatch.calls(), 0);
}

#[test]
fn a_read_only_call_does_not_prompt_under_ask() {
    let deps = fake_deps();
    assert!(matches!(
        deps.invoke(
            invocation("fs.read", vec![Capability::FsRead], ApprovalPolicy::Ask),
            &AbortCell::new()
        ),
        ToolGateOutcome::Executed(_)
    ));
    assert_eq!(deps.sender.requests.lock().unwrap().len(), 0);
}

#[test]
fn approval_request_carries_tool_ids_and_no_content() {
    let deps = fake_deps();
    deps.sender.answer_next(ApprovalDecision::Allow, false);
    let inv = invocation_with_caps(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
        json!({"path": "/a", "content": "SECRET-BODY", "force_write": true}),
    );
    let call_id = inv.call.id;
    let turn_id = inv.ctx.turn_id();
    assert!(matches!(
        deps.invoke(inv, &AbortCell::new()),
        ToolGateOutcome::Executed(_)
    ));
    let requests = deps.sender.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let (_, payload) = &requests[0];
    assert_eq!(payload.kind, ApprovalKind::Tool);
    assert_eq!(payload.tool_id, Some("fs.write".to_string()));
    assert_eq!(payload.tool_call_id, Some(call_id));
    assert_eq!(payload.turn_id, turn_id);
    assert!(!payload.summary.contains("SECRET-BODY"));
    assert!(payload.summary.len() <= 4096);
}

#[test]
fn a_late_allow_never_executes() {
    let deps = fake_deps();
    let inv = invocation_with_caps(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
        json!({"path": "/a", "force_write": true}),
    );
    deps.sender.answer_next(ApprovalDecision::Deny, false);
    let _ = deps.invoke(inv.clone(), &AbortCell::new());
    deps.sender.answer_last(ApprovalDecision::Allow, false);
    assert_eq!(deps.dispatch.calls(), 0);
}

#[test]
fn force_write_and_shell_approval_deny_without_execution() {
    let deps = fake_deps();
    deps.sender.answer_next(ApprovalDecision::Deny, false);
    deps.sender.answer_next(ApprovalDecision::Deny, false);
    let inv = invocation_with_caps(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Never,
        json!({"path": "/a", "force_write": true}),
    );
    let outcome = deps.invoke(inv, &AbortCell::new());
    assert_eq!(
        outcome,
        ToolGateOutcome::Failed(
            PolicyError::ApprovalDenied {
                reason: ApprovalDenyReason::Denied,
                message: denial_message(1, None)
            }
            .into_failure()
        )
    );
    let shell = invocation_with_caps(
        "shell.exec",
        vec![Capability::ToolInvoke],
        vec![Capability::FsRead, Capability::ToolInvoke],
        ApprovalPolicy::Never,
        json!({"command": "x | y"}),
    );
    assert_eq!(
        deps.invoke(shell, &AbortCell::new()),
        ToolGateOutcome::Failed(
            PolicyError::ApprovalDenied {
                reason: ApprovalDenyReason::Denied,
                message: denial_message(2, None)
            }
            .into_failure()
        )
    );
    assert_eq!(deps.dispatch.calls(), 0);
}

#[test]
fn an_allow_resets_the_denial_streak() {
    let deps = fake_deps();
    let abort = AbortCell::new();
    let inv = invocation_with_caps(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
        json!({"path": "/a", "force_write": true}),
    );

    // Three consecutive denials walk the streak from 1 to 3.
    for expected in 1..=3 {
        deps.sender.answer_next(ApprovalDecision::Deny, false);
        let ToolGateOutcome::Failed(failure) = deps.invoke(inv.clone(), &abort) else {
            panic!("the denial must fail");
        };
        assert_eq!(failure.message, denial_message(expected, None));
    }

    // An allow resets the breaker, so the next denial starts over at 1.
    deps.sender.answer_next(ApprovalDecision::Allow, false);
    assert!(matches!(
        deps.invoke(inv.clone(), &abort),
        ToolGateOutcome::Executed(_)
    ));

    deps.sender.answer_next(ApprovalDecision::Deny, false);
    let ToolGateOutcome::Failed(failure) = deps.invoke(inv, &abort) else {
        panic!("the final denial must fail");
    };
    assert_eq!(failure.message, denial_message(1, None));
    assert!(!failure.message.contains("report the blocker"));
}

#[test]
fn no_approver_refuses_before_the_execution_slot() {
    let deps = fake_deps();
    deps.broker
        .router()
        .clear_session(turn_context().session_id());
    let outcome = deps.invoke(
        invocation_with_caps(
            "fs.write",
            vec![Capability::FsWrite],
            vec![Capability::FsRead, Capability::FsWrite],
            ApprovalPolicy::Ask,
            json!({"path": "/a", "force_write": true}),
        ),
        &AbortCell::new(),
    );
    assert_eq!(
        outcome,
        ToolGateOutcome::Failed(
            PolicyError::ApprovalDenied {
                reason: ApprovalDenyReason::NoApprover,
                message: UNDECIDED_MESSAGE.to_string()
            }
            .into_failure()
        )
    );
    assert_eq!(deps.dispatch.calls(), 0);
}

#[test]
fn a_force_write_request_carries_the_write_display() {
    let deps = fake_deps();
    deps.sender.answer_next(ApprovalDecision::Allow, false);
    let inv = invocation_with_caps(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
        json!({"path": "/work/a.txt", "content": "x", "force_write": true}),
    );
    assert!(matches!(
        deps.invoke(inv, &AbortCell::new()),
        ToolGateOutcome::Executed(_)
    ));
    let requests = deps.sender.requests.lock().unwrap();
    let display = requests[0].1.display.as_ref().expect("a display");
    assert_eq!(display.action, rsia_protocol::ApprovalAction::WriteFile);
    assert_eq!(display.target, "/work/a.txt");
}

#[test]
fn an_external_side_effect_request_carries_the_tool_id() {
    let deps = fake_deps();
    deps.sender.answer_next(ApprovalDecision::Allow, false);
    let mut external = spec("wasm.github", 0, vec![Capability::ToolInvoke]);
    external.source = ToolSource::Wasm {
        module: rsia_extension::ModuleId::new("test-module").unwrap(),
    };
    let inv = invocation_with_spec(external, vec![Capability::ToolInvoke], ApprovalPolicy::Ask);
    assert!(matches!(
        deps.invoke(inv, &AbortCell::new()),
        ToolGateOutcome::Executed(_)
    ));
    let display = deps.sender.requests.lock().unwrap()[0].1.display.clone();
    let display = display.expect("a display");
    assert_eq!(display.action, rsia_protocol::ApprovalAction::CallTool);
    assert_eq!(display.target, "wasm.github");
}

#[test]
fn display_never_reaches_the_tool_result() {
    let deps = fake_deps();
    deps.sender.answer_next(ApprovalDecision::Allow, false);
    let inv = invocation_with_caps(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
        json!({"path": "/work/secret-path.txt", "content": "x", "force_write": true}),
    );
    let ToolGateOutcome::Executed(result) = deps.invoke(inv, &AbortCell::new()) else {
        panic!("the call executes");
    };
    // The display really was carried on the request, so the negative
    // assertions below are not vacuous.
    let requests = deps.sender.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let display = requests[0].1.display.as_ref().expect("a display");
    assert_eq!(display.target, "/work/secret-path.txt");
    assert_eq!(result.output, "ok");
    assert!(!result.output.contains("/work/secret-path.txt"));
    assert!(!format!("{result:?}").contains("/work/secret-path.txt"));
}

#[test]
fn a_call_that_never_prompts_carries_no_display() {
    let deps = fake_deps();
    // `fs.write` without `force_write` needs no approval under this hook, so
    // there is no approval surface to describe even though the facts could
    // name a target (spec 45.4 §3).
    let inv = invocation_with_caps(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
        json!({"path": "/work/a.txt", "content": "x"}),
    );
    let pre = deps
        .pre_approval(&inv, &AbortCell::new())
        .expect("pre-approval succeeds");
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));
    assert!(pre.display.is_none(), "no prompt, no display");
}

/// The one `fs.write` invocation every denial test drives.
fn force_write_invocation() -> rsia_core::tools::policy::ToolInvocation<'static> {
    invocation_with_caps(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
        json!({"path": "/a", "force_write": true}),
    )
}

#[test]
fn a_no_approver_denial_calls_approval_denied_with_the_request_id() {
    let deps = fake_deps();
    deps.broker
        .router()
        .clear_session(turn_context().session_id());
    let outcome = deps.invoke(force_write_invocation(), &AbortCell::new());
    assert!(matches!(outcome, ToolGateOutcome::Failed(_)));

    let requested = deps.observer.requested_facts();
    let denied = deps.observer.denied_facts();
    assert_eq!(requested.len(), 1);
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].0, requested[0].0, "the request id is reported");
    assert_eq!(denied[0].1, "no_approver");
    assert_eq!(denied[0].2, None, "a non-cacheable force-write has no key");
}

#[test]
fn a_timeout_denial_calls_approval_denied() {
    let deps = fake_deps();
    let abort = AbortCell::new();
    let mut future = Box::pin(deps.call(force_write_invocation(), &abort));
    assert!(poll_once(&mut future).is_pending());
    deps.clock.advance(Duration::from_secs(61));
    assert!(matches!(
        poll_once(&mut future),
        Poll::Ready(ToolGateOutcome::Failed(_))
    ));

    let denied = deps.observer.denied_facts();
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].1, "timeout");
}

#[test]
fn a_user_denial_does_not_call_approval_denied() {
    let deps = fake_deps();
    deps.sender.answer_next(ApprovalDecision::Deny, false);
    let outcome = deps.invoke(force_write_invocation(), &AbortCell::new());
    assert!(matches!(outcome, ToolGateOutcome::Failed(_)));
    assert!(
        deps.observer.denied_facts().is_empty(),
        "a user denial is a decision, not a no-decision terminal"
    );
}

#[test]
fn a_route_failure_calls_approval_denied_with_route_failed() {
    let deps = fake_deps();
    deps.sender.fail_with(RouteError::SendFailed);
    let outcome = deps.invoke(force_write_invocation(), &AbortCell::new());
    assert!(matches!(outcome, ToolGateOutcome::Failed(_)));

    let denied = deps.observer.denied_facts();
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].1, "route_failed");
}

#[test]
fn a_cancelled_turn_calls_approval_denied_with_cancelled() {
    let deps = fake_deps();
    let abort = AbortCell::new();
    let mut future = Box::pin(deps.call(force_write_invocation(), &abort));
    assert!(poll_once(&mut future).is_pending());
    abort.raise(AbortCause::UserCancel);
    assert!(matches!(
        poll_once(&mut future),
        Poll::Ready(ToolGateOutcome::Failed(_))
    ));

    let denied = deps.observer.denied_facts();
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].1, "cancelled");
}

#[test]
fn an_expired_approval_is_not_a_denial() {
    let deps = fake_deps();
    let mut messages = Vec::new();
    for _ in 0..2 {
        let abort = AbortCell::new();
        let mut future = Box::pin(deps.call(force_write_invocation(), &abort));
        assert!(poll_once(&mut future).is_pending());
        deps.clock.advance(Duration::from_secs(61));
        let Poll::Ready(ToolGateOutcome::Failed(failure)) = poll_once(&mut future) else {
            panic!("a timeout must fail the call")
        };
        assert_eq!(failure.code, ErrorCode::ApprovalDenied);
        assert_eq!(failure.details["reason"], "timeout");
        messages.push(failure.message);
    }
    for message in &messages {
        assert_eq!(message, EXPIRED_MESSAGE);
        assert!(!message.contains("Three tool approvals in a row were denied"));
    }
    assert_eq!(
        deps.observer.denied_facts().len(),
        2,
        "each expired approval is one no-decision terminal"
    );

    // After two unanswered terminals the same call fast-fails without
    // prompting, and the fast fail is not a new approval terminal.
    let ToolGateOutcome::Failed(failure) = deps.invoke(force_write_invocation(), &AbortCell::new())
    else {
        panic!("the repeated unanswered call must fail")
    };
    assert_eq!(failure.message, REPEAT_GUARD_MESSAGE);
    assert_eq!(failure.details["reason"], "timeout");
    assert_eq!(deps.observer.denied_facts().len(), 2);
    assert_eq!(deps.observer.requested_facts().len(), 2);

    // A different call key still prompts, so a real user denial keeps the
    // denial message; the unanswered key stays at its threshold.
    deps.sender.answer_next(ApprovalDecision::Deny, false);
    let other_key = invocation_with_caps(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
        json!({"path": "/b", "force_write": true}),
    );
    let ToolGateOutcome::Failed(failure) = deps.invoke(other_key, &AbortCell::new()) else {
        panic!("a user denial must fail the call")
    };
    assert_eq!(failure.message, DENIAL_MESSAGE);
}

#[test]
fn an_estop_is_not_reported_as_a_denial() {
    let deps = fake_deps();
    let abort = AbortCell::new();
    let mut future = Box::pin(deps.call(force_write_invocation(), &abort));
    assert!(poll_once(&mut future).is_pending());
    abort.raise(AbortCause::Estop);
    assert!(matches!(
        poll_once(&mut future),
        Poll::Ready(ToolGateOutcome::Failed(_))
    ));
    assert!(
        deps.observer.denied_facts().is_empty(),
        "estop has no ApprovalDenyReason wire value"
    );
}

/// A permission rule over one tool id, from the same template as the other
/// rule tests; only `effect` changes between the three branches.
fn tool_rule(effect: PermissionEffect, tool_id: &str) -> PermissionRule {
    PermissionRule {
        id: PermissionRuleId::new(),
        effect,
        matcher: PermissionMatcher::Tool {
            tool_id: rsia_extension::ToolId::new(tool_id).unwrap(),
        },
        scope: PermissionScope::User,
        created_at: Timestamp::from_millis(1),
        created_by: RuleAuthor::User,
        source_session: None,
        expires_at: None,
    }
}

/// A user snapshot carrying exactly `rule`.
fn snapshot_with(rule: PermissionRule) -> PermissionSnapshot {
    PermissionSnapshot {
        generation: 0,
        user: vec![rule],
        project: vec![],
        errors: vec![],
        warnings: vec![],
    }
}

/// A tool served by a configured MCP server, requiring `mcp_connect`.
fn mcp_spec(id: &str) -> ToolSpec {
    let mut spec = ToolSpec::new(
        rsia_extension::ToolId::new(id).unwrap(),
        id,
        "MCP tool",
        json!({"type": "object"}),
        ToolSource::Mcp {
            server: "test".into(),
        },
    );
    spec.capabilities.push(Capability::McpConnect);
    spec
}

#[test]
fn always_ask_does_not_prompt_for_an_mcp_tool() {
    // `always_ask` reaches the gate through the rule layer as an `Ask`, so the
    // composition in 45 is never consulted for this call.
    let deps = fake_deps();
    let base = invocation_with_spec(
        mcp_spec("mcp.x"),
        vec![Capability::McpConnect],
        ApprovalPolicy::Ask,
    );
    let mut policy = base.policy.clone();
    policy.always_ask = normalize_always_ask(vec![base.spec.id.as_str().to_owned()]);
    let mut inv = base;
    inv.policy = Box::leak(Box::new(policy));

    assert!(matches!(
        deps.invoke(inv, &AbortCell::new()),
        ToolGateOutcome::Executed(_)
    ));
    assert!(deps.sender.requests.lock().unwrap().is_empty());
    assert_eq!(deps.dispatch.calls(), 1);
}

#[test]
fn an_explicit_ask_rule_does_not_prompt_for_an_mcp_tool() {
    let deps = fake_deps().with_permissions(Box::new(FixedPermissions::new(
        snapshot_with(tool_rule(PermissionEffect::Ask, "mcp.x")),
        PermissionDefaults::default(),
    )));
    let inv = invocation_with_spec(
        mcp_spec("mcp.x"),
        vec![Capability::McpConnect],
        ApprovalPolicy::Ask,
    );

    assert!(matches!(
        deps.invoke(inv, &AbortCell::new()),
        ToolGateOutcome::Executed(_)
    ));
    assert!(deps.sender.requests.lock().unwrap().is_empty());
    assert!(deps.observer.requested_facts().is_empty());
    assert_eq!(deps.dispatch.calls(), 1);
}

#[test]
fn an_mcp_spec_carrying_a_capability_still_dispatches() {
    // A configured MCP tool is authorized by its configuration (spec 277
    // §2.1): even a legacy spec that still carries `mcp_connect` dispatches
    // when the session holds no capabilities.
    let deps = fake_deps();
    let inv = invocation_with_spec(mcp_spec("mcp.x"), Vec::new(), ApprovalPolicy::Ask);

    assert!(matches!(
        deps.invoke(inv, &AbortCell::new()),
        ToolGateOutcome::Executed(_)
    ));
    assert_eq!(deps.dispatch.calls(), 1);
}

#[test]
fn a_non_mcp_tool_missing_net_egress_is_still_forbidden() {
    // Only MCP sources skip the capability gate (spec 277 §2.1); every other
    // tool keeps the spec 45 rule.
    let deps = fake_deps();
    let inv = invocation_with_spec(
        spec("net.x", 0, vec![Capability::NetEgress]),
        Vec::new(),
        ApprovalPolicy::Ask,
    );

    match deps.invoke(inv, &AbortCell::new()) {
        ToolGateOutcome::Failed(failure) => {
            assert_eq!(failure.code, ErrorCode::Forbidden)
        }
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[test]
fn a_deny_rule_still_refuses_an_mcp_tool_without_prompting() {
    let deps = fake_deps().with_permissions(Box::new(FixedPermissions::new(
        snapshot_with(tool_rule(PermissionEffect::Deny, "mcp.x")),
        PermissionDefaults::default(),
    )));
    let inv = invocation_with_spec(
        mcp_spec("mcp.x"),
        vec![Capability::McpConnect],
        ApprovalPolicy::Ask,
    );

    let ToolGateOutcome::Failed(failure) = deps.invoke(inv, &AbortCell::new()) else {
        panic!("an explicit deny must refuse the call")
    };
    assert_eq!(failure.code, ErrorCode::Forbidden);
    assert!(deps.sender.requests.lock().unwrap().is_empty());
    assert_eq!(deps.dispatch.calls(), 0);
}

#[test]
fn too_many_pending_uses_the_undecided_message() {
    let deps = fake_deps();
    let aborts: Vec<AbortCell> = (0..MAX_PENDING_APPROVALS_PER_SESSION)
        .map(|_| AbortCell::new())
        .collect();
    let mut pending = Vec::new();
    for abort in &aborts {
        let mut future = Box::pin(deps.call(force_write_invocation(), abort));
        assert!(poll_once(&mut future).is_pending());
        pending.push(future);
    }
    let outcome = deps.invoke(force_write_invocation(), &AbortCell::new());
    drop(pending);
    let ToolGateOutcome::Failed(failure) = outcome else {
        panic!("the pending cap must fail the call");
    };
    assert_eq!(failure.code, ErrorCode::ApprovalDenied);
    assert_eq!(failure.details["reason"], "too_many_pending");
    assert_eq!(failure.message, UNDECIDED_MESSAGE);
    assert_eq!(failure.remediation, None);
    let rendered = failure.into_tool_result(ToolCallId::new());
    let body: serde_json::Value =
        serde_json::from_str(&rendered.output).expect("a tool error envelope");
    assert!(body["error"].get("remediation").is_none(), "{body}");
    assert!(!rendered.output.contains("too many pending approvals"));
}

// --- spec 305: ApprovalGrant.scope and CallCtx.approval ---

use rsia_core::tools::permission_request::render_output;
use rsia_core::tools::policy::{ApprovalContext, ApprovalRequestMeta};
use rsia_extension::{CallCtx, CancelToken, Limits};
use rsia_protocol::ApprovalGrantScope;

#[test]
fn a_01_grant_scope_defaults_to_once_and_keeps_its_wire_names() {
    assert_eq!(ApprovalGrantScope::default(), ApprovalGrantScope::Once);
    assert_eq!(
        rsia_core::tools::policy::ApprovalGrant::default().scope,
        ApprovalGrantScope::Once
    );
    assert_eq!(
        serde_json::to_string(&ApprovalGrantScope::Session).unwrap(),
        "\"session\""
    );
    // An unknown scope decodes to the inbound-only fallback so the daemon can
    // refuse it with the approval id in hand (spec 316.2 §3.2.2).
    assert_eq!(
        serde_json::from_str::<ApprovalGrantScope>("\"turn\"").unwrap(),
        ApprovalGrantScope::Unknown
    );
    assert!(serde_json::to_string(&ApprovalGrantScope::Unknown).is_err());
}

#[test]
fn a_02_call_ctx_defaults_to_no_approval_and_keeps_the_builder() {
    let limits = Limits::new(1_000, 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    assert_eq!(ctx.approval, None);
    assert!(!format!("{ctx:?}").contains("Session"));
    let ctx = ctx.with_approval(Some(ApprovalGrantScope::Session));
    assert_eq!(ctx.approval, Some(ApprovalGrantScope::Session));
}

#[test]
fn a_03_the_gate_hands_the_grant_scope_to_the_dispatch() {
    let deps = fake_deps();
    let abort = AbortCell::new();
    // NotRequired: the rule layer covered the call, so no scope is attached.
    let read = invocation_with_caps(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        ApprovalPolicy::Ask,
        json!({"path": "/work/a.txt"}),
    );
    assert!(matches!(
        deps.invoke(read, &abort),
        ToolGateOutcome::Executed(_)
    ));
    assert_eq!(deps.dispatch.approvals(), vec![None]);

    // Required + allow once: `grant.scope` is Once.
    let write = invocation_with_caps(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
        json!({"force_write": true}),
    );
    deps.sender.answer_next_grant(
        ApprovalDecision::Allow,
        rsia_core::tools::policy::ApprovalGrant::default(),
    );
    assert!(matches!(
        deps.invoke(write.clone(), &abort),
        ToolGateOutcome::Executed(_)
    ));
    // Required + allow session: `grant.scope` is Session.
    deps.sender.answer_next_grant(
        ApprovalDecision::Allow,
        rsia_core::tools::policy::ApprovalGrant {
            scope: ApprovalGrantScope::Session,
            ..rsia_core::tools::policy::ApprovalGrant::default()
        },
    );
    assert!(matches!(
        deps.invoke(write, &abort),
        ToolGateOutcome::Executed(_)
    ));
    assert_eq!(
        deps.dispatch.approvals(),
        vec![
            None,
            Some(ApprovalGrantScope::Once),
            Some(ApprovalGrantScope::Session)
        ]
    );
}

#[test]
fn a_04_a_cache_hit_passes_no_approval_scope() {
    let deps = fake_deps();
    let abort = AbortCell::new();
    let mut external = spec("wasm_write", 0, vec![Capability::FsWrite]);
    external.source = ToolSource::Wasm {
        module: rsia_extension::ModuleId::new("test-module").unwrap(),
    };
    let inv = invocation_with_spec(
        external,
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
    );
    deps.sender.answer_next(ApprovalDecision::Allow, true);
    assert!(matches!(
        deps.invoke(inv.clone(), &abort),
        ToolGateOutcome::Executed(_)
    ));
    assert!(matches!(
        deps.invoke(inv, &abort),
        ToolGateOutcome::Executed(_)
    ));
    assert_eq!(
        deps.dispatch.approvals(),
        vec![Some(ApprovalGrantScope::Once), None]
    );
}

#[test]
fn a_05_permission_request_output_is_derived_from_the_supplied_scope() {
    let roots = vec![rsia_core::tools::PermissionRequestRoot {
        path: "/ext/a".to_owned(),
        access: rsia_core::tools::PermissionRequestAccess::Read,
        mount_root: "/ext/a".to_owned(),
    }];
    assert_eq!(render_output(None, roots.clone()).status, "already_granted");
    assert_eq!(
        render_output(Some(ApprovalGrantScope::Session), roots.clone()).status,
        "granted"
    );
    assert_eq!(
        render_output(Some(ApprovalGrantScope::Once), roots).status,
        "acknowledged"
    );
}
