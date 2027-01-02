#![allow(dead_code, unused_imports)]
//! p45 acceptance for the frozen approval notification payloads (spec 45
//! rules 10, 13-15).

use rsia_protocol::{
    ApprovalDecidedBy, ApprovalDecidedPayload, ApprovalDecision, ApprovalKind,
    ApprovalRequestedPayload, Timestamp, ToolCallId, TurnId,
};

fn fixture_payload() -> ApprovalRequestedPayload {
    ApprovalRequestedPayload {
        approval_id: rsia_protocol::ApprovalId::new(),
        kind: ApprovalKind::Tool,
        turn_id: TurnId::new(),
        summary: "write /work/a.txt (12 bytes)".into(),
        deadline: Timestamp::from_millis(10),
        tool_id: Some("fs.write".into()),
        tool_call_id: Some(ToolCallId::new()),
        origin_session_id: None,
        task_id: None,
        suggestions: vec![],
        can_remember: None,
        can_remember_session: None,
        display: None,
        execution: None,
        request_digest: None,
        snapshot_id: None,
        policy_epoch: None,
        surface: None,
    }
}

#[test]
fn can_remember_session_is_omitted_when_absent() {
    let json = serde_json::to_value(fixture_payload()).unwrap();
    assert!(json.get("can_remember_session").is_none());
}

#[test]
fn can_remember_session_round_trips() {
    let payload = ApprovalRequestedPayload {
        can_remember_session: Some(true),
        ..fixture_payload()
    };
    let json = serde_json::to_value(&payload).unwrap();
    assert_eq!(json["can_remember_session"], true);
    let decoded: ApprovalRequestedPayload = serde_json::from_value(json).unwrap();
    assert_eq!(decoded, payload);
}

#[test]
fn a_tool_request_requires_both_tool_ids() {
    let mut request = ApprovalRequestedPayload {
        tool_id: None,
        tool_call_id: None,
        ..fixture_payload()
    };
    assert!(request.validate().is_err());
    request.tool_id = Some("fs.write".into());
    request.tool_call_id = Some(ToolCallId::new());
    assert!(request.validate().is_ok());
}

#[test]
fn a_network_approval_needs_no_tool_ids() {
    let mut payload = fixture_payload();
    payload.kind = rsia_protocol::ApprovalKind::Network;
    payload.tool_id = None;
    payload.tool_call_id = None;
    assert!(payload.validate().is_ok());
}

#[test]
fn a_network_approval_that_carries_tool_ids_is_rejected() {
    let mut payload = fixture_payload();
    payload.kind = rsia_protocol::ApprovalKind::Network;
    payload.tool_id = Some("shell.exec".to_owned());
    payload.tool_call_id = None;
    assert!(payload.validate().is_err());
}

#[test]
fn an_unknown_approval_kind_decodes_to_other() {
    let kind: rsia_protocol::ApprovalKind = serde_json::from_str("\"format_disk\"").unwrap();
    assert_eq!(kind, rsia_protocol::ApprovalKind::Other);
}

#[test]
fn a_network_display_line_names_the_host() {
    let view = rsia_protocol::ApprovalDisplayView {
        action: rsia_protocol::ApprovalAction::Network,
        target: "api.github.com".to_owned(),
    };
    assert_eq!(view.line(), "network api.github.com");
}

#[test]
fn origin_and_task_are_omitted_when_absent() {
    let payload = fixture_payload();
    let json = serde_json::to_value(payload).unwrap();
    assert!(json.get("origin_session_id").is_none());
    assert!(json.get("task_id").is_none());
}

#[test]
fn display_is_omitted_when_absent() {
    let payload = ApprovalRequestedPayload {
        display: None,
        ..fixture_payload()
    };
    let json = serde_json::to_value(payload).unwrap();
    assert!(json.get("display").is_none());
}

#[test]
fn display_round_trips_action_and_target() {
    let payload = ApprovalRequestedPayload {
        display: Some(rsia_protocol::ApprovalDisplayView {
            action: rsia_protocol::ApprovalAction::RunCommand,
            target: "cargo test".into(),
        }),
        ..fixture_payload()
    };
    let json = serde_json::to_value(payload.clone()).unwrap();
    assert_eq!(json["display"]["action"], "run_command");
    assert_eq!(json["display"]["target"], "cargo test");
    let decoded: ApprovalRequestedPayload = serde_json::from_value(json).unwrap();
    assert_eq!(decoded, payload);
}

#[test]
fn an_unknown_action_decodes_to_other() {
    let view: rsia_protocol::ApprovalDisplayView = serde_json::from_value(serde_json::json!({
        "action": "format_disk",
        "target": "/dev/sda"
    }))
    .unwrap();
    assert_eq!(view.action, rsia_protocol::ApprovalAction::Other);
    assert_eq!(view.target, "/dev/sda");
    assert_eq!(view.line(), "other /dev/sda");
}

#[test]
fn a_decided_payload_uses_the_frozen_names() {
    let payload = ApprovalDecidedPayload {
        approval_id: rsia_protocol::ApprovalId::new(),
        decision: ApprovalDecision::Deny,
        decided_by: ApprovalDecidedBy::System,
        terminal_reason: None,
    };
    let json = serde_json::to_value(payload).unwrap();
    assert_eq!(json["decision"], "deny");
    assert_eq!(json["decided_by"], "system");
}

#[test]
fn a_private_network_target_adds_the_fixed_warning() {
    let display = rsia_protocol::ApprovalDisplayView {
        action: rsia_protocol::ApprovalAction::Network,
        target: "127.0.0.1".to_owned(),
    };
    let warning = display
        .private_network_warning()
        .expect("a private warning");
    assert!(
        warning.starts_with("127.0.0.1 is a private-network address"),
        "{warning}"
    );
    assert!(warning.contains("ALL TCP ports"), "{warning}");
    assert!(
        warning.ends_with("Deny if you did not expect this."),
        "{warning}"
    );
}

#[test]
fn only_the_askable_private_targets_warn() {
    let warn = |target: &str| {
        rsia_protocol::ApprovalDisplayView {
            action: rsia_protocol::ApprovalAction::Network,
            target: target.to_owned(),
        }
        .private_network_warning()
        .is_some()
    };
    for target in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.5",
        "localhost",
    ] {
        assert!(warn(target), "{target}");
    }
    for target in [
        "93.184.216.34",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "fc00::1",
        "::",
        "nas.example",
    ] {
        assert!(!warn(target), "{target}");
    }
    let non_network = rsia_protocol::ApprovalDisplayView {
        action: rsia_protocol::ApprovalAction::RunCommand,
        target: "127.0.0.1".to_owned(),
    };
    assert!(non_network.private_network_warning().is_none());
}

#[test]
fn execution_is_omitted_when_absent() {
    let json = serde_json::to_value(fixture_payload()).unwrap();
    assert!(json.get("execution").is_none());
}

#[test]
fn execution_round_trips_the_backend_and_isolation() {
    let mut payload = fixture_payload();
    payload.execution = Some(rsia_protocol::ApprovalExecutionView {
        backend: "host".into(),
        isolation: "none".into(),
        uid: Some(501),
        gid: Some(20),
    });
    let json = serde_json::to_value(&payload).unwrap();
    assert_eq!(json["execution"]["backend"], "host");
    assert_eq!(json["execution"]["isolation"], "none");
    let back: ApprovalRequestedPayload = serde_json::from_value(json).unwrap();
    assert_eq!(back, payload);
}

// --- spec 316.2 §3.2.2 / §3.2.4 wire increments ---

use rsia_protocol::methods::permissions::{SessionGrantState, SessionGrantView};
use rsia_protocol::methods::{ApprovalGrantScope, ApprovalRespondParams, PermissionMatcherView};
use rsia_protocol::security::{
    Action, ApprovalPrompt, ExecutionSurfaceId, GrantId, PolicyEpoch, RequestDigest,
    RequestedEffect, ResourceSelector, SnapshotId,
};
use rsia_protocol::{ApprovalId, ApprovalTerminalReason, PathAccess, PermissionRuleId, SessionId};

fn fixture_digest() -> RequestDigest {
    RequestDigest::parse("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        .expect("fixture digest")
}

fn fixture_prompt() -> ApprovalPrompt {
    ApprovalPrompt {
        request_id: rsia_protocol::security::RequestId::new(),
        request_digest: fixture_digest(),
        snapshot_id: SnapshotId::new(),
        policy_epoch: PolicyEpoch(7),
        surface: ExecutionSurfaceId("fs".to_owned()),
        bundle: vec![RequestedEffect {
            action: Action::FsRead,
            resource: ResourceSelector::Path {
                path: "/work/a.txt".to_owned(),
                access: PathAccess::Read,
            },
        }],
        display_data: None,
        deadline: None,
    }
}

fn fixture_grant_view() -> SessionGrantView {
    SessionGrantView {
        rule_id: PermissionRuleId::new(),
        session_id: SessionId::new(),
        matcher: PermissionMatcherView::CommandPrefix {
            argv: vec!["cargo".into(), "test".into()],
        },
        summary: "always allow cargo test".into(),
        created_at: Timestamp::from_millis(100),
        grant_id: None,
        state: None,
        expires_at: None,
        source_approval_id: None,
        revoked_reason: None,
        revoked_at: None,
    }
}

#[test]
fn an_unknown_grant_scope_decodes_to_the_fallback() {
    for raw in ["turn", "whatever", ""] {
        let params: ApprovalRespondParams = serde_json::from_value(serde_json::json!({
            "approval_id": ApprovalId::new(),
            "decision": "allow",
            "grant": raw,
        }))
        .expect("an unknown grant still decodes so the daemon can deny it");
        assert_eq!(params.grant, Some(ApprovalGrantScope::Unknown));
    }
    for (raw, expected) in [
        ("once", ApprovalGrantScope::Once),
        ("session", ApprovalGrantScope::Session),
        ("project", ApprovalGrantScope::Project),
        ("user", ApprovalGrantScope::User),
    ] {
        let params: ApprovalRespondParams = serde_json::from_value(serde_json::json!({
            "approval_id": ApprovalId::new(),
            "decision": "allow",
            "grant": raw,
        }))
        .expect("a known grant decodes");
        assert_eq!(params.grant, Some(expected));
    }
}

#[test]
fn the_unknown_grant_scope_cannot_be_serialized() {
    assert!(
        serde_json::to_value(ApprovalGrantScope::Unknown).is_err(),
        "the fallback scope is inbound only"
    );
    for (value, name) in [
        (ApprovalGrantScope::Once, "once"),
        (ApprovalGrantScope::Session, "session"),
        (ApprovalGrantScope::Project, "project"),
        (ApprovalGrantScope::User, "user"),
    ] {
        assert_eq!(
            serde_json::to_value(value).unwrap(),
            serde_json::json!(name)
        );
    }
    let params = ApprovalRespondParams {
        approval_id: ApprovalId::new(),
        decision: ApprovalDecision::Allow,
        reason: None,
        remember: None,
        scope: None,
        grant: Some(ApprovalGrantScope::Session),
    };
    let json = serde_json::to_value(&params).unwrap();
    assert_eq!(json["grant"], "session");
    for absent in ["reason", "remember", "scope"] {
        assert!(json.get(absent).is_none(), "{absent} must stay absent");
    }
}

#[test]
fn the_requested_payload_applies_a_prompt_projection() {
    let prompt = fixture_prompt();
    let mut payload = fixture_payload();
    payload.apply_prompt(&prompt);
    let json = serde_json::to_value(&payload).unwrap();
    assert_eq!(
        json["request_digest"],
        serde_json::to_value(&prompt.request_digest).unwrap()
    );
    assert_eq!(
        json["snapshot_id"],
        serde_json::to_value(prompt.snapshot_id).unwrap()
    );
    assert_eq!(json["policy_epoch"], 7);
    assert_eq!(json["surface"], "fs");
    for absent in ["can_grant_turn", "allowed_choices", "allowed_scopes"] {
        assert!(json.get(absent).is_none(), "{absent} must not exist");
    }
    let decoded: ApprovalRequestedPayload = serde_json::from_value(json).unwrap();
    assert_eq!(decoded, payload);
}

#[test]
fn a_requested_payload_without_a_prompt_keeps_the_legacy_bytes() {
    let json = serde_json::to_value(fixture_payload()).unwrap();
    let mut keys: Vec<&str> = json
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "approval_id",
            "deadline",
            "kind",
            "summary",
            "tool_call_id",
            "tool_id",
            "turn_id"
        ]
    );
}

#[test]
fn a_decided_payload_omits_an_absent_terminal_reason() {
    let payload = ApprovalDecidedPayload {
        approval_id: ApprovalId::new(),
        decision: ApprovalDecision::Allow,
        decided_by: ApprovalDecidedBy::User,
        terminal_reason: None,
    };
    let json = serde_json::to_value(&payload).unwrap();
    let mut keys: Vec<&str> = json
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["approval_id", "decided_by", "decision"]);
}

#[test]
fn a_terminal_reason_round_trips_every_line_name_and_accepts_unknown_text() {
    for (reason, name) in [
        (ApprovalTerminalReason::DENIED, "denied"),
        (ApprovalTerminalReason::TIMEOUT, "timeout"),
        (ApprovalTerminalReason::CANCELLED, "cancelled"),
        (ApprovalTerminalReason::NO_APPROVER, "no_approver"),
        (ApprovalTerminalReason::ROUTE_FAILED, "route_failed"),
        (ApprovalTerminalReason::TOO_MANY_PENDING, "too_many_pending"),
        (ApprovalTerminalReason::ESTOP, "estop"),
        (ApprovalTerminalReason::CONFLICT, "conflict"),
    ] {
        assert_eq!(reason.as_str(), name);
        assert_eq!(
            serde_json::to_value(&reason).unwrap(),
            serde_json::json!(name)
        );
        let decoded: ApprovalTerminalReason =
            serde_json::from_value(serde_json::json!(name)).unwrap();
        assert_eq!(decoded, reason);
    }
    let forward: ApprovalTerminalReason =
        serde_json::from_value(serde_json::json!("unavailable")).expect("forward compatible");
    assert_eq!(forward.as_str(), "unavailable");
    assert_eq!(
        serde_json::to_value(&forward).unwrap(),
        serde_json::json!("unavailable")
    );
}

#[test]
fn a_session_grant_view_omits_the_new_fields_when_absent() {
    let json = serde_json::to_value(fixture_grant_view()).unwrap();
    let mut keys: Vec<&str> = json
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["created_at", "matcher", "rule_id", "session_id", "summary"]
    );
}

#[test]
fn a_session_grant_view_carries_grant_state_and_revocation() {
    let grant_id = GrantId::new();
    let view = SessionGrantView {
        grant_id: Some(grant_id),
        state: Some(SessionGrantState::Revoked),
        expires_at: Some(Timestamp::from_millis(500)),
        source_approval_id: Some(ApprovalId::new()),
        revoked_reason: Some("user_revoke".to_owned()),
        revoked_at: Some(Timestamp::from_millis(400)),
        ..fixture_grant_view()
    };
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["grant_id"], serde_json::to_value(grant_id).unwrap());
    assert_eq!(json["state"], "revoked");
    let decoded: SessionGrantView = serde_json::from_value(json).unwrap();
    assert_eq!(decoded, view);
    for (state, name) in [
        (SessionGrantState::Active, "active"),
        (SessionGrantState::Revoked, "revoked"),
        (SessionGrantState::Expired, "expired"),
    ] {
        assert_eq!(
            serde_json::to_value(state).unwrap(),
            serde_json::json!(name)
        );
    }
}
