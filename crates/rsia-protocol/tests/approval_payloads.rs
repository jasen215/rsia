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
