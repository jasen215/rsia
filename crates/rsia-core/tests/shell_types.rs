#![allow(dead_code, unused_imports)]
//! Types, errors, and the `shell.exec` spec (spec 52 §3, §5).

mod support;

use rsia_core::permissions::RiskKind;
use rsia_core::tools::shell::{
    RULESET_V2, RiskFinding, RiskLevel, RiskVerdict, ShellError, ShellRequest, shell_exec_spec,
};
use rsia_core::tools::{validate_tool_schema, validate_wire_name};
use rsia_extension::Capability;
use rsia_protocol::ToolCallId;

#[test]
fn risk_levels_order_from_safe_to_deny() {
    assert!(RiskLevel::Safe < RiskLevel::Low);
    assert!(RiskLevel::Low < RiskLevel::Contained);
    assert!(RiskLevel::Contained < RiskLevel::Confirm);
    assert!(RiskLevel::Confirm < RiskLevel::Deny);
    assert_eq!(RiskLevel::Confirm.max(RiskLevel::Low), RiskLevel::Confirm);
}

#[test]
fn a_new_verdict_uses_the_v2_ruleset() {
    assert_eq!(RULESET_V2, "rsia.shell.risk.v2");
    assert_eq!(RiskVerdict::new(RiskLevel::Safe).ruleset, RULESET_V2);
}

#[test]
fn a_v1_audit_record_still_deserializes() {
    let record: RiskVerdict = serde_json::from_value(serde_json::json!({
        "level": "confirm",
        "findings": [],
        "ruleset": "rsia.shell.risk.v1"
    }))
    .expect("v1 JSON reads");
    assert_eq!(record.ruleset, "rsia.shell.risk.v1");
}

#[test]
fn exec_vehicle_is_a_risk_kind() {
    let finding = RiskFinding {
        rule_id: "shell.risk.exec_vehicle".to_owned(),
        reason: "payload".to_owned(),
        kind: RiskKind::ExecVehicle,
    };
    assert_eq!(
        serde_json::to_value(&finding).expect("serializes")["kind"],
        "exec_vehicle"
    );
}

#[test]
fn a_verdict_sorts_and_deduplicates_its_findings() {
    let mut verdict = RiskVerdict::new(RiskLevel::Safe);
    verdict.add(RiskLevel::Low, "shell.risk.redirect", "write redirect");
    verdict.add(RiskLevel::Confirm, "shell.risk.interpreter", "interpreter");
    verdict.add(RiskLevel::Low, "shell.risk.redirect", "write redirect");
    let verdict = verdict.finish();
    assert_eq!(verdict.level, RiskLevel::Confirm);
    assert_eq!(verdict.ruleset, RULESET_V2);
    assert_eq!(
        verdict.rule_ids(),
        vec![
            "shell.risk.interpreter".to_string(),
            "shell.risk.redirect".to_string()
        ]
    );
}

#[test]
fn a_shell_request_rejects_unknown_and_missing_fields() {
    assert!(
        serde_json::from_value::<ShellRequest>(serde_json::json!({"argv": [], "extra": 1}))
            .is_err()
    );
    let both = ShellRequest {
        argv: Some(vec!["true".into()]),
        command: Some("true".into()),
        cwd: None,
        timeout_ms: None,
        escalate: None,
    };
    assert!(both.validate_shape(64 * 1024).is_err());
}

#[test]
fn an_escalation_parses_read_and_write_and_rejects_unknown_shapes() {
    let read: ShellRequest = serde_json::from_value(serde_json::json!({
        "argv": ["python3", "-c", "print(1)"],
        "escalate": {"root": "/tmp/x", "access": "read"}
    }))
    .expect("a read escalation parses");
    assert_eq!(
        read.escalate
            .as_ref()
            .map(|esc| (esc.root.as_str(), esc.access)),
        Some(("/tmp/x", rsia_core::tools::shell::Access::Read))
    );

    for bad in [
        serde_json::json!({"argv": ["true"], "escalate": {"root": "/tmp/x"}}),
        serde_json::json!({"argv": ["true"], "escalate": {"access": "read"}}),
        serde_json::json!({"argv": ["true"], "escalate": {"root": "/tmp/x", "access": "read", "extra": 1}}),
        serde_json::json!({"argv": ["true"], "escalate": [{"root": "/tmp/x", "access": "read"}]}),
    ] {
        assert!(
            serde_json::from_value::<ShellRequest>(bad.clone()).is_err(),
            "{bad} must be rejected"
        );
    }
}

#[test]
fn the_shell_schema_documents_escalate() {
    let spec = shell_exec_spec();
    let escalate = &spec.schema["properties"]["escalate"];
    assert_eq!(escalate["type"], "object");
    assert_eq!(
        escalate["properties"]["access"]["enum"],
        serde_json::json!(["read", "write"])
    );
    assert_eq!(escalate["required"], serde_json::json!(["root", "access"]));
    assert_eq!(escalate["additionalProperties"], false);
    assert!(
        spec.description.contains("escalate"),
        "the model must learn the parameter from the description: {}",
        spec.description
    );
}

#[test]
fn blocked_errors_render_command_blocked_with_every_rule_id() {
    let verdict = RiskVerdict::new(RiskLevel::Deny).with(
        RiskLevel::Deny,
        "shell.hardline.system_write",
        "write to /etc",
    );
    let result = ShellError::Blocked { verdict }.into_tool_result(ToolCallId::new());
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert!(result.is_error);
    assert_eq!(value["error"]["code"], "command_blocked");
    assert_eq!(value["error"]["details"]["ruleset"], "rsia.shell.risk.v2");
    assert_eq!(value["error"]["details"]["level"], "deny");
    assert_eq!(
        value["error"]["details"]["rule_ids"],
        serde_json::json!(["shell.hardline.system_write"])
    );
}

#[test]
fn every_shell_error_maps_to_a_frozen_code() {
    let cases = [
        (
            ShellError::InvalidParams {
                field: "argv".into(),
                message: "x".into(),
            },
            "invalid_params",
        ),
        (
            ShellError::Blocked {
                verdict: RiskVerdict::new(RiskLevel::Deny),
            },
            "command_blocked",
        ),
        (ShellError::ApprovalDenied, "approval_denied"),
        (
            ShellError::SandboxUnavailable {
                diagnosis: rsia_core::sandbox::diagnose(
                    None,
                    &rsia_core::sandbox::SandboxConfig::default(),
                    rsia_protocol::SandboxMode::WorkspaceWrite,
                ),
            },
            "sandbox_unavailable",
        ),
        (ShellError::ToolTimeout { timeout_ms: 5 }, "tool_timeout"),
        (ShellError::Spawn { detail: "x".into() }, "tool_failed"),
        (ShellError::Io { detail: "x".into() }, "tool_failed"),
        (
            ShellError::Internal { detail: "x".into() },
            "internal_error",
        ),
        (ShellError::Cancelled, "tool_failed"),
    ];
    for (error, code) in cases {
        let result = error.into_tool_result(ToolCallId::new());
        let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(value["error"]["code"], code);
    }
}

#[test]
fn the_spec_passes_the_p44_schema_rules_and_is_code_execute() {
    let spec = shell_exec_spec();
    validate_wire_name(&spec.name).unwrap();
    validate_tool_schema(&spec).unwrap();
    assert_eq!(spec.id.as_str(), "shell.exec");
    assert_eq!(spec.name, "shell_exec");
    assert_eq!(spec.capabilities, vec![Capability::CodeExecute]);
    assert_eq!(spec.source, rsia_extension::ToolSource::Builtin);
}

#[test]
fn a_sandbox_refusal_carries_its_diagnosis() {
    let diagnosis = rsia_core::sandbox::diagnose(
        None,
        &rsia_core::sandbox::SandboxConfig::default(),
        rsia_protocol::SandboxMode::WorkspaceWrite,
    );
    let result = ShellError::SandboxUnavailable { diagnosis }.into_tool_result(ToolCallId::new());
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert_eq!(value["error"]["code"], "sandbox_unavailable");
    assert_eq!(value["error"]["details"]["class"], "not_probed");
    assert_eq!(value["error"]["details"]["reasons"][0], "not_probed");
    assert_eq!(value["error"]["details"]["missing"], serde_json::json!([]));
}

#[test]
fn findings_are_order_independent() {
    let mut first = RiskVerdict::new(RiskLevel::Safe);
    first.add(RiskLevel::Low, "b.rule", "b");
    first.add(RiskLevel::Confirm, "a.rule", "a");
    let mut second = RiskVerdict::new(RiskLevel::Safe);
    second.add(RiskLevel::Confirm, "a.rule", "a");
    second.add(RiskLevel::Low, "b.rule", "b");
    assert_eq!(first.finish(), second.finish());
}

#[test]
fn a_v1_shell_audit_event_still_deserializes_after_the_ruleset_bump() {
    use rsia_core::tools::shell::{ShellAuditEvent, ShellAuditKind};
    let event: ShellAuditEvent = serde_json::from_value(serde_json::json!({
        "kind": "executed",
        "level": "confirm",
        "ruleset": "rsia.shell.risk.v1",
        "rule_ids": ["shell.risk.destructive"],
        "fingerprint": "00"
    }))
    .expect("v1 audit JSON reads");
    assert_eq!(event.kind, ShellAuditKind::Executed);
    assert_eq!(event.ruleset, "rsia.shell.risk.v1");
    assert_eq!(event.level, RiskLevel::Confirm);
}
