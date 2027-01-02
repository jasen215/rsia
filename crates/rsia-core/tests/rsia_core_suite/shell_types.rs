#![allow(dead_code, unused_imports)]
//! Types, errors, and the `shell.exec` spec (spec 52 §3, §5).

use crate::support;

use rsia_core::permissions::RiskKind;
use rsia_core::tools::shell::{
    RULESET_CURRENT, RULESET_V2, RULESET_V3, RULESET_V4, RULESET_V5, RULESET_V6, RULESET_V7,
    RiskFinding, RiskLevel, RiskVerdict, ShellError, ShellRequest, shell_exec_spec,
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
fn a_new_verdict_uses_the_v7_ruleset() {
    assert_eq!(RULESET_V2, "rsia.shell.risk.v2");
    assert_eq!(RULESET_V3, "rsia.shell.risk.v3");
    assert_eq!(RULESET_V4, "rsia.shell.risk.v4");
    assert_eq!(RULESET_V5, "rsia.shell.risk.v5");
    assert_eq!(RULESET_V6, "rsia.shell.risk.v6");
    assert_eq!(RULESET_V7, "rsia.shell.risk.v7");
    assert_eq!(RULESET_CURRENT, RULESET_V7);
    assert_eq!(RiskVerdict::new(RiskLevel::Safe).ruleset, RULESET_CURRENT);
}

#[test]
fn a_v3_audit_record_still_deserializes() {
    let record: RiskVerdict = serde_json::from_value(serde_json::json!({
        "level": "confirm",
        "findings": [],
        "ruleset": "rsia.shell.risk.v3"
    }))
    .expect("v3 JSON reads");
    assert_eq!(record.ruleset, "rsia.shell.risk.v3");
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
fn a_v2_audit_record_still_deserializes() {
    let record: RiskVerdict = serde_json::from_value(serde_json::json!({
        "level": "confirm",
        "findings": [],
        "ruleset": "rsia.shell.risk.v2"
    }))
    .expect("v2 JSON reads");
    assert_eq!(record.ruleset, RULESET_V2);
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
    assert_eq!(verdict.ruleset, RULESET_CURRENT);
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
        yield_ms: None,
        persist: None,
        pty: None,
        argv: Some(vec!["true".into()]),
        command: Some("true".into()),
        cwd: None,
        timeout_ms: None,
        escalate: None,
        wait_for_previous: false,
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
fn s06_the_escalate_description_allows_a_first_call_and_keeps_the_approval_prompt() {
    let description = shell_exec_spec().description;
    let paragraph = description
        .split("\n\n")
        .find(|paragraph| paragraph.contains("escalate"))
        .expect("an escalate paragraph");
    assert!(
        paragraph.contains(
            "Pass escalate on the same call when you know the command needs a path outside the workspace: name the narrowest wider root. That call asks the user for approval before it runs, and the approval covers only that call."
        ),
        "{paragraph}"
    );
    assert!(
        paragraph.contains(
            "escalate is offered on a bounded sandbox (files and network) and on the host backend; on the host the approval grants path policy only and adds no isolation. files-only does not offer it."
        ),
        "{paragraph}"
    );
    assert!(!paragraph.contains("retry"), "{paragraph}");
    assert!(!paragraph.contains("denied"), "{paragraph}");
    assert!(
        description.contains("Prefer fs.* for reading, searching, and editing files."),
        "{description}"
    );
}

#[test]
fn s07_the_escalate_fields_describe_the_call_not_a_retry() {
    let spec = shell_exec_spec();
    let escalate = &spec.schema["properties"]["escalate"];
    let root = escalate["properties"]["root"]["description"]
        .as_str()
        .expect("a root description");
    assert_eq!(
        root,
        "Absolute path, or relative to cwd, that this call needs access to. Use the narrowest directory that covers the needed path."
    );
    let access = escalate["properties"]["access"]["description"]
        .as_str()
        .expect("an access description");
    assert_eq!(
        access,
        "Whether this call needs read or write access to the root."
    );
    for text in [root, access] {
        assert!(!text.contains("retry"), "{text}");
        assert!(!text.contains("denied"), "{text}");
    }
    assert_eq!(escalate["required"], serde_json::json!(["root", "access"]));
    assert_eq!(escalate["additionalProperties"], false);
    assert_eq!(
        escalate["properties"]["access"]["enum"],
        serde_json::json!(["read", "write"])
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
    assert_eq!(value["error"]["details"]["ruleset"], "rsia.shell.risk.v7");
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

#[test]
fn s01_the_top_level_description_states_the_command_contract() {
    let description = shell_exec_spec().description;
    for needle in [
        "bash -c",
        "argv",
        "mutually exclusive",
        "milliseconds",
        "120000",
        "SIGTERM",
        "SIGKILL",
        "2 seconds",
        "process group",
        "session cwd",
        "cd",
        "export",
        "persist",
        "256 KiB",
        "64 KiB",
        "truncation marker",
        "pipes",
        "redirects",
        "&&",
        "glob",
        "variable expansion",
        "keyword scripts",
        "$VAR",
        "never interpreted",
        "escalate",
        "bounded sandbox",
        "files-only",
        "fs.*",
    ] {
        assert!(
            description.contains(needle),
            "missing {needle}: {description}"
        );
    }
}

#[test]
fn s02_property_descriptions_follow_the_command_contract() {
    let spec = shell_exec_spec();
    let properties = &spec.schema["properties"];
    let command = properties["command"]["description"]
        .as_str()
        .expect("a command description");
    assert!(!command.contains("shell operators require policy permission"));
    assert!(command.contains("bash -c"), "{command}");
    assert!(
        command.contains("Mutually exclusive with argv"),
        "{command}"
    );
    let argv = properties["argv"]["description"]
        .as_str()
        .expect("an argv description");
    assert!(argv.contains("literally"), "{argv}");
    assert!(argv.contains("without a shell"), "{argv}");
    assert!(argv.contains("not interpreted"), "{argv}");
    let cwd = properties["cwd"]["description"]
        .as_str()
        .expect("a cwd description");
    assert!(
        cwd.contains("session cwd") && cwd.contains("persist"),
        "{cwd}"
    );
    let timeout = properties["timeout_ms"]["description"]
        .as_str()
        .expect("a timeout_ms description");
    assert!(
        timeout.contains("milliseconds") && timeout.contains("120000"),
        "{timeout}"
    );
    assert!(
        timeout.contains("SIGTERM") && timeout.contains("2 seconds"),
        "{timeout}"
    );
}

#[test]
fn s03_the_description_warns_about_injection_keys_and_has_examples() {
    let description = shell_exec_spec().description;
    for key in [
        "BASH_ENV",
        "LD_PRELOAD",
        "IFS",
        "GIT_SSH_COMMAND",
        "GIT_CONFIG_*",
        "PAGER=cat",
        "GIT_PAGER=cat",
        "TERM=dumb",
        "always rejected",
    ] {
        assert!(description.contains(key), "missing {key}: {description}");
    }
    assert!(description.contains("Examples:"), "{description}");
    assert!(description.contains("command:"), "{description}");
    assert!(description.contains("argv:"), "{description}");
}

const HARDLINE_SENTENCE: &str = "This is never authorizable: no approval can unlock it, and the user must handle it outside the agent. Do not retry, and do not reach the same result with a different command.";

fn error_object(error: ShellError) -> serde_json::Value {
    let result = error.into_tool_result(ToolCallId::new());
    let envelope: serde_json::Value =
        serde_json::from_str(&result.output).expect("a tool error envelope");
    envelope["error"].clone()
}

#[test]
fn escalation_unavailable_delegates_code_details_and_message() {
    for inner in [
        ShellError::Forbidden {
            message: "m".into(),
        },
        ShellError::InvalidParams {
            field: "escalate".into(),
            message: "x".into(),
        },
    ] {
        let mut plain = error_object(inner.clone());
        let mut wrapped = error_object(ShellError::EscalationUnavailable(Box::new(inner)));
        let plain_object = plain.as_object_mut().expect("an error object");
        let plain_remediation = plain_object.remove("remediation");
        let wrapped_object = wrapped.as_object_mut().expect("an error object");
        let wrapped_remediation = wrapped_object.remove("remediation");
        assert_eq!(wrapped, plain);
        assert_eq!(
            wrapped_remediation
                .as_ref()
                .and_then(serde_json::Value::as_str),
            Some(
                "This cannot be widened for this call. Use a narrower command inside what is allowed, or stop and tell the user what you need and why."
            )
        );
        assert_ne!(wrapped_remediation, plain_remediation);
    }
}

#[test]
fn a_hardline_verdict_with_mixed_rule_ids_uses_the_hardline_sentence() {
    let mixed = RiskVerdict::new(RiskLevel::Deny)
        .with(
            RiskLevel::Deny,
            "shell.hardline.system_write",
            "write to /etc",
        )
        .with(RiskLevel::Deny, "shell.risk.not_allowed", "not allowed");
    let body = error_object(ShellError::Blocked { verdict: mixed });
    assert_eq!(body["remediation"], HARDLINE_SENTENCE);

    let other = RiskVerdict::new(RiskLevel::Deny).with(
        RiskLevel::Deny,
        "shell.risk.not_allowed",
        "not allowed",
    );
    let body = error_object(ShellError::Blocked { verdict: other });
    assert_eq!(
        body["remediation"],
        "Use an allowed command, or ask the user to change the shell policy."
    );
}

#[test]
fn s04_the_description_states_the_parallel_and_dependency_rule() {
    let description = shell_exec_spec().description;
    for needle in [
        "wait_for_previous",
        "run in parallel by default",
        "never infers dependencies",
    ] {
        assert!(
            description.contains(needle),
            "missing {needle}: {description}"
        );
    }
}

#[test]
fn s05_the_schema_documents_wait_for_previous_as_an_optional_boolean() {
    let spec = shell_exec_spec();
    let property = &spec.schema["properties"]["wait_for_previous"];
    assert_eq!(property["type"], "boolean");
    let description = property["description"]
        .as_str()
        .expect("a wait_for_previous description");
    assert!(description.contains("Defaults to false"), "{description}");
    assert_eq!(spec.schema["additionalProperties"], false);
    let required = spec.schema["required"].as_array();
    assert!(
        required.is_none_or(|fields| !fields.iter().any(|field| field == "wait_for_previous")),
        "wait_for_previous is optional"
    );
}

#[test]
fn s06_a_shell_request_reads_wait_for_previous_and_rejects_bad_shapes() {
    let default: ShellRequest = serde_json::from_value(serde_json::json!({"argv": ["true"]}))
        .expect("a request without wait_for_previous parses");
    assert!(!default.wait_for_previous);
    let dependent: ShellRequest = serde_json::from_value(serde_json::json!({
        "argv": ["true"],
        "wait_for_previous": true
    }))
    .expect("a request with wait_for_previous parses");
    assert!(dependent.wait_for_previous);
    for bad in [
        serde_json::json!({"command": "ls", "wait_for_previous": "yes"}),
        serde_json::json!({"argv": ["true"], "wait_for_previous": true, "extra": 1}),
    ] {
        assert!(
            serde_json::from_value::<ShellRequest>(bad.clone()).is_err(),
            "{bad} must be rejected"
        );
    }
}
