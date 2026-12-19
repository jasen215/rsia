#![allow(dead_code, unused_imports)]
use rsia_protocol::methods::views::{
    BridgeStatusView, EnforcementView, HostCapabilityState, HostSshStatusView, McpServerState,
    McpServerStatusView, NetworkEgressView, NetworkProxyStatusView, SandboxBackendView,
    SandboxDimensionsView, SandboxPreferenceView, SandboxStatusView, ScratchTmpView,
};
use rsia_protocol::{
    ApprovalPolicy, SandboxMode, SecurityStatusView, SessionPostureView, Timestamp, WorkspaceTrust,
};

#[test]
fn the_sandbox_field_is_omitted_when_absent() {
    let view = SecurityStatusView {
        execution: None,
        host_ssh: None,
        engaged: false,
        scope: rsia_protocol::EstopScope::Global,
        since: None,
        reason: None,
        sandbox: None,
        mcp: None,
        permissions: None,
        posture: None,
    };
    assert!(!serde_json::to_string(&view).unwrap().contains("sandbox"));
}

#[test]
fn the_sandbox_field_roundtrips_with_the_frozen_names() {
    let view = SandboxStatusView {
        requested: SandboxPreferenceView::Auto,
        selected: SandboxBackendView::Bubblewrap,
        enforcement: EnforcementView::Full,
        dimensions: SandboxDimensionsView {
            files: EnforcementView::Full,
            network: EnforcementView::Full,
            sockets: EnforcementView::Full,
            process: EnforcementView::Full,
        },
        fallback: false,
        reasons: vec!["selftest_passed".to_owned(), "covers_shell_only".to_owned()],
        abi: None,
        network_egress: Some(NetworkEgressView::Allow),
        network_proxy: None,
        scratch_tmp: Some(ScratchTmpView::Allow),
        probed_at: Timestamp::from_millis(1_793_232_000_000),
    };
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["selected"], "bubblewrap");
    assert_eq!(json["enforcement"], "full");
    assert_eq!(json["network_egress"], "allow");
    assert_eq!(json["scratch_tmp"], "allow");
    assert!(json.get("abi").is_none());
    assert_eq!(
        serde_json::from_value::<SandboxStatusView>(json).unwrap(),
        view
    );
}

#[test]
fn an_old_payload_without_network_egress_still_deserializes() {
    let mut json = serde_json::to_value(&SandboxStatusView {
        requested: SandboxPreferenceView::Auto,
        selected: SandboxBackendView::Bubblewrap,
        enforcement: EnforcementView::Full,
        dimensions: SandboxDimensionsView {
            files: EnforcementView::Full,
            network: EnforcementView::Full,
            sockets: EnforcementView::Full,
            process: EnforcementView::Full,
        },
        fallback: false,
        reasons: vec!["covers_shell_only".to_owned()],
        abi: None,
        network_egress: Some(NetworkEgressView::Deny),
        network_proxy: None,
        scratch_tmp: None,
        probed_at: Timestamp::from_millis(1_793_232_000_000),
    })
    .unwrap();
    // Simulate a pre-139 daemon: the field is absent from the payload.
    assert!(json.get("network_egress").is_some());
    json.as_object_mut().unwrap().remove("network_egress");
    json.as_object_mut().unwrap().remove("scratch_tmp");
    let view: SandboxStatusView = serde_json::from_value(json).unwrap();
    assert_eq!(view.network_egress, None);
    assert_eq!(view.scratch_tmp, None);
}

#[test]
fn the_proxy_status_carries_only_whether_it_is_listening() {
    let mut view: SandboxStatusView = serde_json::from_value(
        serde_json::to_value(&SandboxStatusView {
            requested: SandboxPreferenceView::Auto,
            selected: SandboxBackendView::Seatbelt,
            enforcement: EnforcementView::Partial,
            dimensions: SandboxDimensionsView {
                files: EnforcementView::Full,
                network: EnforcementView::Partial,
                sockets: EnforcementView::Full,
                process: EnforcementView::Full,
            },
            fallback: false,
            reasons: vec!["covers_shell_only".to_owned()],
            abi: None,
            network_egress: Some(NetworkEgressView::Proxy),
            network_proxy: None,
            scratch_tmp: None,
            probed_at: Timestamp::from_millis(1_793_232_000_000),
        })
        .unwrap(),
    )
    .unwrap();
    assert_eq!(view.network_proxy, None);
    view.network_proxy = Some(NetworkProxyStatusView {
        listening: true,
        bridge: None,
    });
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["network_proxy"]["listening"], true);
    assert!(json["network_proxy"].get("hosts").is_none());
}

#[test]
fn the_bridge_status_serializes_without_paths_or_hosts() {
    let view = NetworkProxyStatusView {
        listening: false,
        bridge: Some(BridgeStatusView {
            listen: "127.0.0.1:3128".to_owned(),
            ready: true,
        }),
    };
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["bridge"]["listen"], "127.0.0.1:3128");
    assert_eq!(json["bridge"]["ready"], true);
    assert_eq!(json["bridge"].as_object().unwrap().len(), 2);
}

#[test]
fn an_absent_bridge_is_not_serialized() {
    let view = NetworkProxyStatusView {
        listening: true,
        bridge: None,
    };
    let json = serde_json::to_value(&view).unwrap();
    assert!(json.get("bridge").is_none());
}

#[test]
fn the_mcp_field_is_omitted_when_absent_and_serializes_snake_case_when_present() {
    let absent = SecurityStatusView {
        execution: None,
        host_ssh: None,
        engaged: false,
        scope: rsia_protocol::EstopScope::Global,
        since: None,
        reason: None,
        sandbox: None,
        mcp: None,
        permissions: None,
        posture: None,
    };
    assert!(!serde_json::to_string(&absent).unwrap().contains("mcp"));

    let present = SecurityStatusView {
        execution: None,
        host_ssh: None,
        mcp: Some(vec![McpServerStatusView {
            name: "github".into(),
            state: McpServerState::Starting,
            tool_count: 3,
            tools: vec!["mcp__github__a".into()],
            tools_truncated: true,
            instructions: None,
            error: None,
        }]),
        ..absent
    };
    let json = serde_json::to_value(&present).unwrap();
    assert_eq!(json["mcp"][0]["state"], "starting");
    assert_eq!(json["mcp"][0]["tools_truncated"], true);
    assert!(json["mcp"][0].get("instructions").is_none());
}

#[test]
fn the_mcp_status_matches_its_golden() {
    let golden = include_str!("contract/methods/security.status/ok-mcp.json");
    let view: SecurityStatusView = serde_json::from_str(golden).unwrap();
    assert_eq!(serde_json::to_string(&view).unwrap(), golden.trim());
}

#[test]
fn a_server_needing_login_serializes_as_auth_required() {
    assert_eq!(
        serde_json::to_value(McpServerState::AuthRequired).unwrap(),
        serde_json::json!("auth_required")
    );
    assert_eq!(McpServerState::AuthRequired.as_str(), "auth_required");
}

#[test]
fn posture_is_omitted_when_absent() {
    let view = SecurityStatusView {
        execution: None,
        host_ssh: None,
        engaged: false,
        scope: rsia_protocol::EstopScope::Global,
        since: None,
        reason: None,
        sandbox: None,
        mcp: None,
        permissions: None,
        posture: None,
    };
    assert!(!serde_json::to_string(&view).unwrap().contains("posture"));
}

#[test]
fn posture_roundtrips_the_frozen_values() {
    let view = SecurityStatusView {
        execution: None,
        host_ssh: None,
        engaged: false,
        scope: rsia_protocol::EstopScope::Global,
        since: None,
        reason: None,
        sandbox: None,
        mcp: None,
        permissions: None,
        posture: Some(SessionPostureView {
            execution: None,
            profile: "workspace-write".into(),
            sandbox: SandboxMode::WorkspaceWrite,
            approval: ApprovalPolicy::Ask,
            trust: WorkspaceTrust::Untrusted,
        }),
    };
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["posture"]["profile"], "workspace-write");
    assert_eq!(json["posture"]["sandbox"], "workspace_write");
    assert_eq!(json["posture"]["approval"], "ask");
    assert_eq!(
        serde_json::from_value::<SecurityStatusView>(json).unwrap(),
        view
    );
}

#[test]
fn posture_reports_the_frozen_trust_and_old_payloads_default_untrusted() {
    let view = SecurityStatusView {
        execution: None,
        host_ssh: None,
        engaged: false,
        scope: rsia_protocol::EstopScope::Global,
        since: None,
        reason: None,
        sandbox: None,
        mcp: None,
        permissions: None,
        posture: Some(SessionPostureView {
            execution: None,
            profile: "read-only".into(),
            sandbox: SandboxMode::ReadOnly,
            approval: ApprovalPolicy::Ask,
            trust: WorkspaceTrust::Untrusted,
        }),
    };
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["posture"]["trust"], "untrusted");

    let json = serde_json::json!({"engaged": false, "scope": "global", "posture": {
        "profile": "workspace-write",
        "sandbox": "workspace_write",
        "approval": "ask"
    }});
    let old: SecurityStatusView = serde_json::from_value(json).unwrap();
    assert_eq!(old.posture.unwrap().trust, WorkspaceTrust::Untrusted);
}

#[test]
fn an_old_status_payload_without_posture_still_deserializes() {
    let json = serde_json::json!({"engaged": false, "scope": "global"});
    let view: SecurityStatusView = serde_json::from_value(json).unwrap();
    assert_eq!(view.posture, None);
}

#[test]
fn posture_omits_workspace_write_authorization_fields() {
    let view = SecurityStatusView {
        execution: None,
        host_ssh: None,
        engaged: false,
        scope: rsia_protocol::EstopScope::Global,
        since: None,
        reason: None,
        sandbox: None,
        mcp: None,
        permissions: None,
        posture: Some(SessionPostureView {
            execution: None,
            profile: "workspace-write".into(),
            sandbox: SandboxMode::WorkspaceWrite,
            approval: ApprovalPolicy::Ask,
            trust: WorkspaceTrust::Untrusted,
        }),
    };
    let posture = serde_json::to_value(&view).unwrap()["posture"].clone();
    for field in [
        "workspace_write",
        "workspace_write_scope",
        "workspace_write_expires_at",
        "workspace_write_reason",
    ] {
        assert!(posture.get(field).is_none(), "retired field: {field}");
    }
}

#[test]
fn unknown_workspace_write_authorization_fields_are_ignored() {
    let mut input = serde_json::json!({
        "profile": "workspace-write",
        "sandbox": "workspace_write",
        "approval": "ask",
        "trust": "untrusted",
        "workspace_write": "unavailable",
        "workspace_write_scope": "workspace-write",
        "workspace_write_expires_at": 1799999999,
        "workspace_write_reason": "ignored"
    });
    let posture: SessionPostureView = serde_json::from_value(input.clone()).unwrap();
    input
        .as_object_mut()
        .unwrap()
        .retain(|key, _| !key.starts_with("workspace_write"));
    assert_eq!(serde_json::to_value(posture).unwrap(), input);
}

#[test]
fn host_ssh_is_omitted_when_absent_and_uses_snake_case_when_present() {
    let absent = SecurityStatusView {
        execution: None,
        host_ssh: None,
        engaged: false,
        scope: rsia_protocol::EstopScope::Global,
        since: None,
        reason: None,
        sandbox: None,
        mcp: None,
        permissions: None,
        posture: None,
    };
    let json = serde_json::to_value(&absent).unwrap();
    assert!(json.get("host_ssh").is_none(), "{json}");

    let mut present = absent;
    present.host_ssh = Some(HostSshStatusView {
        host_git_ssh: HostCapabilityState::Available,
        host_bare_ssh: HostCapabilityState::Available,
        sandbox_git_https: HostCapabilityState::Available,
        sandbox_ssh: HostCapabilityState::Denied,
        execution_target: "host".into(),
        authentication_refs: vec!["host_identity_file".into()],
        reasons: vec!["sandbox_ssh_denied_by_policy".into()],
    });
    let json = serde_json::to_value(&present).unwrap();
    assert_eq!(json["host_ssh"]["host_git_ssh"], "available");
    assert_eq!(json["host_ssh"]["sandbox_ssh"], "denied");
    assert_eq!(json["host_ssh"]["execution_target"], "host");

    let round: SecurityStatusView = serde_json::from_value(json).unwrap();
    assert_eq!(round, present);
}
