#![allow(dead_code, unused_imports)]
use rsia_protocol::methods::views::{
    BridgeStatusView, EnforcementView, HostCapabilityState, HostSshStatusView, McpServerState,
    McpServerStatusView, NetworkEgressView, NetworkProxyStatusView, PolicyIntegrityView,
    PolicyNarrowingReasonView, SandboxBackendView, SandboxDimensionsView, SandboxPreferenceView,
    SandboxStatusView, ScratchTmpView, SecurityPolicyView,
};
use rsia_protocol::security::{
    AvailabilityStatus, BackendGuarantee, EvaluatorVersion, ExecutionSurfaceId,
    ExecutionSurfaceReport, GuaranteeLevel, PolicyEpoch, PolicyNarrowingReason, ReadScope,
    RegistrationStatus, SecuritySnapshot,
};
use rsia_protocol::{
    ApprovalPolicy, SandboxMode, SecurityStatusView, SessionPostureView, Timestamp, WorkspaceTrust,
};

#[test]
fn the_sandbox_field_is_omitted_when_absent() {
    let view = absent_status();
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
        read_scope: Some(ReadScope::FullDisk),
        probed_at: Timestamp::from_millis(1_793_232_000_000),
    };
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["selected"], "bubblewrap");
    assert_eq!(json["enforcement"], "full");
    assert_eq!(json["network_egress"], "allow");
    assert_eq!(json["scratch_tmp"], "allow");
    assert_eq!(json["read_scope"], "full_disk");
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
        read_scope: None,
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
            read_scope: None,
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
    let absent = absent_status();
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
    let view = absent_status();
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
        policy: None,
        policy_epoch: None,
        evaluator_version: None,
        policy_integrity: None,
        surfaces: None,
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
        policy: None,
        policy_epoch: None,
        evaluator_version: None,
        policy_integrity: None,
        surfaces: None,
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
        policy: None,
        policy_epoch: None,
        evaluator_version: None,
        policy_integrity: None,
        surfaces: None,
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
    let absent = absent_status();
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

fn absent_status() -> SecurityStatusView {
    SecurityStatusView {
        execution: None,
        host_ssh: None,
        engaged: false,
        scope: rsia_protocol::EstopScope::Global,
        since: None,
        reason: None,
        sandbox: None,
        mcp: None,
        permissions: None,
        policy: None,
        policy_epoch: None,
        evaluator_version: None,
        policy_integrity: None,
        surfaces: None,
        posture: None,
    }
}

fn projected_snapshot() -> SecuritySnapshot {
    serde_json::from_str(include_str!("contract/security/security_snapshot.json"))
        .expect("the 315.1 snapshot golden is a valid snapshot")
}

fn projected_status() -> SecurityStatusView {
    let mut view = absent_status();
    view.policy = Some(SecurityPolicyView {
        snapshot: projected_snapshot(),
        narrowed_reasons: vec![
            PolicyNarrowingReasonView::Ceiling,
            PolicyNarrowingReasonView::Origin,
            PolicyNarrowingReasonView::Trust,
            PolicyNarrowingReasonView::PresetOrRule,
            PolicyNarrowingReasonView::ReadScopeFallback,
        ],
    });
    view.policy_epoch = Some(PolicyEpoch(3));
    view.evaluator_version = Some(EvaluatorVersion(1));
    view.policy_integrity = Some(PolicyIntegrityView::Match);
    view
}

#[test]
fn omitting_the_projection_keeps_the_frozen_old_payload_bytes() {
    let golden = include_str!("contract/methods/security.status/ok.json").trim();
    assert_eq!(serde_json::to_string(&absent_status()).unwrap(), golden);
}

#[test]
fn an_old_status_payload_without_projection_still_deserializes() {
    let view: SecurityStatusView =
        serde_json::from_value(serde_json::json!({"engaged": false, "scope": "global"})).unwrap();
    assert_eq!(view.policy, None);
    assert_eq!(view.policy_epoch, None);
    assert_eq!(view.evaluator_version, None);
    assert_eq!(view.policy_integrity, None);
}

#[test]
fn projection_fields_roundtrip_the_frozen_names() {
    let view = projected_status();
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["policy"]["narrowed_reasons"][0], "ceiling");
    assert_eq!(json["policy"]["narrowed_reasons"][1], "origin");
    assert_eq!(json["policy"]["narrowed_reasons"][2], "trust");
    assert_eq!(json["policy"]["narrowed_reasons"][3], "preset_or_rule");
    assert_eq!(json["policy"]["narrowed_reasons"][4], "read_scope_fallback");
    assert_eq!(json["policy_integrity"], "match");
    assert_eq!(json["policy_epoch"], 3);
    assert_eq!(json["evaluator_version"], 1);
    let round: SecurityStatusView = serde_json::from_value(json).unwrap();
    assert_eq!(round, view);
}

#[test]
fn an_unknown_narrowing_reason_stays_unknown_without_rejecting_the_payload() {
    let mut json = serde_json::to_value(projected_status()).unwrap();
    json["policy"]["narrowed_reasons"] = serde_json::json!(["ceiling", "future_reason", "trust"]);
    let view: SecurityStatusView = serde_json::from_value(json).unwrap();
    let policy = view.policy.expect("policy survives an unknown reason");
    assert_eq!(
        policy.narrowed_reasons,
        vec![
            PolicyNarrowingReasonView::Ceiling,
            PolicyNarrowingReasonView::Unknown,
            PolicyNarrowingReasonView::Trust,
        ]
    );
    assert_eq!(policy.snapshot, projected_snapshot());
}

#[test]
fn an_unknown_integrity_value_stays_unknown() {
    let cases = [
        ("match", PolicyIntegrityView::Match),
        ("mismatch", PolicyIntegrityView::Mismatch),
        ("new", PolicyIntegrityView::New),
        ("future_integrity", PolicyIntegrityView::Unknown),
    ];
    for (raw, expected) in cases {
        let mut json = serde_json::to_value(projected_status()).unwrap();
        json["policy_integrity"] = serde_json::json!(raw);
        let view: SecurityStatusView = serde_json::from_value(json).unwrap();
        assert_eq!(view.policy_integrity, Some(expected), "{raw}");
    }
    let mut json = serde_json::to_value(projected_status()).unwrap();
    json["policy_integrity"] = serde_json::Value::Null;
    let view: SecurityStatusView = serde_json::from_value(json).unwrap();
    assert_eq!(view.policy_integrity, None);
    let mut json = serde_json::to_value(projected_status()).unwrap();
    json.as_object_mut().unwrap().remove("policy_integrity");
    let view: SecurityStatusView = serde_json::from_value(json).unwrap();
    assert_eq!(view.policy_integrity, None);
}

#[test]
fn the_projection_golden_is_byte_stable_and_round_trips() {
    let golden = include_str!("contract/methods/security.status/ok-projection.json");
    let wire = format!("{}\n", serde_json::to_string(&projected_status()).unwrap());
    assert_eq!(wire, golden);
    let round: SecurityStatusView = serde_json::from_str(golden).unwrap();
    assert_eq!(round, projected_status());
}

#[test]
fn policy_view_carries_only_the_snapshot_and_narrowed_reasons() {
    let json = serde_json::to_value(projected_status()).unwrap();
    let keys: std::collections::BTreeSet<&str> = json["policy"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        std::collections::BTreeSet::from(["snapshot", "narrowed_reasons"])
    );
    assert!(json.get("surfaces").is_none());
}

#[test]
fn the_reason_view_maps_each_contract_variant_one_to_one() {
    let cases = [
        (
            PolicyNarrowingReason::Ceiling,
            PolicyNarrowingReasonView::Ceiling,
        ),
        (
            PolicyNarrowingReason::Origin,
            PolicyNarrowingReasonView::Origin,
        ),
        (
            PolicyNarrowingReason::Trust,
            PolicyNarrowingReasonView::Trust,
        ),
        (
            PolicyNarrowingReason::PresetOrRule,
            PolicyNarrowingReasonView::PresetOrRule,
        ),
        (
            PolicyNarrowingReason::ReadScopeFallback,
            PolicyNarrowingReasonView::ReadScopeFallback,
        ),
    ];
    for (contract, view) in cases {
        assert_eq!(PolicyNarrowingReasonView::from(contract), view);
    }
    let ordered: Vec<PolicyNarrowingReasonView> = [
        PolicyNarrowingReason::Ceiling,
        PolicyNarrowingReason::Origin,
        PolicyNarrowingReason::Trust,
        PolicyNarrowingReason::PresetOrRule,
        PolicyNarrowingReason::ReadScopeFallback,
    ]
    .into_iter()
    .map(PolicyNarrowingReasonView::from)
    .collect();
    assert_eq!(
        ordered,
        vec![
            PolicyNarrowingReasonView::Ceiling,
            PolicyNarrowingReasonView::Origin,
            PolicyNarrowingReasonView::Trust,
            PolicyNarrowingReasonView::PresetOrRule,
            PolicyNarrowingReasonView::ReadScopeFallback,
        ]
    );
}

#[test]
fn a_new_payload_still_deserializes_into_an_older_client_shape() {
    #[derive(serde::Deserialize)]
    struct OldStatus {
        engaged: bool,
        scope: rsia_protocol::EstopScope,
    }
    let json = serde_json::to_value(projected_status()).unwrap();
    let old: OldStatus = serde_json::from_value(json).unwrap();
    assert!(!old.engaged);
    assert_eq!(old.scope, rsia_protocol::EstopScope::Global);
}

const FS_LIMITATION: &str = "in-process directory handles and path checks; no OS-level enforcement";
const SHELL_GAP_LIMITATION: &str =
    "required dimensions not all full: network=partial, sockets=partial";
const NOT_INTEGRATED_V1_REASON: &str =
    "not integrated in v1; full registration and boundary follow in 318.2/318.3";

fn surface_row(
    id: &str,
    registration: RegistrationStatus,
    availability: AvailabilityStatus,
    guarantee: Option<BackendGuarantee>,
    uncovered_reason: Option<&str>,
) -> ExecutionSurfaceReport {
    ExecutionSurfaceReport {
        id: ExecutionSurfaceId(id.to_owned()),
        registration,
        availability,
        guarantee,
        uncovered_reason: uncovered_reason.map(str::to_owned),
    }
}

fn uncovered_row(id: &str) -> ExecutionSurfaceReport {
    surface_row(
        id,
        RegistrationStatus::Unregistered,
        AvailabilityStatus::Unavailable,
        None,
        Some(NOT_INTEGRATED_V1_REASON),
    )
}

fn status_with_surfaces() -> SecurityStatusView {
    let mut view = projected_status();
    view.surfaces = Some(vec![
        uncovered_row("browser"),
        uncovered_row("channel"),
        uncovered_row("computer_use"),
        uncovered_row("cron"),
        surface_row(
            "fs",
            RegistrationStatus::Registered,
            AvailabilityStatus::Available,
            Some(BackendGuarantee {
                level: GuaranteeLevel::Probed,
                limitation: Some(FS_LIMITATION.to_owned()),
            }),
            None,
        ),
        uncovered_row("git"),
        uncovered_row("mcp"),
        uncovered_row("memory"),
        uncovered_row("plugin"),
        uncovered_row("provider"),
        uncovered_row("remote_workspace"),
        surface_row(
            "shell",
            RegistrationStatus::Registered,
            AvailabilityStatus::Partial,
            Some(BackendGuarantee {
                level: GuaranteeLevel::Probed,
                limitation: Some(SHELL_GAP_LIMITATION.to_owned()),
            }),
            None,
        ),
        uncovered_row("skill"),
        uncovered_row("ssh"),
        uncovered_row("subagent"),
    ]);
    view
}

#[test]
fn an_old_status_payload_without_surfaces_still_deserializes() {
    let view: SecurityStatusView =
        serde_json::from_value(serde_json::json!({"engaged": false, "scope": "global"})).unwrap();
    assert_eq!(view.surfaces, None);
    let golden = include_str!("contract/methods/security.status/ok.json").trim();
    assert_eq!(serde_json::to_string(&absent_status()).unwrap(), golden);
    let golden = include_str!("contract/methods/security.status/ok-mcp.json").trim();
    let view: SecurityStatusView = serde_json::from_str(golden).unwrap();
    assert_eq!(view.surfaces, None);
    assert_eq!(serde_json::to_string(&view).unwrap(), golden);
}

#[test]
fn surfaces_are_omitted_when_absent() {
    let golden = include_str!("contract/methods/security.status/ok-projection.json");
    let wire = format!("{}\n", serde_json::to_string(&projected_status()).unwrap());
    assert_eq!(wire, golden);
    assert!(
        serde_json::to_value(projected_status())
            .unwrap()
            .get("surfaces")
            .is_none()
    );
    let round: SecurityStatusView = serde_json::from_str(golden).unwrap();
    assert_eq!(round, projected_status());
}

#[test]
fn the_surfaces_golden_is_byte_stable_and_round_trips() {
    let golden = include_str!("contract/methods/security.status/ok-surfaces.json");
    let wire = format!(
        "{}\n",
        serde_json::to_string(&status_with_surfaces()).unwrap()
    );
    assert_eq!(wire, golden);
    let round: SecurityStatusView = serde_json::from_str(golden).unwrap();
    assert_eq!(round, status_with_surfaces());
    let value = serde_json::to_value(status_with_surfaces()).unwrap();
    let keys: Vec<&str> = value
        .as_object()
        .expect("status object")
        .keys()
        .map(String::as_str)
        .collect();
    let position = |key: &str| keys.iter().position(|name| *name == key).unwrap();
    assert!(position("policy_integrity") < position("surfaces"));
    assert_eq!(value["surfaces"].as_array().unwrap().len(), 15);
}

#[test]
fn surfaces_roundtrip_every_v1_enum_and_unknown_values() {
    let mut json = serde_json::to_value(status_with_surfaces()).unwrap();
    json["surfaces"] = serde_json::json!([
        {"id":"shell","registration":"future_reg","availability":"future_av","guarantee":{"level":"attested"}},
        {"id":"future_surface","registration":"registered","availability":"available","guarantee":{"level":"enforced"}}
    ]);
    let view: SecurityStatusView = serde_json::from_value(json).unwrap();
    let surfaces = view.surfaces.expect("surfaces survive unknown values");
    assert_eq!(surfaces.len(), 2);
    assert_eq!(surfaces[0].registration, RegistrationStatus::Unknown);
    assert_eq!(surfaces[0].availability, AvailabilityStatus::Unknown);
    assert_eq!(
        surfaces[0].guarantee.as_ref().expect("guarantee").level,
        GuaranteeLevel::Unknown
    );
    assert_eq!(
        surfaces[1].id,
        ExecutionSurfaceId("future_surface".to_owned())
    );
    assert!(!surfaces[1].id.is_v1_known());
}

#[test]
fn a_new_status_payload_with_surfaces_still_deserializes_into_an_older_client_shape() {
    #[derive(serde::Deserialize)]
    struct OldStatus {
        engaged: bool,
        scope: rsia_protocol::EstopScope,
    }
    let json = serde_json::to_value(status_with_surfaces()).unwrap();
    let old: OldStatus = serde_json::from_value(json).unwrap();
    assert!(!old.engaged);
    assert_eq!(old.scope, rsia_protocol::EstopScope::Global);
    let round: SecurityStatusView =
        serde_json::from_value(serde_json::to_value(status_with_surfaces()).unwrap()).unwrap();
    assert_eq!(round, status_with_surfaces());
}
