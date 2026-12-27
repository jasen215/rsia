use std::collections::{BTreeSet, HashSet};
use std::fmt::Debug;

use rsia_protocol::id::RequestId as RpcRequestId;
use rsia_protocol::security::{
    Action, AuthorityRef, AuthorizationDecision, AuthorizationVerdict, EffectiveSecurityPolicy,
    EvaluatorVersion, ExecutionSurfaceId, GrantId, PolicyDenyReason, PolicyDigest, PolicyEpoch,
    PolicyIntent, PolicyLayer, PolicyNarrowingReason, Principal, ReadScope, RequestDigest,
    RequestId, RequestedEffect, ResourcePolicy, ResourceSelector, SecurityRequest,
    SecuritySnapshot, SecuritySnapshotView, SecuritySubject, SessionBindingRef, SnapshotId,
    SourceTrust,
};
use rsia_protocol::{
    AgentId, ApprovalId, ApprovalPolicy, BlobRef, ErrorCode, PathAccess, RootMode, SandboxMode,
    SessionId, Timestamp, TurnId, WorkspaceId, WorkspaceRootView, WorkspaceTrust,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const SNAPSHOT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1A";
const REQUEST_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
const AGENT_ID: &str = "dev-agent";
const SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1D";
const TURN_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1E";
const WORKSPACE_ID: &str = "dev-project";
const APPROVAL_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1G";
const GRANT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1H";
const REQUEST_DIGEST: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const POLICY_DIGEST: &str = "f1fbea1fdb3ba45a765146bf85b8f7c8d5900f3c99e870b33e6679b13096d2e9";
const TIMESTAMP_MS: i64 = 1_793_232_000_000;

const REQUEST_GOLDEN: &str = include_str!("contract/security/security_request.json");
const SNAPSHOT_GOLDEN: &str = include_str!("contract/security/security_snapshot.json");
const SNAPSHOT_VIEW_GOLDEN: &str = include_str!("contract/security/security_snapshot_view.json");
const DECISIONS_GOLDEN: &str = include_str!("contract/security/authorization_decisions.json");

fn snapshot_id() -> SnapshotId {
    SnapshotId::parse(SNAPSHOT_ID).expect("fixture snapshot id")
}

fn request_id() -> RequestId {
    RequestId::parse(REQUEST_ID).expect("fixture request id")
}

fn agent_id() -> AgentId {
    AgentId::parse(AGENT_ID).expect("fixture agent id")
}

fn session_id() -> SessionId {
    SessionId::parse(SESSION_ID).expect("fixture session id")
}

fn turn_id() -> TurnId {
    TurnId::parse(TURN_ID).expect("fixture turn id")
}

fn workspace_id() -> WorkspaceId {
    WorkspaceId::parse(WORKSPACE_ID).expect("fixture workspace id")
}

fn approval_id() -> ApprovalId {
    ApprovalId::parse(APPROVAL_ID).expect("fixture approval id")
}

fn grant_id() -> GrantId {
    GrantId::parse(GRANT_ID).expect("fixture grant id")
}

fn digest(hex: &str) -> BlobRef {
    BlobRef::parse(hex).expect("fixture digest")
}

fn subject(turn: Option<TurnId>) -> SecuritySubject {
    SecuritySubject {
        agent_id: agent_id(),
        session_id: session_id(),
        turn_id: turn,
    }
}

fn base_policy() -> EffectiveSecurityPolicy {
    EffectiveSecurityPolicy {
        profile: SandboxMode::WorkspaceWrite,
        source: SourceTrust::LocalInteractive,
        trust: WorkspaceTrust::Untrusted,
        read_scope: ReadScope::FullDisk,
        actions: vec![Action::FsRead, Action::FsWrite, Action::ShellExec],
        resources: ResourcePolicy {
            workspace_roots: vec![
                WorkspaceRootView {
                    path: "/Users/dev/project".to_owned(),
                    mode: RootMode::Rw,
                    primary: true,
                },
                WorkspaceRootView {
                    path: "/Users/dev/project-ro".to_owned(),
                    mode: RootMode::Ro,
                    primary: false,
                },
            ],
            denied_paths: vec![
                "/Users/dev/project/.env".to_owned(),
                "/Users/dev/project/.git/objects".to_owned(),
            ],
        },
        approval: ApprovalPolicy::Ask,
    }
}

fn request_value() -> SecurityRequest {
    SecurityRequest {
        request_id: request_id(),
        subject: subject(None),
        authorizer: Principal::User,
        required_effects: vec![RequestedEffect {
            action: Action::FsRead,
            resource: ResourceSelector::Path {
                path: "/Users/dev/project/src/lib.rs".to_owned(),
                access: PathAccess::Read,
            },
        }],
        execution_surface: ExecutionSurfaceId(ExecutionSurfaceId::FS.to_owned()),
        session_binding: SessionBindingRef {
            approval_root: session_id(),
            workspace_id: workspace_id(),
            cwd: "/Users/dev/project".to_owned(),
        },
        snapshot_id: snapshot_id(),
        request_digest: digest(REQUEST_DIGEST),
    }
}

fn snapshot_value() -> SecuritySnapshot {
    SecuritySnapshot {
        snapshot_id: snapshot_id(),
        subject: subject(None),
        policy_epoch: PolicyEpoch(3),
        requested_policy: PolicyIntent {
            profile: SandboxMode::DangerFullAccess,
            read_scope: ReadScope::FullDisk,
            approval: ApprovalPolicy::Ask,
        },
        active_policy: base_policy(),
        policy_digest: digest(POLICY_DIGEST),
        evaluator_version: EvaluatorVersion(1),
        frozen_at: Timestamp::from_millis(TIMESTAMP_MS),
    }
}

fn decision(verdict: AuthorizationVerdict) -> AuthorizationDecision {
    AuthorizationDecision {
        verdict,
        snapshot_id: snapshot_id(),
        policy_digest: digest(POLICY_DIGEST),
        policy_epoch: PolicyEpoch(3),
    }
}

fn decisions_value() -> Vec<AuthorizationDecision> {
    vec![
        decision(AuthorizationVerdict::Allow {
            authority: AuthorityRef::Baseline,
            layer: PolicyLayer::Mode,
        }),
        decision(AuthorizationVerdict::Allow {
            authority: AuthorityRef::Grant(grant_id()),
            layer: PolicyLayer::Grant,
        }),
        decision(AuthorizationVerdict::Allow {
            authority: AuthorityRef::OneShot(approval_id()),
            layer: PolicyLayer::OneShot,
        }),
        decision(AuthorizationVerdict::Ask {
            layer: PolicyLayer::Rule,
        }),
        decision(AuthorizationVerdict::Deny(PolicyDenyReason::Layer(
            PolicyLayer::HardDeny,
        ))),
        decision(AuthorizationVerdict::Deny(PolicyDenyReason::ApprovalDenied)),
        decision(AuthorizationVerdict::Deny(PolicyDenyReason::InvalidEffect)),
        decision(AuthorizationVerdict::Deny(
            PolicyDenyReason::SnapshotMismatch,
        )),
    ]
}

fn assert_wire<T>(value: T, wire: &str)
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let encoded = serde_json::to_string(&value).expect("serialize enum value");
    assert_eq!(
        encoded,
        serde_json::to_string(wire).expect("serialize wire name")
    );
    let parsed: T = serde_json::from_str(&encoded).expect("deserialize enum value");
    assert_eq!(parsed, value);
}

fn key_set(value: &Value) -> BTreeSet<String> {
    value
        .as_object()
        .expect("expected object")
        .keys()
        .cloned()
        .collect()
}

fn expected_keys(keys: &[&str]) -> BTreeSet<String> {
    keys.iter().map(|key| (*key).to_owned()).collect()
}

fn assert_keys(value: &Value, keys: &[&str]) {
    assert_eq!(key_set(value), expected_keys(keys));
}

fn collect_keys(value: &Value, keys: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                keys.insert(key.clone());
                collect_keys(item, keys);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_keys(item, keys);
            }
        }
        _ => {}
    }
}

#[test]
fn policy_enum_wire_names_are_frozen() {
    assert_wire(ReadScope::Scoped, "scoped");
    assert_wire(ReadScope::FullDisk, "full_disk");
    assert_eq!(ReadScope::Scoped.as_str(), "scoped");
    assert_eq!(ReadScope::FullDisk.as_str(), "full_disk");
    assert_wire(SourceTrust::LocalInteractive, "local_interactive");
    assert_wire(SourceTrust::Subagent, "subagent");
    assert_wire(SourceTrust::NonLocal, "non_local");
    assert_wire(Principal::User, "user");
    assert_wire(Principal::Daemon, "daemon");
    assert_wire(Action::FsRead, "fs_read");
    assert_wire(Action::FsWrite, "fs_write");
    assert_wire(Action::ShellExec, "shell_exec");
    assert_wire(PolicyNarrowingReason::Ceiling, "ceiling");
    assert_wire(PolicyNarrowingReason::Origin, "origin");
    assert_wire(PolicyNarrowingReason::Trust, "trust");
    assert_wire(PolicyNarrowingReason::PresetOrRule, "preset_or_rule");
    assert_wire(
        PolicyNarrowingReason::ReadScopeFallback,
        "read_scope_fallback",
    );
    assert_wire(PolicyLayer::Ceiling, "ceiling");
    assert_wire(PolicyLayer::HardDeny, "hard_deny");
    assert_wire(PolicyLayer::Protected, "protected");
    assert_wire(PolicyLayer::Mode, "mode");
    assert_wire(PolicyLayer::Rule, "rule");
    assert_wire(PolicyLayer::Grant, "grant");
    assert_wire(PolicyLayer::OneShot, "one_shot");
    assert!(serde_json::from_str::<ReadScope>("\"FullDisk\"").is_err());
    assert!(serde_json::from_str::<Action>("\"FS_READ\"").is_err());
}

#[test]
fn read_scope_defaults_to_full_disk() {
    assert_eq!(ReadScope::default(), ReadScope::FullDisk);
    assert_eq!(
        serde_json::from_str::<ReadScope>("\"full_disk\"").unwrap(),
        ReadScope::FullDisk
    );
}

#[test]
fn security_subject_serializes_turn_id_as_null_and_accepts_absent_key() {
    let value = serde_json::to_value(subject(None)).unwrap();
    assert!(value.as_object().unwrap().contains_key("turn_id"));
    assert_eq!(value["turn_id"], Value::Null);
    assert_eq!(
        serde_json::from_value::<SecuritySubject>(value).unwrap(),
        subject(None)
    );

    let absent = json!({"agent_id": AGENT_ID, "session_id": SESSION_ID});
    assert_eq!(
        serde_json::from_value::<SecuritySubject>(absent).unwrap(),
        subject(None)
    );
}

#[test]
fn security_subject_with_turn_id_round_trips() {
    let value = serde_json::to_value(subject(Some(turn_id()))).unwrap();
    assert_eq!(value["turn_id"], json!(TURN_ID));
    assert_eq!(
        serde_json::from_value::<SecuritySubject>(value).unwrap(),
        subject(Some(turn_id()))
    );
}

#[test]
fn action_variants_keep_the_digest_sort_order() {
    assert!(Action::FsRead < Action::FsWrite);
    assert!(Action::FsWrite < Action::ShellExec);
    let mut set = HashSet::new();
    assert!(set.insert(Action::FsRead));
    assert!(!set.insert(Action::FsRead));
    let ordered: Vec<Action> = [Action::ShellExec, Action::FsRead, Action::FsWrite]
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(
        ordered,
        vec![Action::FsRead, Action::FsWrite, Action::ShellExec]
    );
}

#[test]
fn resource_selector_path_and_command_round_trip_with_frozen_tag() {
    let path = ResourceSelector::Path {
        path: "/Users/dev/project/src/lib.rs".to_owned(),
        access: PathAccess::Read,
    };
    assert_eq!(
        serde_json::to_string(&path).unwrap(),
        r#"{"type":"path","path":"/Users/dev/project/src/lib.rs","access":"read"}"#
    );
    assert_eq!(
        serde_json::from_str::<ResourceSelector>(&serde_json::to_string(&path).unwrap()).unwrap(),
        path
    );

    let write = ResourceSelector::Path {
        path: "/tmp/out".to_owned(),
        access: PathAccess::Write,
    };
    assert_eq!(
        serde_json::to_value(&write).unwrap()["access"],
        json!("write")
    );

    let command = ResourceSelector::Command {
        argv: vec![
            "cargo".to_owned(),
            "test".to_owned(),
            "-p".to_owned(),
            "rsia-core".to_owned(),
        ],
    };
    let wire = serde_json::to_string(&command).unwrap();
    assert_eq!(
        wire,
        r#"{"type":"command","argv":["cargo","test","-p","rsia-core"]}"#
    );
    assert!(!wire.contains("\"cwd\""));
    assert_eq!(
        serde_json::from_str::<ResourceSelector>(&wire).unwrap(),
        command
    );
    assert!(
        serde_json::from_str::<ResourceSelector>(
            r#"{"type":"network","host":"example.com","port":443}"#
        )
        .is_err()
    );
    assert!(serde_json::from_str::<ResourceSelector>(r#"{"type":"tool","tool_id":"x"}"#).is_err());
}

#[test]
fn policy_intent_and_narrowing_reasons_round_trip() {
    let intent = PolicyIntent {
        profile: SandboxMode::WorkspaceWrite,
        read_scope: ReadScope::FullDisk,
        approval: ApprovalPolicy::Ask,
    };
    let value = serde_json::to_value(&intent).unwrap();
    assert_keys(&value, &["profile", "read_scope", "approval"]);
    assert_eq!(
        serde_json::from_value::<PolicyIntent>(value).unwrap(),
        intent
    );

    let reasons = vec![
        PolicyNarrowingReason::Ceiling,
        PolicyNarrowingReason::Origin,
        PolicyNarrowingReason::Trust,
        PolicyNarrowingReason::PresetOrRule,
        PolicyNarrowingReason::ReadScopeFallback,
    ];
    let json = serde_json::to_string(&reasons).unwrap();
    assert_eq!(
        serde_json::from_str::<Vec<PolicyNarrowingReason>>(&json).unwrap(),
        reasons
    );
}

#[test]
fn effective_policy_round_trips_and_has_exactly_the_v1_fields() {
    let policy = base_policy();
    let value = serde_json::to_value(&policy).unwrap();
    assert_keys(
        &value,
        &[
            "profile",
            "source",
            "trust",
            "read_scope",
            "actions",
            "resources",
            "approval",
        ],
    );
    let text = serde_json::to_string(&value).unwrap();
    for forbidden in [
        "network",
        "credentials",
        "isolation_requirements",
        "sensitive_excludes",
        "policy_digest",
        "subject",
        "capabilities",
    ] {
        assert!(
            !text.contains(&format!("\"{forbidden}\"")),
            "unexpected key {forbidden}"
        );
    }
    assert_keys(&value["resources"], &["workspace_roots", "denied_paths"]);
    for root in value["resources"]["workspace_roots"].as_array().unwrap() {
        assert_keys(root, &["path", "mode", "primary"]);
    }
    assert_eq!(
        serde_json::from_value::<EffectiveSecurityPolicy>(value).unwrap(),
        policy
    );

    let source: SourceTrust = SourceTrust::LocalInteractive;
    let trust: WorkspaceTrust = WorkspaceTrust::Untrusted;
    assert_eq!(
        serde_json::to_value(source).unwrap(),
        json!("local_interactive")
    );
    assert_eq!(serde_json::to_value(trust).unwrap(), json!("untrusted"));
}

#[test]
fn policy_epoch_and_evaluator_version_are_transparent_integers() {
    assert_eq!(serde_json::to_string(&PolicyEpoch(7)).unwrap(), "7");
    assert_eq!(serde_json::to_string(&EvaluatorVersion(1)).unwrap(), "1");
    assert_eq!(
        serde_json::from_str::<PolicyEpoch>("7").unwrap(),
        PolicyEpoch(7)
    );
    assert_eq!(
        serde_json::from_str::<EvaluatorVersion>("1").unwrap(),
        EvaluatorVersion(1)
    );
    assert!(PolicyEpoch(1) < PolicyEpoch(2));
}

#[test]
fn security_ids_are_ulids_with_the_frozen_error_field() {
    let id: SnapshotId = SnapshotId::parse(SNAPSHOT_ID).unwrap();
    assert_eq!(serde_json::to_value(id).unwrap(), json!(SNAPSHOT_ID));
    assert_eq!(id.to_string(), SNAPSHOT_ID);
    for bad in [
        "",
        "01JCE7Y8Z6QK4M2N8V3T5B9X1",
        "not-a-ulid",
        "01JCE7Y8Z6QK4M2N8V3T5B9X1I",
    ] {
        let error = SnapshotId::parse(bad).unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation_);
        assert_eq!(error.details.unwrap()["field"], json!("snapshot_id"));
    }
    let request = RequestId::parse(REQUEST_ID).unwrap();
    assert_eq!(serde_json::to_value(request).unwrap(), json!(REQUEST_ID));
    let error = RequestId::parse("not-a-ulid").unwrap_err();
    assert_eq!(error.details.unwrap()["field"], json!("request_id"));
}

#[test]
fn request_serde_golden_is_byte_stable_and_round_trips() {
    let request = request_value();
    let wire = format!("{}\n", serde_json::to_string(&request).unwrap());
    assert_eq!(wire, REQUEST_GOLDEN);
    assert_eq!(
        serde_json::from_str::<SecurityRequest>(REQUEST_GOLDEN).unwrap(),
        request
    );
    let value = serde_json::to_value(&request).unwrap();
    assert!(
        value["subject"]
            .as_object()
            .unwrap()
            .contains_key("turn_id")
    );
    assert_eq!(value["subject"]["turn_id"], Value::Null);
}

#[test]
fn request_key_set_has_no_policy_digest_or_v2_fields() {
    let value = serde_json::to_value(request_value()).unwrap();
    assert_keys(
        &value,
        &[
            "request_id",
            "subject",
            "authorizer",
            "required_effects",
            "execution_surface",
            "session_binding",
            "snapshot_id",
            "request_digest",
        ],
    );
    assert!(!value.as_object().unwrap().contains_key("policy_digest"));
    assert!(
        !value
            .as_object()
            .unwrap()
            .contains_key("request_schema_version")
    );
    assert!(!value.as_object().unwrap().contains_key("provenance"));
    assert_keys(&value["required_effects"][0], &["action", "resource"]);
    let effect = value["required_effects"][0].clone();
    assert!(!effect.as_object().unwrap().contains_key("constraints"));
    assert!(!effect.as_object().unwrap().contains_key("audience"));
    assert_keys(
        &value["session_binding"],
        &["approval_root", "workspace_id", "cwd"],
    );
}

#[test]
fn authorization_decision_golden_covers_allow_ask_and_deny() {
    let decisions = decisions_value();
    let wire = format!("{}\n", serde_json::to_string(&decisions).unwrap());
    assert_eq!(wire, DECISIONS_GOLDEN);
    assert_eq!(
        serde_json::from_str::<Vec<AuthorizationDecision>>(DECISIONS_GOLDEN).unwrap(),
        decisions
    );
}

#[test]
fn authorization_verdict_wire_shape_names_the_layer_once() {
    let allow = serde_json::to_value(AuthorizationVerdict::Allow {
        authority: AuthorityRef::Baseline,
        layer: PolicyLayer::Mode,
    })
    .unwrap();
    assert_keys(&allow, &["allow"]);
    assert_keys(&allow["allow"], &["authority", "layer"]);

    let ask = serde_json::to_value(AuthorizationVerdict::Ask {
        layer: PolicyLayer::Rule,
    })
    .unwrap();
    assert_eq!(ask, json!({"ask": {"layer": "rule"}}));
    assert_keys(&ask["ask"], &["layer"]);

    let deny_layer = serde_json::to_value(AuthorizationVerdict::Deny(PolicyDenyReason::Layer(
        PolicyLayer::HardDeny,
    )))
    .unwrap();
    assert_eq!(deny_layer, json!({"deny": {"layer": "hard_deny"}}));
    assert_eq!(
        serde_json::to_value(PolicyDenyReason::ApprovalDenied).unwrap(),
        json!("approval_denied")
    );
    assert_eq!(
        serde_json::to_value(PolicyDenyReason::InvalidEffect).unwrap(),
        json!("invalid_effect")
    );
    assert_eq!(
        serde_json::to_value(PolicyDenyReason::SnapshotMismatch).unwrap(),
        json!("snapshot_mismatch")
    );
    assert_eq!(
        serde_json::to_value(AuthorizationVerdict::Deny(PolicyDenyReason::ApprovalDenied)).unwrap(),
        json!({"deny": "approval_denied"})
    );
}

#[test]
fn authorization_verdict_unknown_wire_values_fail_closed() {
    for bad in [
        r#"{"allow":{"authority":"model","layer":"mode"}}"#,
        r#"{"allow":{"authority":"baseline","layer":"unknown"}}"#,
        r#"{"ask":{"layer":"ceiling_unknown"}}"#,
        r#"{"deny":"grant_revoked"}"#,
        r#"{"deny":{"layer":"nope"}}"#,
        r#"{"other":{}}"#,
    ] {
        assert!(
            serde_json::from_str::<AuthorizationVerdict>(bad).is_err(),
            "expected failure for {bad}"
        );
    }
}

#[test]
fn policy_deny_reason_unknown_wire_values_fail_closed() {
    for bad in [
        r#""other""#,
        r#""grant_revoked""#,
        r#"{"layer":"nope"}"#,
        r#"{"unknown":"x"}"#,
    ] {
        assert!(
            serde_json::from_str::<PolicyDenyReason>(bad).is_err(),
            "expected failure for {bad}"
        );
    }
    for (good, expected) in [
        (
            r#"{"layer":"protected"}"#,
            PolicyDenyReason::Layer(PolicyLayer::Protected),
        ),
        (r#""approval_denied""#, PolicyDenyReason::ApprovalDenied),
        (r#""invalid_effect""#, PolicyDenyReason::InvalidEffect),
        (r#""snapshot_mismatch""#, PolicyDenyReason::SnapshotMismatch),
    ] {
        assert_eq!(
            serde_json::from_str::<PolicyDenyReason>(good).unwrap(),
            expected
        );
    }
}

#[test]
fn authority_ref_unknown_wire_values_fail_closed() {
    for bad in [
        r#""agent""#,
        r#"{"grant":"not-a-ulid"}"#,
        r#"{"one_shot":42}"#,
        r#"{"unknown":"x"}"#,
    ] {
        assert!(
            serde_json::from_str::<AuthorityRef>(bad).is_err(),
            "expected failure for {bad}"
        );
    }
    for (good, expected) in [
        (r#""baseline""#, AuthorityRef::Baseline),
        (
            r#"{"grant":"01JCE7Y8Z6QK4M2N8V3T5B9X1H"}"#,
            AuthorityRef::Grant(grant_id()),
        ),
        (
            r#"{"one_shot":"01JCE7Y8Z6QK4M2N8V3T5B9X1G"}"#,
            AuthorityRef::OneShot(approval_id()),
        ),
    ] {
        let parsed = serde_json::from_str::<AuthorityRef>(good).unwrap();
        assert_eq!(parsed, expected);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), good);
    }
}

#[test]
fn policy_layer_unknown_wire_values_fail_closed() {
    for bad in [r#""unknown""#, r#""deployment""#, r#""HardDeny""#, r#""""#] {
        assert!(serde_json::from_str::<PolicyLayer>(bad).is_err());
    }
    for good in [
        r#""ceiling""#,
        r#""hard_deny""#,
        r#""protected""#,
        r#""mode""#,
        r#""rule""#,
        r#""grant""#,
        r#""one_shot""#,
    ] {
        assert!(serde_json::from_str::<PolicyLayer>(good).is_ok());
    }
}

#[test]
fn snapshot_serde_golden_is_byte_stable_and_round_trips() {
    let snapshot = snapshot_value();
    let wire = format!("{}\n", serde_json::to_string(&snapshot).unwrap());
    assert_eq!(wire, SNAPSHOT_GOLDEN);
    assert_eq!(
        serde_json::from_str::<SecuritySnapshot>(SNAPSHOT_GOLDEN).unwrap(),
        snapshot
    );
    let value = serde_json::to_value(&snapshot).unwrap();
    assert_keys(
        &value,
        &[
            "snapshot_id",
            "subject",
            "policy_epoch",
            "requested_policy",
            "active_policy",
            "policy_digest",
            "evaluator_version",
            "frozen_at",
        ],
    );
    assert!(!value.as_object().unwrap().contains_key("narrowed_reasons"));
    assert!(!value.as_object().unwrap().contains_key("surface_reports"));
    assert!(
        !value["active_policy"]
            .as_object()
            .unwrap()
            .contains_key("policy_digest")
    );
}

#[test]
fn snapshot_view_adds_narrowed_reasons_and_surface_reports_only() {
    let view = SecuritySnapshotView {
        snapshot: snapshot_value(),
        narrowed_reasons: vec![
            PolicyNarrowingReason::Ceiling,
            PolicyNarrowingReason::ReadScopeFallback,
        ],
        surface_reports: Vec::new(),
    };
    let wire = format!("{}\n", serde_json::to_string(&view).unwrap());
    assert_eq!(wire, SNAPSHOT_VIEW_GOLDEN);
    assert_eq!(
        serde_json::from_str::<SecuritySnapshotView>(SNAPSHOT_VIEW_GOLDEN).unwrap(),
        view
    );
    let value = serde_json::to_value(&view).unwrap();
    assert_keys(&value, &["snapshot", "narrowed_reasons", "surface_reports"]);
    assert!(!value.as_object().unwrap().contains_key("coverage_summary"));
    assert!(
        serde_json::from_str::<SecuritySnapshotView>(
            r#"{"snapshot":null,"narrowed_reasons":["unknown"],"surface_reports":[]}"#
        )
        .is_err()
    );
    assert!(serde_json::from_str::<Vec<PolicyNarrowingReason>>(r#"["unknown"]"#).is_err());
}

#[test]
fn policy_digest_and_request_digest_alias_blob_ref() {
    let policy_digest: PolicyDigest = digest(POLICY_DIGEST);
    let request_digest: RequestDigest = policy_digest.clone();
    assert_eq!(
        serde_json::to_value(&request_digest).unwrap(),
        json!(POLICY_DIGEST)
    );
    assert_eq!(
        serde_json::from_value::<PolicyDigest>(json!(POLICY_DIGEST)).unwrap(),
        policy_digest
    );
    assert!(BlobRef::parse(&POLICY_DIGEST.to_uppercase()).is_err());
    assert!(BlobRef::parse(&POLICY_DIGEST[..63]).is_err());
}

#[test]
fn owned_types_have_no_placeholder_or_foreign_fields() {
    assert_keys(
        &serde_json::to_value(subject(None)).unwrap(),
        &["agent_id", "session_id", "turn_id"],
    );
    assert_keys(
        &serde_json::to_value(ResourceSelector::Path {
            path: "/a".to_owned(),
            access: PathAccess::Read,
        })
        .unwrap(),
        &["type", "path", "access"],
    );
    assert_keys(
        &serde_json::to_value(ResourceSelector::Command {
            argv: vec!["ls".to_owned()],
        })
        .unwrap(),
        &["type", "argv"],
    );
    assert_keys(
        &serde_json::to_value(PolicyIntent {
            profile: SandboxMode::ReadOnly,
            read_scope: ReadScope::Scoped,
            approval: ApprovalPolicy::Never,
        })
        .unwrap(),
        &["profile", "read_scope", "approval"],
    );
    assert_keys(
        &serde_json::to_value(decision(AuthorizationVerdict::Allow {
            authority: AuthorityRef::Baseline,
            layer: PolicyLayer::Mode,
        }))
        .unwrap(),
        &["verdict", "snapshot_id", "policy_digest", "policy_epoch"],
    );
    assert_keys(
        &serde_json::to_value(&base_policy().resources).unwrap(),
        &["workspace_roots", "denied_paths"],
    );

    let mut keys = BTreeSet::new();
    for value in [
        serde_json::to_value(request_value()).unwrap(),
        serde_json::to_value(snapshot_value()).unwrap(),
        serde_json::to_value(base_policy()).unwrap(),
        serde_json::to_value(decisions_value()).unwrap(),
    ] {
        collect_keys(&value, &mut keys);
    }
    for forbidden in [
        "network",
        "credentials",
        "isolation_requirements",
        "impact_summary",
        "provenance",
        "provenance_summary",
        "policy_inputs_snapshot",
        "audience",
        "constraints",
    ] {
        assert!(
            !keys.contains(forbidden),
            "unexpected placeholder key {forbidden}"
        );
    }
}

#[test]
fn security_snapshot_and_snapshot_view_are_distinct_layers() {
    let snapshot = snapshot_value();
    let view = SecuritySnapshotView {
        snapshot: snapshot.clone(),
        narrowed_reasons: vec![PolicyNarrowingReason::Origin],
        surface_reports: Vec::new(),
    };
    let parsed =
        serde_json::from_str::<SecuritySnapshotView>(&serde_json::to_string(&view).unwrap())
            .unwrap();
    assert_eq!(parsed.snapshot, snapshot);
    assert_eq!(parsed.narrowed_reasons, vec![PolicyNarrowingReason::Origin]);
    assert!(serde_json::from_str::<PolicyNarrowingReason>(r#""mode""#).is_err());
    assert!(serde_json::from_str::<PolicyLayer>(r#""read_scope_fallback""#).is_err());
}

#[test]
fn policy_mode_enums_reuse_protocol_types_without_duplicates() {
    let policy = EffectiveSecurityPolicy {
        profile: SandboxMode::ReadOnly,
        source: SourceTrust::Subagent,
        trust: WorkspaceTrust::Trusted,
        read_scope: ReadScope::Scoped,
        actions: vec![Action::FsRead],
        resources: ResourcePolicy {
            workspace_roots: vec![WorkspaceRootView {
                path: "/tmp".to_owned(),
                mode: RootMode::Ro,
                primary: false,
            }],
            denied_paths: Vec::new(),
        },
        approval: ApprovalPolicy::Never,
    };
    let value = serde_json::to_value(&policy).unwrap();
    assert_eq!(value["profile"], json!("read_only"));
    assert_eq!(value["approval"], json!("never"));
    assert_eq!(value["trust"], json!("trusted"));
    assert_eq!(
        value["resources"]["workspace_roots"][0]["mode"],
        json!("ro")
    );
    let intent = PolicyIntent {
        profile: SandboxMode::DangerFullAccess,
        read_scope: ReadScope::FullDisk,
        approval: ApprovalPolicy::Always,
    };
    assert_eq!(
        serde_json::to_value(&intent).unwrap()["profile"],
        json!("danger_full_access")
    );
    let selector = ResourceSelector::Path {
        path: "/tmp".to_owned(),
        access: PathAccess::Write,
    };
    assert_eq!(
        serde_json::to_value(&selector).unwrap()["access"],
        json!("write")
    );
}

#[test]
fn request_id_does_not_replace_the_jsonrpc_request_id() {
    let rpc_string: RpcRequestId = serde_json::from_str(r#""req-01""#).unwrap();
    assert_eq!(rpc_string, RpcRequestId::String("req-01".to_owned()));
    let rpc_number: RpcRequestId = serde_json::from_str("42").unwrap();
    assert_eq!(rpc_number, RpcRequestId::Number(42));
    assert_eq!(serde_json::to_string(&rpc_number).unwrap(), "42");

    let security = RequestId::parse(REQUEST_ID).unwrap();
    assert_eq!(security.to_string(), REQUEST_ID);
    assert_eq!(
        serde_json::to_string(&security).unwrap(),
        format!("\"{REQUEST_ID}\"")
    );
    assert!(RequestId::parse("42").is_err());
    assert_ne!(
        std::any::type_name::<RpcRequestId>(),
        std::any::type_name::<RequestId>()
    );
}
