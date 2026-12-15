#![allow(dead_code, unused_imports)]
//! p53 acceptance for the model-visible policy context and the high-risk
//! audit event (spec 53 §4.4, §4.5).
//!
//! The policy segment states the effective mode, enforcement, and backend, and
//! carries the fixed denial guidance. The frozen safety preamble and base
//! prompt never carry that guidance, and an `allow_unavailable` audit event
//! keeps the turn and session ids that make it traceable.

use rsia_core::context::turn_context::builtin::{
    BASE_PROMPT, PolicyContextContributor, SAFETY_PREAMBLE,
};
use rsia_core::sandbox::{
    DimensionState, NetworkEgress, SandboxAuditEvent, SandboxAuditKind, SandboxBackend,
    SandboxFacts, text,
};
use rsia_extension::{ContextContributor, ContextRequest, SegmentKind};
use rsia_protocol::{ApprovalPolicy, PresetId, SandboxMode, SessionId, TurnId, WorkspaceId};

#[test]
fn the_policy_segment_states_mode_egress_and_backend() {
    let contributor =
        PolicyContextContributor::new(SandboxMode::WorkspaceWrite, ApprovalPolicy::Ask, "code")
            .with_sandbox_facts(Some(SandboxFacts {
                mode: SandboxMode::WorkspaceWrite,
                enforcement: rsia_extension::SandboxEnforcement::Full,
                backend: SandboxBackend::Bubblewrap,
                files: DimensionState::Full,
                network_egress: NetworkEgress::Deny,
                proxy_hosts: None,
            }));
    let request = ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        0,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/w",
    );
    let segments = contributor.contribute(&request).unwrap();
    let policy = segments
        .iter()
        .find(|segment| segment.kind == SegmentKind::PolicyContext)
        .unwrap();
    assert!(policy.content.contains("workspace_write"));
    assert!(policy.content.contains("files: isolated"));
    assert!(policy.content.contains("network: isolated"));
    assert!(policy.content.contains("bubblewrap"));
    assert!(policy.content.contains("covers shell only") || policy.content.contains("only shell"));
    assert!(policy.content.contains(text::SANDBOX_DENIAL_GUIDANCE));
}

#[test]
fn an_allow_turn_states_files_and_network_separately() {
    let line = text::sandbox_block(&SandboxFacts {
        mode: SandboxMode::WorkspaceWrite,
        enforcement: rsia_extension::SandboxEnforcement::Partial,
        backend: SandboxBackend::Seatbelt,
        files: DimensionState::Full,
        network_egress: NetworkEgress::Allow,
        proxy_hosts: None,
    });
    assert!(line.contains("files: isolated"));
    assert!(line.contains("network: not isolated (policy: allow)"));
    assert!(line.contains("backend: seatbelt"));
    assert!(!line.contains("enforcement:"));
}

#[test]
fn a_degraded_files_dimension_is_not_isolated_even_when_egress_is_allowed() {
    let line = text::sandbox_block(&SandboxFacts {
        mode: SandboxMode::WorkspaceWrite,
        enforcement: rsia_extension::SandboxEnforcement::Partial,
        backend: SandboxBackend::Seatbelt,
        files: DimensionState::Partial,
        network_egress: NetworkEgress::Allow,
        proxy_hosts: None,
    });
    assert!(line.contains("files: not isolated"));
    assert!(line.contains("network: not isolated (policy: allow)"));
}

#[test]
fn a_deny_turn_states_network_isolated() {
    let line = text::sandbox_block(&SandboxFacts {
        mode: SandboxMode::WorkspaceWrite,
        enforcement: rsia_extension::SandboxEnforcement::Full,
        backend: SandboxBackend::Seatbelt,
        files: DimensionState::Full,
        network_egress: NetworkEgress::Deny,
        proxy_hosts: None,
    });
    assert!(line.contains("files: isolated"));
    assert!(line.contains("network: isolated"));
    assert!(line.contains("backend: seatbelt"));
}

#[test]
fn a_container_posture_never_claims_rsia_enforced_isolation() {
    let line = text::sandbox_block(&SandboxFacts {
        mode: SandboxMode::WorkspaceWrite,
        enforcement: rsia_extension::SandboxEnforcement::Partial,
        backend: SandboxBackend::DockerRuntime,
        files: DimensionState::Partial,
        network_egress: NetworkEgress::Deny,
        proxy_hosts: None,
    });
    assert_eq!(
        line,
        "- sandbox: workspace_write; files: not isolated by rsia; network: not isolated by rsia; \
         backend: docker_runtime (boundary established by the deployment); covers shell only"
    );
}

fn policy_content(egress: NetworkEgress) -> String {
    let contributor =
        PolicyContextContributor::new(SandboxMode::WorkspaceWrite, ApprovalPolicy::Ask, "code")
            .with_sandbox_facts(Some(SandboxFacts {
                mode: SandboxMode::WorkspaceWrite,
                enforcement: rsia_extension::SandboxEnforcement::Partial,
                backend: SandboxBackend::Seatbelt,
                files: DimensionState::Full,
                network_egress: egress,
                proxy_hosts: None,
            }));
    let request = ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        0,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/w",
    );
    contributor
        .contribute(&request)
        .unwrap()
        .into_iter()
        .find(|segment| segment.kind == SegmentKind::PolicyContext)
        .unwrap()
        .content
}

#[test]
fn an_allow_turn_carries_network_guidance_and_a_deny_turn_carries_denial_guidance() {
    let allow = policy_content(NetworkEgress::Allow);
    assert!(allow.contains("not a sandbox denial"));
    assert!(!allow.contains(text::SANDBOX_DENIAL_GUIDANCE));
    let deny = policy_content(NetworkEgress::Deny);
    assert!(deny.contains(text::SANDBOX_DENIAL_GUIDANCE));
}

#[test]
fn the_frozen_system_prompts_do_not_carry_sandbox_guidance() {
    assert!(!SAFETY_PREAMBLE.contains(text::SANDBOX_DENIAL_GUIDANCE));
    assert!(!SAFETY_PREAMBLE.contains(text::SANDBOX_NETWORK_GUIDANCE));
    assert!(!SAFETY_PREAMBLE.contains("sandbox enforcement"));
    assert!(!BASE_PROMPT.contains(text::SANDBOX_DENIAL_GUIDANCE));
    assert!(!BASE_PROMPT.contains(text::SANDBOX_NETWORK_GUIDANCE));
}

#[test]
fn the_denial_text_is_a_fixed_english_constant() {
    assert!(text::SANDBOX_DENIAL_GUIDANCE.contains("sandbox"));
    // The brief's fixed constant says "denies"; this asserts the denial
    // subject rather than a mismatched tense.
    assert!(text::SANDBOX_DENIAL_GUIDANCE.contains("denies"));
    assert!(text::SANDBOX_DENIAL_GUIDANCE.contains("do not"));
}

#[test]
fn allow_unavailable_audit_carries_the_required_facts() {
    let event = SandboxAuditEvent {
        kind: SandboxAuditKind::AllowUnavailable,
        requested: rsia_core::sandbox::BackendPreference::Auto,
        selected: SandboxBackend::None,
        reasons: vec!["launcher_missing".to_owned()],
        turn_id: Some(rsia_protocol::TurnId::new()),
        session_id: Some(rsia_protocol::SessionId::new()),
        profile: Some(rsia_core::config::SecurityProfile::WorkspaceWrite),
    };
    assert_eq!(event.kind, SandboxAuditKind::AllowUnavailable);
    assert!(event.turn_id.is_some() && event.session_id.is_some());
    assert_eq!(
        event.profile,
        Some(rsia_core::config::SecurityProfile::WorkspaceWrite)
    );
}

#[test]
fn the_proxy_line_keeps_the_frozen_shape_and_counts_hosts() {
    let line = text::sandbox_block(&SandboxFacts {
        mode: SandboxMode::WorkspaceWrite,
        enforcement: rsia_extension::SandboxEnforcement::Partial,
        backend: SandboxBackend::Seatbelt,
        files: DimensionState::Full,
        network_egress: NetworkEgress::Proxy,
        proxy_hosts: Some(3),
    });
    assert_eq!(
        line,
        "- sandbox: workspace_write; files: isolated; network: restricted to a proxy allowlist (3 hosts); backend: seatbelt; covers shell only"
    );
}

#[test]
fn the_proxy_guidance_is_policy_denial_wording() {
    let contributor =
        PolicyContextContributor::new(SandboxMode::WorkspaceWrite, ApprovalPolicy::Ask, "code")
            .with_sandbox_facts(Some(SandboxFacts {
                mode: SandboxMode::WorkspaceWrite,
                enforcement: rsia_extension::SandboxEnforcement::Partial,
                backend: SandboxBackend::Seatbelt,
                files: DimensionState::Full,
                network_egress: NetworkEgress::Proxy,
                proxy_hosts: Some(1),
            }));
    let request = ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        0,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/w",
    );
    let policy = contributor
        .contribute(&request)
        .unwrap()
        .into_iter()
        .find(|segment| segment.kind == SegmentKind::PolicyContext)
        .unwrap();
    assert!(policy.content.contains(text::SANDBOX_PROXY_GUIDANCE));
    assert!(!policy.content.contains(text::SANDBOX_NETWORK_GUIDANCE));
}
