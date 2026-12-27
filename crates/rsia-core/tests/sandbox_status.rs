#![allow(dead_code, unused_imports)]
use rsia_core::sandbox::status::unprobed_view;
use rsia_core::sandbox::status::view_of;
use rsia_core::sandbox::{
    AttemptOutcome, BackendPreference, DimensionState, NetworkEgress, ProbeAttempt, ProbeReport,
    SandboxBackend, SandboxConfig, SandboxDimensions, ScratchTmp,
};
use rsia_protocol::Timestamp;
use rsia_protocol::methods::views::SandboxStatusView;
use rsia_protocol::security::ReadScope;

/// A fully enforced Bubblewrap report, with a recorded attempt.
fn report() -> ProbeReport {
    let dimensions = SandboxDimensions {
        files: DimensionState::Full,
        network: DimensionState::Full,
        sockets: DimensionState::Full,
        process: DimensionState::Full,
    };
    ProbeReport {
        requested: BackendPreference::Auto,
        selected: SandboxBackend::Bubblewrap,
        enforcement: dimensions.enforcement(),
        dimensions,
        attempts: vec![ProbeAttempt {
            backend: SandboxBackend::Bubblewrap,
            outcome: AttemptOutcome::Selected,
            detail: "selftest_passed".to_owned(),
        }],
        fallback: false,
        abi: None,
        kernel: Some("6.1".to_owned()),
        platform: "linux".to_owned(),
        probed_at: Timestamp::from_millis(1),
        config_hash: rsia_protocol::BlobRef::parse(&"0".repeat(64)).unwrap(),
        network_egress: NetworkEgress::Deny,
        bridge: None,
    }
}

fn config_with(scratch_tmp: ScratchTmp, read_scope: ReadScope) -> SandboxConfig {
    SandboxConfig {
        scratch_tmp,
        read_scope,
        ..SandboxConfig::default()
    }
}

#[test]
fn the_status_view_keeps_attempt_details_and_ends_with_the_coverage_flag() {
    let report = report();
    let view = view_of(&report, &config_with(ScratchTmp::Deny, ReadScope::Scoped));
    assert_eq!(
        view.reasons,
        vec!["selftest_passed".to_owned(), "covers_shell_only".to_owned()]
    );
    assert_eq!(
        view.selected,
        rsia_protocol::methods::views::SandboxBackendView::Bubblewrap
    );
}

#[test]
fn the_status_view_carries_the_probed_egress() {
    use rsia_protocol::methods::views::NetworkEgressView;

    let mut report = report();
    report.network_egress = NetworkEgress::Allow;
    assert_eq!(
        view_of(&report, &config_with(ScratchTmp::Deny, ReadScope::Scoped)).network_egress,
        Some(NetworkEgressView::Allow)
    );
}

#[test]
fn the_status_view_carries_the_proxy_egress_without_a_live_endpoint() {
    use rsia_protocol::methods::views::NetworkEgressView;

    let mut report = report();
    report.network_egress = NetworkEgress::Proxy;
    let view = view_of(&report, &config_with(ScratchTmp::Deny, ReadScope::Scoped));
    assert_eq!(view.network_egress, Some(NetworkEgressView::Proxy));
    assert_eq!(view.network_proxy, None);
}

#[test]
fn the_status_view_carries_only_the_bridge_listen_and_ready() {
    let mut report = report();
    report.network_egress = NetworkEgress::Proxy;
    report.bridge = Some(rsia_core::sandbox::BridgeFacts::ready());
    let view = view_of(&report, &config_with(ScratchTmp::Deny, ReadScope::Scoped));
    let proxy = view
        .network_proxy
        .expect("a bridged report names its bridge");
    assert!(!proxy.listening);
    let bridge = proxy.bridge.expect("bridge facts");
    assert_eq!(bridge.listen, "127.0.0.1:3128");
    assert!(bridge.ready);
}

#[test]
fn the_status_view_carries_the_config_read_scope() {
    let report = report();
    let view = view_of(&report, &config_with(ScratchTmp::Deny, ReadScope::FullDisk));
    assert_eq!(view.read_scope, Some(ReadScope::FullDisk));

    let config = SandboxConfig {
        read_scope: ReadScope::FullDisk,
        ..SandboxConfig::default()
    };
    let unprobed = unprobed_view(&config, Timestamp::from_millis(1));
    assert_eq!(unprobed.read_scope, Some(ReadScope::FullDisk));
    let json = serde_json::to_value(&unprobed).unwrap();
    assert_eq!(json["read_scope"], "full_disk");

    let mut legacy = serde_json::to_value(&unprobed).unwrap();
    legacy.as_object_mut().unwrap().remove("read_scope");
    let decoded: SandboxStatusView = serde_json::from_value(legacy).unwrap();
    assert_eq!(decoded.read_scope, None);
}

#[test]
fn a_status_view_without_read_scope_omits_the_key() {
    let config = SandboxConfig::default();
    let mut view = unprobed_view(&config, Timestamp::from_millis(1));
    view.read_scope = None;
    let json = serde_json::to_value(&view).unwrap();
    assert!(json.get("read_scope").is_none());
}
