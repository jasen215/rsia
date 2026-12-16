#![allow(dead_code, unused_imports)]
use rsia_core::sandbox::{
    BackendPreference, NetworkEgress, NetworkOnDenied, SandboxTable, preset_sandbox,
};
use rsia_protocol::ErrorCode;

fn base() -> SandboxTable {
    let document: toml::Value = toml::from_str(
        "[sandbox]\nbackend = \"seatbelt\"\nprobe_timeout_ms = 1500\nrequire_full_for = [\"shell.exec\"]\n\
         [sandbox.network]\negress = \"proxy\"\n\
         [sandbox.network.policy]\nallow = [\"a.example\"]\non_denied = \"ask\"\n",
    )
    .unwrap();
    document.get("sandbox").unwrap().clone().try_into().unwrap()
}

fn document(text: &str) -> toml::Value {
    toml::from_str(text).unwrap()
}

#[test]
fn an_absent_section_means_no_snapshot() {
    assert!(
        preset_sandbox(&base(), &document(""), "presets.p1")
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_overlay_inherits_every_unwritten_field() {
    let config = preset_sandbox(
        &base(),
        &document("[sandbox.network.policy]\nallow = [\"b.example\"]\n"),
        "presets.p1",
    )
    .unwrap()
    .unwrap();
    assert_eq!(config.backend, BackendPreference::Seatbelt);
    assert_eq!(config.probe_timeout_ms, 1500);
    assert_eq!(config.network_egress, NetworkEgress::Proxy);
    let policy = config.policy.expect("proxy policy");
    assert_eq!(policy.allow, vec!["b.example".to_owned()]);
    assert_eq!(policy.on_denied, NetworkOnDenied::Ask);
}

#[test]
fn a_non_proxy_egress_drops_the_inherited_policy() {
    let config = preset_sandbox(
        &base(),
        &document("[sandbox.network]\negress = \"deny\"\n"),
        "presets.p1",
    )
    .unwrap()
    .unwrap();
    assert_eq!(config.network_egress, NetworkEgress::Deny);
    assert!(config.policy.is_none());
}

#[test]
fn an_explicit_policy_with_a_non_proxy_egress_is_rejected() {
    let error = preset_sandbox(
        &base(),
        &document(
            "[sandbox.network]\negress = \"deny\"\n[sandbox.network.policy]\nallow = [\"b.example\"]\n",
        ),
        "presets.p1",
    )
    .unwrap_err();
    assert_eq!(error.field(), Some("presets.p1.sandbox.network.policy"));
}

#[test]
fn an_unknown_top_level_key_is_config_invalid_at_the_preset_path() {
    let error = preset_sandbox(&base(), &document("[other]\nx = 1\n"), "presets.p1").unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert_eq!(error.field(), Some("presets.p1"));
}

#[test]
fn a_bad_tool_id_names_the_preset_key_path() {
    let error = preset_sandbox(
        &base(),
        &document("[sandbox]\nrequire_full_for = [\"nope\"]\n"),
        "presets.p1",
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert_eq!(error.field(), Some("presets.p1.sandbox.require_full_for"));
}

#[test]
fn a_zero_timeout_names_the_preset_key_path() {
    let error = preset_sandbox(
        &base(),
        &document("[sandbox]\nprobe_timeout_ms = 0\n"),
        "presets.p1",
    )
    .unwrap_err();
    assert_eq!(error.field(), Some("presets.p1.sandbox.probe_timeout_ms"));
}
