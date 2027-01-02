#![allow(dead_code, unused_imports)]
use rsia_core::config::{DeploymentConfig, load_deployment};
use rsia_core::sandbox::{
    BackendPreference, KNOWN_TOOL_IDS, NetworkEgress, NetworkOnDenied, NetworkPolicy,
    SandboxConfig, ScratchTmp,
};
use rsia_protocol::ErrorCode;
use rsia_protocol::security::ReadScope;

fn load(text: &str) -> Result<DeploymentConfig, rsia_core::config::ConfigError> {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), text).unwrap();
    load_deployment(dir.path())
}

#[test]
fn an_absent_table_uses_the_spec_defaults() {
    let config = load("").unwrap();
    assert!(config.sandbox.is_none(), "an absent table stays absent");
    let sandbox = SandboxConfig::default();
    assert_eq!(sandbox.backend, BackendPreference::Auto);
    assert_eq!(sandbox.require_full_for, vec!["shell.exec".to_owned()]);
    assert!(!sandbox.allow_unavailable);
    assert!(sandbox.extra_read_paths.is_empty());
    assert!(sandbox.extra_write_paths.is_empty());
    assert_eq!(sandbox.probe_timeout_ms, 2_000);
}

#[test]
fn every_deferred_backend_name_is_accepted() {
    for name in ["landlock", "firejail", "docker"] {
        let text = format!("[sandbox]\nbackend = \"{name}\"\n");
        let config = load(&text).unwrap();
        let resolved = config.sandbox.unwrap().resolve().unwrap();
        assert_eq!(resolved.backend.as_str(), name);
    }
}

#[test]
fn an_unknown_tool_id_is_config_invalid_and_named() {
    let error =
        load("[sandbox]\nrequire_full_for = [\"shell.exec\", \"not.a.tool\"]\n").unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert!(error.message.contains("not.a.tool"), "{}", error.message);
}

#[test]
fn on_denied_defaults_to_deny() {
    let resolved = load("[sandbox.network]\negress = \"proxy\"\n")
        .unwrap()
        .sandbox
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(
        resolved
            .policy
            .expect("proxy egress resolves a policy")
            .on_denied,
        NetworkOnDenied::Deny
    );
}

#[test]
fn ask_is_accepted_only_inside_the_proxy_policy_table() {
    let resolved = load(
        "[sandbox.network]\negress = \"proxy\"\n\n[sandbox.network.policy]\non_denied = \"ask\"\n",
    )
    .unwrap()
    .sandbox
    .unwrap()
    .resolve()
    .unwrap();
    assert_eq!(resolved.policy.unwrap().on_denied, NetworkOnDenied::Ask);
    let error = load("[sandbox.network]\negress = \"allow\"\non_denied = \"ask\"\n").unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
}

#[test]
fn an_unknown_on_denied_value_is_config_invalid() {
    let error = load(
        "[sandbox.network]\negress = \"proxy\"\n\n[sandbox.network.policy]\non_denied = \"prompt\"\n",
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
}

#[test]
fn a_zero_probe_timeout_is_config_invalid() {
    let error = load("[sandbox]\nprobe_timeout_ms = 0\n").unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
}

#[test]
fn an_unknown_key_is_rejected_by_the_table_registry() {
    let error = load("[sandbox]\nbackendd = \"auto\"\n").unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
}

#[test]
fn known_tool_ids_match_the_registered_providers() {
    use rsia_core::tools::fs::{FS_EDIT_ID, FS_LIST_ID, FS_READ_ID, FS_WRITE_ID};
    use rsia_core::tools::shell::SHELL_EXEC_ID;
    use rsia_core::tools::wire::{META_DESCRIBE_ID, META_SEARCH_ID};
    let expected = [
        SHELL_EXEC_ID,
        FS_READ_ID,
        FS_LIST_ID,
        FS_WRITE_ID,
        FS_EDIT_ID,
        META_SEARCH_ID,
        META_DESCRIBE_ID,
    ];
    assert_eq!(KNOWN_TOOL_IDS, expected.as_slice());
}

#[test]
fn the_config_hash_changes_with_a_value() {
    let base = SandboxConfig::default();
    assert_eq!(base.hash(), SandboxConfig::default().hash());
    let mut changed = base.clone();
    changed.probe_timeout_ms = 3_000;
    assert_ne!(base.hash(), changed.hash());
}

#[test]
fn network_egress_defaults_to_deny() {
    let config = load("").unwrap();
    assert!(config.sandbox.is_none(), "an absent table stays absent");
    assert_eq!(SandboxConfig::default().network_egress, NetworkEgress::Deny);
    let config = load("[sandbox]\nbackend = \"auto\"\n").unwrap();
    assert_eq!(
        config.sandbox.unwrap().resolve().unwrap().network_egress,
        NetworkEgress::Deny
    );
}

#[test]
fn network_egress_allow_round_trips() {
    let config = load("[sandbox.network]\negress = \"allow\"\n").unwrap();
    assert_eq!(
        config.sandbox.unwrap().resolve().unwrap().network_egress,
        NetworkEgress::Allow
    );
}

#[test]
fn an_unknown_egress_value_is_config_invalid() {
    let error = load("[sandbox.network]\negress = \"yes\"\n").unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
}

#[test]
fn an_unknown_network_key_is_config_invalid() {
    let error = load("[sandbox.network]\nunknown = 1\n").unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
}

/// An absent table, an empty table, and an explicit `deny` are the same
/// configuration. `ProbeKey` equality follows from the config hash, so the
/// cache cannot see a spurious new key.
#[test]
fn absent_empty_and_explicit_deny_network_tables_resolve_identically() {
    assert!(load("").unwrap().sandbox.is_none(), "absent stays absent");
    let absent = SandboxConfig::default();
    let empty = load("[sandbox.network]\n")
        .unwrap()
        .sandbox
        .unwrap()
        .resolve()
        .unwrap();
    let explicit = load("[sandbox.network]\negress = \"deny\"\n")
        .unwrap()
        .sandbox
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(absent, empty);
    assert_eq!(absent, explicit);
    assert_eq!(absent.hash(), empty.hash());
    assert_eq!(absent.hash(), explicit.hash());
}

#[test]
fn proxy_egress_without_a_subtable_is_an_empty_policy() {
    let resolved = load("[sandbox.network]\negress = \"proxy\"\n")
        .unwrap()
        .sandbox
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(resolved.network_egress, NetworkEgress::Proxy);
    assert_eq!(resolved.policy, Some(NetworkPolicy::default()));
}

#[test]
fn a_policy_subtable_with_another_egress_is_config_invalid() {
    let error = load(
        "[sandbox.network]\negress = \"allow\"\n[sandbox.network.policy]\nallow = [\"github.com\"]\n",
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert_eq!(error.field.as_deref(), Some("sandbox.network.policy"));
}

#[test]
fn proxy_host_patterns_are_lowercased_sorted_and_deduplicated() {
    let resolved = load(
        "[sandbox.network]\negress = \"proxy\"\n[sandbox.network.policy]\nallow = [\"GitHub.com\", \"*.Example.com\", \"github.com\"]\nallow_local_bind = true\n",
    )
    .unwrap()
    .sandbox
    .unwrap()
    .resolve()
    .unwrap();
    let policy = resolved.policy.unwrap();
    assert_eq!(
        policy.allow,
        vec!["*.example.com".to_owned(), "github.com".to_owned()]
    );
    assert!(policy.allow_local_bind);
}

#[test]
fn every_invalid_proxy_host_pattern_is_config_invalid_and_indexed() {
    for entry in [
        "https://example.com",
        "example.com/path",
        "user@example.com",
        "example.com:443",
        "*",
        "**",
        "*.*",
        "*.",
        "a..b",
        "a b",
        "例え.jp",
        "10.0.0.0/8",
        "*.*.com",
        "*10.0.0.1",
    ] {
        let text = format!(
            "[sandbox.network]\negress = \"proxy\"\n[sandbox.network.policy]\nallow = [\"{entry}\"]\n"
        );
        let error = load(&text).unwrap_err();
        assert_eq!(error.code, ErrorCode::ConfigInvalid, "{entry}");
        assert_eq!(
            error.field.as_deref(),
            Some("sandbox.network.policy.allow[0]"),
            "{entry}"
        );
    }
}

#[test]
fn exact_hosts_ip_literals_and_strict_suffixes_are_accepted() {
    let resolved = load(
        "[sandbox.network]\negress = \"proxy\"\n[sandbox.network.policy]\nallow = [\"github.com\", \"127.0.0.1\", \"::1\", \"*.githubusercontent.com\"]\n",
    )
    .unwrap()
    .sandbox
    .unwrap()
    .resolve()
    .unwrap();
    assert_eq!(resolved.policy.unwrap().allow.len(), 4);
}

#[test]
fn scratch_tmp_defaults_to_allow() {
    assert_eq!(SandboxConfig::default().scratch_tmp, ScratchTmp::Allow);
    assert_eq!(ScratchTmp::default(), ScratchTmp::Allow);
    let resolved = load("[sandbox]\n")
        .unwrap()
        .sandbox
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(resolved.scratch_tmp, ScratchTmp::Allow);
    let resolved = load("[sandbox.fs]\n")
        .unwrap()
        .sandbox
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(resolved.scratch_tmp, ScratchTmp::Allow);
}

#[test]
fn scratch_tmp_config_loads_and_rejects() {
    let resolved = load("[sandbox.fs]\nscratch_tmp = \"allow\"\n")
        .unwrap()
        .sandbox
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(resolved.scratch_tmp, ScratchTmp::Allow);
    let resolved = load("[sandbox.fs]\nscratch_tmp = \"deny\"\n")
        .unwrap()
        .sandbox
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(resolved.scratch_tmp, ScratchTmp::Deny);
    let error = load("[sandbox.fs]\nscratch_tmp = \"maybe\"\n").unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    let error = load("[sandbox.fs]\nunknown = 1\n").unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    let error = load("[sandbox]\nfs = 3\n").unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
}

#[test]
fn an_old_sandbox_snapshot_without_scratch_still_loads() {
    let mut json = serde_json::to_value(SandboxConfig::default()).unwrap();
    json.as_object_mut().unwrap().remove("scratch_tmp");
    let back: SandboxConfig = serde_json::from_value(json).unwrap();
    assert_eq!(back.scratch_tmp, ScratchTmp::Allow);
}

#[test]
fn a_scratch_change_moves_the_config_hash() {
    let base = SandboxConfig::default();
    let denied = SandboxConfig {
        scratch_tmp: ScratchTmp::Deny,
        ..SandboxConfig::default()
    };
    assert_ne!(base.hash(), denied.hash());
}

#[test]
fn read_scope_defaults_to_scoped_even_though_the_enum_defaults_to_full_disk() {
    assert_eq!(SandboxConfig::default().read_scope, ReadScope::Scoped);
    // An absent sandbox table stays absent; a present empty table resolves.
    let resolved = load("[sandbox]\n")
        .unwrap()
        .sandbox
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(resolved.read_scope, ReadScope::Scoped);
    assert!(resolved.require_full_for.contains(&"shell.exec".to_owned()));
    assert_eq!(ReadScope::default(), ReadScope::FullDisk);
}

#[test]
fn read_scope_round_trips_the_two_wire_values() {
    for (text, expected) in [
        ("full_disk", ReadScope::FullDisk),
        ("scoped", ReadScope::Scoped),
    ] {
        let resolved = load(&format!("[sandbox.fs]\nread_scope = \"{text}\"\n"))
            .unwrap()
            .sandbox
            .unwrap()
            .resolve()
            .unwrap();
        assert_eq!(resolved.read_scope, expected);
        assert_eq!(
            resolved.read_scope.is_full_disk(),
            expected == ReadScope::FullDisk
        );
    }
}

#[test]
fn an_unknown_read_scope_value_is_config_invalid() {
    let error = load("[sandbox.fs]\nread_scope = \"any\"\n").unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert!(error.message.contains("any"), "{}", error.message);
}

#[test]
fn an_unknown_sandbox_fs_key_is_still_rejected() {
    let error = load("[sandbox.fs]\nread_scope = \"scoped\"\nunknown = 1\n").unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigInvalid);
}

#[test]
fn an_old_sandbox_snapshot_without_read_scope_still_loads() {
    let mut json = serde_json::to_value(SandboxConfig::default()).unwrap();
    json.as_object_mut().unwrap().remove("read_scope");
    let back: SandboxConfig = serde_json::from_value(json).unwrap();
    assert_eq!(back.read_scope, ReadScope::Scoped);
}

#[test]
fn a_read_scope_change_moves_the_config_hash() {
    let base = SandboxConfig::default();
    let full = SandboxConfig {
        read_scope: ReadScope::FullDisk,
        ..SandboxConfig::default()
    };
    assert_ne!(base.hash(), full.hash());
}
