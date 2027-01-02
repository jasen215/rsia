#![allow(dead_code, unused_imports)]
//! Derived allow entries from operator configuration (spec 167).

use std::net::IpAddr;

use rsia_core::sandbox::proxy::{ProxyDecision, ProxyDenialReason, ProxyMatcher};
use rsia_core::sandbox::{NetworkEgress, NetworkOnDenied, NetworkPolicy, SandboxConfig};
use rsia_provider::config::{DerivedShape, derived_allow, load_deployment};

const CONFIG: &str = r#"
[[providers]]
provider_id = "example"
kind = "openai_compatible"
base_url = "https://api.example.test/v1"

[[providers.models]]
model = "example-1"
context_window = 128000
max_output_tokens = 1024

[[mcp.servers]]
name = "local"
command = ["uvx", "some-server"]

[[mcp.servers]]
name = "remote"
url = "http://127.0.0.1:8766/mcp"

[channels.telegram.tlg]
agent_id = "agent-a"
workspace_id = "demo"
bot_token_ref = "keychain:channel-telegram-tlg"

[channels.feishu.rsia]
agent_id = "agent-a"
workspace_id = "demo"
app_id = "cli_test"
app_secret_ref = "keychain:channel-feishu-rsia"
"#;

fn load(text: &str) -> rsia_core::config::DeploymentConfig {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), text).unwrap();
    load_deployment(dir.path()).unwrap()
}

#[test]
fn providers_mcp_and_channels_derive_exact_hosts_with_sources() {
    let entries = derived_allow(&load(CONFIG));
    let got: Vec<(&str, &str, DerivedShape)> = entries
        .iter()
        .map(|entry| (entry.host.as_str(), entry.source.as_str(), entry.shape))
        .collect();
    assert_eq!(
        got,
        vec![
            (
                "api.example.test",
                "providers.0.base_url",
                DerivedShape::Host
            ),
            ("127.0.0.1", "mcp.servers.1.url", DerivedShape::IpLiteral),
            (
                "api.telegram.org",
                "DEFAULT_TELEGRAM_API_BASE",
                DerivedShape::Host
            ),
            ("open.feishu.cn", "FEISHU_API_BASE", DerivedShape::Host),
        ]
    );
}

#[test]
fn query_and_fragment_are_discarded_from_the_host() {
    let text = r#"
[[mcp.servers]]
name = "remote"
url = "https://mcp.example.com?token=1"
"#;
    let entries = derived_allow(&load(text));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].host, "mcp.example.com");
    assert_eq!(entries[0].source, "mcp.servers.0.url");
}

#[test]
fn an_explicit_telegram_api_base_uses_its_config_source() {
    let text = r#"
[channels.telegram.tlg]
agent_id = "agent-a"
workspace_id = "demo"
bot_token_ref = "keychain:channel-telegram-tlg"
api_base = "https://tg.example.net"
"#;
    let entries = derived_allow(&load(text));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].host, "tg.example.net");
    assert_eq!(entries[0].source, "channels.telegram.tlg.api_base");
}

#[test]
fn a_stdio_mcp_server_derives_nothing() {
    let text = r#"
[[mcp.servers]]
name = "local"
command = ["uvx", "some-server"]
"#;
    assert!(derived_allow(&load(text)).is_empty());
}

#[test]
fn loopback_targets_derive_exact_ip_literals() {
    let text = r#"
[[providers]]
provider_id = "ollama"
kind = "openai_compatible"
base_url = "http://127.0.0.1:11434/v1"

[[providers.models]]
model = "llama"
context_window = 128000
max_output_tokens = 1024

[[mcp.servers]]
name = "v6"
url = "http://[::1]:8766/mcp"
"#;
    let entries = derived_allow(&load(text));
    assert_eq!(entries[0].host, "127.0.0.1");
    assert_eq!(entries[0].shape, DerivedShape::IpLiteral);
    assert_eq!(entries[1].host, "::1");
    assert_eq!(entries[1].shape, DerivedShape::IpLiteral);
}

#[test]
fn wildcard_and_hostless_urls_are_never_derived() {
    let text = r#"
[[providers]]
provider_id = "wildcard"
kind = "openai_compatible"
base_url = "https://*.example.com/v1"

[[providers.models]]
model = "m"
context_window = 128000
max_output_tokens = 1024

[[providers]]
provider_id = "hostless"
kind = "openai_compatible"
base_url = "http://:8080/v1"

[[providers.models]]
model = "m"
context_window = 128000
max_output_tokens = 1024
"#;
    assert!(derived_allow(&load(text)).is_empty());
}

#[test]
fn derived_hosts_are_deduplicated_across_sources() {
    let text = r#"
[[providers]]
provider_id = "a"
kind = "openai_compatible"
base_url = "https://API.telegram.org/v1"

[[providers.models]]
model = "m"
context_window = 128000
max_output_tokens = 1024

[channels.telegram.tlg]
agent_id = "agent-a"
workspace_id = "demo"
bot_token_ref = "keychain:channel-telegram-tlg"
"#;
    let entries = derived_allow(&load(text));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].host, "api.telegram.org");
    assert_eq!(entries[0].source, "providers.0.base_url");
}

#[test]
fn a_derived_host_does_not_change_the_sandbox_config_hash() {
    let deployment = load(CONFIG);
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy {
            allow: vec!["manual.example.com".to_owned()],
            ..NetworkPolicy::default()
        }),
        ..SandboxConfig::default()
    };
    let before = config.hash();
    let hosts: Vec<String> = derived_allow(&deployment)
        .into_iter()
        .map(|entry| entry.host)
        .collect();
    let merged = config.policy.as_ref().unwrap().merged_with_allow(&hosts);
    assert_eq!(config.hash(), before);
    assert!(merged.allow.contains(&"api.example.test".to_owned()));
}

#[test]
fn a_manual_deny_still_wins_over_a_derived_host() {
    let deployment = load(CONFIG);
    let hosts: Vec<String> = derived_allow(&deployment)
        .into_iter()
        .map(|entry| entry.host)
        .collect();
    let policy = NetworkPolicy {
        deny: vec!["api.example.test".to_owned()],
        on_denied: NetworkOnDenied::Ask,
        ..NetworkPolicy::default()
    };
    let merged = policy.merged_with_allow(&hosts);
    let matcher = ProxyMatcher::new(&merged).unwrap();
    assert_eq!(
        matcher.decide_host_pattern("api.example.test"),
        Some(ProxyDenialReason::Denylist)
    );
    assert_eq!(
        matcher.decide_host_pattern("api.telegram.org"),
        None,
        "a derived public host is allowed without asking"
    );
    assert_eq!(
        matcher.decide_host_pattern("outside.example.net"),
        Some(ProxyDenialReason::Allowlist),
        "a host outside both sets is still an askable miss"
    );
}

#[test]
fn a_derived_private_literal_is_reachable_only_at_that_address() {
    let deployment = load(CONFIG);
    let hosts: Vec<String> = derived_allow(&deployment)
        .into_iter()
        .map(|entry| entry.host)
        .collect();
    let matcher = ProxyMatcher::new(&NetworkPolicy::default().merged_with_allow(&hosts)).unwrap();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    assert_eq!(
        matcher.decide_resolved("127.0.0.1", &[loopback]),
        ProxyDecision::Allowed(loopback)
    );
    let other: IpAddr = "127.0.0.2".parse().unwrap();
    assert_eq!(
        matcher.decide_resolved("127.0.0.2", &[other]),
        ProxyDecision::Denied(ProxyDenialReason::PrivateTarget)
    );
}
