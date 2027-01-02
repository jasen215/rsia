#![allow(dead_code, unused_imports)]
use std::net::IpAddr;

use rsia_core::sandbox::proxy::{
    ProxyDecision, ProxyDenialReason, ProxyMatcher, format_authority, is_askable_private_target,
};
use rsia_core::sandbox::{NetworkOnDenied, NetworkPolicy};

fn policy(allow: &[&str], deny: &[&str]) -> NetworkPolicy {
    NetworkPolicy {
        allow: allow.iter().map(|entry| (*entry).to_owned()).collect(),
        deny: deny.iter().map(|entry| (*entry).to_owned()).collect(),
        on_denied: NetworkOnDenied::Deny,
        allow_local_bind: false,
    }
    .normalized()
    .unwrap()
}

fn matcher(allow: &[&str], deny: &[&str]) -> ProxyMatcher {
    ProxyMatcher::new(&policy(allow, deny)).unwrap()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn deny_wins_over_allow() {
    let matcher = matcher(&["github.com"], &["github.com"]);
    assert_eq!(
        matcher.decide("github.com", &[]),
        ProxyDecision::Denied(ProxyDenialReason::Denylist)
    );
}

#[test]
fn a_suffix_matches_the_apex_and_every_subdomain() {
    let matcher = matcher(&["*.example.com"], &[]);
    let public = [ip("93.184.216.34")];
    for host in ["example.com", "a.example.com", "a.b.example.com"] {
        assert!(
            matches!(matcher.decide(host, &public), ProxyDecision::Allowed(_)),
            "{host} must be allowed by *.example.com"
        );
    }
    assert_eq!(
        matcher.decide("notexample.com", &public),
        ProxyDecision::Denied(ProxyDenialReason::Allowlist)
    );
}

#[test]
fn a_hostname_outside_the_allowlist_is_refused_without_resolving() {
    let matcher = matcher(&["github.com"], &[]);
    assert_eq!(
        matcher.decide("outside.example", &[]),
        ProxyDecision::Denied(ProxyDenialReason::Allowlist)
    );
}

#[test]
fn the_selftest_probe_host_is_reserved_and_never_asked() {
    // The deny list wins even when the operator explicitly allows the host,
    // so the probe gets a definite 403 under both `deny` and `ask` policies.
    let matcher = matcher(&["rsia-probe.invalid"], &[]);
    assert_eq!(
        matcher.decide("rsia-probe.invalid", &[]),
        ProxyDecision::Denied(ProxyDenialReason::Denylist)
    );
}

#[test]
fn a_private_literal_requires_an_exact_allow_entry() {
    let denied = matcher(&["*.example.com"], &[]);
    assert_eq!(
        denied.decide("10.0.0.1", &[]),
        ProxyDecision::Denied(ProxyDenialReason::PrivateTarget)
    );
    let allowed = matcher(&["10.0.0.1"], &[]);
    assert_eq!(
        allowed.decide("10.0.0.1", &[]),
        ProxyDecision::Allowed(ip("10.0.0.1"))
    );
    assert_eq!(
        allowed.decide("10.0.0.2", &[]),
        ProxyDecision::Denied(ProxyDenialReason::PrivateTarget)
    );
}

#[test]
fn a_hostname_resolving_to_a_private_address_is_refused_even_when_allowed() {
    let matcher = matcher(&["nas.example"], &[]);
    assert_eq!(
        matcher.decide("nas.example", &[ip("192.168.1.5")]),
        ProxyDecision::Denied(ProxyDenialReason::PrivateTarget)
    );
}

#[test]
fn one_private_address_among_public_ones_is_enough_to_refuse() {
    let matcher = matcher(&["mixed.example"], &[]);
    let addrs = [ip("93.184.216.34"), ip("192.168.1.5")];
    assert_eq!(
        matcher.decide("mixed.example", &addrs),
        ProxyDecision::Denied(ProxyDenialReason::PrivateTarget)
    );
}

#[test]
fn link_local_and_metadata_are_never_allowed() {
    for literal in ["169.254.169.254", "169.254.1.1", "fe80::1"] {
        let matcher = matcher(&[literal], &[]);
        assert_eq!(
            matcher.decide(literal, &[]),
            ProxyDecision::Denied(ProxyDenialReason::PrivateTarget),
            "{literal}"
        );
    }
}

#[test]
fn ipv4_mapped_loopback_is_treated_as_loopback() {
    let denied = matcher(&[], &[]);
    assert_eq!(
        denied.decide("::ffff:127.0.0.1", &[]),
        ProxyDecision::Denied(ProxyDenialReason::PrivateTarget)
    );
    let allowed = matcher(&["::ffff:127.0.0.1"], &[]);
    assert_eq!(
        allowed.decide("::ffff:127.0.0.1", &[]),
        ProxyDecision::Allowed(ip("::ffff:127.0.0.1"))
    );
}

#[test]
fn an_empty_allowlist_denies_every_public_target() {
    let matcher = ProxyMatcher::new(&NetworkPolicy::default()).unwrap();
    assert_eq!(
        matcher.decide("github.com", &[ip("93.184.216.34")]),
        ProxyDecision::Denied(ProxyDenialReason::Allowlist)
    );
    assert_eq!(matcher.allow_count(), 0);
}

#[test]
fn reason_codes_are_the_frozen_wire_strings() {
    assert_eq!(ProxyDenialReason::Allowlist.code(), "blocked-by-allowlist");
    assert_eq!(ProxyDenialReason::Denylist.code(), "blocked-by-denylist");
    assert_eq!(
        ProxyDenialReason::PrivateTarget.code(),
        "blocked-by-private-target"
    );
}

#[test]
fn a_session_granted_host_still_cannot_reach_a_private_address() {
    let matcher = ProxyMatcher::new(&policy(&[], &[])).unwrap();
    assert_eq!(
        matcher.decide_granted("nas.example", &[ip("192.168.1.5")]),
        ProxyDecision::Denied(ProxyDenialReason::PrivateTarget)
    );
}

#[test]
fn the_askable_private_set_is_loopback_and_rfc1918_only() {
    let cases: &[(&str, &[&str], bool)] = &[
        ("127.0.0.1", &[], true),
        ("127.1.2.3", &[], true),
        ("::1", &[], true),
        ("::ffff:127.0.0.1", &[], true),
        ("10.0.0.1", &[], true),
        ("172.16.0.1", &[], true),
        ("172.31.255.254", &[], true),
        ("172.32.0.1", &[], false),
        ("192.168.1.5", &[], true),
        ("100.64.0.1", &[], false),
        ("0.0.0.0", &[], false),
        ("0.1.2.3", &[], false),
        ("169.254.169.254", &[], false),
        ("fe80::1", &[], false),
        ("fc00::1", &[], false),
        ("::", &[], false),
        ("93.184.216.34", &[], false),
        ("localhost", &["127.0.0.1", "::1"], true),
        ("LOCALHOST", &["192.168.1.5"], true),
        ("localhost", &["169.254.169.254"], false),
        ("localhost", &["127.0.0.1", "93.184.216.34"], false),
        ("localhost", &[], false),
        ("localhost.", &["127.0.0.1"], false),
        ("localhost.example", &["127.0.0.1"], false),
        ("nas.example", &["192.168.1.5"], false),
    ];
    for (host, addrs, expected) in cases {
        let addrs: Vec<IpAddr> = addrs.iter().map(|addr| ip(addr)).collect();
        assert_eq!(is_askable_private_target(host, &addrs), *expected, "{host}");
    }
}

#[test]
fn an_unlisted_askable_private_literal_is_denied_until_granted() {
    let matcher = matcher(&[], &[]);
    assert_eq!(
        matcher.decide_resolved("10.0.0.1", &[]),
        ProxyDecision::Denied(ProxyDenialReason::PrivateTarget)
    );
    assert_eq!(
        matcher.decide_granted("10.0.0.1", &[]),
        ProxyDecision::Allowed(ip("10.0.0.1"))
    );
}

#[test]
fn a_silent_private_literal_ignores_a_session_grant_but_honours_an_exact_allow() {
    for literal in ["100.64.0.1", "fc00::1", "0.0.0.0"] {
        let granted = matcher(&[], &[]);
        assert_eq!(
            granted.decide_granted(literal, &[]),
            ProxyDecision::Denied(ProxyDenialReason::PrivateTarget),
            "{literal}"
        );
        let allowed = matcher(&[literal], &[]);
        assert_eq!(
            allowed.decide(literal, &[]),
            ProxyDecision::Allowed(ip(literal)),
            "{literal}"
        );
    }
}

#[test]
fn metadata_and_link_local_ignore_allow_and_grant() {
    for literal in ["169.254.169.254", "fe80::1"] {
        let allowed = matcher(&[literal], &[]);
        assert_eq!(
            allowed.decide(literal, &[]),
            ProxyDecision::Denied(ProxyDenialReason::PrivateTarget),
            "{literal}"
        );
        assert_eq!(
            allowed.decide_granted(literal, &[]),
            ProxyDecision::Denied(ProxyDenialReason::PrivateTarget),
            "{literal}"
        );
    }
}

#[test]
fn a_deny_entry_beats_an_exact_allow_literal() {
    let matcher = matcher(&["127.0.0.1"], &["127.0.0.1"]);
    assert_eq!(
        matcher.decide_host_pattern("127.0.0.1"),
        Some(ProxyDenialReason::Denylist)
    );
    assert_eq!(
        matcher.decide_resolved("127.0.0.1", &[]),
        ProxyDecision::Denied(ProxyDenialReason::Denylist)
    );
}

#[test]
fn localhost_is_the_only_hostname_that_may_resolve_into_the_askable_set() {
    let allowed = matcher(&["localhost"], &[]);
    assert_eq!(
        allowed.decide_resolved("localhost", &[ip("127.0.0.1")]),
        ProxyDecision::Allowed(ip("127.0.0.1"))
    );
    let rebinding = matcher(&["nas.example"], &[]);
    assert_eq!(
        rebinding.decide_resolved("nas.example", &[ip("192.168.1.5")]),
        ProxyDecision::Denied(ProxyDenialReason::PrivateTarget)
    );
    assert_eq!(
        rebinding.decide_granted("nas.example", &[ip("192.168.1.5")]),
        ProxyDecision::Denied(ProxyDenialReason::PrivateTarget)
    );
}

#[test]
fn a_granted_localhost_resolves_to_its_loopback_address() {
    let matcher = matcher(&[], &[]);
    assert_eq!(
        matcher.decide_granted("localhost", &[ip("127.0.0.1"), ip("::1")]),
        ProxyDecision::Allowed(ip("127.0.0.1"))
    );
}

#[test]
fn the_protocol_warning_matches_the_core_askable_literals() {
    for literal in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.5",
        "100.64.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "fc00::1",
        "::",
        "93.184.216.34",
    ] {
        assert_eq!(
            rsia_protocol::private_network_warning(literal).is_some(),
            is_askable_private_target(literal, &[]),
            "{literal}"
        );
    }
    assert!(rsia_protocol::private_network_warning("localhost").is_some());
}

#[test]
fn a_session_granted_public_host_resolves_normally() {
    let matcher = ProxyMatcher::new(&policy(&[], &[])).unwrap();
    assert_eq!(
        matcher.decide_granted("api.github.com", &["93.184.216.34".parse().unwrap()]),
        ProxyDecision::Allowed("93.184.216.34".parse().unwrap())
    );
}

#[test]
fn a_session_grant_does_not_bypass_the_deny_list() {
    let matcher = ProxyMatcher::new(&policy(&[], &["*.example.com"])).unwrap();
    assert_eq!(
        matcher.decide_granted("api.example.com", &["93.184.216.34".parse().unwrap()]),
        ProxyDecision::Denied(ProxyDenialReason::Denylist)
    );
}

#[test]
fn an_unlisted_public_literal_is_denied_by_the_allowlist() {
    let matcher = ProxyMatcher::new(&policy(&[], &[])).unwrap();
    assert_eq!(
        matcher.decide_resolved("192.0.2.1", &[]),
        ProxyDecision::Denied(ProxyDenialReason::Allowlist)
    );
}

#[test]
fn merging_derived_entries_is_a_sorted_deduplicated_union() {
    let base = policy(&["api.example.com"], &["blocked.example.com"]);
    let merged = base.merged_with_allow(&[
        "API.EXAMPLE.COM".to_owned(),
        "api.llm.example.cn".to_owned(),
    ]);
    assert_eq!(
        merged.allow,
        vec![
            "api.example.com".to_owned(),
            "api.llm.example.cn".to_owned()
        ]
    );
    assert_eq!(merged.deny, base.deny);
    assert_eq!(merged.on_denied, base.on_denied);
    assert_eq!(merged.allow_local_bind, base.allow_local_bind);
    assert_eq!(
        base.allow,
        vec!["api.example.com".to_owned()],
        "the manual policy is not mutated"
    );
}

#[test]
fn a_wildcard_or_invalid_extra_is_ignored() {
    let base = policy(&[], &[]);
    let merged = base.merged_with_allow(&[
        "*.example.org".to_owned(),
        "not a host".to_owned(),
        "ok.example.org".to_owned(),
    ]);
    assert_eq!(merged.allow, vec!["ok.example.org".to_owned()]);
}

#[test]
fn format_authority_brackets_ipv6_and_keeps_host_port_shape() {
    assert_eq!(format_authority("::1", 443), "[::1]:443");
    assert_eq!(format_authority("github.com", 443), "github.com:443");
    assert_eq!(format_authority("127.0.0.1", 8080), "127.0.0.1:8080");
}
