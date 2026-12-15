#![allow(dead_code, unused_imports)]
//! Redaction ruleset acceptance tests (spec 46, Task 3).

use rsia_core::tools::output::{default_policy, redact};
use rsia_extension::tool::output::*;

#[test]
fn prefix_secret_next_to_chinese_is_replaced() {
    let out = redact(
        "前sk-abcdefghijklmnop后",
        &default_policy(SourceKind::Terminal, RedactionMode::Mask),
    )
    .unwrap();
    assert_eq!(out.text, "前***后");
    assert_eq!(out.hits.len(), 1);
    assert_eq!(out.hits[0].rule_id, "prefix.openai");
    assert_eq!(out.hits[0].kind, RedactionKind::Prefix);
    assert_eq!(out.hits[0].count, 1);
}

#[test]
fn ansi_control_and_zero_width_do_not_hide_a_prefix() {
    let text = "\x1b[31msk-\u{200b}abcdefghijklmnop\x1b[0m";
    let out = redact(
        text,
        &default_policy(SourceKind::Terminal, RedactionMode::Mask),
    )
    .unwrap();
    assert!(!out.text.contains("sk-"));
    assert!(!out.text.contains("abcdefghijklmnop"));
    assert_eq!(out.hits[0].count, 1);
}

#[test]
fn authorization_keeps_the_header_name_and_scheme() {
    let out = redact(
        "Authorization: Bearer sk-abcdefghijklmnop",
        &default_policy(SourceKind::Terminal, RedactionMode::Mask),
    )
    .unwrap();
    assert_eq!(out.text, "Authorization: Bearer ***");
}

#[test]
fn private_key_block_is_one_hit_and_beats_lower_priority_rules() {
    let text =
        "-----BEGIN RSA PRIVATE KEY-----\nsk-abcdefghijklmnop\n-----END RSA PRIVATE KEY-----";
    let out = redact(
        text,
        &default_policy(SourceKind::Terminal, RedactionMode::Mask),
    )
    .unwrap();
    assert_eq!(out.hits.len(), 1);
    assert_eq!(out.hits[0].rule_id, "pem.private_key");
    assert!(!out.text.contains("PRIVATE KEY"));
}

#[test]
fn jwt_and_url_userinfo_replace_only_the_credential() {
    let text = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature postgres://user:pass@db.local/x";
    let out = redact(
        text,
        &default_policy(SourceKind::Terminal, RedactionMode::Mask),
    )
    .unwrap();
    assert!(out.text.starts_with("*** "));
    assert!(out.text.contains("postgres://***@db.local/x"));
    assert!(!out.text.contains("user:pass"));
}

#[test]
fn file_read_skips_assignment_and_uses_sentinel_for_prefixes() {
    let text = "MAX_TOKENS=100 {\"token\":\"fixture-value\"} sk-abcdefghijklmnop";
    let out = redact(
        text,
        &default_policy(SourceKind::FileRead, RedactionMode::Mask),
    )
    .unwrap();
    assert!(out.text.contains("MAX_TOKENS=100"));
    assert!(out.text.contains("{\"token\":\"fixture-value\"}"));
    assert!(out.text.contains("[[redacted:prefix.openai]]"));
}

#[test]
fn secret_file_enables_assignment_with_sentinel() {
    let out = redact(
        "api_key=abcdef1234",
        &default_policy(SourceKind::SecretFile, RedactionMode::Mask),
    )
    .unwrap();
    assert_eq!(out.text, "api_key=[[redacted:assign.credential]]");
}

#[test]
fn terminal_honours_sentinel_and_off_disables_every_rule() {
    let sentinel = redact(
        "sk-abcdefghijklmnop",
        &default_policy(SourceKind::Terminal, RedactionMode::Sentinel),
    )
    .unwrap();
    assert_eq!(sentinel.text, "[[redacted:prefix.openai]]");
    let off = redact(
        "sk-abcdefghijklmnop",
        &default_policy(SourceKind::Terminal, RedactionMode::Off),
    )
    .unwrap();
    assert_eq!(off.text, "sk-abcdefghijklmnop");
    assert!(off.hits.is_empty());
}

#[test]
fn allowlist_skips_exactly_the_named_rule() {
    let mut p = default_policy(SourceKind::Terminal, RedactionMode::Mask);
    p.allowlist = vec!["prefix.openai".into()];
    let out = redact("sk-abcdefghijklmnop ghp_abcdefghijklmnopqrst", &p).unwrap();
    assert!(out.text.contains("sk-abcdefghijklmnop"));
    assert!(!out.text.contains("ghp_abcdefghijklmnopqrst"));
}

#[test]
fn adjacent_secrets_are_both_found() {
    let out = redact(
        "sk-abcdefghijklmnop,sk-zyxwvutsrqponmlk",
        &default_policy(SourceKind::Terminal, RedactionMode::Mask),
    )
    .unwrap();
    assert_eq!(out.hits[0].count, 2);
    assert_eq!(out.text.matches("***").count(), 2);
}
