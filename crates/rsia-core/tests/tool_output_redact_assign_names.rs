#![allow(dead_code, unused_imports)]
//! The assignment rule meets real credential names (spec 46.1 §4.4, AC-1/AC-3/AC-4).
//!
//! `POSITIVES` and `NEGATIVES` are the spec's fixture tables copied verbatim.
//! `V1_ASSIGN` is the rule this bump replaced, inlined so the change cannot
//! silently move in both directions at once: if v2 drifts, the v1 count moves
//! too and this file fails.

use regex::Regex;
use rsia_core::tools::output::{default_policy, process, redact};
use rsia_extension::tool::output::{
    CaptureEdge, CaptureFacts, DEFAULT_MAX_BYTES, DEFAULT_MAX_CAPTURE_BYTES, DigestScope,
    OutputLimits, RedactionKind, RedactionMode, Retention, SourceKind,
};

/// The v1 assignment rule, inlined so the bump cannot silently change it.
const V1_ASSIGN: &str = r#"(?i)(?:^|[^A-Za-z0-9_])(api_key|apikey|access_token|refresh_token|client_secret|password|passwd|secret|token|credential|private_key)(["']?\s*[:=]\s*["']?)([^\s"',}]{4,})"#;

/// The 12 positives from spec §4.4.
const POSITIVES: &[&str] = &[
    "DB_PASSWORD=hunter2",
    "PASSWORD=123456",
    "GITHUB_TOKEN=abc123xyz",
    "STRIPE_SECRET=sk_live_9",
    "MY_ACCESS_TOKEN=tok-abc-123",
    r#""password": "p@ssw0rd""#,
    "export PASSWORD=abc123",
    "OPENAI_API_KEY=abcdef123456",
    "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI",
    "MY_SECRET_KEY=k3y-value-99",
    "SSH_PRIVATE_KEY=abc12345",
    "ANTHROPIC_API_KEY=sk-ant-0123456",
];

/// The 9 negatives from spec §4.4.
const NEGATIVES: &[&str] = &[
    "max_tokens=4096",
    "token_budget=8192",
    "secret_policy=strict",
    "tokenizer=bert-base-uncased",
    "secretary=alice",
    "sort_key=asc",
    "password_hash=abc123",
    "db_password_len=12",
    "API_KEY_ID=AKIA1234",
];

#[test]
fn every_real_name_is_masked_and_the_key_name_survives() {
    for input in POSITIVES {
        let out = redact(
            input,
            &default_policy(SourceKind::SecretFile, RedactionMode::Sentinel),
        )
        .expect("the ruleset compiles");
        assert_eq!(
            out.text.matches("[[redacted:assign.credential]]").count(),
            1,
            "{input} -> {}",
            out.text
        );
        assert_eq!(out.hits.len(), 1, "{input}");
        assert_eq!(out.hits[0].rule_id, "assign.credential");
        assert_eq!(out.hits[0].kind, RedactionKind::Assignment);
        assert_eq!(out.hits[0].count, 1, "{input}");
        // The key name is outside the replaced span, so the agent can still see
        // which setting exists. Assert a non-empty key so the check cannot pass
        // on `contains("")`.
        let key = input
            .split(['=', ':'])
            .next()
            .expect("every fixture has a key")
            .trim_matches(|c| c == '"' || c == ' ');
        assert!(!key.is_empty(), "{input} has no key to preserve");
        assert!(out.text.contains(key), "{input} -> {}", out.text);
    }
}

#[test]
fn measurement_and_wrong_word_names_are_never_masked() {
    for input in NEGATIVES {
        let out = redact(
            input,
            &default_policy(SourceKind::Terminal, RedactionMode::Mask),
        )
        .expect("the ruleset compiles");
        assert_eq!(out.text, *input, "{input}");
        assert!(out.hits.is_empty(), "{input}");
    }
}

#[test]
fn the_v1_rule_still_hits_only_three_of_the_twelve() {
    let v1 = Regex::new(V1_ASSIGN).expect("the frozen v1 rule compiles");
    let hits: Vec<&str> = POSITIVES
        .iter()
        .filter(|input| v1.is_match(input))
        .copied()
        .collect();
    assert_eq!(hits.len(), 3, "{hits:?}");
    assert!(hits.iter().any(|hit| hit.starts_with("PASSWORD=")));
    assert!(hits.iter().any(|hit| hit.contains(r#""password": "#)));
    assert!(hits.iter().any(|hit| hit.starts_with("export PASSWORD=")));
}

#[test]
fn the_allowlist_suppresses_both_branches_by_the_shared_id() {
    let mut policy = default_policy(SourceKind::SecretFile, RedactionMode::Sentinel);
    policy.allowlist = vec!["assign.credential".into()];
    // One A match and one B match in the same text.
    let text = "DB_PASSWORD=hunter2\nMY_SECRET_KEY=k3y-value-99\n";
    let out = redact(text, &policy).expect("an allowlisted policy is still valid");
    assert_eq!(out.text, text, "both branches share the id, so both stop");
    assert!(out.hits.is_empty());
}

#[test]
fn the_metadata_names_version_two_and_the_shared_rule_id() {
    let raw = b"OPENAI_API_KEY=abcdef123456";
    let capture = CaptureFacts {
        bytes_seen: raw.len(),
        bytes_seen_exact: true,
        capture_truncated: false,
        edge: CaptureEdge::Whole,
        digest: "0".repeat(64),
        digest_partial: false,
        digest_scope: DigestScope::CapturedStream,
        selection: None,
    };
    let limits = OutputLimits {
        max_bytes: DEFAULT_MAX_BYTES,
        max_capture_bytes: DEFAULT_MAX_CAPTURE_BYTES,
        max_lines: None,
        retention: Retention::Head,
        lines: None,
    };
    let out = process(
        raw,
        &capture,
        &limits,
        &default_policy(SourceKind::Terminal, RedactionMode::Sentinel),
    )
    .expect("the policy is accepted");
    assert_eq!(out.meta.policy_version, "2");
    assert_eq!(out.meta.redactions.len(), 1);
    assert_eq!(out.meta.redactions[0].rule_id, "assign.credential");
    assert_eq!(out.text, "OPENAI_API_KEY=[[redacted:assign.credential]]");
}
