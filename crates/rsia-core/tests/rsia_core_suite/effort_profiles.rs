#![allow(dead_code, unused_imports)]
use std::collections::BTreeSet;

use rsia_core::config::{
    ModelSpec, PRODUCT_EFFORT_PROFILES, ReasoningConfig, ReasoningEffort, ReasoningSource,
    canonical_model_key, effective_reasoning, profile_for,
};

fn spec(model: &str, reasoning: Option<ReasoningConfig>) -> ModelSpec {
    ModelSpec {
        model: model.into(),
        label: None,
        context_window: 8192,
        max_output_tokens: 1024,
        capabilities: None,
        reasoning,
    }
}

#[test]
fn canonical_keys_strip_vendor_prefix_colon_suffix_and_separators() {
    assert_eq!(
        canonical_model_key("  OpenRouter/Anthropic/Claude-Opus-5.5:free "),
        "claude-opus-5-5"
    );
    assert_eq!(canonical_model_key("gpt_5_5"), "gpt-5-5");
    assert_eq!(
        canonical_model_key("claude-opus-4-8-20260101"),
        "claude-opus-4-8-20260101"
    );
    assert_eq!(canonical_model_key(""), "");
}

#[test]
fn a_dash_boundary_prefix_matches_but_a_longer_number_does_not() {
    assert_eq!(
        profile_for("openrouter/anthropic/claude-opus-5.5:free")
            .expect("the normalized id hits the table")
            .effort,
        ReasoningEffort::Low
    );
    assert_eq!(
        profile_for("claude-opus-5-5-20260101")
            .expect("a date suffix keeps the prefix match")
            .effort,
        ReasoningEffort::Low
    );
    assert!(profile_for("gpt-5-50").is_none());
}

#[test]
fn the_longest_profile_key_wins() {
    assert_eq!(
        profile_for("claude-opus-5-5").expect("exact row").model,
        "claude-opus-5-5"
    );
    assert_eq!(
        profile_for("claude-opus-4-8").expect("exact row").model,
        "claude-opus-4-8"
    );
}

#[test]
fn an_unknown_model_has_no_profile() {
    assert!(profile_for("acme-1").is_none());
}

#[test]
fn the_table_keys_are_canonical_lowercase_and_unique() {
    assert_eq!(PRODUCT_EFFORT_PROFILES.len(), 17);
    let mut seen = BTreeSet::new();
    for profile in PRODUCT_EFFORT_PROFILES {
        assert_eq!(
            canonical_model_key(profile.model),
            profile.model,
            "{} is not canonical",
            profile.model
        );
        assert!(
            profile
                .model
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-'),
            "{} has a non-canonical character",
            profile.model
        );
        assert!(!profile.model.ends_with("-latest"), "{}", profile.model);
        assert!(
            !profile
                .model
                .split('-')
                .any(|part| part.len() == 8 && part.bytes().all(|byte| byte.is_ascii_digit())),
            "{} carries a date suffix",
            profile.model
        );
        assert!(seen.insert(profile.model), "duplicate {}", profile.model);
    }
}

#[test]
fn configured_reasoning_wins_over_the_profile() {
    let configured = spec(
        "gpt-5-5",
        Some(ReasoningConfig {
            effort: ReasoningEffort::Off,
            supported: None,
        }),
    );
    let effective = effective_reasoning(&configured).expect("configured effort is effective");
    assert_eq!(effective.effort, ReasoningEffort::Off);
    assert_eq!(effective.source, ReasoningSource::Config);
}

#[test]
fn an_empty_reasoning_block_is_explicit_low_not_the_profile() {
    let empty = spec("gpt-5-5", Some(ReasoningConfig::default()));
    let effective = effective_reasoning(&empty).expect("the empty block is explicit");
    assert_eq!(effective.effort, ReasoningEffort::Low);
    assert_eq!(effective.source, ReasoningSource::Config);
}

#[test]
fn an_unconfigured_profile_model_reports_the_product_source() {
    let effective =
        effective_reasoning(&spec("gpt-5-5", None)).expect("the profile supplies a default");
    assert_eq!(effective.effort, ReasoningEffort::Medium);
    assert_eq!(effective.source, ReasoningSource::Product);
}

#[test]
fn an_unconfigured_unknown_model_stays_unset() {
    assert!(effective_reasoning(&spec("acme-1", None)).is_none());
}
