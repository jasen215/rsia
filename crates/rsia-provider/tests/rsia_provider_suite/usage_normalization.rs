#![allow(dead_code, unused_imports)]
use rsia_provider::usage::normalize_usage;

use crate::support;
use support::tracing_capture::Captured;

#[test]
fn openai_nested_cached_tokens_are_read() {
    let usage = normalize_usage(&serde_json::json!({
        "prompt_tokens": 100,
        "completion_tokens": 10,
        "prompt_tokens_details": {"cached_tokens": 40, "cache_write_tokens": 5}
    }));
    assert_eq!(usage.input_tokens, 100);
    assert_eq!(usage.output_tokens, 10);
    assert_eq!(usage.cache_read_tokens, Some(40));
    assert_eq!(usage.cache_write_tokens, Some(5));
    assert_eq!(usage.prompt_tokens_total(), 100);
}

#[test]
fn openai_top_level_cached_tokens_is_a_fallback() {
    let usage = normalize_usage(&serde_json::json!({
        "prompt_tokens": 100,
        "cached_tokens": 30
    }));
    assert_eq!(usage.cache_read_tokens, Some(30));
    assert_eq!(usage.cache_write_tokens, None);
}

#[test]
fn deepseek_hit_tokens_are_read_and_miss_tokens_are_not_writes() {
    let usage = normalize_usage(&serde_json::json!({
        "prompt_tokens": 90,
        "prompt_cache_hit_tokens": 20,
        "prompt_cache_miss_tokens": 70,
        "completion_tokens": 3
    }));
    assert_eq!(usage.cache_read_tokens, Some(20));
    assert_eq!(usage.cache_write_tokens, None);
}

#[test]
fn responses_input_details_are_read() {
    let usage = normalize_usage(&serde_json::json!({
        "input_tokens": 80,
        "output_tokens": 4,
        "input_tokens_details": {"cached_tokens": 10, "cache_write_tokens": 2}
    }));
    assert_eq!(usage.input_tokens, 80);
    assert_eq!(usage.cache_read_tokens, Some(10));
    assert_eq!(usage.cache_write_tokens, Some(2));
}

#[test]
fn anthropic_input_is_the_sum_of_uncached_and_cache() {
    let usage = normalize_usage(&serde_json::json!({
        "input_tokens": 10,
        "output_tokens": 3,
        "cache_read_input_tokens": 20,
        "cache_creation_input_tokens": 5
    }));
    assert_eq!(usage.input_tokens, 35);
    assert_eq!(usage.prompt_tokens_total(), 35);
    assert_eq!(usage.cache_read_tokens, Some(20));
    assert_eq!(usage.cache_write_tokens, Some(5));
}

#[test]
fn an_absent_cache_field_is_none_not_zero() {
    let usage = normalize_usage(&serde_json::json!({"prompt_tokens": 7, "completion_tokens": 1}));
    assert_eq!(usage.cache_read_tokens, None);
    assert_eq!(usage.cache_write_tokens, None);
}

#[test]
fn contradictory_usage_is_clamped() {
    let captured = Captured::new();
    let usage = captured.scope(|| {
        normalize_usage(&serde_json::json!({
            "prompt_tokens": 10,
            "completion_tokens": 40,
            "prompt_tokens_details": {"cached_tokens": 20},
            "completion_tokens_details": {"reasoning_tokens": 50}
        }))
    });
    assert_eq!(usage.input_tokens, 20);
    assert_eq!(usage.output_tokens, 40);
    assert_eq!(usage.reasoning_tokens, Some(40));
    // AC-3: the contradiction is clamped *and* logged, so an operator can see
    // that a provider reported impossible numbers instead of silently
    // trusting them.
    assert!(
        captured.contains("clamped provider input usage"),
        "the input clamp is logged: {:?}",
        captured.messages()
    );
    assert!(
        captured.contains("clamped provider reasoning usage"),
        "the reasoning clamp is logged: {:?}",
        captured.messages()
    );
}

#[test]
fn responses_preserves_explicit_zero_and_accepts_thinking_tokens() {
    for (details, expected) in [
        (
            serde_json::json!({"reasoning_tokens": 0, "thinking_tokens": 3}),
            Some(0),
        ),
        (
            serde_json::json!({"reasoning_tokens": -1, "thinking_tokens": 3}),
            Some(3),
        ),
        (serde_json::json!({}), None),
    ] {
        let usage = normalize_usage(&serde_json::json!({
            "output_tokens": 4,
            "output_tokens_details": details,
        }));
        assert_eq!(usage.reasoning_tokens, expected);
    }
}
