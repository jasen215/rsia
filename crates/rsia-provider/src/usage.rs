//! Provider usage normalization across dialects (spec 35.1 §3.4).
//!
//! `input_tokens` is always the cache-inclusive prompt total. Cache fields are
//! optional: a provider that does not report them yields `None`, never `0`.

use rsia_extension::Usage;
use serde_json::Value;

/// Normalizes a complete provider usage report.
pub fn normalize_usage(usage: &Value) -> Usage {
    let (mut usage, _) = read_usage(usage);
    reconcile_usage(&mut usage);
    usage
}

/// Reads a cumulative usage fragment and whether output was explicitly reported.
pub(crate) fn read_usage(usage: &Value) -> (Usage, bool) {
    let prompt = number(usage, "prompt_tokens");
    let input = number(usage, "input_tokens");
    let output = number(usage, "completion_tokens").or_else(|| number(usage, "output_tokens"));
    let anthropic = usage.get("cache_read_input_tokens").is_some()
        || usage.get("cache_creation_input_tokens").is_some();

    let cache_read = nested(usage, "prompt_tokens_details", "cached_tokens")
        .or_else(|| nested(usage, "input_tokens_details", "cached_tokens"))
        .or_else(|| number(usage, "cached_tokens"))
        .or_else(|| number(usage, "prompt_cache_hit_tokens"))
        .or_else(|| number(usage, "cache_read_input_tokens"));
    let cache_write = nested(usage, "prompt_tokens_details", "cache_write_tokens")
        .or_else(|| nested(usage, "input_tokens_details", "cache_write_tokens"))
        .or_else(|| number(usage, "cache_creation_input_tokens"));

    let base_input = if anthropic {
        input.or(prompt).unwrap_or(0)
    } else {
        prompt.or(input).unwrap_or(0)
    };
    let total_input = if anthropic {
        base_input
            .saturating_add(cache_read.unwrap_or(0))
            .saturating_add(cache_write.unwrap_or(0))
    } else {
        base_input
    };

    let reasoning = if anthropic {
        None
    } else {
        nested(usage, "completion_tokens_details", "reasoning_tokens")
            .or_else(|| nested(usage, "output_tokens_details", "reasoning_tokens"))
            .or_else(|| nested(usage, "output_tokens_details", "thinking_tokens"))
            .or_else(|| number(usage, "reasoning_tokens"))
    };
    let mut normalized = Usage::default();
    normalized.input_tokens = total_input;
    normalized.output_tokens = output.unwrap_or(0);
    normalized.prompt_tokens_total = (prompt.is_some() || input.is_some()).then_some(total_input);
    normalized.cache_read_tokens = cache_read;
    normalized.cache_write_tokens = cache_write;
    normalized.reasoning_tokens = reasoning;
    (normalized, output.is_some())
}

/// Applies invariants after all usage fragments have been combined.
pub(crate) fn reconcile_usage(usage: &mut Usage) {
    let cached = usage
        .cache_read_tokens
        .unwrap_or(0)
        .saturating_add(usage.cache_write_tokens.unwrap_or(0));
    if cached > usage.input_tokens {
        tracing::warn!(
            input_tokens = usage.input_tokens,
            cached,
            "clamped provider input usage"
        );
        usage.input_tokens = cached;
        usage.prompt_tokens_total = usage.prompt_tokens_total.map(|_| cached);
    }
    if let Some(reasoning) = usage.reasoning_tokens
        && reasoning > usage.output_tokens
    {
        tracing::warn!(
            reasoning,
            output_tokens = usage.output_tokens,
            "clamped provider reasoning usage"
        );
        usage.reasoning_tokens = Some(usage.output_tokens);
    }
}

fn number(value: &Value, key: &str) -> Option<u64> {
    let value = value.get(key)?;
    let count = value.as_u64();
    if count.is_none() && !value.is_null() {
        tracing::warn!(field = key, "ignored invalid provider usage count");
    }
    count
}

fn nested(value: &Value, outer: &str, inner: &str) -> Option<u64> {
    number(value.get(outer)?, inner)
}
