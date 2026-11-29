//! Provider usage normalization across dialects (spec 35.1 §3.4).
//!
//! `input_tokens` is always the cache-inclusive prompt total. Cache fields are
//! optional: a provider that does not report them yields `None`, never `0`.

use rsia_extension::{ProviderError, Usage};
use serde_json::Value;

/// Normalizes one provider `usage` object.
///
/// OpenAI Chat Completions, OpenAI Responses-style gateways, DeepSeek, and
/// Anthropic Messages shapes are recognized. A cache sum above the prompt total
/// is a provider contract violation and fails closed.
///
/// # Errors
///
/// Returns [`ProviderError::DecodeError`] when the reported cache tokens exceed
/// the prompt total.
pub fn normalize_usage(usage: &Value) -> Result<Usage, ProviderError> {
    let prompt = number(usage, "prompt_tokens");
    let input = number(usage, "input_tokens");
    let output = number(usage, "completion_tokens")
        .or_else(|| number(usage, "output_tokens"))
        .unwrap_or(0);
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

    if let Some(read) = cache_read {
        if read.saturating_add(cache_write.unwrap_or(0)) > total_input {
            return Err(ProviderError::DecodeError);
        }
    } else if let Some(write) = cache_write
        && write > total_input
    {
        return Err(ProviderError::DecodeError);
    }

    let mut normalized = Usage::default();
    normalized.input_tokens = total_input;
    normalized.output_tokens = output;
    normalized.prompt_tokens_total = (prompt.is_some() || input.is_some()).then_some(total_input);
    normalized.cache_read_tokens = cache_read;
    normalized.cache_write_tokens = cache_write;
    Ok(normalized)
}

fn number(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(Value::as_u64)
}

fn nested(value: &Value, outer: &str, inner: &str) -> Option<u64> {
    value
        .get(outer)
        .and_then(|object| object.get(inner))
        .and_then(Value::as_u64)
}
