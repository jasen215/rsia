//! Static model-family and endpoint-family defaults (spec 225 §3.4).
//!
//! The table is a code default, never a model fact: configuration, the
//! provider catalog, and response headers always win. Matching is a
//! case-insensitive substring search and the longest matching row wins, so
//! `gpt-5-chat` cannot fall through to the generic `gpt-5` row. Rows are
//! therefore allowed to overlap; the shorter one is the deliberate fallback.

use super::resolve::EndpointFamily;

/// The v1 model-family table: one case-insensitive substring per row.
const MODEL_FAMILIES: &[(&str, u32)] = &[
    ("deepseek-flash", 1_000_000),
    ("deepseek-v4", 1_000_000),
    ("gemini-2.0-flash", 1_000_000),
    ("gemini-2.5", 1_000_000),
    ("gemini-3", 1_000_000),
    ("gpt-5.3-codex-spark", 128_000),
    ("gpt-5.2-chat", 128_000),
    ("gpt-5.1-chat", 128_000),
    ("gpt-5-chat", 128_000),
    ("gpt-5.4", 1_000_000),
    ("gpt-5", 272_000),
    ("gpt-6", 1_000_000),
    ("claude", 200_000),
    ("qwen3", 262_144),
    ("glm-5.2", 1_000_000),
    ("glm-5.3", 1_000_000),
    ("glm-5", 200_000),
    ("glm-4.6", 200_000),
    ("glm-4.7", 200_000),
    ("kimi-k3", 1_048_576),
    ("kimi", 262_144),
    ("minimax", 204_800),
    ("mimo-v2.6", 1_048_576),
    ("mimo", 262_144),
];

/// The window a model family supplies, when one row matches.
fn model_family_window(model: &str) -> Option<u32> {
    let model = model.to_ascii_lowercase();
    MODEL_FAMILIES
        .iter()
        .filter(|(pattern, _)| model.contains(pattern))
        .max_by_key(|(pattern, _)| pattern.len())
        .map(|(_, window)| *window)
}

/// The static output cap: a turn's single request never asks for more than
/// the model's own ceiling, so the code default stays at this well-known
/// value instead of guessing a larger one.
const STATIC_OUTPUT_CAP: u32 = 32_768;

/// The conservative window for an unset model: family table, then endpoint.
#[must_use]
pub fn default_context_window(model: &str, endpoint: EndpointFamily) -> u32 {
    model_family_window(model).unwrap_or_else(|| endpoint.default_context_window())
}

/// The static output ceiling for a resolved window.
///
/// Never more than half the window and never more than
/// [`STATIC_OUTPUT_CAP`].
#[must_use]
pub fn default_output_tokens(window: u32) -> u32 {
    (window / 2).clamp(1, STATIC_OUTPUT_CAP)
}
