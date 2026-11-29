//! Product reasoning-effort defaults keyed by normalized model id (spec 149 §3).
//!
//! The table carries only a default level. Capability limits stay in the
//! deployment's `reasoning.supported` list, so this module never decides which
//! levels a model accepts. Table reviewed 2026-11-25.

use super::schema::{ModelSpec, ReasoningEffort};

/// One product default: a normalized model key and the level it defaults to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffortProfile {
    /// The normalized model key, matched exactly or as a `-` boundary prefix.
    pub model: &'static str,
    pub effort: ReasoningEffort,
}

/// The initial product effort profiles (spec 149 §3.3).
pub const PRODUCT_EFFORT_PROFILES: &[EffortProfile] = &[
    EffortProfile {
        model: "gpt-6-astra",
        effort: ReasoningEffort::Low,
    },
    EffortProfile {
        model: "gpt-6-1-sol",
        effort: ReasoningEffort::Low,
    },
    EffortProfile {
        model: "gpt-6-sol",
        effort: ReasoningEffort::Medium,
    },
    EffortProfile {
        model: "gpt-5-6-sol",
        effort: ReasoningEffort::Low,
    },
    EffortProfile {
        model: "gpt-5-6-terra",
        effort: ReasoningEffort::Medium,
    },
    EffortProfile {
        model: "gpt-5-5",
        effort: ReasoningEffort::Medium,
    },
    EffortProfile {
        model: "claude-opus-5-5",
        effort: ReasoningEffort::Low,
    },
    EffortProfile {
        model: "claude-opus-5",
        effort: ReasoningEffort::Low,
    },
    EffortProfile {
        model: "claude-opus-4-8",
        effort: ReasoningEffort::High,
    },
    EffortProfile {
        model: "claude-opus-4-7",
        effort: ReasoningEffort::High,
    },
    EffortProfile {
        model: "claude-opus-4",
        effort: ReasoningEffort::High,
    },
    EffortProfile {
        model: "claude-fable-5",
        effort: ReasoningEffort::High,
    },
    EffortProfile {
        model: "claude-sonnet-5",
        effort: ReasoningEffort::High,
    },
    EffortProfile {
        model: "claude-haiku-5-5",
        effort: ReasoningEffort::Medium,
    },
    EffortProfile {
        model: "grok-4-6",
        effort: ReasoningEffort::High,
    },
    EffortProfile {
        model: "grok-4-5",
        effort: ReasoningEffort::High,
    },
    EffortProfile {
        model: "deepseek-v4",
        effort: ReasoningEffort::High,
    },
];

/// Normalizes a model id into the key the profile table uses (spec 149 §3.2).
///
/// Four rules, in this order: trim and lowercase; drop everything from the
/// first `:`; keep the last `/` segment; unify `.` and `_` into `-`.
#[must_use]
pub fn canonical_model_key(model: &str) -> String {
    let lowered = model.trim().to_ascii_lowercase();
    let without_suffix = lowered
        .split_once(':')
        .map_or(lowered.as_str(), |(head, _)| head);
    let without_vendor = without_suffix
        .rsplit_once('/')
        .map_or(without_suffix, |(_, tail)| tail);
    without_vendor.replace(['.', '_'], "-")
}

/// The profile whose key matches `model`, preferring the longest key.
///
/// A match is an exact key or a `-` boundary prefix, so `claude-opus-5-5`
/// beats `claude-opus-5` while `gpt-5-50` does not match `gpt-5-5`.
#[must_use]
pub fn profile_for(model: &str) -> Option<&'static EffortProfile> {
    let key = canonical_model_key(model);
    let mut best: Option<&'static EffortProfile> = None;
    for profile in PRODUCT_EFFORT_PROFILES {
        let matches = key == profile.model
            || key
                .strip_prefix(profile.model)
                .is_some_and(|rest| rest.starts_with('-'));
        if !matches {
            continue;
        }
        if best.is_none_or(|current| profile.model.len() > current.model.len()) {
            best = Some(profile);
        }
    }
    best
}

/// Where an effective effort level came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningSource {
    Config,
    Product,
}

/// The effort a model will actually use, with its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveReasoning {
    pub effort: ReasoningEffort,
    pub source: ReasoningSource,
}

/// Resolves the effective effort for one model (spec 149 §3.4).
///
/// Explicit configuration wins outright (including the default `low` of an
/// empty block); otherwise a matching product profile supplies the level;
/// otherwise there is none and no reasoning field is sent. The capability
/// set is not part of the result: callers keep reading
/// `spec.reasoning.supported`, and an unconfigured model accepts all levels.
#[must_use]
pub fn effective_reasoning(spec: &ModelSpec) -> Option<EffectiveReasoning> {
    if let Some(reasoning) = &spec.reasoning {
        return Some(EffectiveReasoning {
            effort: reasoning.effort,
            source: ReasoningSource::Config,
        });
    }
    profile_for(&spec.model).map(|profile| EffectiveReasoning {
        effort: profile.effort,
        source: ReasoningSource::Product,
    })
}
