//! Exact-value scrubbing for provider diagnostics (spec 33 §4).
//!
//! A provider error or event may echo the credential it was given. The
//! ruleset cannot know an arbitrary value, so every resolved value is
//! registered here first and removed verbatim before the ruleset runs.

use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use rsia_core::tools::output::{default_policy, redact};
use rsia_extension::SecretValue;
use rsia_extension::tool::output::{RedactionMode, RedactionPolicy, SourceKind};

/// The replacement for one registered value.
pub const SECRET_PLACEHOLDER: &str = "[REDACTED:secret]";

/// Replaces registered secret values and then applies `rsia.redact.v2`.
///
/// Registration is additive and idempotent; a value is never removed, so a
/// scrubber can live for one probe or one daemon lifetime without leaking a
/// later value into an earlier line.
#[derive(Debug, Default)]
pub struct SecretScrubber {
    values: Mutex<Vec<String>>,
}

impl SecretScrubber {
    /// Creates an empty scrubber.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers one value for exact replacement.
    ///
    /// Empty values are ignored: replacing `""` would insert a placeholder
    /// between every character. Duplicates are ignored.
    pub fn register(&self, value: &SecretValue) {
        let value = value.expose();
        if value.is_empty() {
            return;
        }
        let mut values = self.values();
        if !values.iter().any(|known| known == value) {
            values.push(value.to_owned());
            // Longest first so a value that contains another is replaced whole.
            values.sort_by_key(|value| std::cmp::Reverse(value.len()));
        }
    }

    /// Scrubs one line.
    ///
    /// Exact values are replaced first, then the structured ruleset runs. If
    /// the ruleset rejects its policy, the exact-scrubbed text is returned, so
    /// a registered value never survives and this function never panics.
    #[must_use]
    pub fn scrub(&self, text: &str) -> String {
        let values = self.values();
        let mut scrubbed = text.to_owned();
        for value in values.iter() {
            if scrubbed.contains(value) {
                scrubbed = scrubbed.replace(value, SECRET_PLACEHOLDER);
            }
        }
        match redact(&scrubbed, policy()) {
            Ok(redacted) => redacted.text,
            Err(_) => scrubbed,
        }
    }

    fn values(&self) -> MutexGuard<'_, Vec<String>> {
        self.values.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn policy() -> &'static RedactionPolicy {
    static POLICY: OnceLock<RedactionPolicy> = OnceLock::new();
    POLICY.get_or_init(|| default_policy(SourceKind::Structured, RedactionMode::Sentinel))
}
