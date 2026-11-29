//! Preset instruction size and token validation (spec 34 rule 8).

use crate::context::render::estimate_tokens;

/// Preset instructions may not exceed 32 KiB (spec 34 rule 8).
const MAX_BYTES: usize = 32 * 1024;

/// Preset instructions may not exceed 4000 estimated tokens.
///
/// spec 34 rule 8 and AC-8 state "4k tokens", where this spec's `k` means 1000
/// (the same rule's "≤1k tokens" built-in preset target uses `1k` = 1000). The
/// plan/brief prose writes "4096", which is inconsistent with the plan's own
/// test: `"x".repeat(16_001)` estimates `ceil(16001 / 4) = 4001` tokens and is
/// rejected only at a ≤4000 limit. The executable test and the spec both agree
/// on 4000.
const MAX_TOKENS: usize = 4000;

/// Why a preset instruction block was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PresetInstructionsError {
    /// The block exceeds the 32 KiB byte limit.
    #[error("preset instructions exceed the 32 KiB limit ({bytes} bytes)")]
    TooLarge {
        /// The measured byte length.
        bytes: usize,
    },
    /// The block exceeds the estimated-token limit.
    #[error("preset instructions exceed the 4000-token limit ({tokens} estimated tokens)")]
    TooManyTokens {
        /// The measured estimated-token count.
        tokens: usize,
    },
}

/// Rejects preset instructions over 32 KiB or over the estimated-token limit.
///
/// # Errors
///
/// Returns [`PresetInstructionsError::TooLarge`] when `text` exceeds 32 KiB and
/// [`PresetInstructionsError::TooManyTokens`] when its estimated token count
/// exceeds 4000.
pub fn validate_preset_instructions(text: &str) -> Result<(), PresetInstructionsError> {
    let bytes = text.len();
    if bytes > MAX_BYTES {
        return Err(PresetInstructionsError::TooLarge { bytes });
    }
    let tokens = estimate_tokens(text);
    if tokens > MAX_TOKENS {
        return Err(PresetInstructionsError::TooManyTokens { tokens });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_limits_are_enforced() {
        assert!(validate_preset_instructions(&"x".repeat(32 * 1024 + 1)).is_err());
        assert!(validate_preset_instructions(&"x".repeat(16_001)).is_err());
        assert!(validate_preset_instructions("keep it short").is_ok());
    }

    #[test]
    fn limit_errors_report_the_measured_value() {
        let too_large = validate_preset_instructions(&"x".repeat(32 * 1024 + 1)).unwrap_err();
        assert!(matches!(
            too_large,
            PresetInstructionsError::TooLarge { bytes } if bytes == 32 * 1024 + 1
        ));

        let too_many = validate_preset_instructions(&"x".repeat(16_001)).unwrap_err();
        assert!(matches!(
            too_many,
            PresetInstructionsError::TooManyTokens { tokens } if tokens == 4001
        ));
    }
}
