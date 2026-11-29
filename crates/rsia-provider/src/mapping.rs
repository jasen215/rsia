//! The fixed `ProviderError` to catalog-code mapping (p38.0 §3.3 rule 4).
//!
//! The loop turns a failed call into `turn.end { reason, error_code }` with
//! exactly these values. The code itself lives on the seam
//! ([`ProviderError::error_code`]); this module only keeps the historical
//! entry point so callers do not need to change.

use rsia_extension::ProviderError;
use rsia_protocol::ErrorCode;

/// The catalog code a provider failure reports, or `None` for a cancellation.
#[must_use]
pub fn error_code_for(error: &ProviderError) -> Option<ErrorCode> {
    error.error_code()
}
