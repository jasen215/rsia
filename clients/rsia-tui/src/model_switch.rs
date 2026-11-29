//! The injected writer that persists the selected default model pair.
//!
//! The TUI never edits `config.toml` itself: the CLI owns the one
//! preserve-format write path, and the loop reaches it through this trait so a
//! headless test can substitute a recorder (spec 60.17).

use rsia_client::ClientError;
use rsia_protocol::ErrorCode;

/// Prepares the full `config.toml` text for a default-pair switch.
///
/// `prepare` must not write anything: the caller publishes the returned text
/// with one `config.apply`, so a failed preparation sends no request at all.
pub trait DefaultModelWriter: Send + Sync {
    /// Validate that `model` belongs to `provider_id` and return the deployment
    /// text with `[model].default_provider` and `default_model` rewritten.
    fn prepare(&self, provider_id: &str, model: &str) -> Result<String, String>;
}

/// The status note for a failed model switch.
#[must_use]
pub(crate) fn model_switch_failure_note(error: &ClientError) -> String {
    match error {
        ClientError::Server {
            code: ErrorCode::ConfigApplyFailed,
            ..
        } => "model switch failed: saved and applied differ; rerun `rsia config apply`".to_string(),
        other => format!("model switch failed: {other}"),
    }
}
