//! Connection helpers shared by every command (spec 41 §3).

use rsia_protocol::RootMode;

use super::UsageError;

pub use super::global::GlobalArgs;

/// `RSIA_WORKSPACE`, with an empty value treated as absent.
#[must_use]
pub fn environment_workspace() -> Option<String> {
    std::env::var("RSIA_WORKSPACE")
        .ok()
        .filter(|value| !value.is_empty())
}

/// Parse a root mode spelling.
///
/// # Errors
///
/// [`UsageError`] for anything but `ro`, `rw`, `read_only`, or `read_write`.
pub fn parse_mode(text: &str) -> Result<RootMode, UsageError> {
    match text {
        "ro" | "read_only" => Ok(RootMode::Ro),
        "rw" | "read_write" => Ok(RootMode::Rw),
        other => Err(UsageError {
            message: format!("unknown root mode: {other}; use ro or rw"),
        }),
    }
}
