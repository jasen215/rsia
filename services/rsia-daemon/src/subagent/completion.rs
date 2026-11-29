//! The child `task.complete` path (spec 87.2 §3.5).

use std::sync::Mutex;

use rsia_core::delegation::{DelegationError, ResultEnvelope};
use rsia_extension::{ToolError, ToolResult};
use rsia_protocol::ToolCallId;

use crate::sync::lock;

/// The one result a child job accepts.
#[derive(Default)]
pub struct CompletionSink {
    result: Mutex<Option<ResultEnvelope>>,
}

impl CompletionSink {
    /// Builds an empty sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a result has been accepted.
    #[must_use]
    pub fn is_completed(&self) -> bool {
        lock(&self.result).is_some()
    }

    /// Validates and stores the first result; a second call is `Conflict` and
    /// never overwrites the first (spec 87.2 §3.5 rule 2).
    ///
    /// # Errors
    ///
    /// Returns a `Validation` error when the envelope is invalid, and a
    /// `Conflict` error when a result was already accepted.
    pub fn complete(&self, envelope: ResultEnvelope) -> Result<(), DelegationError> {
        envelope.validate()?;
        let mut slot = lock(&self.result);
        if slot.is_some() {
            return Err(DelegationError::conflict(
                "task.complete was already called",
            ));
        }
        *slot = Some(envelope);
        Ok(())
    }

    /// Removes and returns the accepted result.
    pub fn take(&self) -> Option<ResultEnvelope> {
        lock(&self.result).take()
    }
}

/// Parses, validates, and stores one `task.complete` call.
///
/// # Errors
///
/// Returns [`ToolError::InvalidParams`] when `args` does not decode to a
/// [`ResultEnvelope`].
pub fn complete_tool_call(
    sink: &CompletionSink,
    call_id: ToolCallId,
    args: serde_json::Value,
) -> Result<ToolResult, ToolError> {
    let envelope: ResultEnvelope = rsia_core::tools::parse_args(args)?;
    match sink.complete(envelope) {
        Ok(()) => Ok(ToolResult::new(call_id, r#"{"accepted":true}"#, false)),
        Err(error) => Ok(ToolResult::new(call_id, error.to_tool_output(), true)),
    }
}
