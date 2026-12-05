//! The provider retry summary event (p220).

use serde::{Deserialize, Serialize};

/// The `Custom.kind` of one model call's retry summary.
pub const PROVIDER_RETRY_KIND: &str = "provider.retry";

/// The payload of one `provider.retry` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRetryPayload {
    /// Scheduled retries in this model call; 0 is never written.
    pub attempts: u32,
    /// The already-rendered, single-line notice text.
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_payload_uses_the_documented_field_names() {
        let payload = ProviderRetryPayload {
            attempts: 1,
            message: "provider scheduled 1 retry".into(),
        };
        let value = serde_json::to_value(&payload).expect("serialize");
        assert_eq!(
            value,
            serde_json::json!({"attempts": 1, "message": "provider scheduled 1 retry"})
        );
    }
}
