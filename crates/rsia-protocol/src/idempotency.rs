//! Command idempotency: keys, canonical request hashing, stored results.
//!
//! The scope of a key is `(agent_id, key)`; callers pass the agent separately,
//! so it is part of the request hash rather than of the key string.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::AgentId;
use crate::{DomainError, ErrorCode, Timestamp};

/// How long a stored result may be replayed, in milliseconds (spec 15 §3).
pub const IDEMPOTENCY_WINDOW_MS: i64 = 600_000;

/// Maximum accepted key length in bytes.
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;

/// Maximum stored result JSON in bytes (spec 15 §8).
pub const MAX_RESULT_BYTES: usize = 65_536;

/// An opaque, visible-ASCII command key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    /// Validate and wrap a key.
    pub fn parse(text: impl Into<String>) -> Result<Self, DomainError> {
        let text = text.into();
        let valid = !text.is_empty()
            && text.len() <= MAX_IDEMPOTENCY_KEY_BYTES
            && text.bytes().all(|byte| (0x21..=0x7e).contains(&byte));
        if valid {
            Ok(Self(text))
        } else {
            Err(DomainError::new(
                ErrorCode::Validation_,
                "idempotency_key must be 1..=128 visible ASCII bytes",
            )
            .with_details(json!({ "field": "idempotency_key" })))
        }
    }

    /// The key text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the key, returning its text.
    pub fn into_string(self) -> String {
        self.0
    }
}

impl TryFrom<String> for IdempotencyKey {
    type Error = DomainError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(text)
    }
}

impl From<IdempotencyKey> for String {
    fn from(key: IdempotencyKey) -> Self {
        key.0
    }
}

/// The canonical hash of `(agent, method, params)`.
///
/// The array wrapper keeps the three parts injective, and `serde_json` sorts
/// object keys (no `preserve_order`), so equivalent params hash equally.
pub fn request_hash(agent_id: AgentId, method: &str, params: &Value) -> String {
    let canonical = serde_json::to_vec(&json!([agent_id.to_string(), method, params]))
        .expect("JSON values always serialize");
    hex(&Sha256::digest(canonical))
}

/// The canonical hash of a stored result.
pub fn result_hash(result: &Value) -> String {
    let canonical = serde_json::to_vec(result).expect("JSON values always serialize");
    hex(&Sha256::digest(canonical))
}

/// The canonical serialized size of a result in bytes.
pub fn encoded_len(result: &Value) -> usize {
    serde_json::to_vec(result)
        .expect("JSON values always serialize")
        .len()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// One stored idempotency record (spec 15 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyRecord {
    pub key: String,
    pub agent_id: AgentId,
    pub method: String,
    pub request_hash: String,
    pub result_hash: String,
    pub expires_at: Timestamp,
}

/// A record plus the normalized result it replays.
#[derive(Debug, Clone)]
pub struct IdempotencyEntry {
    record: IdempotencyRecord,
    result: Value,
}

impl IdempotencyEntry {
    /// Store a record and its result, enforcing the result size cap.
    pub fn new(record: IdempotencyRecord, result: Value) -> Result<Self, DomainError> {
        let bytes = encoded_len(&result);
        if bytes > MAX_RESULT_BYTES {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                "result exceeds the idempotency cap",
            )
            .with_details(json!({ "bytes": bytes, "max": MAX_RESULT_BYTES })));
        }
        Ok(Self { record, result })
    }

    /// The stored record.
    pub fn record(&self) -> &IdempotencyRecord {
        &self.record
    }

    /// The stored result.
    pub fn result(&self) -> &Value {
        &self.result
    }
}

/// What a command with a key should do (spec 15 §3 rules 3 and 4).
#[derive(Debug, Clone, PartialEq)]
pub enum IdempotencyDecision {
    /// No usable record: run the command.
    Execute,
    /// Same key and same request: return the first result.
    Replay(Value),
    /// Same key but a different request: reject with the original method.
    Conflict { method: String },
}

/// Decide whether to execute, replay, or reject.
pub fn decide(
    now: Timestamp,
    request_hash: &str,
    existing: Option<&IdempotencyEntry>,
) -> IdempotencyDecision {
    let Some(existing) = existing else {
        return IdempotencyDecision::Execute;
    };
    let record = existing.record();
    if record.expires_at <= now {
        return IdempotencyDecision::Execute;
    }
    if record.request_hash == request_hash {
        IdempotencyDecision::Replay(existing.result().clone())
    } else {
        IdempotencyDecision::Conflict {
            method: record.method.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        IdempotencyKey, MAX_IDEMPOTENCY_KEY_BYTES, encoded_len, request_hash, result_hash,
    };
    use crate::AgentId;
    use serde_json::json;

    fn agent() -> AgentId {
        AgentId::parse("agent-a").unwrap()
    }

    #[test]
    fn key_accepts_visible_ascii_up_to_128_bytes() {
        assert_eq!(
            IdempotencyKey::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1E")
                .unwrap()
                .as_str(),
            "01JCE7Y8Z6QK4M2N8V3T5B9X1E"
        );
        assert_eq!(
            IdempotencyKey::parse("k".repeat(MAX_IDEMPOTENCY_KEY_BYTES))
                .unwrap()
                .as_str()
                .len(),
            128
        );
    }

    #[test]
    fn key_rejects_empty_whitespace_and_non_ascii() {
        let long = "k".repeat(129);
        for bad in ["", " ", "with space", "ключ", "line\nbreak", long.as_str()] {
            let error = IdempotencyKey::parse(bad).unwrap_err();
            assert_eq!(error.code, crate::ErrorCode::Validation_, "{bad:?}");
            assert_eq!(error.details.unwrap()["field"], "idempotency_key");
        }
    }

    #[test]
    fn key_deserialization_validates() {
        assert!(serde_json::from_str::<IdempotencyKey>("\"\"").is_err());
        let key: IdempotencyKey = serde_json::from_str("\"retry-1\"").unwrap();
        assert_eq!(serde_json::to_string(&key).unwrap(), "\"retry-1\"");
    }

    #[test]
    fn request_hash_ignores_object_key_order() {
        let a = json!({"b": 1, "a": [3, {"y": 2, "x": 1}]});
        let b = json!({"a": [3, {"x": 1, "y": 2}], "b": 1});
        assert_eq!(
            request_hash(agent(), "turn.start", &a),
            request_hash(agent(), "turn.start", &b)
        );
    }

    #[test]
    fn request_hash_covers_agent_method_and_params() {
        let params = json!({"input": "hi"});
        let base = request_hash(agent(), "turn.start", &params);
        assert_ne!(base, request_hash(agent(), "session.create", &params));
        assert_ne!(
            base,
            request_hash(agent(), "turn.start", &json!({"input": "bye"}))
        );
    }

    #[test]
    fn request_hash_matches_the_golden_vector() {
        let params = json!({
            "protocol_version": "1.0",
            "session_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
            "input": "hi",
            "idempotency_key": "01JCE7Y8Z6QK4M2N8V3T5B9X1E",
        });
        assert_eq!(
            request_hash(agent(), "turn.start", &params),
            include_str!("../tests/contract/idempotency/request_hash.txt").trim()
        );
    }

    #[test]
    fn result_hash_is_stable_and_order_insensitive() {
        assert_eq!(
            result_hash(&json!({"b": 1, "a": 2})),
            result_hash(&json!({"a": 2, "b": 1}))
        );
        assert_ne!(result_hash(&json!({"a": 2})), result_hash(&json!({"a": 3})));
        assert_eq!(result_hash(&json!({"a": 2})).len(), 64);
    }

    #[test]
    fn encoded_len_matches_the_serialized_bytes() {
        assert_eq!(encoded_len(&json!(null)), 4);
        assert_eq!(
            encoded_len(&json!({"a": "é"})),
            serde_json::to_vec(&json!({"a": "é"})).unwrap().len()
        );
    }
}

#[cfg(test)]
mod decision_tests {
    use super::{
        IdempotencyDecision, IdempotencyEntry, IdempotencyRecord, MAX_RESULT_BYTES, decide,
        result_hash,
    };
    use crate::{AgentId, Timestamp};
    use serde_json::json;

    fn agent() -> AgentId {
        AgentId::parse("agent-a").unwrap()
    }

    fn entry(
        method: &str,
        hash: &str,
        result: serde_json::Value,
        expires_at: i64,
    ) -> IdempotencyEntry {
        IdempotencyEntry::new(
            IdempotencyRecord {
                key: "retry-1".into(),
                agent_id: agent(),
                method: method.into(),
                request_hash: hash.into(),
                result_hash: result_hash(&result),
                expires_at: Timestamp::from_millis(expires_at),
            },
            result,
        )
        .unwrap()
    }

    #[test]
    fn same_key_same_request_replays_the_original_result() {
        let stored = entry("turn.start", "h1", json!({"turn_id": "t1"}), 2_000);
        assert_eq!(
            decide(Timestamp::from_millis(1_999), "h1", Some(&stored)),
            IdempotencyDecision::Replay(json!({"turn_id": "t1"}))
        );
    }

    #[test]
    fn same_key_different_method_conflicts_with_the_original_method() {
        let stored = entry("turn.start", "h1", json!({"turn_id": "t1"}), 2_000);
        assert_eq!(
            decide(Timestamp::from_millis(1_000), "h2", Some(&stored)),
            IdempotencyDecision::Conflict {
                method: "turn.start".into()
            }
        );
    }

    #[test]
    fn expired_record_executes_again_at_the_exact_boundary() {
        let stored = entry("turn.start", "h1", json!({"turn_id": "t1"}), 2_000);
        assert_eq!(
            decide(Timestamp::from_millis(2_000), "h1", Some(&stored)),
            IdempotencyDecision::Execute
        );
        assert_eq!(
            decide(Timestamp::from_millis(1_999), "h1", Some(&stored)),
            IdempotencyDecision::Replay(json!({"turn_id": "t1"}))
        );
    }

    #[test]
    fn no_record_executes() {
        assert_eq!(
            decide(Timestamp::from_millis(1), "h1", None),
            IdempotencyDecision::Execute
        );
    }

    #[test]
    fn entry_rejects_a_result_over_64_kib() {
        let big = json!({ "blob": "x".repeat(MAX_RESULT_BYTES) });
        let error = IdempotencyEntry::new(
            IdempotencyRecord {
                key: "retry-1".into(),
                agent_id: agent(),
                method: "turn.start".into(),
                request_hash: "h1".into(),
                result_hash: "r1".into(),
                expires_at: Timestamp::from_millis(2_000),
            },
            big,
        )
        .unwrap_err();
        assert_eq!(error.code, crate::ErrorCode::Validation_);
        assert_eq!(error.details.unwrap()["max"], json!(MAX_RESULT_BYTES));
    }
}
