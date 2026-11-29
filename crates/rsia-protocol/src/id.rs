//! JSON-RPC request identifiers.

use std::fmt;

use serde::{Deserialize, Serialize};

/// A JSON-RPC id: either a non-empty string or an integer, preserved as the
/// wire type it arrived as (JSON-RPC 2.0 allows both).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RequestId {
    /// A string id, such as `"req-01JCE7Y8Z6"`.
    String(String),
    /// A numeric id.
    Number(i64),
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestId::String(value) => f.write_str(value),
            RequestId::Number(value) => write!(f, "{value}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RequestId;

    #[test]
    fn string_id_round_trips() {
        let id: RequestId = serde_json::from_str(r#""req-01JCE7Y8Z6""#).unwrap();
        assert_eq!(id, RequestId::String("req-01JCE7Y8Z6".into()));
        assert_eq!(serde_json::to_string(&id).unwrap(), r#""req-01JCE7Y8Z6""#);
    }

    #[test]
    fn numeric_id_stays_a_number() {
        let id: RequestId = serde_json::from_str("42").unwrap();
        assert_eq!(id, RequestId::Number(42));
        assert_eq!(serde_json::to_string(&id).unwrap(), "42");
    }

    #[test]
    fn display_is_the_bare_wire_value() {
        assert_eq!(RequestId::String("x".into()).to_string(), "x");
        assert_eq!(RequestId::Number(-7).to_string(), "-7");
    }
}
