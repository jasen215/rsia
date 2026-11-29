//! Error classes, the `data` envelope, and redaction.

use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

use crate::ErrorObject;

/// The coarse category a client branches on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    Protocol,
    Auth,
    NotFound,
    Conflict,
    Validation,
    BudgetExceeded,
    Sandbox,
    Security,
    Config,
    Timeout,
    Provider,
    Evaluation,
    Storage,
    #[default]
    Internal,
}

impl ErrorClass {
    /// Every class, in spec order.
    pub const ALL: &'static [ErrorClass] = &[
        ErrorClass::Protocol,
        ErrorClass::Auth,
        ErrorClass::NotFound,
        ErrorClass::Conflict,
        ErrorClass::Validation,
        ErrorClass::BudgetExceeded,
        ErrorClass::Sandbox,
        ErrorClass::Security,
        ErrorClass::Config,
        ErrorClass::Timeout,
        ErrorClass::Provider,
        ErrorClass::Evaluation,
        ErrorClass::Storage,
        ErrorClass::Internal,
    ];

    /// The stable wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorClass::Protocol => "protocol",
            ErrorClass::Auth => "auth",
            ErrorClass::NotFound => "not_found",
            ErrorClass::Conflict => "conflict",
            ErrorClass::Validation => "validation",
            ErrorClass::BudgetExceeded => "budget_exceeded",
            ErrorClass::Sandbox => "sandbox",
            ErrorClass::Security => "security",
            ErrorClass::Config => "config",
            ErrorClass::Timeout => "timeout",
            ErrorClass::Provider => "provider",
            ErrorClass::Evaluation => "evaluation",
            ErrorClass::Storage => "storage",
            ErrorClass::Internal => "internal",
        }
    }

    /// Whether errors of this class may be retried. This is the whole rule:
    /// four classes retry, every other class does not.
    pub const fn retryable(self) -> bool {
        matches!(
            self,
            ErrorClass::Conflict | ErrorClass::Timeout | ErrorClass::Provider | ErrorClass::Storage
        )
    }
}

impl FromStr for ErrorClass {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        ErrorClass::ALL
            .iter()
            .copied()
            .find(|class| class.as_str() == text)
            .ok_or_else(|| format!("unknown error class: {text}"))
    }
}

/// The `data` member every coded error carries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorData {
    /// The coarse category, duplicated on the wire for non-Rust clients.
    #[serde(default, deserialize_with = "lenient_class")]
    pub class: ErrorClass,
    /// Whether the sender considers the error retryable.
    #[serde(default)]
    pub retryable: bool,
    /// The string wire name, not the integer.
    #[serde(default)]
    pub code: String,
    /// The human-readable summary; never contains secrets or file content.
    #[serde(default)]
    pub message: String,
    /// Optional structured detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl ErrorData {
    /// The `data` envelope for a catalog code.
    pub fn for_code(code: crate::ErrorCode, message: impl Into<String>) -> Self {
        Self {
            class: code.class(),
            retryable: code.retryable(),
            code: code.as_str().to_string(),
            message: message.into(),
            details: None,
        }
    }

    /// The same data with structured `details`.
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }
}

/// Unknown class text degrades to `Internal` instead of failing the parse.
fn lenient_class<'de, D>(deserializer: D) -> Result<ErrorClass, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(raw
        .as_deref()
        .and_then(|text| text.parse::<ErrorClass>().ok())
        .unwrap_or_default())
}

/// The placeholder substituted for a secret in a message.
pub const REDACTED: &str = "[REDACTED]";

/// Replace every non-empty secret in `message` with [`REDACTED`].
pub fn redact(message: &str, secrets: &[&str]) -> String {
    let mut redacted = message.to_string();
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        redacted = redacted.replace(secret, REDACTED);
    }
    redacted
}

/// A domain error. Method layers return this; the protocol layer converts it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {message}")]
pub struct DomainError {
    /// The catalog code.
    pub code: crate::ErrorCode,
    /// Detail for the log; for `InternalError` it never reaches the wire.
    pub message: String,
    /// Structured detail for the log; dropped for `InternalError`.
    pub details: Option<serde_json::Value>,
}

impl DomainError {
    /// A domain error with no structured detail.
    pub fn new(code: crate::ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
        }
    }

    /// A validation failure tagged with the offending request field.
    pub fn validation(field: &'static str, message: impl Into<String>) -> Self {
        Self::new(crate::ErrorCode::Validation_, message)
            .with_details(serde_json::json!({ "field": field }))
    }

    /// The same error with structured detail.
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }
}

impl From<DomainError> for ErrorObject {
    fn from(error: DomainError) -> Self {
        if error.code == crate::ErrorCode::InternalError {
            let message = crate::ErrorCode::InternalError.default_message();
            return ErrorObject::from_code(crate::ErrorCode::InternalError, message);
        }
        let object = ErrorObject::from_code(error.code, error.message);
        match error.details {
            Some(details) => object.with_details(details),
            None => object,
        }
    }
}

#[cfg(test)]
mod domain_tests {
    use super::DomainError;
    use crate::{ErrorCode, ErrorObject};
    use serde_json::json;

    #[test]
    fn internal_domain_error_never_leaks_its_detail() {
        let object: ErrorObject =
            DomainError::new(ErrorCode::InternalError, "db exploded at /var/db")
                .with_details(json!({"path": "/var/db"}))
                .into();
        assert_eq!(object.message, "internal error");
        let wire = serde_json::to_string(&object).unwrap();
        assert!(!wire.contains("db exploded"));
        assert!(!wire.contains("details"));
    }

    #[test]
    fn non_internal_domain_error_keeps_detail_as_details() {
        let object: ErrorObject = DomainError::new(ErrorCode::StorageFull, "storage full")
            .with_details(json!({"free_bytes": 0}))
            .into();
        assert_eq!(object.code_enum(), ErrorCode::StorageFull);
        assert_eq!(object.data.unwrap()["details"]["free_bytes"], json!(0));
    }
}

#[cfg(test)]
mod tests {
    use super::{ErrorClass, ErrorData, REDACTED, redact};
    use serde_json::json;

    #[test]
    fn class_wire_names_round_trip() {
        for class in ErrorClass::ALL {
            assert_eq!(
                serde_json::to_string(class).unwrap(),
                format!("\"{}\"", class.as_str())
            );
            let wire = class.as_str();
            assert_eq!(wire.parse::<ErrorClass>().unwrap(), *class);
        }
    }

    #[test]
    fn unknown_class_text_is_an_error() {
        assert!("quantum".parse::<ErrorClass>().is_err());
    }

    #[test]
    fn only_four_classes_retry() {
        let retryable: Vec<&str> = ErrorClass::ALL
            .iter()
            .filter(|class| class.retryable())
            .map(|class| class.as_str())
            .collect();
        assert_eq!(retryable, ["conflict", "timeout", "provider", "storage"]);
    }

    #[test]
    fn unknown_class_falls_back_to_internal() {
        let data: ErrorData = serde_json::from_value(json!({"class": "quantum"})).unwrap();
        assert_eq!(data.class, ErrorClass::Internal);
        assert!(!data.retryable);
        assert_eq!(data.code, "");
        assert_eq!(data.message, "");
        assert!(data.details.is_none());
    }

    #[test]
    fn missing_fields_default() {
        let data: ErrorData = serde_json::from_value(json!({})).unwrap();
        assert_eq!(data.class, ErrorClass::Internal);
        assert!(!data.retryable);
    }

    #[test]
    fn details_round_trip() {
        let data = ErrorData {
            class: ErrorClass::Conflict,
            retryable: true,
            code: "conflict".into(),
            message: "conflict".into(),
            details: None,
        }
        .with_details(json!({"attempt": 2}));
        let value = serde_json::to_value(&data).unwrap();
        assert_eq!(value["details"]["attempt"], json!(2));
        assert_eq!(serde_json::from_value::<ErrorData>(value).unwrap(), data);
    }

    #[test]
    fn redact_replaces_every_secret() {
        assert_eq!(
            redact("key sk-123 and sk-123 failed", &["sk-123"]),
            format!("key {REDACTED} and {REDACTED} failed")
        );
        assert_eq!(
            redact("key sk-123", &["", "sk-123"]),
            format!("key {REDACTED}")
        );
        assert_eq!(redact("nothing to hide", &[]), "nothing to hide");
    }
}
