//! Daemon-owned credential writes (spec 33.6).
//!
//! A credential is addressed by an opaque `secret_ref`; its value crosses the
//! wire exactly once, on `credential.put`, and is never echoed back. Views
//! carry presence only.

use serde::{Deserialize, Serialize};

use crate::{DomainError, ErrorCode};

use super::common::Field;
use super::params::{Params, invalid_path};

/// Largest accepted credential value, in bytes.
pub const MAX_CREDENTIAL_BYTES: usize = 8192;

/// `credential.put`.
///
/// Deliberately not `Debug`: the value must not reach a log or a panic message.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialPutParams {
    /// The opaque reference that addresses the credential.
    pub secret_ref: String,
    /// The secret value, written once and never returned.
    pub value: String,
}

impl Params for CredentialPutParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "secret_ref",
            required: true,
        },
        Field {
            name: "value",
            required: true,
        },
    ];

    fn validate(&self) -> Result<(), DomainError> {
        if self.value.is_empty() {
            return Err(invalid_path("params.value"));
        }
        if self.value.len() > MAX_CREDENTIAL_BYTES {
            return Err(DomainError::new(
                ErrorCode::InvalidParams,
                "credential value is too large",
            )
            .with_details(serde_json::json!({"path": "params.value"})));
        }
        Ok(())
    }
}

/// `credential.delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialDeleteParams {
    /// The opaque reference that addresses the credential.
    pub secret_ref: String,
}

impl Params for CredentialDeleteParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "secret_ref",
        required: true,
    }];
}

/// The eight frozen presence states. The names are part of the contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStateView {
    Present,
    Absent,
    Unsupported,
    Unavailable,
    Denied,
    Corrupt,
    Insecure,
    Backend,
}

impl CredentialStateView {
    /// The frozen snake_case name, used on the wire and in `details`.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Absent => "absent",
            Self::Unsupported => "unsupported",
            Self::Unavailable => "unavailable",
            Self::Denied => "denied",
            Self::Corrupt => "corrupt",
            Self::Insecure => "insecure",
            Self::Backend => "backend",
        }
    }
}

/// The `credential.put` result: presence only, never the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialPutView {
    pub secret_ref: String,
    pub state: CredentialStateView,
}

/// The `credential.delete` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialDeleteView {
    pub secret_ref: String,
    pub removed: bool,
}

/// One consumer that resolves a `secret_ref`, and whether it can.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialEntryView {
    pub secret_ref: String,
    pub consumer: String,
    pub state: CredentialStateView,
}

/// The `credential.status` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialStatusView {
    pub entries: Vec<CredentialEntryView>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_accepts_only_a_secret_ref() {
        assert_eq!(CredentialDeleteParams::FIELDS.len(), 1);
        assert_eq!(CredentialDeleteParams::FIELDS[0].name, "secret_ref");
    }
}
