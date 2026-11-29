//! The registry's error type and its projection onto the frozen wire codes
//! (spec 26 §5). No new `ErrorCode` variant is introduced here.

use std::path::PathBuf;

use serde_json::json;
use thiserror::Error;

use rsia_core::{Capability, StorageError};
use rsia_protocol::{DomainError, ErrorCode, PresetId};

/// A registry failure. The specific cause travels in the variant fields and
/// becomes `details.reason` or `details.field` on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RegistryError {
    #[error("no {what} with id {id}")]
    NotFound { what: &'static str, id: String },

    #[error("{reason}: {detail}")]
    Conflict {
        reason: &'static str,
        detail: String,
    },

    #[error("expected generation {expected}, found {actual}")]
    VersionConflict { expected: u64, actual: u64 },

    #[error("path {} escapes: {reason}", path.display())]
    PathEscaped { path: PathBuf, reason: &'static str },

    #[error("{reason}: {detail}")]
    Forbidden {
        reason: &'static str,
        detail: String,
    },

    #[error("invalid {field}: {detail}")]
    Validation { field: &'static str, detail: String },

    #[error("invalid params: {field}: {detail}")]
    InvalidParams { field: &'static str, detail: String },

    #[error("cursor invalid: {detail}")]
    CursorInvalid { detail: String },

    #[error(transparent)]
    Storage(#[from] StorageError),

    #[error("preset {preset_id} lacks {} required capabilities", missing.len())]
    CapabilityExceeded {
        preset_id: PresetId,
        missing: Vec<Capability>,
    },

    #[error(transparent)]
    Domain(#[from] DomainError),

    /// A configuration parse or path failure, reusing the frozen codes the
    /// config module already carries (spec 28 §5).
    #[error(transparent)]
    Config(#[from] rsia_core::config::ConfigError),
}

impl From<RegistryError> for DomainError {
    fn from(error: RegistryError) -> Self {
        match error {
            RegistryError::NotFound { what, id } => {
                let reason = match what {
                    "agent" => "agent_not_found",
                    "workspace" => "workspace_not_found",
                    "workspace_generation" => "workspace_generation_missing",
                    "preset" => "preset_unavailable",
                    "path" => "path_not_found",
                    _ => "not_found",
                };
                DomainError::new(ErrorCode::NotFound_, format!("{what} not found"))
                    .with_details(json!({ "reason": reason, "what": what, "id": id }))
            }
            RegistryError::Conflict { reason, detail } => {
                DomainError::new(ErrorCode::Conflict_, reason)
                    .with_details(json!({ "reason": reason, "detail": detail }))
            }
            RegistryError::VersionConflict { expected, actual } => {
                DomainError::new(ErrorCode::VersionConflict, "version conflict").with_details(
                    json!({ "reason": "version_conflict", "expected": expected, "actual": actual }),
                )
            }
            RegistryError::PathEscaped { path, reason } => {
                DomainError::new(ErrorCode::PathEscaped, format!("path escaped: {reason}"))
                    .with_details(json!({ "reason": reason, "path": path }))
            }
            RegistryError::Forbidden { reason, detail } => {
                DomainError::new(ErrorCode::Forbidden, reason)
                    .with_details(json!({ "reason": reason, "detail": detail }))
            }
            RegistryError::Validation { field, detail } => {
                DomainError::new(ErrorCode::Validation_, format!("invalid {field}"))
                    .with_details(json!({ "field": field, "detail": detail }))
            }
            RegistryError::InvalidParams { field, detail } => {
                DomainError::new(ErrorCode::InvalidParams, format!("invalid {field}")).with_details(
                    json!({ "reason": "invalid_params", "field": field, "detail": detail }),
                )
            }
            RegistryError::CursorInvalid { detail } => {
                DomainError::new(ErrorCode::CursorInvalid, "cursor invalid")
                    .with_details(json!({ "reason": "cursor_invalid", "detail": detail }))
            }
            // A storage failure can name a path or a SQL statement; neither
            // reaches the wire (spec 26 §3 rule 13).
            RegistryError::Storage(_) => {
                DomainError::new(ErrorCode::InternalError, "registry storage failure")
            }
            RegistryError::CapabilityExceeded { preset_id, missing } => {
                DomainError::new(ErrorCode::Forbidden, "capability exceeds grant").with_details(
                    json!({
                        "reason": "capability_exceeds_grant",
                        "missing": missing.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
                        "preset_id": preset_id,
                    }),
                )
            }
            RegistryError::Domain(error) => error,
            RegistryError::Config(error) => error.into(),
        }
    }
}
