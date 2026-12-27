//! Method parameter DTOs and their executable validation layer (spec 24 §3.5).

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::{DomainError, ErrorCode};

use super::common::{Field, RESERVED_PARAMS};

pub mod agent_workspace;
pub mod channel;
pub mod config_models;
pub mod cron;
pub mod log;
pub mod mcp;
pub mod preset_session;
pub mod turn_ops;

pub use agent_workspace::*;
pub use channel::*;
pub use config_models::*;
pub use cron::*;
pub use log::*;
pub use mcp::*;
pub use preset_session::*;
pub use turn_ops::*;

/// A method's parameters: the field list unknown/missing checks use, plus an
/// optional semantic check.
pub trait Params: Serialize + DeserializeOwned {
    const FIELDS: &'static [Field];

    fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// The parameters of a method that takes none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct NoParams {}

impl Params for NoParams {
    const FIELDS: &'static [Field] = &[];
}

/// Envelope-owned keys carried in `params`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReservedParams {
    pub protocol_version: Option<String>,
    pub idempotency_key: Option<String>,
}

/// Remove the reserved keys from a params object and return them separately.
///
/// A non-object input is returned unchanged; `validate_params` rejects it
/// before this helper is normally called.
pub fn split_reserved(params: &Value) -> (ReservedParams, Value) {
    let Some(object) = params.as_object() else {
        return (ReservedParams::default(), params.clone());
    };
    let protocol_version = object
        .get("protocol_version")
        .and_then(Value::as_str)
        .map(str::to_string);
    let idempotency_key = object
        .get("idempotency_key")
        .and_then(Value::as_str)
        .map(str::to_string);
    let mut body = object.clone();
    body.remove("protocol_version");
    body.remove("idempotency_key");
    (
        ReservedParams {
            protocol_version,
            idempotency_key,
        },
        Value::Object(body),
    )
}

/// Strip reserved keys, reject unknown or missing business keys, deserialize,
/// then run the semantic check.
pub fn validate_params<P: Params>(params: &Value) -> Result<P, DomainError> {
    let Some(object) = params.as_object() else {
        return Err(invalid_field(
            "params",
            "invalid_type",
            "expected a parameter object",
        ));
    };
    for key in object.keys() {
        if RESERVED_PARAMS.contains(&key.as_str()) {
            continue;
        }
        if !P::FIELDS.iter().any(|field| field.name == key) {
            return Err(invalid_field(
                key,
                "unknown_field",
                format!("unknown parameter {key}"),
            ));
        }
    }
    for field in P::FIELDS.iter().filter(|field| field.required) {
        if !object.contains_key(field.name) {
            return Err(invalid_field(
                field.name,
                "missing_field",
                format!("missing required parameter {}", field.name),
            ));
        }
    }
    let (_, body) = split_reserved(params);
    let parsed: P = serde_json::from_value(body).map_err(invalid_with_reason)?;
    parsed.validate()?;
    Ok(parsed)
}

/// Parse and reserialize a parameter object so a golden pins its field set.
pub fn canonical_params<P: Params>(params: &Value) -> Result<Value, DomainError> {
    let parsed = validate_params::<P>(params)?;
    serde_json::to_value(parsed).map_err(|error| {
        DomainError::new(ErrorCode::InternalError, "params do not serialize")
            .with_details(json!({"path": "params", "reason": error.to_string()}))
    })
}

/// Parse and reserialize a result so a golden pins its field set. A result
/// that does not match its declared type is an implementation defect.
pub fn canonical_result<R: DeserializeOwned + Serialize>(
    value: &Value,
) -> Result<Value, DomainError> {
    let parsed: R = serde_json::from_value(value.clone()).map_err(|error| {
        DomainError::new(
            ErrorCode::InternalError,
            "result does not match its declared type",
        )
        .with_details(json!({"path": "result", "reason": error.to_string()}))
    })?;
    serde_json::to_value(parsed).map_err(|error| {
        DomainError::new(ErrorCode::InternalError, "result does not serialize")
            .with_details(json!({"path": "result", "reason": error.to_string()}))
    })
}

pub(crate) fn invalid_path(path: impl Into<String>) -> DomainError {
    let path = path.into();
    let field = path.strip_prefix("params.").unwrap_or(&path);
    invalid_field(
        field,
        "invalid_value",
        format!("invalid parameter {}", path),
    )
}

fn invalid_with_reason(error: serde_json::Error) -> DomainError {
    invalid_field("params", "invalid_type", error.to_string())
}

fn invalid_field(
    field: impl Into<String>,
    reason: &'static str,
    detail: impl Into<String>,
) -> DomainError {
    let field = field.into();
    DomainError::new(ErrorCode::InvalidParams, "invalid params")
        .with_details(json!({ "path": format!("params.{}", field), "field": field, "reason": reason, "detail": detail.into() }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::methods::permissions::{
        RulesAddParams, RulesListParams, RulesRevokeParams, RulesSuggestParams,
    };
    use crate::methods::shell::{ShellUserCancelParams, ShellUserExecParams};

    fn check<P: Params>() {
        let mut names: Vec<&str> = P::FIELDS.iter().map(|field| field.name).collect();
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), total, "duplicate field name");
        assert!(P::FIELDS.iter().all(|field| !field.name.is_empty()));
    }

    #[test]
    fn every_parameter_struct_has_unique_named_fields() {
        check::<NoParams>();
        check::<ClientCapabilitiesParams>();
        check::<AgentListParams>();
        check::<AgentGetParams>();
        check::<AgentCreateParams>();
        check::<WorkspaceListParams>();
        check::<WorkspaceAddParams>();
        check::<WorkspaceRenameParams>();
        check::<WorkspaceRemoveParams>();
        check::<WorkspaceReorderParams>();
        check::<WorkspaceTrustGetParams>();
        check::<WorkspaceTrustSetParams>();
        check::<PresetListParams>();
        check::<PresetGetParams>();
        check::<PresetResolveParams>();
        check::<SessionCreateParams>();
        check::<SessionAttachParams>();
        check::<SessionDetachParams>();
        check::<SessionListParams>();
        check::<SessionUiPageParams>();
        check::<SessionIdParams>();
        check::<SessionRewindParams>();
        check::<BlobPutParams>();
        check::<BlobGetParams>();
        check::<StreamCloseParams>();
        check::<TurnInput>();
        check::<TurnCancelParams>();
        check::<ConfigGetParams>();
        check::<ConfigApplyParams>();
        check::<SecurityStatusParams>();
        check::<SecurityEstopParams>();
        check::<SecurityResumeParams>();
        check::<ApprovalRespondParams>();
        check::<RulesListParams>();
        check::<RulesAddParams>();
        check::<RulesRevokeParams>();
        check::<RulesSuggestParams>();
        check::<AuditFilter>();
        check::<ChannelBindingsParams>();
        check::<ChannelBindingSetMemoryParams>();
        check::<ChannelBindingSetToolsParams>();
        check::<ChannelPairPendingParams>();
        check::<ChannelPairApproveParams>();
        check::<ChannelPairDenyParams>();
        check::<ChannelUnbindParams>();
        check::<ChannelMemberListParams>();
        check::<ChannelMemberAddParams>();
        check::<ChannelMemberRemoveParams>();
        check::<ChannelMemberSetRoleParams>();
        check::<McpLoginParams>();
        check::<ShellUserExecParams>();
        check::<ShellUserCancelParams>();
    }
}
