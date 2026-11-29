use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{AgentId, DomainError, ErrorCode, SessionId, methods::common::Field};

use super::Params;

/// The accepted effort levels in wire spelling and canonical order.
///
/// The spellings are the same strings [`rsia_core::ReasoningEffort`] owns on
/// the config side; this copy lets the protocol crate validate without a
/// dependency on the config crate (p60.20).
pub const EFFORT_LEVELS: [&str; 4] = ["off", "low", "medium", "high"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigModelsParams {
    pub agent_id: AgentId,
}

impl Params for ConfigModelsParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "agent_id",
        required: true,
    }];
}

/// `session.model`: override the model for one session.
///
/// The override is scoped to the session and replayed from its event log;
/// the daemon derives it from `Custom { kind: "session.model" }` events
/// (p60.19 §3.3). Spec 150 adds an optional `alias`: the daemon resolves it
/// once against the published alias table, and exactly one of `alias` or the
/// `(provider_id, model)` pair must be carried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionModelParams {
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
}

impl Params for SessionModelParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "session_id",
            required: true,
        },
        Field {
            name: "provider_id",
            required: false,
        },
        Field {
            name: "model",
            required: false,
        },
        Field {
            name: "alias",
            required: false,
        },
    ];

    fn validate(&self) -> Result<(), DomainError> {
        match (&self.alias, &self.provider_id, &self.model) {
            (Some(_), None, None) => Ok(()),
            (None, Some(provider_id), Some(model)) => {
                for (field, value) in [("provider_id", provider_id), ("model", model)] {
                    if value.trim().is_empty() {
                        return Err(DomainError::new(
                            ErrorCode::Validation_,
                            "provider and model must not be blank",
                        )
                        .with_details(json!({"field": field})));
                    }
                }
                Ok(())
            }
            _ => Err(DomainError::new(
                ErrorCode::InvalidParams,
                "exactly one of alias or provider_id with model is required",
            )),
        }
    }
}

/// `session.effort`: override the reasoning effort for one session.
///
/// The override is scoped to the session and replayed from its event log; the
/// daemon derives it from `Custom { kind: "session.effort" }` events
/// (p60.20 §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEffortParams {
    pub session_id: SessionId,
    pub effort: String,
}

impl Params for SessionEffortParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "session_id",
            required: true,
        },
        Field {
            name: "effort",
            required: true,
        },
    ];

    fn validate(&self) -> Result<(), DomainError> {
        let trimmed = self.effort.trim();
        if trimmed.is_empty() || !EFFORT_LEVELS.contains(&trimmed) {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                "effort must be one of off, low, medium, high",
            )
            .with_details(json!({"field": "effort"})));
        }
        Ok(())
    }
}
