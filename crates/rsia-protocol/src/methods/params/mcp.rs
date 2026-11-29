//! MCP parameters.

use serde::{Deserialize, Serialize};

use crate::{DomainError, ErrorCode};

use crate::methods::common::Field;

use super::Params;

/// `mcp.login`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpLoginParams {
    /// The configured server name.
    pub server: String,
    /// Whether the caller will finish the login by hand.
    #[serde(default)]
    pub manual: bool,
    /// The pending login to complete, when the caller has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_id: Option<String>,
    /// The redirect URL that carries the authorization code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_url: Option<String>,
}

impl Params for McpLoginParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "server",
            required: true,
        },
        Field {
            name: "manual",
            required: false,
        },
        Field {
            name: "login_id",
            required: false,
        },
        Field {
            name: "callback_url",
            required: false,
        },
    ];

    fn validate(&self) -> Result<(), DomainError> {
        if self.callback_url.is_some() && self.login_id.is_none() {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                "login_id is required with callback_url",
            ));
        }
        if self.manual && self.callback_url.is_some() {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                "manual cannot be combined with callback_url",
            ));
        }
        Ok(())
    }
}
