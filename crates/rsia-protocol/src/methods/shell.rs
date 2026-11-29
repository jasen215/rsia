//! User shell escape parameters and views (spec 147 §4.3).

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{DomainError, ErrorCode, SessionId, UserShellRunId};

use super::common::Field;
use super::params::Params;

/// `shell.user_exec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellUserExecParams {
    pub session_id: SessionId,
    pub command: String,
}

impl Params for ShellUserExecParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "session_id",
            required: true,
        },
        Field {
            name: "command",
            required: true,
        },
    ];

    fn validate(&self) -> Result<(), DomainError> {
        if self.command.trim().is_empty() || self.command.contains('\0') {
            return Err(DomainError::new(ErrorCode::InvalidParams, "invalid params")
                .with_details(json!({"path": "params.command"})));
        }
        Ok(())
    }
}

/// `shell.user_cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellUserCancelParams {
    pub session_id: SessionId,
    pub run_id: UserShellRunId,
}

impl Params for ShellUserCancelParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "session_id",
            required: true,
        },
        Field {
            name: "run_id",
            required: true,
        },
    ];
}

/// The `shell.user_exec` result: the accepted run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellUserExecView {
    pub run_id: UserShellRunId,
}

/// The `shell.user_cancel` result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellUserCancelView {
    pub cancelled: bool,
}
