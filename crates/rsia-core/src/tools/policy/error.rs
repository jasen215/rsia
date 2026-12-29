//! Refusal mapping and gate outcomes (spec 45 §5).

use rsia_extension::{Capability, ToolError, ToolResult};
use rsia_protocol::{ErrorCode, PermissionRuleId, ToolCallId};
use serde_json::json;

use crate::tools::remediation::{HARDLINE_REMEDIATION, remediation_for};
use crate::turn::AbortCause;

use super::types::ApprovalDenyReason;

/// The static reason a path check was refused (spec 301 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathEscapeCause {
    /// A hardline deny-set hit: never authorizable.
    Hardline,
    /// The path could not be resolved inside the roots this tool can use.
    Unresolvable,
}

/// A refusal path mapped to a frozen wire code (spec 45 §5).
#[derive(Debug, Clone, PartialEq)]
pub enum PolicyError {
    Forbidden {
        capability: Capability,
    },
    /// A `Deny` permission rule refused the call (spec 45.2 §3.3).
    RuleDenied {
        rule_id: PermissionRuleId,
        message: String,
    },
    PathEscaped {
        path: String,
        cause: PathEscapeCause,
    },
    FileNotRead {
        path: String,
    },
    StaleRead {
        path: String,
    },
    CommandBlocked {
        command: String,
    },
    ApprovalDenied {
        reason: ApprovalDenyReason,
        message: String,
    },
    ToolTimeout {
        partial_output: String,
        timeout_ms: u64,
    },
    BudgetExceeded {
        message: String,
    },
    EstopActive,
    NotFound {
        message: String,
    },
    InvalidParams {
        field: String,
    },
    ToolFailed {
        message: String,
    },
    SandboxUnavailable,
    /// A tool reported cancellation; the gate maps this to `Aborted` before
    /// any failure reaches the wire, so it carries no dedicated error code.
    Cancelled,
    PreExecution {
        code: ErrorCode,
        message: String,
        details: serde_json::Value,
        /// A refusal-specific next step that replaces the code default
        /// (spec 52.12 §5).
        remediation: Option<&'static str>,
    },
}

impl PolicyError {
    /// The frozen wire code this refusal maps to.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Forbidden { .. } => ErrorCode::Forbidden,
            Self::RuleDenied { .. } => ErrorCode::Forbidden,
            Self::PathEscaped { .. } => ErrorCode::PathEscaped,
            Self::FileNotRead { .. } => ErrorCode::FileNotRead,
            Self::StaleRead { .. } => ErrorCode::StaleRead,
            Self::CommandBlocked { .. } => ErrorCode::CommandBlocked,
            Self::ApprovalDenied { .. } => ErrorCode::ApprovalDenied,
            Self::ToolTimeout { .. } => ErrorCode::ToolTimeout,
            Self::BudgetExceeded { .. } => ErrorCode::BudgetExceeded,
            Self::EstopActive => ErrorCode::EstopActive,
            Self::NotFound { .. } => ErrorCode::NotFound_,
            Self::InvalidParams { .. } => ErrorCode::InvalidParams,
            Self::ToolFailed { .. } => ErrorCode::ToolFailed,
            Self::SandboxUnavailable => ErrorCode::SandboxUnavailable,
            Self::Cancelled => ErrorCode::ToolFailed,
            Self::PreExecution { code, .. } => *code,
        }
    }

    /// The structured detail carried on the wire.
    #[must_use]
    pub fn details(&self) -> serde_json::Value {
        match self {
            Self::Forbidden { capability } => json!({ "capability": capability.as_str() }),
            Self::RuleDenied { rule_id, .. } => json!({ "rule_id": rule_id.to_string() }),
            Self::PathEscaped { path, .. }
            | Self::FileNotRead { path }
            | Self::StaleRead { path } => {
                json!({ "path": path })
            }
            Self::CommandBlocked { command } => json!({ "command": command }),
            Self::ApprovalDenied { reason, .. } => json!({ "reason": reason.as_str() }),
            Self::InvalidParams { field } => json!({ "field": field }),
            Self::ToolTimeout {
                partial_output,
                timeout_ms,
            } => json!({
                "partial_output": partial_output,
                "timeout_ms": timeout_ms,
                "truncated": false,
            }),
            Self::PreExecution { details, .. } => details.clone(),
            Self::BudgetExceeded { .. }
            | Self::EstopActive
            | Self::NotFound { .. }
            | Self::ToolFailed { .. }
            | Self::SandboxUnavailable
            | Self::Cancelled => json!({}),
        }
    }

    /// Builds a policy error from a 52 seam value.
    #[must_use]
    pub fn pre_execution(code: ErrorCode, message: String, details: serde_json::Value) -> Self {
        Self::PreExecution {
            code,
            message,
            details,
            remediation: None,
        }
    }

    /// Builds a pre-execution refusal that carries its own next step
    /// (spec 52.12 §5).
    #[must_use]
    pub fn pre_execution_with_remediation(
        code: ErrorCode,
        message: String,
        details: serde_json::Value,
        remediation: &'static str,
    ) -> Self {
        Self::PreExecution {
            code,
            message,
            details,
            remediation: Some(remediation),
        }
    }

    /// Maps a 52 seam tool error to a policy error (spec 45 rule 18).
    ///
    /// `ToolTimeout` and `Cancelled` are intercepted by the gate before this
    /// mapping runs, so their `partial_output`/`timeout_ms` here are empty
    /// placeholders; the caller fills the real values or turns `Cancelled`
    /// into an `Aborted` outcome.
    #[must_use]
    pub fn from_tool_error(error: ToolError) -> Self {
        match error {
            ToolError::ToolNotFound => Self::NotFound {
                message: "tool not found".to_string(),
            },
            ToolError::InvalidParams { field, .. } => Self::InvalidParams { field },
            ToolError::SandboxUnavailable => Self::SandboxUnavailable,
            ToolError::ToolTimeout => Self::ToolTimeout {
                partial_output: String::new(),
                timeout_ms: 0,
            },
            ToolError::Cancelled => Self::Cancelled,
            other => Self::ToolFailed {
                message: other.to_string(),
            },
        }
    }

    /// Renders the normalized tool failure for this error.
    #[must_use]
    pub fn into_failure(self) -> ToolFailure {
        let code = self.code();
        let message = match &self {
            Self::ApprovalDenied { message, .. }
            | Self::RuleDenied { message, .. }
            | Self::BudgetExceeded { message }
            | Self::NotFound { message }
            | Self::ToolFailed { message }
            | Self::PreExecution { message, .. } => message.clone(),
            _ => code.default_message().to_string(),
        };
        let details = self.details();
        let failure = ToolFailure::new(code, message, details);
        match &self {
            Self::PathEscaped {
                cause: PathEscapeCause::Hardline,
                ..
            } => failure.with_remediation(HARDLINE_REMEDIATION),
            Self::PreExecution {
                remediation: Some(sentence),
                ..
            } => failure.with_remediation(sentence),
            _ => failure,
        }
    }
}

/// The normalized failure a gate hands back for a refused tool.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolFailure {
    pub code: ErrorCode,
    pub message: String,
    pub details: serde_json::Value,
    /// A fixed next step that replaces the `ErrorCode` default (spec 301 §3.1).
    pub remediation: Option<&'static str>,
}

impl ToolFailure {
    /// Builds a failure with no per-cause remediation override.
    #[must_use]
    pub fn new(code: ErrorCode, message: String, details: serde_json::Value) -> Self {
        Self {
            code,
            message,
            details,
            remediation: None,
        }
    }

    /// Replaces the failure's fixed next step with a more specific sentence.
    #[must_use]
    pub fn with_remediation(mut self, remediation: &'static str) -> Self {
        self.remediation = Some(remediation);
        self
    }

    /// Renders this failure as a tool-error result for `tool_call_id`.
    #[must_use]
    pub fn into_tool_result(self, tool_call_id: ToolCallId) -> ToolResult {
        let mut error = json!({
            "code": self.code.as_str(),
            "message": self.message,
            "details": self.details,
        });
        if let Some(remediation) = self.remediation.or_else(|| remediation_for(self.code)) {
            error["remediation"] = serde_json::Value::String(remediation.to_owned());
        }
        let mut envelope = serde_json::Map::with_capacity(1);
        envelope.insert("error".to_owned(), error);
        ToolResult::new(
            tool_call_id,
            serde_json::Value::Object(envelope).to_string(),
            true,
        )
    }
}

/// The outcome of a gated tool invocation (spec 45 §5).
#[derive(Debug, Clone, PartialEq)]
pub enum ToolGateOutcome {
    Executed(ToolResult),
    Failed(ToolFailure),
    Aborted(AbortCause),
}
