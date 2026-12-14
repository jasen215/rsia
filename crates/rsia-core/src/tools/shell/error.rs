//! Normalized `shell.exec` failures (spec 52 §5).
//!
//! A refusal is an error [`ToolResult`] so the structured code and every rule
//! id reach the model. Timeout and cancellation are `ToolError`s because the
//! gate owns their partial-output semantics.

use rsia_extension::ToolResult;
use rsia_protocol::{ErrorCode, ToolCallId};
use serde_json::json;

use crate::tools::policy::ToolFailure;

use super::types::RiskVerdict;

/// A failure from the shell tool, before it is normalized for the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellError {
    /// The request shape or an argument value is invalid.
    InvalidParams {
        /// The offending field.
        field: String,
        /// Why it was rejected.
        message: String,
    },
    /// The command is absolutely refused; approval cannot unlock it.
    Blocked {
        /// The complete verdict and every finding.
        verdict: RiskVerdict,
    },
    /// A request the current security profile forbids; approval cannot unlock
    /// it.
    Forbidden {
        /// Why the profile refuses it.
        message: String,
    },
    /// The policy baseline changed since this turn started.
    PolicyChanged,
    /// An approval was required and denied.
    ApprovalDenied,
    /// No sandbox backend could enforce isolation.
    SandboxUnavailable {
        /// The probe facts behind the refusal.
        diagnosis: crate::sandbox::SandboxUnavailableDiagnosis,
    },
    /// An explicitly requested isolation backend is unavailable.
    ExecutionBackendUnavailable {
        /// A secret-free reason.
        reason: String,
    },
    /// The session proxy could not be started.
    SandboxProxyUnavailable,
    /// The session proxy exited during the command.
    SandboxProxyFailure,
    /// The command exceeded its deadline and was terminated.
    ToolTimeout {
        /// The deadline that fired.
        timeout_ms: u64,
    },
    /// The program could not be started.
    Spawn {
        /// The rendered spawn failure.
        detail: String,
    },
    /// An I/O failure while capturing or waiting.
    Io {
        /// The rendered failure.
        detail: String,
    },
    /// An implementation bug or unclassified failure.
    Internal {
        /// The rendered failure.
        detail: String,
    },
    /// The caller's cancel token fired.
    Cancelled,
}

impl ShellError {
    /// The frozen wire code.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidParams { .. } => ErrorCode::InvalidParams,
            Self::Blocked { .. } => ErrorCode::CommandBlocked,
            Self::Forbidden { .. } | Self::PolicyChanged => ErrorCode::Forbidden,
            Self::ApprovalDenied => ErrorCode::ApprovalDenied,
            Self::SandboxUnavailable { .. } | Self::ExecutionBackendUnavailable { .. } => {
                ErrorCode::SandboxUnavailable
            }
            Self::SandboxProxyUnavailable | Self::SandboxProxyFailure => {
                ErrorCode::SandboxUnavailable
            }
            Self::ToolTimeout { .. } => ErrorCode::ToolTimeout,
            Self::Spawn { .. } | Self::Io { .. } | Self::Cancelled => ErrorCode::ToolFailed,
            Self::Internal { .. } => ErrorCode::InternalError,
        }
    }

    /// The structured details attached to the rendered failure.
    #[must_use]
    pub fn details(&self) -> serde_json::Value {
        match self {
            Self::InvalidParams { field, message } => {
                json!({ "field": field, "message": message, "started": false })
            }
            Self::Blocked { verdict } => json!({
                "ruleset": verdict.ruleset,
                "level": verdict.level.as_str(),
                "rule_ids": verdict.rule_ids(),
                "findings": verdict.findings,
                "started": false,
            }),
            Self::Forbidden { message } => json!({ "message": message, "started": false }),
            Self::ToolTimeout { timeout_ms } => json!({ "timeout_ms": timeout_ms }),
            Self::Spawn { detail } => json!({ "detail": detail, "started": false }),
            Self::Io { detail } | Self::Internal { detail } => json!({ "detail": detail }),
            Self::ExecutionBackendUnavailable { reason } => {
                json!({ "reason": reason, "started": false })
            }
            Self::SandboxProxyUnavailable => json!({ "reason": "proxy_unavailable" }),
            Self::SandboxProxyFailure => json!({ "reason": "proxy_failure" }),
            Self::PolicyChanged => json!({ "reason": "policy_changed", "started": false }),
            Self::ApprovalDenied => json!({ "reason": "denied", "started": false }),
            Self::SandboxUnavailable { diagnosis } => json!({
                "class": diagnosis.class.as_str(),
                "reasons": diagnosis.reasons,
                "missing": diagnosis
                    .missing
                    .iter()
                    .map(|dimension| dimension.as_str())
                    .collect::<Vec<_>>(),
            }),
            Self::Cancelled => json!({}),
        }
    }

    /// The human-readable message.
    fn message(&self) -> String {
        match self {
            Self::InvalidParams { field, message } => {
                format!("invalid params `{field}`: {message}")
            }
            Self::Blocked { verdict } => verdict.findings.first().map_or_else(
                || "command blocked".to_owned(),
                |finding| format!("command blocked: {}", finding.reason),
            ),
            Self::Forbidden { message } => message.clone(),
            Self::PolicyChanged => "policy files changed since the turn started".to_owned(),
            Self::Spawn { detail } => format!("failed to start the command: {detail}"),
            Self::Io { detail } => format!("command I/O failed: {detail}"),
            Self::Internal { detail } => format!("internal error: {detail}"),
            Self::ApprovalDenied
            | Self::SandboxUnavailable { .. }
            | Self::ExecutionBackendUnavailable { .. }
            | Self::SandboxProxyUnavailable
            | Self::SandboxProxyFailure
            | Self::ToolTimeout { .. }
            | Self::Cancelled => self.code().default_message().to_owned(),
        }
    }

    /// Renders this failure as the tool result the model sees.
    #[must_use]
    pub fn into_tool_result(self, tool_call_id: ToolCallId) -> ToolResult {
        ToolFailure {
            code: self.code(),
            message: self.message(),
            details: self.details(),
        }
        .into_tool_result(tool_call_id)
    }
}
