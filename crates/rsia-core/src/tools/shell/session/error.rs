//! Process session failures (spec 52.1 §4, D9).

use rsia_extension::{ToolError, ToolResult};
use rsia_protocol::{ErrorCode, ToolCallId};
use serde_json::{Value, json};

use crate::process::lifecycle::GroupKill;
use crate::tools::policy::ToolFailure;

/// A failure from `shell.session` or the session spawn seam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// The action and its arguments disagree, or a value is rejected.
    InvalidParams {
        /// The offending field.
        field: String,
        /// Why it was rejected.
        message: String,
    },
    /// No session with this id exists in this turn.
    NotFound {
        /// The id the caller asked for.
        session_id: String,
    },
    /// The concurrent active session limit is reached.
    SessionLimit {
        /// The configured limit.
        limit: usize,
        /// The running sessions that can be closed to make room.
        sessions: Vec<String>,
    },
    /// The caller may not hand a session off: it is not a registered subagent
    /// or has no active parent Session (spec 52.9 §3 rule 2).
    Forbidden,
    /// The parent Session already holds the active session limit (spec 52.9
    /// §3 rule 5). The caller is not the owner, so no session ids are listed.
    ParentSessionLimit {
        /// The configured limit.
        limit: usize,
    },
    /// A pseudo-terminal could not be provided.
    PtyUnavailable {
        /// Why no pseudo-terminal is available.
        reason: String,
    },
    /// A `close` could not confirm that the process group exited.
    KillUnconfirmed {
        /// The session whose group did not disappear.
        session_id: String,
        /// What the termination attempt observed.
        group_kill: GroupKill,
    },
    /// The shell backend refused the spawn with its own code and details, such
    /// as `sandbox_unavailable` with its diagnosis (spec 52.1 §4, rule 5).
    Backend {
        /// The backend's protocol code.
        code: ErrorCode,
        /// The backend's model-visible message.
        message: String,
        /// The backend's structured details.
        details: Value,
    },
    /// The current policy no longer covers the boundary the session started
    /// under (spec 52.14 §3 rule 1).
    PostureNarrowed {
        /// The session whose boundary is no longer covered.
        session_id: String,
    },
    /// The session was started with `persist` and has no stdin (spec 52.10 §3
    /// rule 6).
    WriteUnavailable {
        /// The session that has no stdin.
        session_id: String,
    },
    /// The session id belongs to a previous daemon run (spec 52.10 §3 rule 5).
    StaleSession {
        /// The id from the previous daemon run.
        session_id: String,
    },
    /// The manager failed for a reason it does not classify further.
    Internal {
        /// The secret-free detail.
        detail: String,
    },
    /// The caller's cancellation fired while waiting.
    Cancelled,
}

impl SessionError {
    /// The protocol code this failure carries (spec 52.1 D9).
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidParams { .. } => ErrorCode::InvalidParams,
            Self::NotFound { .. } => ErrorCode::NotFound_,
            Self::SessionLimit { .. } => ErrorCode::SessionLimit,
            Self::Forbidden => ErrorCode::Forbidden,
            Self::ParentSessionLimit { .. } => ErrorCode::SessionLimit,
            Self::PtyUnavailable { .. } => ErrorCode::PtyUnavailable,
            Self::KillUnconfirmed { .. } => ErrorCode::KillUnconfirmed,
            Self::PostureNarrowed { .. } => ErrorCode::SessionPostureNarrowed,
            Self::WriteUnavailable { .. } => ErrorCode::WriteUnavailable,
            Self::StaleSession { .. } => ErrorCode::StaleSession,
            Self::Backend { code, .. } => *code,
            Self::Internal { .. } | Self::Cancelled => ErrorCode::InternalError,
        }
    }

    /// The structured details of this failure (spec 52.1 D9).
    #[must_use]
    pub fn details(&self) -> Value {
        match self {
            Self::InvalidParams { field, message } => json!({
                "field": field,
                "message": message,
                "started": false,
            }),
            Self::NotFound { session_id } => json!({ "session_id": session_id }),
            Self::SessionLimit { limit, sessions } => json!({
                "limit": limit,
                "sessions": sessions,
            }),
            Self::Forbidden => json!({}),
            Self::ParentSessionLimit { limit } => json!({
                "limit": limit,
            }),
            Self::PtyUnavailable { reason } => json!({ "reason": reason }),
            Self::KillUnconfirmed {
                session_id,
                group_kill,
            } => json!({
                "session_id": session_id,
                "group_kill": group_kill,
            }),
            Self::PostureNarrowed { session_id } => json!({ "session_id": session_id }),
            Self::WriteUnavailable { session_id } | Self::StaleSession { session_id } => {
                json!({ "session_id": session_id })
            }
            Self::Backend { details, .. } => details.clone(),
            Self::Internal { detail } => json!({ "detail": detail }),
            Self::Cancelled => Value::Null,
        }
    }

    /// Renders this failure as the tool result the model sees (spec 52.1 D6).
    ///
    /// Cancellation is a tool error rather than a result envelope.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::Cancelled`] when the caller cancelled the wait.
    pub fn into_result(self, call_id: ToolCallId) -> Result<ToolResult, ToolError> {
        if self == Self::Cancelled {
            return Err(ToolError::Cancelled);
        }
        let code = self.code();
        let details = self.details();
        Ok(ToolFailure::new(code, self.message(), details).into_tool_result(call_id))
    }

    /// The model-visible message for this failure (spec 52.1 D9).
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::InvalidParams { field, message } => {
                format!("invalid params `{field}`: {message}")
            }
            Self::NotFound { session_id } => {
                format!("process session not found: {session_id}")
            }
            Self::SessionLimit { limit, sessions } => {
                format!(
                    "process session limit reached ({limit}); close one of: {}",
                    sessions.join(", ")
                )
            }
            Self::Forbidden => {
                "only a registered subagent with an active parent session can hand off a process session"
                    .to_owned()
            }
            Self::ParentSessionLimit { limit } => {
                format!("parent agent reached its process session limit ({limit})")
            }
            Self::PtyUnavailable { reason } => format!("pty is unavailable: {reason}"),
            Self::KillUnconfirmed { session_id, .. } => {
                format!("process group termination was not confirmed for {session_id}")
            }
            Self::PostureNarrowed { .. } => ErrorCode::SessionPostureNarrowed
                .default_message()
                .to_owned(),
            Self::WriteUnavailable { session_id } => {
                format!(
                    "process session {session_id} has no stdin because it was started with persist"
                )
            }
            Self::StaleSession { session_id } => {
                format!(
                    "process session {session_id} is from a previous daemon run; it is no longer available"
                )
            }
            Self::Backend { message, .. } => message.clone(),
            Self::Internal { detail } => format!("internal error: {detail}"),
            Self::Cancelled => "cancelled".to_owned(),
        }
    }
}
