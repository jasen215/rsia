//! The result envelope a child returns through `task.complete`
//! (spec 87.2 §3.5).

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::envelope::TaskBudget;

/// The largest encoded result the parent accepts.
pub const MAX_RESULT_BYTES: usize = 32 * 1024;

/// How the child ended the task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Completed,
    Failed,
    Blocked,
}

impl TaskStatus {
    /// The wire name of the status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Blocked => "blocked",
        }
    }
}

/// What kind of check backs an evidence entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Command,
    File,
    Test,
    Output,
}

/// A workspace-relative artifact the child produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub kind: String,
    #[serde(rename = "ref")]
    pub reference: String,
}

/// One piece of evidence for the result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub kind: EvidenceKind,
    pub detail: String,
}

/// The structured result a child returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultEnvelope {
    pub status: TaskStatus,
    pub summary: String,
    #[serde(default)]
    pub artifacts: Vec<Artifact>,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    #[serde(default)]
    pub open_questions: Vec<String>,
    #[serde(default)]
    pub budget_used: TaskBudget,
    #[serde(default)]
    pub reason: Option<String>,
}

impl ResultEnvelope {
    /// Validate the result against the completion contract.
    ///
    /// # Errors
    ///
    /// Returns `DelegationErrorCode::Validation` for a completed result without
    /// a summary or evidence, a failed or blocked result without a reason, an
    /// absolute path, malformed file evidence, empty evidence, or an encoded
    /// result over [`MAX_RESULT_BYTES`].
    pub fn validate(&self) -> Result<(), DelegationError> {
        match self.status {
            TaskStatus::Completed => {
                if self.summary.trim().is_empty() {
                    return Err(DelegationError::validation(
                        "a completed result requires a summary",
                    ));
                }
                if self.evidence.is_empty() {
                    return Err(DelegationError::validation(
                        "a completed result requires evidence",
                    ));
                }
            }
            TaskStatus::Failed | TaskStatus::Blocked => {
                let has_reason = self
                    .reason
                    .as_deref()
                    .is_some_and(|reason| !reason.trim().is_empty());
                if !has_reason {
                    return Err(DelegationError::validation(
                        "a failed or blocked result requires a reason",
                    ));
                }
            }
        }

        for artifact in &self.artifacts {
            if artifact.reference.trim().is_empty() {
                return Err(DelegationError::validation(
                    "an artifact reference must not be empty",
                ));
            }
            if Path::new(&artifact.reference).is_absolute() {
                return Err(DelegationError::validation(
                    "an artifact reference must be workspace-relative",
                ));
            }
        }

        for evidence in &self.evidence {
            match evidence.kind {
                EvidenceKind::File => {
                    let Some((path, line)) = evidence.detail.rsplit_once(':') else {
                        return Err(DelegationError::validation(
                            "file evidence must end with :<line>",
                        ));
                    };
                    if Path::new(path).is_absolute() {
                        return Err(DelegationError::validation(
                            "file evidence must name a workspace-relative path",
                        ));
                    }
                    if path.trim().is_empty() {
                        return Err(DelegationError::validation(
                            "file evidence must name a file",
                        ));
                    }
                    if line.parse::<u32>().is_err() {
                        return Err(DelegationError::validation(
                            "file evidence must end with a numeric :<line>",
                        ));
                    }
                }
                EvidenceKind::Command | EvidenceKind::Test | EvidenceKind::Output => {
                    if evidence.detail.trim().is_empty() {
                        return Err(DelegationError::validation(
                            "evidence detail must not be empty",
                        ));
                    }
                }
            }
        }

        if self.encoded_len() > MAX_RESULT_BYTES {
            return Err(DelegationError::validation(format!(
                "the result exceeds {MAX_RESULT_BYTES} bytes"
            )));
        }

        Ok(())
    }

    /// The serialized size of the result.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        serde_json::to_vec(self).map_or(usize::MAX, |bytes| bytes.len())
    }
}

/// The stable error codes a delegation tool returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegationErrorCode {
    Validation,
    Forbidden,
    Conflict,
    BudgetExceeded,
    Internal,
}

impl DelegationErrorCode {
    /// The wire name of the code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validation => "validation",
            Self::Forbidden => "forbidden",
            Self::Conflict => "conflict",
            Self::BudgetExceeded => "budget_exceeded",
            Self::Internal => "internal",
        }
    }
}

/// A delegation failure carrying a stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationError {
    pub code: DelegationErrorCode,
    pub message: String,
}

impl DelegationError {
    /// Build an error with an explicit code.
    #[must_use]
    pub fn new(code: DelegationErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// A validation failure.
    #[must_use]
    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(DelegationErrorCode::Validation, message)
    }

    /// A forbidden failure.
    #[must_use]
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(DelegationErrorCode::Forbidden, message)
    }

    /// A conflict failure.
    #[must_use]
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(DelegationErrorCode::Conflict, message)
    }

    /// A budget failure.
    #[must_use]
    pub fn budget_exceeded(message: impl Into<String>) -> Self {
        Self::new(DelegationErrorCode::BudgetExceeded, message)
    }

    /// An internal failure.
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(DelegationErrorCode::Internal, message)
    }

    /// The tool-output JSON body for this error.
    #[must_use]
    pub fn to_tool_output(&self) -> String {
        serde_json::json!({
            "error": {
                "code": self.code.as_str(),
                "message": self.message,
            }
        })
        .to_string()
    }
}

impl fmt::Display for DelegationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for DelegationError {}
