//! Normalized `fs.read` / `fs.list` / `fs.write` / `fs.edit` failures
//! (spec 49 §3, §7; spec 50 §5).

use rsia_extension::ToolResult;
use rsia_protocol::{ErrorCode, SessionId, Timestamp, ToolCallId};
use serde_json::json;

use crate::tools::policy::ToolFailure;

use super::write::LeaseError;

/// The fixed hint attached to every `workspace_busy` failure (spec 51.1 §3.5).
const WORKSPACE_BUSY_HINT: &str = "another session holds the workspace write lease; wait for its turn to end or use a separate workspace";

/// Renders Unix milliseconds as RFC 3339 in the system time zone.
fn expires_at_iso(millis: i64) -> Option<String> {
    expires_at_iso_in(millis, &jiff::tz::TimeZone::system())
}

/// Renders Unix milliseconds as RFC 3339 in `zone`.
fn expires_at_iso_in(millis: i64, zone: &jiff::tz::TimeZone) -> Option<String> {
    let instant = jiff::Timestamp::from_millisecond(millis).ok()?;
    Some(
        instant
            .to_zoned(zone.clone())
            .strftime("%Y-%m-%dT%H:%M:%S%.3f%:z")
            .to_string(),
    )
}

/// A failure from a filesystem tool, before it is normalized for the model.
#[derive(Debug, Clone, PartialEq)]
pub enum FsError {
    /// The resolved path is outside every workspace root.
    PathEscaped {
        /// The path as the caller supplied it.
        path: String,
    },
    /// The path does not exist.
    NotFound {
        /// The path as the caller supplied it.
        path: String,
    },
    /// The path exists but the workspace denies reading it.
    Forbidden {
        /// The path as the caller supplied it.
        path: String,
    },
    /// An argument value is rejected.
    InvalidParams {
        /// The offending parameter path.
        field: String,
        /// Why the value was rejected.
        message: String,
        /// Structured context merged into the rendered details, such as
        /// `{"total_lines": n}`.
        details: serde_json::Value,
    },
    /// The file changed during both the read and its one retry.
    ReadUnstable {
        /// The path as the caller supplied it.
        path: String,
    },
    /// The target exists but this session has no read record for it.
    FileNotRead {
        /// The canonical path that was not read.
        path: String,
    },
    /// The read record's hash no longer matches the file.
    StaleRead {
        /// The canonical path whose content moved on.
        path: String,
        /// The current whole-file hash, when it could be computed.
        current_hash: Option<String>,
    },
    /// The read record covers only part of the file, or a redacted or lossy
    /// view, so it cannot authorize an overwrite.
    ReadIncomplete {
        /// The canonical path that was read incompletely.
        path: String,
        /// The 1-based closed ranges the session has seen.
        ranges: Vec<(u32, u32)>,
        /// The line count of the current file version.
        total_lines: u32,
        /// Whether any read hit a redaction rule.
        redacted: bool,
        /// Whether any read was lossily converted.
        lossy: bool,
    },
    /// `create_only` was set but the target already exists.
    AlreadyExists {
        /// The canonical path that already exists.
        path: String,
    },
    /// The target stayed locked across every rename retry (Windows).
    TargetBusy {
        /// The canonical path that could not be replaced.
        path: String,
    },
    /// Another session holds the workspace write lease.
    WorkspaceBusy {
        /// The session holding the lease, when known.
        holder_session_id: Option<SessionId>,
        /// When the lease expires, when known.
        expires_at: Option<Timestamp>,
        /// The canonical checkout root the busy lease is scoped to, when the
        /// lease keys on a git checkout.
        checkout_root: Option<String>,
    },
    /// The workspace lease backend could not answer.
    ///
    /// This is a retryable tool failure, never a conflict: no other session is
    /// known to hold the workspace.
    LeaseUnavailable {
        /// The rendered backend failure.
        detail: String,
    },
    /// The filesystem is out of space, so the target was left unchanged.
    StorageFull {
        /// The canonical path that could not be written.
        path: String,
    },
    /// A commit step failed, leaving the target unchanged.
    WriteFailed {
        /// The canonical path that could not be written.
        path: String,
        /// The commit phase that failed, such as `temp_fsync`.
        phase: String,
    },
    /// The caller's cancel token was triggered.
    Cancelled,
    /// An operating-system error that maps to no narrower variant.
    Io {
        /// The path as the caller supplied it.
        path: String,
        /// The rendered OS error.
        detail: String,
    },
    /// A bug or an unclassified internal failure.
    Internal {
        /// The rendered failure.
        detail: String,
    },
}

impl FsError {
    /// Maps a lease port failure onto the model-visible filesystem error.
    ///
    /// A busy workspace is a conflict with a named holder; a backend failure is
    /// a retryable tool failure and must never be reported as another session
    /// holding the workspace.
    #[must_use]
    pub(crate) fn from_lease(error: LeaseError, checkout_root: Option<&str>) -> Self {
        match error {
            LeaseError::Busy {
                holder_session_id,
                expires_at,
            } => Self::WorkspaceBusy {
                holder_session_id,
                expires_at,
                checkout_root: checkout_root.map(str::to_owned),
            },
            LeaseError::Unavailable { detail } => Self::LeaseUnavailable { detail },
        }
    }

    /// Builds an [`FsError::InvalidParams`] with no extra structured details.
    #[must_use]
    pub fn invalid_params(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::invalid_params_with_details(field, message, json!({}))
    }

    /// Builds an [`FsError::InvalidParams`] carrying structured details.
    ///
    /// The details must be a JSON object; a non-object value contributes
    /// nothing. `field` and `message` always win over same-named keys.
    #[must_use]
    pub fn invalid_params_with_details(
        field: impl Into<String>,
        message: impl Into<String>,
        details: serde_json::Value,
    ) -> Self {
        Self::InvalidParams {
            field: field.into(),
            message: message.into(),
            details,
        }
    }

    /// The frozen wire code this failure reaches the model as.
    ///
    /// `Cancelled` has no result code because it is surfaced as
    /// `ToolError::Cancelled` instead of a tool result.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::PathEscaped { .. } => ErrorCode::PathEscaped,
            Self::NotFound { .. } => ErrorCode::NotFound_,
            Self::Forbidden { .. } => ErrorCode::Forbidden,
            Self::InvalidParams { .. } => ErrorCode::InvalidParams,
            Self::ReadUnstable { .. } | Self::Io { .. } => ErrorCode::ToolFailed,
            Self::LeaseUnavailable { .. } => ErrorCode::ToolFailed,
            Self::FileNotRead { .. } => ErrorCode::FileNotRead,
            Self::StaleRead { .. } => ErrorCode::StaleRead,
            Self::ReadIncomplete { .. } => ErrorCode::ToolFailed,
            Self::AlreadyExists { .. } | Self::TargetBusy { .. } => ErrorCode::Conflict_,
            Self::WorkspaceBusy { .. } => ErrorCode::WorkspaceBusy,
            Self::StorageFull { .. } => ErrorCode::StorageFull,
            Self::WriteFailed { .. } => ErrorCode::ToolFailed,
            // Cancellation has no result code: callers map it to
            // `ToolError::Cancelled` and never render it. `ToolFailed` keeps
            // this arm total without inventing a frozen code.
            Self::Cancelled => ErrorCode::ToolFailed,
            Self::Internal { .. } => ErrorCode::InternalError,
        }
    }

    /// The structured details attached to the rendered failure.
    #[must_use]
    pub fn details(&self) -> serde_json::Value {
        match self {
            Self::PathEscaped { path } | Self::NotFound { path } | Self::Forbidden { path } => {
                json!({ "path": path })
            }
            Self::InvalidParams {
                field,
                message,
                details,
            } => {
                let mut merged = match details {
                    serde_json::Value::Object(map) => map.clone(),
                    _ => serde_json::Map::new(),
                };
                merged.insert("field".to_owned(), json!(field));
                merged.insert("message".to_owned(), json!(message));
                serde_json::Value::Object(merged)
            }
            Self::ReadUnstable { path } => {
                json!({ "reason": "read_unstable", "path": path })
            }
            Self::FileNotRead { path } => {
                json!({
                    "path": path,
                    "hint": "read the file with fs.read before writing it",
                })
            }
            Self::StaleRead { path, current_hash } => {
                let mut details = serde_json::Map::new();
                details.insert("path".to_owned(), json!(path));
                if let Some(current_hash) = current_hash {
                    details.insert("current_hash".to_owned(), json!(current_hash));
                }
                serde_json::Value::Object(details)
            }
            Self::ReadIncomplete {
                path,
                ranges,
                total_lines,
                redacted,
                lossy,
            } => json!({
                "reason": "read_incomplete",
                "path": path,
                "ranges": ranges,
                "total_lines": total_lines,
                "redacted": redacted,
                "lossy": lossy,
            }),
            Self::AlreadyExists { path } => {
                json!({ "reason": "already_exists", "path": path })
            }
            Self::TargetBusy { path } => {
                json!({ "reason": "target_busy", "path": path })
            }
            Self::WorkspaceBusy {
                holder_session_id,
                expires_at,
                checkout_root,
            } => {
                let mut details = serde_json::Map::new();
                if let Some(holder_session_id) = holder_session_id {
                    details.insert("holder_session_id".to_owned(), json!(holder_session_id));
                }
                if let Some(expires_at) = expires_at {
                    details.insert("expires_at".to_owned(), json!(expires_at.as_millis()));
                    if let Some(iso) = expires_at_iso(expires_at.as_millis()) {
                        details.insert("expires_at_iso".to_owned(), json!(iso));
                    }
                }
                if let Some(checkout_root) = checkout_root {
                    details.insert("checkout_root".to_owned(), json!(checkout_root));
                }
                details.insert("hint".to_owned(), json!(WORKSPACE_BUSY_HINT));
                serde_json::Value::Object(details)
            }
            Self::StorageFull { path } => json!({ "path": path }),
            Self::LeaseUnavailable { detail } => {
                json!({ "reason": "lease_unavailable", "detail": detail })
            }
            Self::WriteFailed { path, phase } => {
                json!({ "path": path, "phase": phase })
            }
            Self::Io { path, detail } => json!({ "path": path, "detail": detail }),
            Self::Internal { detail } => json!({ "detail": detail }),
            Self::Cancelled => json!({}),
        }
    }

    /// The human-readable message attached to the rendered failure.
    fn message(&self) -> String {
        match self {
            Self::InvalidParams { field, message, .. } => {
                format!("invalid params `{field}`: {message}")
            }
            Self::ReadUnstable { .. } => "file changed while it was being read".to_owned(),
            Self::FileNotRead { path } => {
                format!("`{path}` must be read with fs.read before it is written")
            }
            Self::StaleRead { path, .. } => {
                format!("`{path}` changed since it was read")
            }
            Self::ReadIncomplete { path, .. } => {
                format!("`{path}` has not been read completely")
            }
            Self::AlreadyExists { path } => format!("`{path}` already exists"),
            Self::TargetBusy { path } => {
                format!("`{path}` is locked by another process; retry")
            }
            Self::WorkspaceBusy { .. } => self.code().default_message().to_owned(),
            Self::StorageFull { path } => {
                format!("failed to write `{path}`: storage is full")
            }
            Self::LeaseUnavailable { detail } => {
                format!("workspace lease is unavailable: {detail}")
            }
            Self::WriteFailed { path, phase } => {
                format!("failed to write `{path}` during {phase}")
            }
            Self::Io { path, detail } => format!("failed to read `{path}`: {detail}"),
            Self::Internal { detail } => format!("internal error: {detail}"),
            Self::PathEscaped { .. }
            | Self::NotFound { .. }
            | Self::Forbidden { .. }
            | Self::Cancelled => self.code().default_message().to_owned(),
        }
    }

    /// Renders this failure as the tool result the model sees.
    ///
    /// The envelope matches [`crate::tools::policy::ToolFailure`]:
    /// `{"error":{"code":"...","message":"...","details":{...}}}` with
    /// `is_error = true`.
    ///
    /// [`FsError::Cancelled`] fails closed as a normal `tool_failed` result
    /// with empty details. Task 4 maps cancellation to
    /// `ToolError::Cancelled` before rendering, so this fallback only keeps a
    /// caller-constructible value from panicking.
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

#[cfg(test)]
mod tests {
    use rsia_protocol::{SessionId, Timestamp, ToolCallId};
    use serde_json::json;

    use super::{FsError, WORKSPACE_BUSY_HINT, expires_at_iso_in};

    #[test]
    fn the_busy_details_add_the_hint_and_keep_the_old_fields() {
        let holder = SessionId::new();
        let error = FsError::WorkspaceBusy {
            holder_session_id: Some(holder),
            expires_at: Some(Timestamp::from_millis(1_795_438_377_112)),
            checkout_root: None,
        };
        let result = error.into_tool_result(ToolCallId::new());
        let value: serde_json::Value = serde_json::from_str(&result.output).expect("error json");

        assert_eq!(
            value["error"]["details"]["holder_session_id"],
            serde_json::to_value(holder).expect("holder json")
        );
        assert_eq!(
            value["error"]["details"]["expires_at"],
            1_795_438_377_112i64
        );
        assert_eq!(value["error"]["details"]["hint"], WORKSPACE_BUSY_HINT);
        assert!(value["error"]["details"]["expires_at_iso"].is_string());
    }

    #[test]
    fn the_iso_expiry_uses_the_local_offset_at_millisecond_precision() {
        let zone = jiff::tz::TimeZone::fixed(jiff::tz::Offset::constant(8));
        assert_eq!(
            expires_at_iso_in(1_795_438_377_112, &zone).as_deref(),
            Some("2026-11-23T20:52:57.112+08:00")
        );
    }

    #[test]
    fn a_busy_failure_without_an_expiry_keeps_the_hint_but_omits_the_iso_field() {
        let error = FsError::WorkspaceBusy {
            holder_session_id: None,
            expires_at: None,
            checkout_root: None,
        };
        let result = error.into_tool_result(ToolCallId::new());
        let value: serde_json::Value = serde_json::from_str(&result.output).expect("error json");

        assert!(value["error"]["details"].get("expires_at_iso").is_none());
        assert_eq!(value["error"]["details"]["hint"], WORKSPACE_BUSY_HINT);
    }

    #[test]
    fn the_busy_details_carry_the_checkout_root_only_for_a_checkout_key() {
        let checked = FsError::WorkspaceBusy {
            holder_session_id: None,
            expires_at: None,
            checkout_root: Some("/repos/x/.worktrees/y".into()),
        };
        let value: serde_json::Value =
            serde_json::from_str(&checked.into_tool_result(ToolCallId::new()).output).unwrap();
        assert_eq!(
            value["error"]["details"]["checkout_root"],
            "/repos/x/.worktrees/y"
        );
        assert_eq!(value["error"]["details"]["hint"], WORKSPACE_BUSY_HINT);

        let fallback = FsError::WorkspaceBusy {
            holder_session_id: None,
            expires_at: None,
            checkout_root: None,
        };
        let value: serde_json::Value =
            serde_json::from_str(&fallback.into_tool_result(ToolCallId::new()).output).unwrap();
        assert!(value["error"]["details"].get("checkout_root").is_none());
        assert_eq!(value["error"]["details"]["hint"], WORKSPACE_BUSY_HINT);
    }

    #[test]
    fn read_unstable_is_a_tool_failed_result_with_a_reason() {
        let result = FsError::ReadUnstable {
            path: "a.txt".into(),
        }
        .into_tool_result(ToolCallId::new());
        assert!(result.is_error);
        let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(value["error"]["code"], "tool_failed");
        assert_eq!(
            value["error"]["details"],
            json!({"reason": "read_unstable", "path": "a.txt"})
        );
    }

    #[test]
    fn invalid_params_carries_the_field() {
        let result =
            FsError::invalid_params("depth", "out of range").into_tool_result(ToolCallId::new());
        assert!(result.is_error);
        let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(value["error"]["code"], "invalid_params");
        assert_eq!(value["error"]["details"]["field"], "depth");
    }

    #[test]
    fn invalid_params_merges_structured_details() {
        let result = FsError::invalid_params_with_details(
            "start_line",
            "beyond the end of the file",
            json!({ "total_lines": 12 }),
        )
        .into_tool_result(ToolCallId::new());
        let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(value["error"]["details"]["field"], "start_line");
        assert_eq!(value["error"]["details"]["total_lines"], 12);
    }

    #[test]
    fn cancelled_fails_closed_without_panicking() {
        let result = FsError::Cancelled.into_tool_result(ToolCallId::new());
        assert!(result.is_error);
        let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(value["error"]["code"], "tool_failed");
        assert_eq!(value["error"]["details"], json!({}));
    }
}
