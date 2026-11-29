//! The p41 output envelope, the `CliError` exit-code projection, and the NDJSON
//! line vocabulary (spec 41 §3).

use std::fmt;

use rsia_client::ClientError;
use rsia_protocol::{ErrorClass, ErrorCode, ErrorData, NotificationEnvelope, SessionId, TurnId};
use serde_json::{Map, Value, json};

/// A command failure with its documented exit code (spec 41 §3).
#[derive(Debug, Clone, PartialEq)]
pub enum CliError {
    Usage(String),
    Resolution(crate::workspace::ResolutionError),
    Server { data: ErrorData },
    Io(String),
    Unavailable(String),
    Version(String),
    Interrupted,
}

impl CliError {
    /// Project a client failure into the feature 14 `data` object.
    #[must_use]
    pub fn from_client(error: ClientError) -> Self {
        match error {
            ClientError::Server {
                code,
                class,
                retryable,
                message,
                data,
            } => {
                let details = data.as_ref().and_then(|data| data.get("details")).cloned();
                Self::Server {
                    data: ErrorData {
                        class,
                        retryable,
                        code: code.as_str().to_string(),
                        message,
                        details,
                    },
                }
            }
            ClientError::PermissionDenied { path } => Self::Server {
                data: ErrorData {
                    class: ErrorClass::Auth,
                    retryable: false,
                    code: ErrorCode::Forbidden.as_str().to_string(),
                    message: format!("permission denied for {}", path.display()),
                    details: None,
                },
            },
            version @ (ClientError::VersionMismatch { .. }
            | ClientError::HandshakeFailed { .. }) => Self::Version(version.to_string()),
            unavailable @ (ClientError::DaemonUnavailable { .. }
            | ClientError::ConnectTimeout { .. }
            | ClientError::Disconnected { .. }
            | ClientError::Transport { .. }
            | ClientError::NotSent { .. }) => Self::Unavailable(unavailable.to_string()),
            other => Self::Io(other.to_string()),
        }
    }

    /// A local configuration failure, projected as `config_invalid` (exit 5).
    #[must_use]
    pub fn config_invalid(message: impl Into<String>) -> Self {
        Self::Server {
            data: ErrorData {
                class: ErrorClass::Config,
                retryable: false,
                code: ErrorCode::ConfigInvalid.as_str().to_string(),
                message: message.into(),
                details: None,
            },
        }
    }

    /// A rejected value, projected as `validation` (exit 2).
    #[must_use]
    pub fn validation(message: impl Into<String>) -> Self {
        Self::Server {
            data: ErrorData::for_code(ErrorCode::Validation_, message),
        }
    }

    /// A missing resource, projected as `not_found` (exit 1).
    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::Server {
            data: ErrorData::for_code(ErrorCode::NotFound_, message),
        }
    }

    /// A local conflict, projected as `conflict` (exit 6) with a `reason`.
    #[must_use]
    pub fn conflict(reason: &'static str, message: impl Into<String>) -> Self {
        Self::Server {
            data: ErrorData {
                class: ErrorClass::Conflict,
                retryable: false,
                code: ErrorCode::Conflict_.as_str().to_string(),
                message: message.into(),
                details: Some(json!({ "reason": reason })),
            },
        }
    }

    /// The process exit code.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => 2,
            Self::Resolution(error) => error.exit_code(),
            Self::Server { .. } => match self.code() {
                Some(code) => crate::cli::exit_code_for_code(code),
                None => 1,
            },
            Self::Unavailable(_) => 3,
            Self::Version(_) => 7,
            Self::Interrupted => 130,
            Self::Io(_) => 1,
        }
    }

    /// The frozen catalog code, or `None` for non-server failures.
    #[must_use]
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Server { data } => data.code.parse().ok(),
            _ => None,
        }
    }

    /// The human-readable message, with a friendly workspace hint when known.
    #[must_use]
    pub fn display_message(&self) -> String {
        match self {
            Self::Usage(message)
            | Self::Io(message)
            | Self::Unavailable(message)
            | Self::Version(message) => message.clone(),
            Self::Resolution(error) => error.to_string(),
            Self::Interrupted => "interrupted".to_string(),
            Self::Server { data } => server_message(data),
        }
    }

    /// The feature 14 `data` object, synthesized for non-server failures.
    fn error_data(&self) -> ErrorData {
        match self {
            Self::Server { data } => data.clone(),
            other => ErrorData {
                class: ErrorClass::Internal,
                retryable: false,
                code: String::new(),
                message: other.display_message(),
                details: None,
            },
        }
    }
}

fn server_message(data: &ErrorData) -> String {
    let details = data.details.as_ref();
    let reason = details
        .and_then(|details| details.get("reason"))
        .and_then(Value::as_str);
    match reason {
        Some("root_overlap") => {
            "workspace root overlaps another workspace; choose a path outside it".to_string()
        }
        Some("ambiguous_handle") => {
            "workspace handle is ambiguous; use the workspace id".to_string()
        }
        Some("name_taken") => "workspace name is already taken".to_string(),
        Some("version_conflict") => {
            let expected = details
                .and_then(|details| details.get("expected"))
                .and_then(Value::as_u64);
            let actual = details
                .and_then(|details| details.get("actual"))
                .and_then(Value::as_u64);
            match (expected, actual) {
                (Some(expected), Some(actual)) => format!(
                    "workspace changed meanwhile: expected generation {expected}, found {actual}; re-run the command"
                ),
                _ => "workspace generation is stale; re-run the command".to_string(),
            }
        }
        Some("path_not_found") => "path not found".to_string(),
        // A server that names no `reason` often still explains itself under
        // `detail`, which the daemon sets for every `--add-dir` rejection.
        // Dropping it collapsed distinct causes into the same `invalid params`,
        // so a missing directory and an unusable path read identically.
        _ => match details
            .and_then(|details| details.get("detail"))
            .and_then(Value::as_str)
        {
            Some(detail) => format!("{}: {detail}", data.message),
            None => data.message.clone(),
        },
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.display_message())
    }
}

impl std::error::Error for CliError {}

impl From<crate::cli::UsageError> for CliError {
    fn from(error: crate::cli::UsageError) -> Self {
        Self::Usage(error.to_string())
    }
}

impl From<crate::workspace::ResolutionError> for CliError {
    fn from(error: crate::workspace::ResolutionError) -> Self {
        Self::Resolution(error)
    }
}

impl From<crate::workspace::CatalogError> for CliError {
    fn from(error: crate::workspace::CatalogError) -> Self {
        match error {
            crate::workspace::CatalogError::AmbiguousAgent { detail } => {
                Self::Resolution(crate::workspace::ResolutionError::AmbiguousAgent { detail })
            }
            other => Self::Io(other.to_string()),
        }
    }
}

/// A success envelope: `{schema_version, ok, data}`.
#[must_use]
pub fn success_envelope(data: Value) -> Value {
    json!({"schema_version": 1, "ok": true, "data": data})
}

/// A failure envelope: `{schema_version, ok, error}` with the feature 14
/// `data` object verbatim under `error`.
#[must_use]
pub fn failure_envelope(error: &CliError) -> Value {
    json!({"schema_version": 1, "ok": false, "error": error.error_data()})
}

/// Print one compact JSON object plus a newline to stdout.
pub fn write_json(value: &Value) {
    println!("{}", serde_json::to_string(value).unwrap_or_default());
}

/// The NDJSON line vocabulary for a streamed turn (spec 41 §4).
pub struct Ndjson;

impl Ndjson {
    /// `{schema_version, type:"start", session_id}` plus `turn_id` when a turn
    /// is known (ask) and omitted when following a session (attach).
    #[must_use]
    pub fn line_start(session: SessionId, turn: Option<TurnId>) -> Value {
        match turn {
            Some(turn) => {
                json!({"schema_version": 1, "type": "start", "session_id": session, "turn_id": turn})
            }
            None => json!({"schema_version": 1, "type": "start", "session_id": session}),
        }
    }

    /// Flatten the envelope `params`, then add `type` and `schema_version`.
    #[must_use]
    pub fn line_notification(envelope: &NotificationEnvelope) -> Value {
        let notification = envelope.to_notification();
        let mut object = match notification.params {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        object.insert("type".into(), json!(envelope.method));
        object.insert("schema_version".into(), json!(1));
        Value::Object(object)
    }

    /// `{schema_version, type:"done", payload:{exit_code}}`.
    #[must_use]
    pub fn line_done(exit_code: u8) -> Value {
        json!({"schema_version": 1, "type": "done", "payload": {"exit_code": exit_code}})
    }

    /// `{schema_version, type:"error", payload:<feature 14 data object>}`.
    #[must_use]
    pub fn line_error(error: &CliError) -> Value {
        json!({"schema_version": 1, "type": "error", "payload": error.error_data()})
    }

    /// Write one compact JSON line to stdout.
    pub fn emit(&self, value: &Value) {
        write_json(value);
    }
}
