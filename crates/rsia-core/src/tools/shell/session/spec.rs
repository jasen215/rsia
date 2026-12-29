//! The `shell.session` tool spec and argument validation (spec 52.1 D8).

use std::sync::OnceLock;

use rsia_extension::{Capability, ToolId, ToolSpec};
use serde::Deserialize;

use super::error::SessionError;

/// Internal identifier of `shell.session` (spec 52.1 D8).
pub const SHELL_SESSION_ID: &str = "shell.session";
/// Wire name of `shell.session` (spec 52.1 D8).
pub const SHELL_SESSION_NAME: &str = "shell_session";

/// The model description of `shell.session` (spec 52.1 D8, rules 10 and 11).
pub const SHELL_SESSION_DESCRIPTION: &str = "Manage a process session started by shell.exec with yield_ms or pty. read returns output after offset (default: after the last returned watermark). wait blocks until the process exits, is terminated, its output has been idle for idle_ms, or timeout_ms expires (defaults 30000 and 3000; idle_ms 0 disables the idle return) and never kills the process. kill sends SIGTERM then SIGKILL to the process group; close terminates and forgets the session; list shows this session's process sessions and the active limit. Do not poll a running session with sleep or repeated read: call wait to get the result, and use read only to look at output mid-way. To wait for a condition or a time, write one command that loops until the condition holds, exits non-zero on failure and prints the result; to wait for a change you made, pin the expected state (for example the exact commit) and exit non-zero when it differs. Keep one command per result; do not start a second one for the same result.";

const ACTION_DESCRIPTION: &str = "The session action: read output, wait for a result, terminate, close, or list this session's process sessions.";

const SESSION_ID_DESCRIPTION: &str =
    "The process session id returned by shell.exec. Required for every action except list.";

const OFFSET_DESCRIPTION: &str =
    "Byte offset to read from; the default reads after the last returned watermark.";

const TIMEOUT_DESCRIPTION: &str = "Longest time wait blocks in milliseconds; defaults to 30000.";

const IDLE_DESCRIPTION: &str = "Return wait when the output has been silent this many milliseconds; defaults to 3000, 0 disables the idle return.";

/// The action of one `shell.session` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionAction {
    /// Read new output.
    Read,
    /// Block until the process exits, is terminated, is idle, or the wait
    /// deadline expires.
    Wait,
    /// Terminate the process group and keep the record.
    Kill,
    /// Terminate the process group and release the record.
    Close,
    /// List this session's process sessions.
    List,
}

/// One raw `shell.session` argument object (spec 52.1 §3).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellSessionArgs {
    /// The action to perform.
    pub action: SessionAction,
    /// The process session id; required except for `list`.
    #[serde(default)]
    pub session_id: Option<String>,
    /// The byte offset for `read`.
    #[serde(default)]
    pub offset: Option<u64>,
    /// The stdin text for `write` (write joins in the write slice).
    #[serde(default)]
    pub text: Option<String>,
    /// Whether `write` appends one submit byte (write joins in the write slice).
    #[serde(default)]
    pub submit: Option<bool>,
    /// The wait deadline for `wait`.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// The idle return threshold for `wait`.
    #[serde(default)]
    pub idle_ms: Option<u64>,
}

/// One validated action with its defaults applied (spec 52.1 D8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatedAction {
    /// Read the output after `offset`, or after the last watermark.
    Read {
        /// The session id.
        session_id: String,
        /// The explicit byte offset, when given.
        offset: Option<u64>,
    },
    /// Wait with these bounds.
    Wait {
        /// The session id.
        session_id: String,
        /// The wait deadline in milliseconds.
        timeout_ms: u64,
        /// The idle return threshold in milliseconds; `0` disables it.
        idle_ms: u64,
    },
    /// Terminate and keep the record.
    Kill {
        /// The session id.
        session_id: String,
    },
    /// Terminate and release the record.
    Close {
        /// The session id.
        session_id: String,
    },
    /// List the sessions of this turn.
    List,
}

/// The default `wait` deadline in milliseconds (spec 52.1 §3 rule 9).
pub const DEFAULT_WAIT_TIMEOUT_MS: u64 = 30_000;
/// The default `wait` idle threshold in milliseconds (spec 52.1 §3 rule 9).
pub const DEFAULT_WAIT_IDLE_MS: u64 = 3_000;

impl ShellSessionArgs {
    /// Checks the action's argument combination and applies the defaults.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::InvalidParams`] naming the offending field when
    /// a field does not belong to the action, a required field is missing, or
    /// a value is rejected.
    pub fn validate(self) -> Result<ValidatedAction, SessionError> {
        let invalid = |field: &str, message: &str| SessionError::InvalidParams {
            field: field.to_owned(),
            message: message.to_owned(),
        };
        if self.text.is_some() {
            return Err(invalid("text", "text is only valid for write"));
        }
        if self.submit.is_some() {
            return Err(invalid("submit", "submit is only valid for write"));
        }
        if self.offset.is_some() && self.action != SessionAction::Read {
            return Err(invalid("offset", "offset is only valid for read"));
        }
        if self.timeout_ms.is_some() && self.action != SessionAction::Wait {
            return Err(invalid("timeout_ms", "timeout_ms is only valid for wait"));
        }
        if self.idle_ms.is_some() && self.action != SessionAction::Wait {
            return Err(invalid("idle_ms", "idle_ms is only valid for wait"));
        }
        let required_id = |session_id: Option<String>| -> Result<String, SessionError> {
            let session_id = session_id
                .ok_or_else(|| invalid("session_id", "this action needs a session_id"))?;
            if session_id.is_empty() {
                return Err(invalid("session_id", "session_id must not be empty"));
            }
            Ok(session_id)
        };
        match self.action {
            SessionAction::Read => Ok(ValidatedAction::Read {
                session_id: required_id(self.session_id)?,
                offset: self.offset,
            }),
            SessionAction::Wait => Ok(ValidatedAction::Wait {
                session_id: required_id(self.session_id)?,
                timeout_ms: self.timeout_ms.unwrap_or(DEFAULT_WAIT_TIMEOUT_MS),
                idle_ms: self.idle_ms.unwrap_or(DEFAULT_WAIT_IDLE_MS),
            }),
            SessionAction::Kill => Ok(ValidatedAction::Kill {
                session_id: required_id(self.session_id)?,
            }),
            SessionAction::Close => Ok(ValidatedAction::Close {
                session_id: required_id(self.session_id)?,
            }),
            SessionAction::List => {
                if self.session_id.is_some() {
                    return Err(invalid("session_id", "list does not take a session_id"));
                }
                Ok(ValidatedAction::List)
            }
        }
    }
}

/// Builds the `shell.session` spec (spec 52.1 D8).
#[must_use]
pub fn shell_session_spec() -> ToolSpec {
    static SPEC: OnceLock<ToolSpec> = OnceLock::new();
    SPEC.get_or_init(|| {
        let mut spec = ToolSpec::new(
            ToolId::new(SHELL_SESSION_ID).expect("static shell.session id"),
            SHELL_SESSION_NAME,
            SHELL_SESSION_DESCRIPTION,
            serde_json::json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["read", "wait", "kill", "close", "list"],
                        "description": ACTION_DESCRIPTION
                    },
                    "session_id": {
                        "type": "string",
                        "description": SESSION_ID_DESCRIPTION
                    },
                    "offset": {
                        "type": "integer",
                        "description": OFFSET_DESCRIPTION
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "description": TIMEOUT_DESCRIPTION
                    },
                    "idle_ms": {
                        "type": "integer",
                        "description": IDLE_DESCRIPTION
                    }
                },
                "required": ["action"],
                "additionalProperties": false
            }),
            rsia_extension::ToolSource::Builtin,
        );
        spec.capabilities = vec![Capability::CodeExecute];
        spec.timeout_ms = crate::tools::shell::types::DEFAULT_TIMEOUT_MS;
        spec.max_output_bytes = crate::tools::shell::provider::SHELL_MAX_OUTPUT_BYTES;
        spec
    })
    .clone()
}
