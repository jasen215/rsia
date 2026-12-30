//! The `shell.session` tool spec and argument validation (spec 52.1 D8,
//! spec 52.5 §3 rules 1, 2, 9).

use std::sync::OnceLock;

use rsia_extension::{Capability, ToolId, ToolSpec};
use serde::Deserialize;

use super::error::SessionError;
use super::handoff::HANDOFF_NOTE_LIMIT_CHARS;
use super::keys::{self, MAX_WRITE_PAYLOAD_BYTES};

/// Internal identifier of `shell.session` (spec 52.1 D8).
pub const SHELL_SESSION_ID: &str = "shell.session";
/// Wire name of `shell.session` (spec 52.1 D8).
pub const SHELL_SESSION_NAME: &str = "shell_session";

/// The model description of `shell.session` (spec 52.1 D8, rules 10 and 11;
/// spec 52.5 §3 rule 9).
/// The model description of `shell.session`, built from the key whitelist so
/// the listed names cannot drift from the parser (spec 52.1 D8, rules 10 and
/// 11; spec 52.5 §3 rule 9).
#[must_use]
pub fn shell_session_description() -> &'static str {
    static DESCRIPTION: OnceLock<String> = OnceLock::new();
    DESCRIPTION
        .get_or_init(|| {
            format!(
                "Manage a process session started by shell.exec with yield_ms or pty. read returns output after offset (default: after the last returned watermark). write sends stdin text to a session and needs approval; submit appends a carriage return in a PTY session and a newline in a pipe session. For PTY sessions only, keys sends a sequence of named keys: {}. keys cannot be combined with paste. paste wraps text in bracketed paste markers (ESC[200~ ... ESC[201~) and requires a session that has enabled bracketed paste. There is no enter key: send Enter with submit: true. wait blocks until the process exits, is terminated, its output has been idle for idle_ms, or timeout_ms expires (defaults 30000 and 3000; idle_ms 0 disables the idle return) and never kills the process. kill sends SIGTERM then SIGKILL to the process group; close terminates and forgets the session; list shows this session's process sessions and the active limit. reside keeps a running session alive across turns until ttl_ms expires (default 30 minutes, clamped to 1 minute to 3 hours); a resident session is terminated when the deadline passes, and when it exits on its own or at the deadline a notice is added to this session's log unless you already read or waited for its end. handoff gives a running session you own to your parent agent with a required one-sentence purpose in data; your parent then owns it and receives its completion notice, and you can no longer use it. Do not poll a running session with sleep or repeated read: call wait to get the result, and use read only to look at output mid-way. To wait for a condition or a time, write one command that loops until the condition holds, exits non-zero on failure and prints the result; to wait for a change you made, pin the expected state (for example the exact commit) and exit non-zero when it differs. Keep one command per result; do not start a second one for the same result.",
                keys::key_name_list()
            )
        })
        .as_str()
}

const ACTION_DESCRIPTION: &str = "The session action: read output, write input, wait for a result, terminate, close, list, keep this session's process sessions alive across turns, or hand a running session to your parent agent.";

const SESSION_ID_DESCRIPTION: &str =
    "The process session id returned by shell.exec. Required for every action except list.";

const OFFSET_DESCRIPTION: &str =
    "Byte offset to read from; the default reads after the last returned watermark.";

/// The `text` property description; the ceiling comes from the payload limit.
fn text_description() -> String {
    format!(
        "stdin text for write, at most {MAX_WRITE_PAYLOAD_BYTES} UTF-8 bytes, no NUL; write needs text or keys."
    )
}

const KEYS_DESCRIPTION: &str = "Key names for write in a PTY session, sent in order; the tool description lists every allowed name. There is no enter key: send Enter with submit: true. Cannot be combined with paste.";

const PASTE_DESCRIPTION: &str = "Wrap text in bracketed paste markers for write. Needs non-empty text and a PTY session that has enabled bracketed paste. Cannot be combined with keys.";

const SUBMIT_DESCRIPTION: &str = "Append one submit byte after the write: a carriage return in a PTY session, a newline in a pipe session. Defaults to false.";

const TIMEOUT_DESCRIPTION: &str = "Longest time wait blocks in milliseconds; defaults to 30000.";

const IDLE_DESCRIPTION: &str = "Return wait when the output has been silent this many milliseconds; defaults to 3000, 0 disables the idle return.";

const TTL_DESCRIPTION: &str = "The residency TTL in milliseconds for reside; defaults to the operator setting (30 minutes), clamped to 1 minute to 3 hours.";

const DATA_DESCRIPTION: &str = "Purpose of the handoff for your parent agent; required for handoff, whitespace-trimmed, at most 500 characters. It reaches the parent's completion notice and the audit log after redaction.";

/// The action of one `shell.session` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionAction {
    /// Read new output.
    Read,
    /// Send input to the session stdin.
    Write,
    /// Block until the process exits, is terminated, is idle, or the wait
    /// deadline expires.
    Wait,
    /// Terminate the process group and keep the record.
    Kill,
    /// Terminate the process group and release the record.
    Close,
    /// List this session's process sessions.
    List,
    /// Keep the session alive across turns (spec 52.7 §3 rule 1).
    Reside,
    /// Hand the session to the parent Session (spec 52.9 §3 rule 1).
    Handoff,
}

impl SessionAction {
    /// The wire spelling of the action, the single source for the schema enum
    /// and the approval check (spec 52.5 §2.2 rule 2).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Wait => "wait",
            Self::Kill => "kill",
            Self::Close => "close",
            Self::List => "list",
            Self::Reside => "reside",
            Self::Handoff => "handoff",
        }
    }
}

/// One raw `shell.session` argument object (spec 52.1 §3, spec 52.5 §3).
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
    /// The stdin text for `write`.
    #[serde(default)]
    pub text: Option<String>,
    /// The named key sequence for `write` (spec 52.5 §3 rule 2).
    #[serde(default)]
    pub keys: Option<Vec<String>>,
    /// Whether `write` wraps the text in bracketed paste markers (spec 52.5
    /// §3 rule 4).
    #[serde(default)]
    pub paste: Option<bool>,
    /// Whether `write` appends one submit byte (spec 52.1 §3 rule 9).
    #[serde(default)]
    pub submit: Option<bool>,
    /// The wait deadline for `wait`.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// The idle return threshold for `wait`.
    #[serde(default)]
    pub idle_ms: Option<u64>,
    /// The residency TTL for `reside` in milliseconds (spec 52.7 §3 rule 1).
    #[serde(default)]
    pub ttl_ms: Option<u64>,
    /// The one-sentence purpose for `handoff` (spec 52.9 §3 rule 3).
    #[serde(default)]
    pub data: Option<String>,
}

/// One validated action with its defaults applied (spec 52.1 D8, spec 52.5
/// §3 rules 1 and 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatedAction {
    /// Read the output after `offset`, or after the last watermark.
    Read {
        /// The session id.
        session_id: String,
        /// The explicit byte offset, when given.
        offset: Option<u64>,
    },
    /// Write text, keys, or both, with an optional submit byte.
    Write {
        /// The session id.
        session_id: String,
        /// The stdin text, when given.
        text: Option<String>,
        /// The validated key names in order.
        keys: Vec<String>,
        /// Whether the text is wrapped in bracketed paste markers.
        paste: bool,
        /// Whether one submit byte follows.
        submit: bool,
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
    /// List the sessions of this owner.
    List,
    /// Keep the session alive across turns (spec 52.7 §3 rule 1).
    Reside {
        /// The session id.
        session_id: String,
        /// The explicit TTL, when given; `None` takes the operator setting.
        ttl_ms: Option<u64>,
    },
    /// Hand the session to the parent Session (spec 52.9 §3 rules 1 and 3).
    Handoff {
        /// The session id.
        session_id: String,
        /// The whitespace-trimmed purpose.
        data: String,
    },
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
        for (name, present) in [
            ("text", self.text.is_some()),
            ("keys", self.keys.is_some()),
            ("paste", self.paste.is_some()),
            ("submit", self.submit.is_some()),
        ] {
            if present && self.action != SessionAction::Write {
                return Err(invalid(name, &format!("{name} is only valid for write")));
            }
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
        if self.ttl_ms.is_some() && self.action != SessionAction::Reside {
            return Err(invalid("ttl_ms", "ttl_ms is only valid for reside"));
        }
        if self.data.is_some() && self.action != SessionAction::Handoff {
            return Err(invalid("data", "data is only valid for handoff"));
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
            SessionAction::Write => {
                let session_id = required_id(self.session_id)?;
                let keys = self.keys.unwrap_or_default();
                // `paste: false` equals absent and an empty `keys` equals
                // absent (spec 52.5 §3 rule 1).
                let paste = self.paste.unwrap_or(false);
                let submit = self.submit.unwrap_or(false);
                let text = self.text;
                if !keys.is_empty() && paste {
                    return Err(invalid("paste", "paste cannot be combined with keys"));
                }
                if paste && text.as_deref().is_none_or(str::is_empty) {
                    return Err(invalid("text", "paste requires non-empty text"));
                }
                if text.is_none() && keys.is_empty() {
                    return Err(invalid("text", "write needs text or keys"));
                }
                if let Some(text) = text.as_deref()
                    && text.len() > MAX_WRITE_PAYLOAD_BYTES
                {
                    return Err(invalid(
                        "text",
                        &format!("exceeds {MAX_WRITE_PAYLOAD_BYTES} bytes"),
                    ));
                }
                let parsed = keys::parse_keys(&keys).map_err(keys::unknown_key_invalid)?;
                // The counted length does not depend on the mode bits, so the
                // ceiling is checked here, before the session is read
                // (spec 52.5 §3 rule 3).
                keys::count_payload(text.as_deref(), &parsed, paste).map_err(|rejection| {
                    invalid(rejection.field(keys.is_empty()), &rejection.message())
                })?;
                Ok(ValidatedAction::Write {
                    session_id,
                    text,
                    keys,
                    paste,
                    submit,
                })
            }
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
            SessionAction::Reside => Ok(ValidatedAction::Reside {
                session_id: required_id(self.session_id)?,
                ttl_ms: self.ttl_ms,
            }),
            SessionAction::Handoff => {
                let session_id = required_id(self.session_id)?;
                let data = self
                    .data
                    .map(|data| data.trim().to_owned())
                    .ok_or_else(|| invalid("data", "handoff needs a data purpose"))?;
                if data.is_empty() {
                    return Err(invalid("data", "data must not be blank"));
                }
                if data.chars().count() > HANDOFF_NOTE_LIMIT_CHARS {
                    return Err(invalid(
                        "data",
                        &format!("data exceeds {HANDOFF_NOTE_LIMIT_CHARS} characters"),
                    ));
                }
                Ok(ValidatedAction::Handoff { session_id, data })
            }
        }
    }
}

/// Builds the `shell.session` spec (spec 52.1 D8, spec 52.5 §3 rule 9).
#[must_use]
pub fn shell_session_spec() -> ToolSpec {
    static SPEC: OnceLock<ToolSpec> = OnceLock::new();
    SPEC.get_or_init(|| {
        let mut spec = ToolSpec::new(
            ToolId::new(SHELL_SESSION_ID).expect("static shell.session id"),
            SHELL_SESSION_NAME,
            shell_session_description(),
            serde_json::json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            SessionAction::Read.as_str(),
                            SessionAction::Write.as_str(),
                            SessionAction::Wait.as_str(),
                            SessionAction::Kill.as_str(),
                            SessionAction::Close.as_str(),
                            SessionAction::List.as_str(),
                            SessionAction::Reside.as_str(),
                            SessionAction::Handoff.as_str(),
                        ],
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
                    "text": {
                        "type": "string",
                        "description": text_description()
                    },
                    "keys": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": KEYS_DESCRIPTION
                    },
                    "paste": {
                        "type": "boolean",
                        "description": PASTE_DESCRIPTION
                    },
                    "submit": {
                        "type": "boolean",
                        "description": SUBMIT_DESCRIPTION
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "description": TIMEOUT_DESCRIPTION
                    },
                    "idle_ms": {
                        "type": "integer",
                        "description": IDLE_DESCRIPTION
                    },
                    "ttl_ms": {
                        "type": "integer",
                        "description": TTL_DESCRIPTION
                    },
                    "data": {
                        "type": "string",
                        "description": DATA_DESCRIPTION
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
