//! Blob, stream, turn, config, security, approval, and audit parameters.

use serde::{Deserialize, Serialize};

use crate::{AgentId, ApprovalId, BlobRef, ErrorCode, MessageRole, SessionId, Timestamp, TurnId};

use crate::SessionMessage;
use crate::methods::common::{ApprovalDecision, Cursor, EstopScope, Field, StreamId};

use super::Params;

/// `blob.put`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobPutParams {
    pub hash: BlobRef,
    pub total: u64,
    pub mime: String,
    pub offset: u64,
    pub chunk_b64: String,
}

impl Params for BlobPutParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "hash",
            required: true,
        },
        Field {
            name: "total",
            required: true,
        },
        Field {
            name: "mime",
            required: true,
        },
        Field {
            name: "offset",
            required: true,
        },
        Field {
            name: "chunk_b64",
            required: true,
        },
    ];
}

/// `blob.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobGetParams {
    pub hash: BlobRef,
    pub offset: u64,
    pub limit: u64,
}

impl Params for BlobGetParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "hash",
            required: true,
        },
        Field {
            name: "offset",
            required: true,
        },
        Field {
            name: "limit",
            required: true,
        },
    ];
}

/// `stream.close`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamCloseParams {
    pub stream_id: StreamId,
}

impl Params for StreamCloseParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "stream_id",
        required: true,
    }];
}

/// One `--add-dir` root a client registers for exactly one turn.
///
/// The root is never written to a rule file; the daemon validates it against
/// the same creation rules as a path rule and mounts it for this turn only
/// (spec 45.2 §3.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddDirParams {
    /// The absolute path the client asked to mount.
    pub path: String,
    /// Whether the mount is read-write (`/path:rw`) or read-only (`/path`).
    #[serde(default)]
    pub write: bool,
}

/// `turn.start`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TurnInput {
    pub request_id: String,
    pub message: SessionMessage,
    pub attachments: Vec<BlobRef>,
    /// Turn-scoped roots from `rsia ask --add-dir`; absent when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_dirs: Vec<AddDirParams>,
    /// Queue this message into the session's running turn instead of failing
    /// with `Conflict_`; the receipt then says `queued` (spec 145 §3.2).
    #[serde(default, skip_serializing_if = "is_false")]
    pub steer_when_busy: bool,
}

impl Params for TurnInput {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "request_id",
            required: true,
        },
        Field {
            name: "message",
            required: true,
        },
        Field {
            name: "attachments",
            required: true,
        },
        Field {
            name: "add_dirs",
            required: false,
        },
        Field {
            name: "steer_when_busy",
            required: false,
        },
    ];

    fn validate(&self) -> Result<(), crate::DomainError> {
        if self.message.role != MessageRole::User || self.message.is_error {
            return Err(input_not_user());
        }
        Ok(())
    }
}

/// `false` is omitted from the wire, matching the other optional booleans.
fn is_false(value: &bool) -> bool {
    !*value
}

/// The admissibility rule for an injected user message (spec 145 §5): only a
/// user's own prose may open or join a turn, never a non-user role and never a
/// provider error replayed as input.
fn input_not_user() -> crate::DomainError {
    crate::DomainError::new(
        ErrorCode::Validation_,
        ErrorCode::Validation_.default_message(),
    )
    .with_details(serde_json::json!({ "reason": "input_not_user" }))
}

/// `turn.cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnCancelParams {
    pub turn_id: TurnId,
}

impl Params for TurnCancelParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "turn_id",
        required: true,
    }];
}

/// `config.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigGetParams {
    pub agent_id: AgentId,
    pub path: String,
}

impl Params for ConfigGetParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "agent_id",
            required: true,
        },
        Field {
            name: "path",
            required: true,
        },
    ];
}

/// `config.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigApplyParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dry_run: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<String>,
}

impl Params for ConfigApplyParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "generation",
            required: false,
        },
        Field {
            name: "dry_run",
            required: false,
        },
        Field {
            name: "content",
            required: false,
        },
        Field {
            name: "expected_version",
            required: false,
        },
    ];
}

/// `security.status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityStatusParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

impl Params for SecurityStatusParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "session_id",
        required: false,
    }];
}

/// `security.estop`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEstopParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<EstopScope>,
    pub reason: String,
}

impl Params for SecurityEstopParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "scope",
            required: false,
        },
        Field {
            name: "reason",
            required: true,
        },
    ];
}

/// `security.resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityResumeParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<EstopScope>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp: Option<String>,
}

impl Params for SecurityResumeParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "scope",
            required: false,
        },
        Field {
            name: "reason",
            required: true,
        },
        Field {
            name: "otp",
            required: false,
        },
    ];
}

/// The scope an `allow` writes its grant to (spec 70 approval noise
/// containment).
///
/// An unknown scope decodes to [`Self::Unknown`] so the daemon can refuse it
/// with a validation error instead of failing to decode the whole request
/// (spec 316.2 §3.2.2). The fallback is inbound only: it has no wire name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalGrantScope {
    /// This call only.
    #[default]
    Once,
    /// Every matching call in this session.
    Session,
    /// A persistent project rule.
    Project,
    /// A persistent user-wide rule.
    User,
    /// A scope this build does not know.
    #[serde(other)]
    Unknown,
}

impl ApprovalGrantScope {
    /// The wire name of a scope; `None` for the inbound-only fallback.
    #[must_use]
    pub fn as_str(self) -> Option<&'static str> {
        match self {
            Self::Once => Some("once"),
            Self::Session => Some("session"),
            Self::Project => Some("project"),
            Self::User => Some("user"),
            Self::Unknown => None,
        }
    }
}

impl Serialize for ApprovalGrantScope {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.as_str() {
            Some(name) => serializer.serialize_str(name),
            None => Err(serde::ser::Error::custom(
                "the fallback grant scope is inbound only",
            )),
        }
    }
}

/// `approval.respond`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRespondParams {
    pub approval_id: ApprovalId,
    pub decision: ApprovalDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remember: Option<bool>,
    /// The layer an `allow` persists the offered rule to. A `deny` accepts it
    /// but ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<crate::methods::permissions::PermissionScope>,
    /// The grant an `allow` writes without choosing a legacy `remember` or
    /// `scope`. At most one of `grant`, `remember=true`, and `scope` may be
    /// set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<ApprovalGrantScope>,
}

impl Params for ApprovalRespondParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "approval_id",
            required: true,
        },
        Field {
            name: "decision",
            required: true,
        },
        Field {
            name: "reason",
            required: false,
        },
        Field {
            name: "remember",
            required: false,
        },
        Field {
            name: "scope",
            required: false,
        },
        Field {
            name: "grant",
            required: false,
        },
    ];

    fn validate(&self) -> Result<(), crate::DomainError> {
        let set = usize::from(self.grant.is_some())
            + usize::from(self.remember == Some(true))
            + usize::from(self.scope.is_some());
        if set > 1 {
            return Err(crate::DomainError::new(
                crate::ErrorCode::Validation_,
                "grant, remember, and scope are mutually exclusive",
            ));
        }
        Ok(())
    }
}

/// `audit.query`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<TurnId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Cursor>,
}

impl Params for AuditFilter {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "session_id",
            required: false,
        },
        Field {
            name: "turn_id",
            required: false,
        },
        Field {
            name: "tool_id",
            required: false,
        },
        Field {
            name: "since",
            required: false,
        },
        Field {
            name: "until",
            required: false,
        },
        Field {
            name: "limit",
            required: false,
        },
        Field {
            name: "cursor",
            required: false,
        },
    ];
}

/// `provider.test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderTestParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

impl Params for ProviderTestParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "provider",
            required: false,
        },
        Field {
            name: "model",
            required: false,
        },
    ];
}
