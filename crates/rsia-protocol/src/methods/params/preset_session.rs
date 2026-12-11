//! Preset and session parameters.

use serde::{Deserialize, Serialize};

use crate::{AgentId, AttachmentId, ClientId, EventId, PresetId, SessionId, WorkspaceId};

use crate::methods::common::{Cursor, Field};
use crate::methods::views::PresetRef;

use super::{Params, invalid_path};

/// `preset.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetListParams {
    pub agent_id: AgentId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_generations: Option<bool>,
}

impl Params for PresetListParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "agent_id",
            required: true,
        },
        Field {
            name: "include_generations",
            required: false,
        },
    ];
}

/// `preset.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetGetParams {
    pub preset_id: PresetId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
}

impl Params for PresetGetParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "preset_id",
            required: true,
        },
        Field {
            name: "generation",
            required: false,
        },
    ];
}

/// `preset.resolve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetResolveParams {
    pub agent_id: AgentId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<PresetRef>,
}

impl Params for PresetResolveParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "agent_id",
            required: true,
        },
        Field {
            name: "preset",
            required: false,
        },
    ];
}

/// The client's environment values a session may need on the daemon side.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientEnvParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_auth_sock: Option<String>,
}

/// `session.create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCreateParams {
    pub agent_id: AgentId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<WorkspaceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_generation: Option<u64>,
    pub client_id: ClientId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<PresetId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_generation: Option<u64>,
    /// The security profile this session requests (spec 240.1); the daemon
    /// validates it against the agent's ceiling before persisting it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_profile: Option<String>,
    /// The client's PATH and SSH agent socket, sampled when the session starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_env: Option<ClientEnvParams>,
}

impl Params for SessionCreateParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "agent_id",
            required: true,
        },
        Field {
            name: "workspace_id",
            required: false,
        },
        Field {
            name: "cwd",
            required: false,
        },
        Field {
            name: "workspace_generation",
            required: false,
        },
        Field {
            name: "client_id",
            required: true,
        },
        Field {
            name: "preset_id",
            required: false,
        },
        Field {
            name: "preset_generation",
            required: false,
        },
        Field {
            name: "security_profile",
            required: false,
        },
        Field {
            name: "client_env",
            required: false,
        },
    ];
}

/// `session.attach`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAttachParams {
    pub session_id: SessionId,
    pub from_seq: u64,
}

impl Params for SessionAttachParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "session_id",
            required: true,
        },
        Field {
            name: "from_seq",
            required: true,
        },
    ];
}

/// `session.detach`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDetachParams {
    pub attachment_id: AttachmentId,
}

impl Params for SessionDetachParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "attachment_id",
        required: true,
    }];
}

/// `session.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionListParams {
    pub agent_id: AgentId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Cursor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_archived: Option<bool>,
}

impl Params for SessionListParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "agent_id",
            required: true,
        },
        Field {
            name: "cursor",
            required: false,
        },
        Field {
            name: "include_archived",
            required: false,
        },
    ];
}

/// `session.ui_page`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionUiPageParams {
    pub session_id: SessionId,
    /// Exclusive upper bound; omitted means the newest page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_seq: Option<u64>,
    /// Requested node count; the daemon clamps it to its maximum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
}

impl Params for SessionUiPageParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "session_id",
            required: true,
        },
        Field {
            name: "before_seq",
            required: false,
        },
        Field {
            name: "limit",
            required: false,
        },
    ];

    fn validate(&self) -> Result<(), crate::DomainError> {
        if self.limit == Some(0) {
            return Err(invalid_path("params.limit"));
        }
        Ok(())
    }
}

/// `session.cancel`, `session.delete`, and `session.restore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIdParams {
    pub session_id: SessionId,
}

impl Params for SessionIdParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "session_id",
        required: true,
    }];
}

/// `session.rewind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRewindParams {
    pub session_id: SessionId,
    pub to_event_id: EventId,
}

impl Params for SessionRewindParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "session_id",
            required: true,
        },
        Field {
            name: "to_event_id",
            required: true,
        },
    ];
}
