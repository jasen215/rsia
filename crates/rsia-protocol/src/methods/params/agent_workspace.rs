//! Client, agent, and workspace parameters.

use serde::{Deserialize, Serialize};

use crate::{
    AgentId, DomainError, PresetId, SessionId, WorkspaceId, WriteAuthorizationAction,
    WriteAuthorizationLifetime,
};

use super::{Params, invalid_path};
use crate::methods::common::{Capability, Cursor, Field};
use crate::methods::views::WorkspaceRootView;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceUpdateParams {
    pub handle: String,
    pub name: Option<String>,
    pub roots: Option<Vec<WorkspaceRootView>>,
    pub default_agent: Option<Option<AgentId>>,
    pub expected_generation: Option<u64>,
    pub trust: Option<String>,
}

/// `daemon.capabilities`. `client_name` is diagnostic only and grants nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonCapabilitiesParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
}

impl Params for DaemonCapabilitiesParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "client_name",
        required: false,
    }];
}

/// `client.capabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCapabilitiesParams {
    pub accepts: Vec<Capability>,
}

impl Params for ClientCapabilitiesParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "accepts",
        required: true,
    }];
}

/// `agent.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentListParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Cursor>,
}

impl Params for AgentListParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "cursor",
        required: false,
    }];
}

/// `agent.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentGetParams {
    pub agent_id: AgentId,
}

impl Params for AgentGetParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "agent_id",
        required: true,
    }];
}

/// `agent.create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCreateParams {
    pub agent_id: AgentId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    #[serde(default)]
    pub personal: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<PresetId>,
}

impl Params for AgentCreateParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "agent_id",
            required: true,
        },
        Field {
            name: "name",
            required: false,
        },
        Field {
            name: "workspace",
            required: false,
        },
        Field {
            name: "personal",
            required: false,
        },
        Field {
            name: "provider",
            required: false,
        },
        Field {
            name: "model",
            required: false,
        },
        Field {
            name: "preset",
            required: false,
        },
    ];

    fn validate(&self) -> Result<(), DomainError> {
        if self.personal && self.workspace.is_some() {
            return Err(invalid_path("params.workspace"));
        }
        if self.workspace.as_deref() == Some("") {
            return Err(invalid_path("params.workspace"));
        }
        if self.provider.is_some() != self.model.is_some() {
            return Err(invalid_path("params.model"));
        }
        if self.provider.as_deref() == Some("") {
            return Err(invalid_path("params.provider"));
        }
        if self.model.as_deref() == Some("") {
            return Err(invalid_path("params.model"));
        }
        if let Some(name) = self.name.as_deref()
            && (name.is_empty() || name.trim() != name || name.chars().any(char::is_control))
        {
            return Err(invalid_path("params.name"));
        }
        if self.personal && WorkspaceId::parse_user(self.agent_id.as_str()).is_err() {
            return Err(invalid_path("params.agent_id"));
        }
        Ok(())
    }
}

/// `workspace.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceListParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Cursor>,
}

impl Params for WorkspaceListParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "cursor",
        required: false,
    }];
}

/// `workspace.add`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceAddParams {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl Params for WorkspaceAddParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "path",
            required: true,
        },
        Field {
            name: "name",
            required: false,
        },
    ];
}

/// `workspace.rename`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRenameParams {
    pub handle: String,
    pub name: String,
}

impl Params for WorkspaceRenameParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "handle",
            required: true,
        },
        Field {
            name: "name",
            required: true,
        },
    ];
}

/// `workspace.remove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRemoveParams {
    pub handle: String,
}

/// `workspace.trust_get`: omit both fields for the connection's workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceTrustGetParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<WorkspaceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}
impl Params for WorkspaceTrustGetParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "workspace_id",
            required: false,
        },
        Field {
            name: "path",
            required: false,
        },
    ];
}

/// `workspace.trust_set`: set one workspace trust value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceTrustSetParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<WorkspaceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub trust: crate::WorkspaceTrust,
}
impl Params for WorkspaceTrustSetParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "workspace_id",
            required: false,
        },
        Field {
            name: "path",
            required: false,
        },
        Field {
            name: "trust",
            required: true,
        },
    ];
}

impl Params for WorkspaceRemoveParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "handle",
        required: true,
    }];
}

/// `workspace.reorder`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceReorderParams {
    pub workspace_ids: Vec<WorkspaceId>,
    pub expected_revision: u64,
}

impl Params for WorkspaceReorderParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "workspace_ids",
            required: true,
        },
        Field {
            name: "expected_revision",
            required: true,
        },
    ];
}

/// `workspace.write_authorization`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceWriteAuthorizationParams {
    pub handle: String,
    pub action: WriteAuthorizationAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime: Option<WriteAuthorizationLifetime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

impl Params for WorkspaceWriteAuthorizationParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "handle",
            required: true,
        },
        Field {
            name: "action",
            required: true,
        },
        Field {
            name: "lifetime",
            required: false,
        },
        Field {
            name: "expires_in_seconds",
            required: false,
        },
        Field {
            name: "session_id",
            required: false,
        },
    ];
}
