//! Client, agent, and workspace parameters.

use serde::{Deserialize, Serialize};

use crate::{
    AgentId, SessionId, WorkspaceId, WriteAuthorizationAction, WriteAuthorizationLifetime,
};

use super::Params;
use crate::methods::common::{Capability, Cursor, Field};
use crate::methods::views::{RootMode, WorkspaceRootView};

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

/// `workspace.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceGetParams {
    pub handle: String,
}

impl Params for WorkspaceGetParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "handle",
        required: true,
    }];
}

/// `workspace.add`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceAddParams {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<RootMode>,
    /// Parsed by the daemon so an unknown value names `field = "trust"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<String>,
}

impl Params for WorkspaceAddParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "path",
            required: true,
        },
        Field {
            name: "to",
            required: false,
        },
        Field {
            name: "id",
            required: false,
        },
        Field {
            name: "name",
            required: false,
        },
        Field {
            name: "mode",
            required: false,
        },
        Field {
            name: "trust",
            required: false,
        },
    ];
}

/// `workspace.update`. This is the only place `null` differs from absence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceUpdateParams {
    pub handle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roots: Option<Vec<WorkspaceRootView>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub default_agent: Option<Option<AgentId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
    /// Parsed by the daemon so an unknown value names `field = "trust"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<String>,
}

impl Params for WorkspaceUpdateParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "handle",
            required: true,
        },
        Field {
            name: "name",
            required: false,
        },
        Field {
            name: "roots",
            required: false,
        },
        Field {
            name: "default_agent",
            required: false,
        },
        Field {
            name: "expected_generation",
            required: false,
        },
        Field {
            name: "trust",
            required: false,
        },
    ];
}

/// `workspace.remove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRemoveParams {
    pub handle: String,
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

mod double_option {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::AgentId;

    pub fn serialize<S>(value: &Option<Option<AgentId>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(inner) => inner.serialize(serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Option<AgentId>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(Some(Option::<AgentId>::deserialize(deserializer)?))
    }
}
