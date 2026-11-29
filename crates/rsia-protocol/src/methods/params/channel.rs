//! Channel method parameters.

use serde::{Deserialize, Serialize};

use crate::methods::common::{Cursor, Field};
use crate::{
    BindingId, BotId, ChannelId, DomainError, ErrorCode, GroupToolProfile, MemberRole,
    MemoryInjection, PairingId, PeerId,
};

use super::Params;

/// `channel.bindings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelBindingsParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<ChannelId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_id: Option<BotId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Cursor>,
}

impl Params for ChannelBindingsParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "channel_id",
            required: false,
        },
        Field {
            name: "bot_id",
            required: false,
        },
        Field {
            name: "cursor",
            required: false,
        },
    ];
}

/// `channel.pair.pending`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPairPendingParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<ChannelId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_id: Option<BotId>,
}

impl Params for ChannelPairPendingParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "channel_id",
            required: false,
        },
        Field {
            name: "bot_id",
            required: false,
        },
    ];
}

/// `channel.pair.approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPairApproveParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_id: Option<PairingId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_id: Option<BotId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_peer_id: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_injection: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_dir: Option<String>,
}

impl Params for ChannelPairApproveParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "pending_id",
            required: false,
        },
        Field {
            name: "code",
            required: false,
        },
        Field {
            name: "bot_id",
            required: false,
        },
        Field {
            name: "owner_peer_id",
            required: false,
        },
        Field {
            name: "memory_injection",
            required: false,
        },
        Field {
            name: "tool_profile",
            required: false,
        },
        Field {
            name: "shared_dir",
            required: false,
        },
    ];

    fn validate(&self) -> Result<(), DomainError> {
        exactly_one(self.pending_id.is_some(), self.code.is_some())?;
        if let Some(value) = &self.memory_injection
            && MemoryInjection::parse(value).is_none()
        {
            return Err(invalid("invalid memory injection"));
        }
        if let Some(value) = &self.tool_profile
            && GroupToolProfile::parse(value).is_none()
        {
            return Err(invalid("invalid tool profile"));
        }
        Ok(())
    }
}

impl ChannelPairApproveParams {
    /// The parsed memory-injection setting; default `on`.
    pub fn memory_injection(&self) -> Option<MemoryInjection> {
        match &self.memory_injection {
            None => Some(MemoryInjection::On),
            Some(value) => MemoryInjection::parse(value),
        }
    }

    /// The parsed tool profile; default `inherit`.
    pub fn tool_profile(&self) -> Option<GroupToolProfile> {
        match &self.tool_profile {
            None => Some(GroupToolProfile::Inherit),
            Some(value) => GroupToolProfile::parse(value),
        }
    }
}

/// `channel.pair.deny`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPairDenyParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_id: Option<PairingId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_id: Option<BotId>,
}

impl Params for ChannelPairDenyParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "pending_id",
            required: false,
        },
        Field {
            name: "code",
            required: false,
        },
        Field {
            name: "bot_id",
            required: false,
        },
    ];

    fn validate(&self) -> Result<(), DomainError> {
        exactly_one(self.pending_id.is_some(), self.code.is_some())
    }
}

/// `channel.bindings.set_memory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelBindingSetMemoryParams {
    pub binding_id: BindingId,
    pub memory_injection: String,
}

impl ChannelBindingSetMemoryParams {
    /// The parsed setting, when the wire name is valid.
    #[must_use]
    pub fn injection(&self) -> Option<MemoryInjection> {
        MemoryInjection::parse(&self.memory_injection)
    }
}

impl Params for ChannelBindingSetMemoryParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "binding_id",
            required: true,
        },
        Field {
            name: "memory_injection",
            required: true,
        },
    ];

    fn validate(&self) -> Result<(), DomainError> {
        if self.injection().is_some() {
            Ok(())
        } else {
            Err(invalid("invalid memory injection"))
        }
    }
}

/// `channel.bindings.set_tools`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelBindingSetToolsParams {
    pub binding_id: BindingId,
    pub tool_profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_dir: Option<String>,
}

impl ChannelBindingSetToolsParams {
    /// The parsed profile, when the wire name is valid.
    #[must_use]
    pub fn profile(&self) -> Option<GroupToolProfile> {
        GroupToolProfile::parse(&self.tool_profile)
    }
}

impl Params for ChannelBindingSetToolsParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "binding_id",
            required: true,
        },
        Field {
            name: "tool_profile",
            required: true,
        },
        Field {
            name: "shared_dir",
            required: false,
        },
    ];

    fn validate(&self) -> Result<(), DomainError> {
        if self.profile().is_some() {
            Ok(())
        } else {
            Err(invalid("invalid tool profile"))
        }
    }
}

/// Exactly one of two mutually exclusive request fields.
fn exactly_one(pending_id: bool, code: bool) -> Result<(), DomainError> {
    if pending_id == code {
        Err(invalid("exactly one of pending_id and code is required"))
    } else {
        Ok(())
    }
}

fn invalid(message: &str) -> DomainError {
    DomainError::new(ErrorCode::Validation_, message)
}

/// `channel.unbind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelUnbindParams {
    pub binding_id: BindingId,
}

impl Params for ChannelUnbindParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "binding_id",
        required: true,
    }];
}

/// `channel.member.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelMemberListParams {
    pub binding_id: BindingId,
}

impl Params for ChannelMemberListParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "binding_id",
        required: true,
    }];
}

/// `channel.member.add`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelMemberAddParams {
    pub binding_id: BindingId,
    pub peer_id: PeerId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

impl Params for ChannelMemberAddParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "binding_id",
            required: true,
        },
        Field {
            name: "peer_id",
            required: true,
        },
        Field {
            name: "display",
            required: false,
        },
    ];
}

/// `channel.member.remove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelMemberRemoveParams {
    pub binding_id: BindingId,
    pub peer_id: PeerId,
}

impl Params for ChannelMemberRemoveParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "binding_id",
            required: true,
        },
        Field {
            name: "peer_id",
            required: true,
        },
    ];
}

/// `channel.member.set_role`.
///
/// The role is parsed by [`Params::validate`] so an unknown wire name is a
/// `Validation_` error naming no caller input, rather than a serde error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelMemberSetRoleParams {
    pub binding_id: BindingId,
    pub peer_id: PeerId,
    pub role: String,
}

impl ChannelMemberSetRoleParams {
    /// The parsed role, when the wire name is valid.
    #[must_use]
    pub fn member_role(&self) -> Option<MemberRole> {
        MemberRole::parse(&self.role)
    }
}

impl Params for ChannelMemberSetRoleParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "binding_id",
            required: true,
        },
        Field {
            name: "peer_id",
            required: true,
        },
        Field {
            name: "role",
            required: true,
        },
    ];

    fn validate(&self) -> Result<(), DomainError> {
        if self.member_role().is_some() {
            Ok(())
        } else {
            Err(DomainError::new(
                ErrorCode::Validation_,
                "invalid member role",
            ))
        }
    }
}
