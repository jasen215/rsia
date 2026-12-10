//! The fixed three-row security profile (spec 240.1 §3.2).
//!
//! The declaration order is the security order: `read_only` is the narrowest,
//! `danger_full_access` the widest. Configuration and turn start both compare
//! values through this ordering; a name is only a spelling.

use rsia_protocol::AgentId;

use super::{AgentConfig, ConfigError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecurityProfile {
    ReadOnly,
    WorkspaceWrite,
    DangerFullAccess,
}

impl SecurityProfile {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "read-only" => Some(Self::ReadOnly),
            "workspace-write" => Some(Self::WorkspaceWrite),
            "danger-full-access" => Some(Self::DangerFullAccess),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::WorkspaceWrite => "workspace-write",
            Self::DangerFullAccess => "danger-full-access",
        }
    }
}

impl AgentConfig {
    /// The validated `(default, ceiling)` pair.
    ///
    /// An absent ceiling follows the effective default, so an agent configured
    /// `read-only` cannot be widened by a session request, and an agent with
    /// neither field stays `workspace-write`.
    ///
    /// # Errors
    ///
    /// `ConfigInvalid` naming `agents.<id>.security_profile` or
    /// `agents.<id>.max_security_profile`.
    pub fn security_profiles(
        &self,
        agent: &AgentId,
    ) -> Result<(SecurityProfile, SecurityProfile), ConfigError> {
        let parse = |field: &str, raw: &str| {
            SecurityProfile::parse(raw).ok_or_else(|| {
                ConfigError::invalid(
                    format!("agents.{agent}.{field}"),
                    format!("unknown security profile {raw:?}"),
                )
            })
        };
        let default = match self.security_profile.as_deref() {
            None => SecurityProfile::WorkspaceWrite,
            Some(raw) => parse("security_profile", raw)?,
        };
        let ceiling = match self.max_security_profile.as_deref() {
            None => default,
            Some(raw) => parse("max_security_profile", raw)?,
        };
        if default == SecurityProfile::DangerFullAccess {
            return Err(ConfigError::invalid(
                format!("agents.{agent}.security_profile"),
                "danger-full-access cannot be an agent default",
            ));
        }
        if default > ceiling {
            return Err(ConfigError::invalid(
                format!("agents.{agent}.security_profile"),
                format!(
                    "{} is above max_security_profile {}",
                    default.as_str(),
                    ceiling.as_str()
                ),
            ));
        }
        Ok((default, ceiling))
    }
}
