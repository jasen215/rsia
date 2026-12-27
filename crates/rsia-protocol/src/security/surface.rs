//! Execution surface contract types (spec 318 §3.1).
//!
//! 318 owns the contract types, the v1 surface id word list and the legal
//! combination check. 315.1 only references the types. The `ExecutionSurfaceId`
//! newtype validates nothing: an id outside the v1 list is rejected at
//! admission by 317 (`Deny(SurfaceUnregistered)`), and the read path keeps an
//! unknown id as an unknown surface, fail-closed.
//!
//! Every wire enum below carries `#[serde(other)] Unknown`: the trusted daemon
//! never writes it, the read path retains it, and every consumer treats it as
//! fail-closed.

use serde::{Deserialize, Serialize};

/// Execution surface identifier (defined here for all consumers).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ExecutionSurfaceId(pub String);

impl ExecutionSurfaceId {
    /// The file-system surface (v1 registered).
    pub const FS: &'static str = "fs";
    /// The shell surface (v1 registered).
    pub const SHELL: &'static str = "shell";
    /// v1 registered surface ids (spec 318 §3.1).
    pub const V1_REGISTERED: &'static [&'static str] = &[Self::FS, Self::SHELL];
    /// v1 known uncovered surface ids (spec 318 §3.1), one report row each.
    pub const V1_UNCOVERED: &'static [&'static str] = &[
        "cron",
        "git",
        "ssh",
        "mcp",
        "plugin",
        "skill",
        "memory",
        "provider",
        "channel",
        "subagent",
        "browser",
        "computer_use",
        "remote_workspace",
    ];

    /// Membership in the v1 surface id word list (spec 318 §3.1).
    #[must_use]
    pub fn is_v1_known(&self) -> bool {
        Self::V1_REGISTERED.contains(&self.0.as_str())
            || Self::V1_UNCOVERED.contains(&self.0.as_str())
    }
}

/// Wire-facing registration status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationStatus {
    Registered,
    Unregistered,
    #[serde(other)]
    Unknown,
}

impl RegistrationStatus {
    /// Unknown registration fails closed as not registered.
    #[must_use]
    pub const fn is_registered(self) -> bool {
        matches!(self, Self::Registered)
    }
}

/// Wire-facing availability status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AvailabilityStatus {
    Available,
    Partial,
    Unavailable,
    #[serde(other)]
    Unknown,
}

impl AvailabilityStatus {
    /// Unknown availability fails closed as not available.
    #[must_use]
    pub const fn is_available(self) -> bool {
        matches!(self, Self::Available)
    }
}

/// Wire-facing guarantee level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuaranteeLevel {
    Declared,
    Probed,
    Enforced,
    #[serde(other)]
    Unknown,
}

impl GuaranteeLevel {
    /// Unknown or weaker guarantee levels fail closed as not enforced.
    #[must_use]
    pub const fn is_enforced(self) -> bool {
        matches!(self, Self::Enforced)
    }
}

/// One surface's guarantee. v4 (322) adds an optional evidence-reference
/// field when the evidence record store lands; a v1 report carries no evidence
/// reference at all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendGuarantee {
    pub level: GuaranteeLevel,
    /// Display-only reason a registered surface is not fully guaranteed. It is
    /// not an admission input; 317.1 `MissingGuarantee` is the structured gap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limitation: Option<String>,
}

/// One surface's registration, availability and guarantee (spec 318 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionSurfaceReport {
    pub id: ExecutionSurfaceId,
    pub registration: RegistrationStatus,
    pub availability: AvailabilityStatus,
    /// `None` for an unregistered/uncovered surface: no guarantee is claimed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guarantee: Option<BackendGuarantee>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncovered_reason: Option<String>,
}

impl ExecutionSurfaceReport {
    /// Whether this report is a legal combination (spec 318 §3.1 table).
    ///
    /// The write path only produces legal combinations. The read path keeps
    /// `Unknown` and fails closed instead of rejecting a payload, so it never
    /// calls this check to drop a report.
    #[must_use]
    pub fn combination_is_legal(&self) -> bool {
        match self.registration {
            RegistrationStatus::Unregistered => {
                self.availability == AvailabilityStatus::Unavailable
                    && self.guarantee.is_none()
                    && self.uncovered_reason.is_some()
            }
            RegistrationStatus::Registered => {
                if self.uncovered_reason.is_some() {
                    return false;
                }
                let Some(guarantee) = self.guarantee.as_ref() else {
                    return false;
                };
                match self.availability {
                    AvailabilityStatus::Available => matches!(
                        guarantee.level,
                        GuaranteeLevel::Declared
                            | GuaranteeLevel::Probed
                            | GuaranteeLevel::Enforced
                    ),
                    AvailabilityStatus::Partial => {
                        matches!(
                            guarantee.level,
                            GuaranteeLevel::Declared | GuaranteeLevel::Probed
                        ) && guarantee.limitation.is_some()
                    }
                    AvailabilityStatus::Unavailable => {
                        guarantee.level == GuaranteeLevel::Declared
                            && guarantee.limitation.is_some()
                    }
                    AvailabilityStatus::Unknown => false,
                }
            }
            RegistrationStatus::Unknown => false,
        }
    }
}
