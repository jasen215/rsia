//! Context enums shared between the kernel and extensions (spec 34 §3).
//!
//! These are frozen wire types: `rsia-extension` may not depend on
//! `rsia-core`, so anything named by `ContextRequest` lives here.

use serde::{Deserialize, Serialize};
use std::fmt;

/// How much of the assembled context the prompt carries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptMode {
    /// The full composed prompt.
    #[default]
    Composed,
    /// The reduced prompt; runtime context may be dropped, policy never is.
    Minimal,
}

impl PromptMode {
    /// The frozen wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            PromptMode::Composed => "composed",
            PromptMode::Minimal => "minimal",
        }
    }
}

/// Which prompt role a turn runs as (spec 87.1 §3.3).
///
/// `Parent` is every ordinary session and the default. `Subagent` is a session
/// created by delegation: it changes the `System` assembly and the turn payload,
/// and no protocol method carries it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptRole {
    /// An ordinary session whose prompt is the parent assembly.
    #[default]
    Parent,
    /// A delegated session that also carries the subagent protocol.
    Subagent,
}

impl PromptRole {
    /// The stable wire and payload name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Parent => "parent",
            Self::Subagent => "subagent",
        }
    }
}

/// How much access to the workspace a turn's context grants (spec 37).
///
/// The declaration order is the boundary order the session posture guard
/// compares (spec 52.14 §3 rule 2): `ReadOnly` < `WorkspaceWrite` <
/// `DangerFullAccess`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    ReadOnly,
    WorkspaceWrite,
    DangerFullAccess,
}

impl SandboxMode {
    /// The frozen wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            SandboxMode::ReadOnly => "read_only",
            SandboxMode::WorkspaceWrite => "workspace_write",
            SandboxMode::DangerFullAccess => "danger_full_access",
        }
    }

    /// Parse the frozen wire name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "read_only" => Some(Self::ReadOnly),
            "workspace_write" => Some(Self::WorkspaceWrite),
            "danger_full_access" => Some(Self::DangerFullAccess),
            _ => None,
        }
    }
}

impl fmt::Display for SandboxMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
