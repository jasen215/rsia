//! The registry domain types (spec 26 §3).
//!
//! These are domain, not wire, types: the wire catalog owns its own views and
//! the registry projects rows into them. Enums serialize with the frozen
//! snake_case spellings; the row code still maps a few of them to its TEXT
//! columns explicitly.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use rsia_protocol::{
    AgentId, BlobRef, ClientId, PresetId, RootMode, SessionId, Timestamp, WorkspaceId,
    WorkspaceTrust,
};

pub use rsia_protocol::PromptMode;

/// One root of a workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRoot {
    pub path: PathBuf,
    pub mode: RootMode,
    pub primary: bool,
}

/// How an agent picks its workspace when the caller does not name one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMode {
    Fixed,
    #[default]
    Follow,
}

/// Whether a session is visible in the default list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Active,
    Archived,
}

/// A handle a caller may use to resolve a workspace (spec 26 §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceHandle {
    Id(WorkspaceId),
    Name(String),
    Path(PathBuf),
}

/// An agent record. The published `[agents.<id>]` table is the source of
/// truth; this is the query projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agent {
    pub id: AgentId,
    pub name: String,
    pub default_workspace_id: Option<WorkspaceId>,
    pub workspace_mode: WorkspaceMode,
    pub default_preset_id: Option<PresetId>,
    pub allowed_preset_ids: Vec<PresetId>,
    pub created_at: Timestamp,
}

/// A workspace record. The registry row is the source of truth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workspace {
    pub id: WorkspaceId,
    pub name: String,
    pub primary_root: PathBuf,
    pub roots: Vec<WorkspaceRoot>,
    pub default_agent_id: Option<AgentId>,
    pub generation: u64,
    /// The persisted workspace trust; missing or unreadable is `Untrusted`.
    #[serde(default)]
    pub trust: WorkspaceTrust,
    pub created_at: Timestamp,
    /// Computed on every read from the filesystem; never persisted.
    #[serde(default)]
    pub missing: bool,
}

/// A directory-derived workspace identity and its immutable generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceIdentity {
    pub id: WorkspaceId,
    pub primary_root: PathBuf,
    pub generation: u64,
    pub created_at: Timestamp,
}

/// A workspace discovered from a working directory without a registry row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralWorkspace {
    pub id: WorkspaceId,
    pub canonical_cwd: PathBuf,
    pub primary_root: PathBuf,
    pub roots: Vec<WorkspaceRoot>,
}

/// An immutable workspace generation: the roots (and each root's mode) that a
/// session pins at creation time (spec 27 §rule 9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedWorkspace {
    pub workspace_id: WorkspaceId,
    pub generation: u64,
    pub roots: Vec<WorkspaceRoot>,
}

impl ResolvedWorkspace {
    /// The root a turn treats as primary: the first root marked `primary`, or
    /// the first root when no root is marked.
    ///
    /// A generation without a primary flag still has a root to scan, so the
    /// fallback keeps such a workspace usable. Callers that must reach a root
    /// (turn start) turn `None` into their own error; callers that only
    /// enumerate (session attach) skip the workspace.
    #[must_use]
    pub fn primary_root(&self) -> Option<&Path> {
        self.roots
            .iter()
            .find(|root| root.primary)
            .or_else(|| self.roots.first())
            .map(|root| root.path.as_path())
    }
}

/// The six values a session pins at creation time (spec 27 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBinding {
    pub agent_id: AgentId,
    pub workspace_id: WorkspaceId,
    pub workspace_generation: u64,
    pub preset_id: PresetId,
    pub preset_generation: u64,
    pub preset_prompt_hash: BlobRef,
    /// The profile the session requested at create, if any (spec 240.1 §3.3).
    ///
    /// Read with the binding rather than in a second query; `None` means the
    /// agent default applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_profile: Option<String>,
}

/// A session record. Its binding and state live only in the `sessions` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub id: SessionId,
    pub agent_id: AgentId,
    pub workspace_id: WorkspaceId,
    pub workspace_generation: u64,
    pub client_id: ClientId,
    pub preset_id: PresetId,
    pub preset_generation: u64,
    pub preset_prompt_hash: String,
    pub format_version: u16,
    pub parent_session_id: Option<SessionId>,
    /// The header origin; `NULL` in the row means unknown.
    #[serde(default)]
    pub origin: Option<String>,
    pub status: SessionStatus,
    pub last_seq: u64,
    pub created_at: Timestamp,
    pub last_active_at: Timestamp,
    /// The profile the client requested at create; `None` uses the agent default.
    #[serde(default)]
    pub security_profile: Option<String>,
}
