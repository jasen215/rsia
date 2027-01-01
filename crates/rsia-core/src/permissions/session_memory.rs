//! The session-memory key and entry (spec 314.1 §3.1).
//!
//! A session-memory entry remembers one narrow approval decision for the life
//! of its approval root: the same key asks once and then runs without a prompt,
//! while every other boundary is evaluated again on each call. It is never
//! written to a rule file and it is never a `PermissionMatcher`.

use std::path::PathBuf;

use rsia_extension::ToolId;
use rsia_protocol::{PermissionRuleId, SessionId, Timestamp, WorkspaceId};

/// The git network subcommand a shell session-memory key remembers
/// (spec 314.1 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GitNetworkSubcommand {
    Fetch,
    Pull,
}

impl GitNetworkSubcommand {
    /// The frozen audit spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fetch => "fetch",
            Self::Pull => "pull",
        }
    }
}

/// One shell-side git network session-memory key (spec 314.1 §3.1).
///
/// The key names no remote, branch, refspec, or credential: those are
/// recomputed on every call by the network layer and the audit line (spec
/// 314.1 §8 D7).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ShellGitSessionKey {
    /// Always `shell.exec`.
    pub tool_id: ToolId,
    /// The canonical repository path, from the git effective cwd (spec 302.7).
    pub repo: PathBuf,
    /// `Fetch` or `Pull`; every other subcommand yields no key.
    pub subcommand: GitNetworkSubcommand,
}

/// The session-memory key of one surface (spec 314 §3.1, extended here).
///
/// Spec 314 adds a `Host(HostToolSessionKey)` variant when the host tools
/// remember their own calls; the enum is extended, never renamed, so both
/// surfaces share one store and one capacity count.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SessionMemoryKey {
    ShellGit(ShellGitSessionKey),
}

/// One in-memory session-memory entry (spec 314.1 §3.1).
///
/// The entry lives only for its approval root: it is never persisted and it
/// disappears when the process (or the root) does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMemoryEntry {
    pub key: SessionMemoryKey,
    pub approval_root: SessionId,
    pub workspace: WorkspaceId,
    /// The place the entry was made; a listing scopes entries by it.
    pub cwd: PathBuf,
    /// The synthesized id the audit line names.
    pub rule_id: PermissionRuleId,
    pub created_at: Timestamp,
}
