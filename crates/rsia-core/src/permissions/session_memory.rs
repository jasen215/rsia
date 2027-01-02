//! The session-memory key and entry (spec 314.1 §3.1).
//!
//! A session-memory entry remembers one narrow approval decision for the life
//! of its approval root: the same key asks once and then runs without a prompt,
//! while every other boundary is evaluated again on each call. It is never
//! written to a rule file and it is never a `PermissionMatcher`.

use std::path::{Path, PathBuf};

use rsia_extension::ToolId;
use rsia_protocol::{PermissionRuleId, RootMode, SessionId, Timestamp, WorkspaceId};

use crate::permissions::types::{PathAccess, PathClass};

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

/// One path target an exact-call key covers (spec 302 §2.1 item 1).
///
/// The access, class, and escalation are part of the identity: a target that
/// leaves the workspace, is re-pointed by a symlink, or asks for a write is a
/// different call and must ask again.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ShellExactTarget {
    /// The canonical path the call names.
    pub canonical: PathBuf,
    /// Whether the call reads or writes the target.
    pub access: PathAccess,
    /// The boundary the target belongs to, so crossing out of the workspace
    /// is a different call.
    pub class: PathClass,
    /// Whether the call needed a one-shot escalation for this target.
    pub escalated: bool,
}

/// One exact-call session-memory key (spec 302 §2.1 item 1).
///
/// The key names the frozen argv, the effective cwd, and the classified path
/// targets of one shell call: changing any of them is a different call and
/// asks again. It is never persisted and never a `PermissionMatcher`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ShellExactSessionKey {
    /// Always `shell.exec`.
    pub tool_id: ToolId,
    /// The frozen grant projection, not the raw request text.
    pub argv: Vec<String>,
    /// The canonical effective cwd the call is classified against.
    pub cwd: PathBuf,
    /// The classified path targets, sorted and de-duplicated by
    /// [`ShellExactSessionKey::new`], which is the only constructor that keeps
    /// the key's identity stable.
    pub targets: Vec<ShellExactTarget>,
}

impl ShellExactSessionKey {
    /// Builds one key, sorting and de-duplicating its path targets
    /// (spec 302 §2.1 item 1).
    #[must_use]
    pub fn new(
        tool_id: ToolId,
        argv: Vec<String>,
        cwd: PathBuf,
        mut targets: Vec<ShellExactTarget>,
    ) -> Self {
        targets.sort_by(|left, right| target_rank(left).cmp(&target_rank(right)));
        targets.dedup();
        Self {
            tool_id,
            argv,
            cwd,
            targets,
        }
    }
}

/// The total order targets are sorted and de-duplicated by (spec 302 §2.1
/// item 1).
fn target_rank(target: &ShellExactTarget) -> (&Path, PathAccess, bool, (u8, &Path, u8)) {
    (
        target.canonical.as_path(),
        target.access,
        target.escalated,
        class_rank(&target.class),
    )
}

/// The class part of [`target_rank`]: `External` sorts first, a workspace root
/// sorts by its path and then by its mode. Ordering lives here so the protocol
/// crate keeps no `Ord` on `RootMode`.
fn class_rank(class: &PathClass) -> (u8, &Path, u8) {
    match class {
        PathClass::External => (0, Path::new(""), 0),
        PathClass::Workspace { root, mode } => (
            1,
            root.as_path(),
            match mode {
                RootMode::Ro => 0,
                RootMode::Rw => 1,
            },
        ),
    }
}

/// The session-memory key of one surface (spec 314 §3.1, extended here).
///
/// Spec 314 adds a `Host(HostToolSessionKey)` variant when the host tools
/// remember their own calls; spec 302 adds `ShellExact` for one exact shell
/// call. The enum is extended, never renamed, so both surfaces share one store
/// and one capacity count.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SessionMemoryKey {
    ShellGit(ShellGitSessionKey),
    ShellExact(ShellExactSessionKey),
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
