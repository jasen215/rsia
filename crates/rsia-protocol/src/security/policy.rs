//! Effective policy types (spec 315.1 §3.1).

use serde::{Deserialize, Serialize};

use crate::{
    AgentId, ApprovalPolicy, BlobRef, PathAccess, SandboxMode, SessionId, TurnId,
    WorkspaceRootView, WorkspaceTrust,
};

/// Effective filesystem read scope (defined here; spec 309 §3.2 reuses it).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadScope {
    /// Only system baseline, toolchain roots and granted roots.
    Scoped,
    /// Policy-level read authorization: allow ordinary reads outside the workspace
    /// while keeping every hard deny and sensitive exclude active. The default
    /// matches 309's local-interactive default; compilation narrows it by source.
    #[default]
    FullDisk,
}

impl ReadScope {
    /// The single derivation point `full_disk_read` consumers use (309 §2.1).
    #[must_use]
    pub const fn is_full_disk(self) -> bool {
        matches!(self, Self::FullDisk)
    }

    /// The fixed `snake_case` wire and audit spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scoped => "scoped",
            Self::FullDisk => "full_disk",
        }
    }
}

/// Trusted origin class derived by the control plane, never by model self-report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceTrust {
    /// Local interactive user session.
    LocalInteractive,
    /// Subagent derived from a parent turn (inherits frozen policy and may only narrow).
    Subagent,
    /// Non-local or unattended origin (cron / channel / remote).
    NonLocal,
}

/// Trusted authorizer principal. v1 producers: `User` for a human approval
/// answer or a local interactive request; `Daemon` for a daemon-initiated
/// unattended request (cron / channel / remote). Never model self-report.
/// Delegation principals arrive with 320/321.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Principal {
    User,
    Daemon,
}

/// Execution subject derived by the control plane. `turn_id` is always
/// serialized (`null` when absent): digest inputs encode every `Option` as
/// `null` and never omit the key (§3.5 rule 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecuritySubject {
    pub agent_id: AgentId,
    pub session_id: SessionId,
    pub turn_id: Option<TurnId>,
}

/// Normalized atomic action (v1 fs/shell set). Variants are append-only: the
/// derived order is the §3.5 rule-2 digest sort key, so inserting a variant in
/// the middle changes digests and requires an `evaluator_version` bump. Later
/// consumers add variants (for example 309.2/309.3 `NetworkConnect`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    FsRead,
    FsWrite,
    ShellExec,
}

/// Normalized resource target. `access` uses `rsia_protocol::PathAccess`
/// (45.2 wire view, `Read` / `Write`); the core `PathAccess` carries no serde.
/// `Command` carries `argv` only; `cwd` lives once on `SessionBindingRef`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ResourceSelector {
    Path { path: String, access: PathAccess },
    Command { argv: Vec<String> },
}

/// Compiled resource policy for v1 fs/shell. `workspace_roots` reuses the
/// existing `rsia_protocol::WorkspaceRootView` (`path`, `mode`, `primary`);
/// read scope lives on `EffectiveSecurityPolicy.read_scope`, not repeated here.
/// The global sensitive-name deny (306) is a fixed rule layer, not a policy
/// field. Grouped in one struct so later resource dimensions extend without
/// reshaping the policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcePolicy {
    pub workspace_roots: Vec<WorkspaceRootView>,
    pub denied_paths: Vec<String>,
}

/// Requested policy intent (user/session intent before ceiling/origin tightening).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyIntent {
    pub profile: SandboxMode,
    pub read_scope: ReadScope,
    pub approval: ApprovalPolicy,
}

/// Why the active policy is narrower than the requested intent. Not the same
/// vocabulary as `PolicyLayer` (§3.2). Every v1 variant has a compile-time
/// producer in 315.2 §3.1: a variant with no triggering input would be a
/// vocabulary entry no acceptance test could observe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyNarrowingReason {
    /// Deployment or agent ceiling narrowed the requested posture.
    Ceiling,
    /// Origin tightening (non-local / subagent / never-approval) narrowed the policy.
    Origin,
    /// full_disk precondition or evidence insufficient; fell back to scoped.
    ReadScopeFallback,
}

/// Read-only compiled effective policy for v1 fs/shell. It carries policy
/// content only: the subject lives on `SecuritySnapshot` and never enters
/// `policy_digest`. `actions` is the deduplicated, deterministically sorted
/// capability upper bound. v1 includes only fields actually compiled, digested,
/// and consumed by fs/shell; `network`, `credentials` and
/// `isolation_requirements` are added as optional
/// `#[serde(default, skip_serializing_if = "Option::is_none")]` fields when their
/// consumers land (309.2 network wiring / 320 / 321), bumping `evaluator_version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveSecurityPolicy {
    pub profile: SandboxMode,
    pub source: SourceTrust,
    pub trust: WorkspaceTrust,
    pub read_scope: ReadScope,
    pub actions: Vec<Action>,
    pub resources: ResourcePolicy,
    pub approval: ApprovalPolicy,
}

/// Daemon-process monotonic generation, starting at 1 (315.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PolicyEpoch(pub u64);

/// Incremented when a compiled field or the canonical encoding changes (315.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EvaluatorVersion(pub u64);

/// Digest values reuse the existing `rsia_protocol::BlobRef` (64 lowercase
/// SHA-256 hex). The value never addresses a blob; only its hex form is used.
pub type PolicyDigest = BlobRef;
pub type RequestDigest = BlobRef;
