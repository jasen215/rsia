//! The permission rule model (spec 45.2 §3.1).
//!
//! These types are pure data. Reading and writing rule files, validating a new
//! rule, and generating suggestions belong to later layers; this module only
//! names the facts the resolver consumes.

use std::path::PathBuf;

use rsia_extension::ToolId;
use rsia_protocol::{
    ApprovalPolicy, PermissionRuleId, RootMode, SessionId, Timestamp, WorkspaceId,
};
use serde::{Deserialize, Serialize};

use crate::tools::policy::{ApprovalContext, PathCheck};

/// Where a persistent rule lives (spec 45.2 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PermissionScope {
    Project,
    User,
}

/// What a matching rule decides (spec 45.2 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PermissionEffect {
    Allow,
    Ask,
    Deny,
}

/// The access a path rule or an invocation target asks for (spec 45.2 §3.1).
///
/// A `Write` rule also authorizes reads. A `Read` rule never authorizes a
/// write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathAccess {
    Read,
    Write,
}

/// The literal matchers a rule may use (spec 45.2 §3.1).
///
/// Matching is never a regular expression: a command rule compares whole argv
/// tokens, a path rule compares canonical component prefixes, and a tool rule
/// compares the exact id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionMatcher {
    /// Exact tool id, for example `mcp__github__create_issue`.
    Tool { tool_id: ToolId },
    /// The argv prefix after wrapper expansion.
    CommandPrefix { argv: Vec<String> },
    /// A canonical absolute path prefix. `Write` implies `Read`.
    Path { path: PathBuf, access: PathAccess },
}

/// Who created a rule. v1 only has user-created rules (spec 45.2 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleAuthor {
    User,
}

/// One persistent allow, ask, or deny rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionRule {
    pub id: PermissionRuleId,
    pub effect: PermissionEffect,
    pub matcher: PermissionMatcher,
    pub scope: PermissionScope,
    pub created_at: Timestamp,
    /// v1 only has [`RuleAuthor::User`].
    pub created_by: RuleAuthor,
    /// The approval that produced the rule, for auditing.
    pub source_session: Option<SessionId>,
    /// `a` never sets an expiry; the CLI may.
    pub expires_at: Option<Timestamp>,
}

/// A bad rule file is recorded, never fatal (spec 45.2 §3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleFileError {
    pub path: PathBuf,
    /// `parse` | `schema` | `io` | `validation`.
    pub code: String,
    pub message: String,
}

/// The rules visible to one gate evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PermissionSnapshot {
    pub generation: u64,
    pub user: Vec<PermissionRule>,
    pub project: Vec<PermissionRule>,
    /// Files that could not be loaded; they contribute no rules.
    pub errors: Vec<RuleFileError>,
    /// Rules dropped by a migration warning; the file still loaded.
    pub warnings: Vec<RuleFileError>,
}

/// An external root a write or read rule mounts (spec 45.2 §3.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalRoot {
    pub path: PathBuf,
    /// `Ro` for a read rule, `Rw` for a write rule.
    pub mode: RootMode,
    pub rule_id: PermissionRuleId,
}

/// A root one approval mounts for exactly one invocation (spec 45.2 §3.5).
///
/// A one-shot root is never persisted: it leaves no rule behind and disappears
/// with the call that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneShotRoot {
    pub path: PathBuf,
    /// `Ro` for a read; `Rw` for a write.
    pub mode: RootMode,
}

/// Which boundary a classified path belongs to (spec 45.2 §3.3).
///
/// `Hash` is part of an exact-call session-memory key (spec 302 §2.1 item 1):
/// the same target can belong to a different boundary between calls.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PathClass {
    /// Inside a workspace root; the root's mode is the hard upper bound.
    Workspace { root: PathBuf, mode: RootMode },
    /// Outside every workspace root. Rules and the external default decide.
    External,
}

/// One authorized path and its classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedPath {
    pub check: PathCheck,
    pub canonical: PathBuf,
    pub class: PathClass,
}

/// The closed shell risk kind the resolver acts on (spec 52 §3, 45.2 §3.6).
///
/// `Other` is the serde default: a finding written before the field existed
/// fails closed as an unknown kind.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RiskKind {
    Destructive,
    Operator,
    Network,
    ExecVehicle,
    Package,
    Interpreter,
    Unknown,
    #[default]
    Other,
}

/// A canonical path target compared against path rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalTarget {
    pub path: PathBuf,
    pub access: PathAccess,
}

/// The command-set default for writes inside a `Rw` workspace root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceWriteDefault {
    #[default]
    Auto,
    Ask,
}

/// The default for an external path without a matching rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalDefault {
    #[default]
    Ask,
    Deny,
}

/// The two `[permissions]` defaults (spec 45.2 §3.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PermissionDefaults {
    pub workspace_write: WorkspaceWriteDefault,
    pub external: ExternalDefault,
}

/// The frozen facts one tool call presents to the resolver.
#[derive(Debug)]
pub struct PermissionFacts<'a> {
    pub tool_id: &'a ToolId,
    pub approval_policy: ApprovalPolicy,
    /// `always_ask` selected this tool.
    pub always_ask: bool,
    /// The call is exempt from `always_ask` and `Always` (built-ins may be).
    pub always_exempt: bool,
    /// The hook verdict and its approval metadata.
    pub hook: &'a ApprovalContext,
    /// The expanded argv for a shell call.
    pub command: Option<&'a [String]>,
    /// Every classified path the call touches.
    pub paths: &'a [ClassifiedPath],
    /// `fs.write` demands a forced write approval.
    pub force_write: bool,
    /// The frozen read scope allows ordinary reads outside the workspace
    /// (spec 309 §3.3); derived once from `ReadScope::is_full_disk`.
    pub full_disk_read: bool,
    /// Shell risk findings that gate the call.
    pub risk_kinds: &'a [RiskKind],
    /// The live session grants the approval root holds (spec 142 §3.5).
    pub session_grants: &'a [SessionGrant],
    /// Canonicalized workspace roots; sensitive names outside every root are
    /// refused (spec 306 §3.2.2).
    pub workspace_roots: &'a [PathBuf],
    /// Every target must be covered before a session grant or `Allow` rule
    /// decides; set only for `permission.request` (spec 305 §3.2.1).
    pub require_all_targets: bool,
}

/// The identity of one in-memory session grant (spec 142 §3.5).
///
/// A grant lives only for its approval root: a child approval resolves against
/// the parent root's grants, so `approval_root` is the key the store buckets
/// by, and `workspace` and `cwd` record the place it was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionGrantKey {
    pub approval_root: SessionId,
    pub workspace: WorkspaceId,
    pub cwd: PathBuf,
    pub matcher: PermissionMatcher,
}

/// One session-scoped allow created by an approval response.
///
/// A grant is deliberately not a [`PermissionRule`]: it is never written to a
/// rule file and it disappears when the process (or the root) does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionGrant {
    pub key: SessionGrantKey,
    /// The synthesized id the audit line names.
    pub rule_id: PermissionRuleId,
    pub created_at: Timestamp,
}

/// A rule-driven or boundary-driven refusal (spec 45.2 §3.3, §3.8).
///
/// `rule_id` is `Some` only when a `Deny` rule decided; a boundary refusal has
/// no rule to blame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionRuleDenied {
    pub rule_id: Option<PermissionRuleId>,
    pub message: String,
    /// Internal reason marker: the gate maps a sensitive-name refusal to
    /// `PreExecution` and a boundary refusal to its fixed next step; every
    /// `Other` refusal keeps its existing mapping.
    pub kind: DenialKind,
}

/// Which workspace or external boundary refused the call (spec 301 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundaryReason {
    /// A write into a read-only workspace root: no rule can widen it.
    ReadOnlyWorkspaceRoot,
    /// A write into a read-only external root: a write rule can resolve it.
    ReadOnlyExternalRoot,
    /// The `[permissions].external = "deny"` default without a covering rule.
    ExternalDenied,
}

/// Which boundary a refusal blames (spec 306 §3.1, 301 §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenialKind {
    /// Any pre-existing refusal (a `Deny` rule) that keeps its prior mapping.
    Other,
    /// A boundary refusal: the gate picks its fixed next step from the reason.
    Boundary { reason: BoundaryReason },
    /// The target is outside every workspace root and matches the global
    /// sensitive-name list (spec 306 §3.2.2).
    SensitiveNameOutsideWorkspace {
        matched: String,
        kind: SensitiveNameKind,
    },
}

impl DenialKind {
    /// The wire `reason` for a sensitive-name denial (spec 306 §2.1.2).
    pub const SENSITIVE_NAME_REASON: &str = "sensitive_name_outside_workspace";
}

/// Whether a sensitive-name hit came from the file name or a directory name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitiveNameKind {
    File,
    Dir,
}

impl SensitiveNameKind {
    /// The `details.kind` wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
        }
    }
}
