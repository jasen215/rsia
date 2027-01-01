//! Wire arguments, the risk verdict, and the frozen command policy (spec 52
//! §3).
//!
//! The types here are pure data. Parsing, path checks, classification, and
//! execution live in the sibling modules so a caller can construct a policy
//! without touching the filesystem.

use std::{path::PathBuf, sync::Arc};

use rsia_protocol::{RootMode, SandboxMode};
use serde::{Deserialize, Serialize};

use crate::domain::WorkspaceRoot;
use crate::permissions::{EffectiveRoots, ExternalRoot, RiskKind};
use crate::sandbox::writable::EffectiveWritableRoots;

use super::rules::PathArg;
use super::unwrap::Unwrapped;

/// The fixed rule set identifier for v1 (spec 52 rule 15).
pub const RULESET_V1: &str = "rsia.shell.risk.v1";

/// The fixed rule set identifier for v2 (spec 138 §3.1).
pub const RULESET_V2: &str = "rsia.shell.risk.v2";

/// The fixed rule set identifier for v3 (spec 52.2): shell-launched commands,
/// operator grading, opaque scripts, and the parse-independent hardline scan.
pub const RULESET_V3: &str = "rsia.shell.risk.v3";

/// The fixed rule set identifier for v4 (spec 52.13): keyword stripping,
/// subshell and substitution recursion, and heredoc body classification.
pub const RULESET_V4: &str = "rsia.shell.risk.v4";

/// The fixed rule set identifier for v5 (spec 338): modeled operators compose
/// per-segment verdicts, literal `cd` segments pin the working directory, and a
/// single program segment publishes its grant projection.
pub const RULESET_V5: &str = "rsia.shell.risk.v5";

/// The fixed rule set identifier for v6 (spec 340): `git cat-file` is
/// read-only and `git merge --ff-only` with one static operand is a bounded
/// write.
pub const RULESET_V6: &str = "rsia.shell.risk.v6";

/// The fixed rule set identifier for v7 (spec 341): `printenv` is a read-only
/// command, and `git symbolic-ref` is read-only only in its one-operand shape.
pub const RULESET_V7: &str = "rsia.shell.risk.v7";

/// The rule set identifier new verdicts, fingerprints, and approval summaries
/// carry.
pub const RULESET_CURRENT: &str = RULESET_V7;

/// The finding id containment appends when it lowers a `Confirm` verdict.
pub(crate) const CONTAINED_RULE_ID: &str = "shell.risk.contained";

/// Capture ceiling for one stream, in bytes (spec 52 rule 16).
pub const MAX_CAPTURE_BYTES_PER_STREAM: usize = 256 * 1024;

/// Capture ceiling for the merged p46 window: both tails plus headers.
pub const MAX_MERGED_CAPTURE_BYTES: usize = 2 * MAX_CAPTURE_BYTES_PER_STREAM + 64;

/// Default command deadline when neither the request nor the call sets one.
pub const DEFAULT_TIMEOUT_MS: u64 = 120_000;

/// Maximum number of top-level segments one command may produce.
pub const MAX_PARSE_SEGMENTS: usize = 64;

/// Maximum wrapper expansions before the payload is treated as unresolved.
pub const MAX_WRAPPER_DEPTH: usize = 8;

/// Maximum exec-vehicle payload re-classifications (spec 138 §4.4).
pub const MAX_PAYLOAD_DEPTH: usize = 8;

/// A display and audit summary of [`SandboxCapabilities`] (spec 45.9 §3.3).
///
/// It is also the `Unavailable` early-exit input. Per-axis decisions read the
/// capabilities, never this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SandboxPromise {
    /// Filesystem writes and network egress are both enforced, and the child
    /// inherits the same sandbox.
    Enforced,
    /// The file boundary holds but network egress is not isolated.
    FilesOnly,
    /// No usable sandbox backend; execution fails with `SandboxUnavailable`.
    #[default]
    Unavailable,
    /// The user selected `DangerFullAccess`; there is no sandbox boundary.
    DangerFullAccess,
}

impl SandboxPromise {
    /// The frozen wire name used by the approval audit.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforced => "enforced",
            Self::FilesOnly => "files_only",
            Self::Unavailable => "unavailable",
            Self::DangerFullAccess => "danger_full_access",
        }
    }
}

/// How far the network axis is bounded (spec 45.9 §3.1).
///
/// The declaration order is the boundary order the session posture guard
/// compares (spec 52.14 §3 rule 2): `Isolated` < `Allowlisted` < `Open` <
/// `Unavailable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkBoundary {
    /// Egress deny; IP and sockets both isolated.
    Isolated,
    /// Only the loopback proxy endpoint is reachable.
    Allowlisted,
    /// Egress is a policy choice, not a boundary.
    Open,
    /// No usable backend, or no probe report.
    Unavailable,
}

/// The boundaries the sandbox actually enforces (spec 45.9 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxCapabilities {
    /// The file write boundary is enforced (`dimensions.files == Full`).
    pub files: bool,
    /// How far network egress is bounded.
    pub network: NetworkBoundary,
}

impl SandboxCapabilities {
    /// Both boundaries hold: files enforced, network isolated.
    #[must_use]
    pub const fn enforced() -> Self {
        Self {
            files: true,
            network: NetworkBoundary::Isolated,
        }
    }

    /// Files enforced; egress only through the loopback proxy.
    #[must_use]
    pub const fn files_only_proxy() -> Self {
        Self {
            files: true,
            network: NetworkBoundary::Allowlisted,
        }
    }

    /// Files enforced; egress bounded only by policy, not a boundary.
    #[must_use]
    pub const fn files_only_allow() -> Self {
        Self {
            files: true,
            network: NetworkBoundary::Open,
        }
    }

    /// No backend or no probe report; nothing is enforced.
    #[must_use]
    pub const fn unavailable() -> Self {
        Self {
            files: false,
            network: NetworkBoundary::Unavailable,
        }
    }

    /// The user selected `DangerFullAccess`; no boundary at all.
    #[must_use]
    pub const fn danger_full_access() -> Self {
        Self {
            files: false,
            network: NetworkBoundary::Open,
        }
    }

    /// The host executor's axes: no filesystem or network boundary.
    pub const fn host() -> Self {
        Self::danger_full_access()
    }

    /// The frozen summary for the pair of axes (spec 45.9 §3.3).
    ///
    /// Any pair outside the modelled combinations fails closed to
    /// [`SandboxPromise::Unavailable`].
    #[must_use]
    pub const fn summary(self) -> SandboxPromise {
        match (self.files, self.network) {
            (true, NetworkBoundary::Isolated) => SandboxPromise::Enforced,
            (true, NetworkBoundary::Allowlisted | NetworkBoundary::Open) => {
                SandboxPromise::FilesOnly
            }
            (false, NetworkBoundary::Unavailable) => SandboxPromise::Unavailable,
            (false, NetworkBoundary::Open) => SandboxPromise::DangerFullAccess,
            _ => SandboxPromise::Unavailable,
        }
    }

    /// Both axes named for the approval audit (spec 45.9 §3.3).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match (self.files, self.network) {
            (true, NetworkBoundary::Isolated) => "files:full,network:isolated",
            (true, NetworkBoundary::Allowlisted) => "files:full,network:allowlisted",
            (true, NetworkBoundary::Open) => "files:full,network:open",
            (false, NetworkBoundary::Unavailable) => "files:none,network:unavailable",
            (false, NetworkBoundary::Open) => "files:none,network:open",
            // Unmodelled pairs still report their real axes rather than a
            // summary that disagrees with them.
            (true, NetworkBoundary::Unavailable) => "files:full,network:unavailable",
            (false, NetworkBoundary::Isolated) => "files:none,network:isolated",
            (false, NetworkBoundary::Allowlisted) => "files:none,network:allowlisted",
        }
    }
}

/// Default command-size ceiling, in bytes.
pub const DEFAULT_MAX_COMMAND_BYTES: usize = 64 * 1024;

/// Device targets that never count as a write (spec 52 rule 13).
pub const SAFE_SINKS: &[&str] = &["/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"];

/// System directories that are never writable.
pub const SYSTEM_WRITE_PREFIXES: &[&str] = &[
    "/etc", "/usr", "/bin", "/sbin", "/boot", "/System", "/Library",
];

/// Arguments of `shell.exec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellRequest {
    /// Program and arguments, executed without a shell.
    pub argv: Option<Vec<String>>,
    /// A command line, tokenized locally or run through `sh -c`.
    pub command: Option<String>,
    /// Working directory; defaults to the session cwd.
    pub cwd: Option<String>,
    /// Deadline in milliseconds, tightened by the call deadline.
    pub timeout_ms: Option<u64>,
    /// Wait window in milliseconds before a running command is handed off as
    /// a process session (spec 52.1 §3 rule 6). `0` hands off immediately.
    #[serde(default)]
    pub yield_ms: Option<u64>,
    /// Whether the process session runs behind a pseudo-terminal
    /// (spec 52.1 §3 rule 12).
    #[serde(default)]
    pub pty: Option<bool>,
    /// Whether the process session survives a daemon restart (spec 52.10 §3
    /// rule 1). Mutually exclusive with `pty`; implies cross-turn residency
    /// and starts with no stdin.
    #[serde(default)]
    pub persist: Option<bool>,
    /// A declared wider root this retry asks the approver to mount.
    pub escalate: Option<ShellEscalation>,
    /// Whether this call depends on the output or side effect of an earlier
    /// `shell.exec` call in the same step. `true` keeps it an exclusive
    /// barrier that waits for every earlier call to settle (spec 52.8 §3 rule
    /// 5); the runtime never infers dependencies. Defaults to `false`.
    #[serde(default)]
    pub wait_for_previous: bool,
}

/// One declared wider root a retry asks to mount (spec 45.7 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellEscalation {
    /// Absolute path, or relative to the request cwd.
    pub root: String,
    /// `read` or `write`; `both` is rejected by the evaluator in
    /// `shell/policy.rs`.
    pub access: Access,
}

impl ShellRequest {
    /// Validates the mutually exclusive shape and the byte ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`super::error::ShellError::InvalidParams`] when both or neither
    /// input is present, the argv is empty, a NUL appears, or the request
    /// exceeds `max_bytes`.
    pub fn validate_shape(&self, max_bytes: usize) -> Result<(), super::error::ShellError> {
        let invalid = |field: &str, message: &str| super::error::ShellError::InvalidParams {
            field: field.to_owned(),
            message: message.to_owned(),
        };
        match (&self.argv, &self.command) {
            (Some(argv), None) => {
                if argv.is_empty() {
                    return Err(invalid("argv", "must contain at least the program"));
                }
                let mut total = argv.len().saturating_sub(1);
                for arg in argv {
                    if arg.contains('\0') {
                        return Err(invalid("argv", "must not contain NUL"));
                    }
                    total = total.saturating_add(arg.len());
                }
                if total > max_bytes {
                    return Err(invalid("argv", "exceeds max_command_bytes"));
                }
            }
            (None, Some(command)) => {
                if command.contains('\0') {
                    return Err(invalid("command", "must not contain NUL"));
                }
                if command.len() > max_bytes {
                    return Err(invalid("command", "exceeds max_command_bytes"));
                }
            }
            (Some(_), Some(_)) => {
                return Err(invalid("argv", "argv and command are mutually exclusive"));
            }
            (None, None) => {
                return Err(invalid("argv", "one of argv or command is required"));
            }
        }
        Ok(())
    }
}

/// The deterministic risk class (spec 52 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// Provably read-only.
    Safe,
    /// A bounded write inside the workspace.
    Low,
    /// Not statically provable read-only; the sandbox enforces the boundaries.
    ///
    /// The call does not prompt by itself, but a finding is recorded.
    /// `WriteApproval::All` still raises it to `Confirm`, and it degrades to
    /// `Confirm` when the sandbox promise is not met (spec 138 §3.1).
    Contained,
    /// Destructive, unprovable, or unknown; needs p45 approval.
    Confirm,
    /// Absolute refusal; approval cannot unlock it.
    Deny,
}

impl RiskLevel {
    /// The frozen wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Low => "low",
            Self::Contained => "contained",
            Self::Confirm => "confirm",
            Self::Deny => "deny",
        }
    }

    /// The higher of two levels.
    #[must_use]
    pub fn max(self, other: Self) -> Self {
        if other > self { other } else { self }
    }
}

/// Why a verdict reached its level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskFinding {
    /// Stable rule identifier.
    pub rule_id: String,
    /// Human-readable reason, secret-free.
    pub reason: String,
    /// The closed risk family this finding belongs to (spec 45.2 §3.6).
    ///
    /// A finding written before this field existed deserializes as
    /// [`RiskKind::Other`] and therefore fails closed.
    #[serde(default)]
    pub kind: RiskKind,
}

/// One protected target the gate asked about (spec 278 §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedTarget {
    /// The canonical (or parent-resolved) target path.
    pub path: PathBuf,
    /// True when the target is a directory or the operation is recursive.
    pub subtree: bool,
}

/// The classification result for one command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskVerdict {
    /// Highest level any segment reached.
    pub level: RiskLevel,
    /// Findings, sorted by rule id and deduplicated.
    pub findings: Vec<RiskFinding>,
    /// Rule set identifier: [`RULESET_CURRENT`] for new verdicts; an older record
    /// read from disk keeps its own value.
    pub ruleset: String,
    /// The structured targets behind `shell.path.protected` findings (spec 278
    /// §4.2). Non-empty only when that finding fired; the approval prompt names
    /// them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_targets: Vec<ProtectedTarget>,
}

impl RiskVerdict {
    /// A verdict starting at `Safe` for the current rule set.
    #[must_use]
    pub fn new(level: RiskLevel) -> Self {
        Self {
            level,
            findings: Vec::new(),
            ruleset: RULESET_CURRENT.to_owned(),
            protected_targets: Vec::new(),
        }
    }

    /// Raises the level and records one finding with the legacy `Other` kind.
    pub fn add(&mut self, level: RiskLevel, rule_id: impl Into<String>, reason: impl Into<String>) {
        self.add_kind(level, RiskKind::Other, rule_id, reason);
    }

    /// Raises the level and records one classified finding.
    pub fn add_kind(
        &mut self,
        level: RiskLevel,
        kind: RiskKind,
        rule_id: impl Into<String>,
        reason: impl Into<String>,
    ) {
        self.level = self.level.max(level);
        self.findings.push(RiskFinding {
            rule_id: rule_id.into(),
            reason: reason.into(),
            kind,
        });
    }

    /// Builder form of [`RiskVerdict::add`].
    #[must_use]
    pub fn with(
        mut self,
        level: RiskLevel,
        rule_id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        self.add(level, rule_id, reason);
        self
    }

    /// Adds every finding at its recorded level.
    pub(crate) fn extend_findings(
        &mut self,
        findings: impl IntoIterator<Item = (RiskLevel, RiskFinding)>,
    ) {
        for (level, finding) in findings {
            self.add_kind(level, finding.kind, finding.rule_id, finding.reason);
        }
    }

    /// Builder form of [`RiskVerdict::add_kind`].
    #[must_use]
    pub fn with_kind(
        mut self,
        level: RiskLevel,
        kind: RiskKind,
        rule_id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        self.add_kind(level, kind, rule_id, reason);
        self
    }

    /// Lowers a `Confirm` verdict to `Contained` and records why.
    ///
    /// A no-op unless the level is `Confirm`: containment never lowers `Low`
    /// or `Deny`, so a future caller cannot weaken a hardline verdict. The
    /// method is `pub` because integration tests exercise the containment
    /// matrix through it.
    pub fn contain(&mut self, kind: RiskKind) {
        if self.level != RiskLevel::Confirm {
            return;
        }
        self.level = RiskLevel::Contained;
        self.protected_targets.clear();
        self.findings.push(RiskFinding {
            rule_id: CONTAINED_RULE_ID.to_owned(),
            reason: "the command runs inside the enforced sandbox".to_owned(),
            kind,
        });
    }

    /// Sorts findings by rule id, deduplicates identical pairs, and returns self.
    #[must_use]
    pub fn finish(mut self) -> Self {
        self.findings.sort_by(|left, right| {
            left.rule_id
                .cmp(&right.rule_id)
                .then_with(|| left.reason.cmp(&right.reason))
        });
        self.findings.dedup();
        self
    }

    /// The sorted finding identifiers.
    #[must_use]
    pub fn rule_ids(&self) -> Vec<String> {
        self.findings
            .iter()
            .map(|finding| finding.rule_id.clone())
            .collect()
    }
}

/// Which writes ask for approval (spec 52 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteApproval {
    /// Only destructive, interpreter, unknown, and unparsable writes ask.
    Bounded,
    /// Every command that may write asks, including `touch` and `mkdir`.
    All,
}

/// Which execution backend ran a command.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionBackend {
    /// The daemon's own user, filesystem, and network.
    Host,
    /// An explicit process sandbox backend.
    #[default]
    Process,
}

/// Where one shell call originated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellOrigin {
    /// A model-requested `shell.exec` call.
    #[default]
    Agent,
    /// A local TUI `!command`.
    UserShell,
    /// An operator-created cron job.
    Cron,
}

impl ShellOrigin {
    /// The frozen audit spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::UserShell => "user_shell",
            Self::Cron => "cron",
        }
    }
}

impl ExecutionBackend {
    /// The frozen wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Process => "process",
        }
    }

    /// The isolation label the status and audit surfaces show.
    #[must_use]
    pub const fn isolation(self) -> &'static str {
        match self {
            Self::Host => "none",
            Self::Process => "process",
        }
    }

    /// The boundary rank the session posture guard compares (spec 52.14 §3
    /// rule 2): a higher rank is a wider boundary, so `Host` is wider than
    /// `Process` even though it is declared first.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Process => 0,
            Self::Host => 1,
        }
    }
}

/// Where the child environment comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvModel {
    /// Rebuild from the policy's passthrough list (sandbox and legacy paths).
    Whitelist,
    /// Inherit the daemon environment and remove the named deny set (host).
    Inherit,
}

/// How a command uses one path argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    /// Read-only access.
    Read,
    /// Write access.
    Write,
    /// Both reads and writes.
    Both,
}

/// The frozen policy for one turn (spec 52 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandPolicy {
    /// Whether `cwd` must stay inside `read_roots`.
    pub workspace_only: bool,
    /// Every root, read-only or read-write.
    pub read_roots: Vec<PathBuf>,
    /// Roots writes may target.
    pub write_roots: Vec<PathBuf>,
    /// Roots writes may never target.
    pub read_only_roots: Vec<PathBuf>,
    /// Non-empty means only these basenames pass the allowlist.
    pub allowed_commands: Vec<String>,
    /// Basenames always refused, before allowlist and approval.
    pub forbidden_commands: Vec<String>,
    /// Whether an allowlist miss is `Confirm` (true) or `Deny` (false).
    pub require_approval_for_unknown: bool,
    /// Whether elevation wrappers may proceed to approval.
    pub allow_elevation: bool,
    /// Which writes need approval.
    pub write_approval: WriteApproval,
    /// The boundaries the sandbox actually enforces this turn.
    pub capabilities: SandboxCapabilities,
    /// The security profile's sandbox mode for this turn.
    pub sandbox_mode: SandboxMode,
    /// Which backend runs this policy's commands.
    pub execution: ExecutionBackend,
    /// Where these commands originate.
    pub origin: ShellOrigin,
    /// Roots whose contents are disposable (spec 45.7 §3.5).
    pub temp_roots: Vec<PathBuf>,
    /// This call's private temp root, when one exists. The workspace-bounded
    /// posture exempts deletes under this root only, never under a shared
    /// system temp directory.
    pub private_temp: Option<PathBuf>,
    /// Environment keys passed to the child.
    pub shell_env_passthrough: Vec<String>,
    /// Where the child environment comes from.
    pub env_model: EnvModel,
    /// Maximum command size, in bytes.
    pub max_command_bytes: usize,
    /// Paths whose contents decide authorization or sandbox policy.
    pub policy_paths: super::policy_paths::PolicyPathSet,
    /// The effective writable-root snapshot this policy was built from.
    pub writable: EffectiveWritableRoots,
    /// The immutable workspace-bounded posture, shared by execution and snapshots.
    pub workspace_bound: Option<Arc<super::posture::WorkspaceBoundExecution>>,
}

impl CommandPolicy {
    /// Builds a policy for the given roots with the v1 defaults.
    #[must_use]
    pub fn new(
        read_roots: Vec<PathBuf>,
        write_roots: Vec<PathBuf>,
        read_only_roots: Vec<PathBuf>,
    ) -> Self {
        let workspace: Vec<WorkspaceRoot> = write_roots
            .iter()
            .map(|path| WorkspaceRoot {
                path: path.clone(),
                mode: RootMode::Rw,
                primary: false,
            })
            .collect();
        let writable = EffectiveWritableRoots::resolve(
            &workspace,
            SandboxMode::WorkspaceWrite,
            &[],
            &[],
            None,
        );
        Self {
            workspace_only: true,
            read_roots,
            write_roots,
            read_only_roots,
            allowed_commands: Vec::new(),
            forbidden_commands: Vec::new(),
            require_approval_for_unknown: true,
            allow_elevation: false,
            write_approval: WriteApproval::Bounded,
            capabilities: SandboxCapabilities::unavailable(),
            sandbox_mode: SandboxMode::WorkspaceWrite,
            execution: ExecutionBackend::Process,
            origin: ShellOrigin::Agent,
            temp_roots: default_temp_roots(),
            private_temp: None,
            shell_env_passthrough: default_env_passthrough(),
            env_model: EnvModel::Whitelist,
            max_command_bytes: DEFAULT_MAX_COMMAND_BYTES,
            policy_paths: super::policy_paths::PolicyPathSet::default(),
            writable,
            workspace_bound: None,
        }
    }

    /// Appends the external roots a permission rule grants.
    ///
    /// Every external root joins `read_roots`; an `Rw` root also joins
    /// `write_roots`. An `Ro` root joins `read_only_roots` only when no
    /// writable root, workspace or external, sits below it: `/data` read-only
    /// with the workspace `/data/ws` writable must not block a write to
    /// `/data/ws`, while a nested `Rw` child keeps its grant. Workspace `Ro`
    /// roots are untouched: they stay a hard upper bound.
    #[must_use]
    pub fn with_external(self, external: &[ExternalRoot]) -> Self {
        let workspace: Vec<WorkspaceRoot> = self
            .writable
            .workspace
            .iter()
            .map(|path| WorkspaceRoot {
                path: path.clone(),
                mode: RootMode::Rw,
                primary: false,
            })
            .collect();
        let writable = EffectiveWritableRoots::resolve(
            &workspace,
            self.sandbox_mode,
            &self.writable.extra,
            external,
            self.writable.private_temp.clone(),
        );
        self.with_mount_roots(external, writable)
    }

    // Add read mounts and nested Ro masks without resolving writable roots.
    fn with_mount_roots(
        mut self,
        external: &[ExternalRoot],
        writable: EffectiveWritableRoots,
    ) -> Self {
        for root in external {
            self.read_roots.push(root.path.clone());
            match root.mode {
                RootMode::Rw => {}
                RootMode::Ro => {
                    let mounted_writes = external
                        .iter()
                        .filter(|root| root.mode == RootMode::Rw)
                        .map(|root| root.path.as_path());
                    if !self
                        .write_roots
                        .iter()
                        .map(PathBuf::as_path)
                        .chain(mounted_writes)
                        .any(|write| write.starts_with(&root.path))
                    {
                        self.read_only_roots.push(root.path.clone());
                    }
                }
            }
        }
        self.with_writable(writable)
    }

    /// Apply the turn's effective writable-root snapshot.
    #[must_use]
    pub fn with_writable(mut self, writable: EffectiveWritableRoots) -> Self {
        self.write_roots = writable.write_roots();
        self.writable = writable;
        self
    }

    /// Attach the turn's workspace-bounded execution posture.
    #[must_use]
    pub fn with_workspace_bound(
        mut self,
        posture: super::posture::WorkspaceBoundExecution,
    ) -> Self {
        self.workspace_bound = Some(Arc::new(posture));
        self
    }

    /// This call's view: the invocation roots, plus its private temp directory.
    #[must_use]
    pub fn for_call(&self, call_id: Option<&rsia_protocol::ToolCallId>) -> Self {
        let mut next = self.clone();
        if let Some(temp) = next.writable.private_temp.as_ref() {
            let host = temp.host_for(call_id);
            if !next.write_roots.contains(&host) {
                next.write_roots.push(host.clone());
            }
            next.private_temp = Some(host.clone());
            next.temp_roots = vec![host];
        }
        next
    }

    /// The digest of this policy view, including its per-call private temp.
    #[must_use]
    pub fn writable_fingerprint(&self) -> String {
        let mut writes: Vec<String> = self
            .write_roots
            .iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect();
        writes.sort();
        let mut temps: Vec<String> = self
            .temp_roots
            .iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect();
        temps.sort();
        let material = serde_json::json!({
            "snapshot": self.writable.fingerprint,
            "writes": writes,
            "temps": temps,
        });
        crate::context::blob_of(crate::context::canonical_json(&material).as_bytes())
            .as_str()
            .to_owned()
    }

    /// This invocation's view: workspace roots plus the rule mounts.
    #[must_use]
    pub fn for_invocation(&self, roots: &EffectiveRoots, writable: EffectiveWritableRoots) -> Self {
        self.clone().with_mount_roots(&roots.mounts(), writable)
    }
}

/// The environment keys passed by default.
#[must_use]
pub fn default_env_passthrough() -> Vec<String> {
    crate::process::env::PASSTHROUGH
        .iter()
        .map(|key| (*key).to_owned())
        .collect()
}

/// The default disposable roots: the system temp directories plus `$TMPDIR`.
fn default_temp_roots() -> Vec<PathBuf> {
    let mut roots = vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")];
    roots.push(std::env::temp_dir());
    roots
        .into_iter()
        .map(|root| std::fs::canonicalize(&root).unwrap_or(root))
        .collect()
}

/// How the command is launched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Launch {
    /// Program and arguments, without a shell.
    Argv(Vec<String>),
    /// A shell plus the exact `-c` command string.
    Shell {
        /// Absolute shell path.
        shell: PathBuf,
        /// The command string.
        command: String,
    },
}

impl Launch {
    /// The command as the approval surface shows it (spec 45.4 §3).
    #[must_use]
    pub fn display_command(&self) -> String {
        match self {
            Self::Argv(argv) => argv
                .iter()
                .map(|word| rsia_protocol::shell_quote::quote_word(word))
                .collect::<Vec<_>>()
                .join(" "),
            Self::Shell { command, .. } => command.clone(),
        }
    }
}

/// A validated command ready to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// How to launch it.
    pub launch: Launch,
    /// Canonical working directory.
    pub cwd: PathBuf,
    /// Whitelisted environment.
    pub env: Vec<(String, String)>,
    /// Deadline in milliseconds.
    pub timeout_ms: u64,
    /// The frozen verdict.
    pub verdict: RiskVerdict,
    /// The grant projection for a script with exactly one program segment:
    /// transparent wrappers are stripped, a profile program and its subcommand
    /// are kept, and navigation (`cd`) and no-classify segments do not count.
    /// `None` for a multi-program-segment script, a background `&`, an opaque
    /// script, or a program segment without a grant (spec 138 §3.3, spec 338
    /// C4). Rule matching and the approval display use this form; suggestions
    /// require it.
    pub expanded_argv: Option<Vec<String>>,
    /// The first non-navigation segment after wrapper expansion; `None` when
    /// nothing resolved.
    pub unwrapped: Option<Unwrapped>,
    /// Every static path target, absolute and canonicalized by the shell checker.
    pub paths: Vec<PathArg>,
    /// Raw write targets of destructive segments, in classification order
    /// (spec 45.7 §3.5). Glob detection needs the raw text.
    pub destructive_targets: Vec<String>,
    /// Write targets that fall on a policy-carrying path.
    pub policy_writes: Vec<String>,
}

/// The full redacted output saved to disk (spec 52.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputSpill {
    /// The absolute path of the spill file.
    pub path: String,
    /// The exact number of bytes written.
    pub bytes: u64,
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::CommandPolicy;
    use crate::tools::shell::WorkspaceBoundExecution;

    #[test]
    fn command_policy_clones_share_the_frozen_workspace_bound_posture() {
        let policy = CommandPolicy::new(Vec::new(), Vec::new(), Vec::new()).with_workspace_bound(
            WorkspaceBoundExecution {
                protected: Default::default(),
                workspace_generation: 7,
            },
        );
        let snapshot = policy
            .workspace_bound
            .clone()
            .expect("the factory freezes a bounded posture");
        assert!(Arc::ptr_eq(
            policy
                .workspace_bound
                .as_ref()
                .expect("the policy retains its bounded posture"),
            &snapshot,
        ));
    }
}
