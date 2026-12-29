//! Audit facts for blocked and executed commands (spec 52 rule 15, spec 268
//! §8, spec 276 §7).
//!
//! Spec 47 owns the event store. This module only produces the structured,
//! secret-free facts it will record: the level, the rule set, every rule id,
//! a digest of the request rather than its text, and the execution disclosure
//! the operator needs to understand where the command ran. Bounded-posture
//! fields (`authorization`, `roots_fingerprint`, `generation`,
//! `isolation = "workspace_bounded"`) and [`ApprovalDisclosure::Contained`]
//! are recorded only when a workspace-bounded posture is active (spec 276 §7).

use std::path::Path;

use serde::{Deserialize, Serialize};

use super::capture::sha256_hex;
use super::types::{ExecutionBackend, OutputSpill, RiskLevel, ShellOrigin, ShellRequest};
use crate::process::lifecycle::GroupKill;

/// Which audit event this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellAuditKind {
    /// The command was refused before execution.
    Blocked,
    /// The command reached the executor.
    Executed,
    /// A policy-carrying path was written, or the baseline changed.
    PolicyChanged,
    /// Truncated output was spilled to a per-turn file (spec 52.3).
    OutputSpill,
    /// Input was written to a process session stdin (spec 52.1 rule 2).
    SessionWrite,
}

/// Why a truncated output spill did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpillFailure {
    /// The call had no turn, so there is no per-turn directory.
    NoTurn,
    /// The turn directory is missing, not private, or not owned by this user.
    PrivateDir,
    /// The file could not be created or written.
    Write,
}

impl SpillFailure {
    /// The frozen audit spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoTurn => "no_turn",
            Self::PrivateDir => "private_dir",
            Self::Write => "write",
        }
    }
}

/// The outcome of one spill attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpillAudit {
    /// The full redacted output was written to `path`.
    Saved(OutputSpill),
    /// The spill attempt failed with `kind`.
    Failed {
        /// Why the spill did not happen.
        kind: SpillFailure,
    },
}

/// The approval outcome an audit line reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDisclosure {
    /// The call never needed an approval.
    #[default]
    NotRequired,
    /// An approver allowed the call.
    Approved,
    /// An approver denied the call.
    Denied,
    /// No approver could answer.
    Unavailable,
    /// The approval deadline expired.
    TimedOut,
    /// The posture contained the call without a prompt (spec 276 §7).
    Contained,
}

impl ApprovalDisclosure {
    /// The frozen audit spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRequired => "not_required",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Unavailable => "unavailable",
            Self::TimedOut => "timed_out",
            Self::Contained => "contained",
        }
    }
}

/// One audit fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellAuditEvent {
    /// What happened.
    pub kind: ShellAuditKind,
    /// The origin of the call.
    #[serde(default)]
    pub origin: ShellOrigin,
    /// Which backend ran or would have run it.
    #[serde(default)]
    pub backend: ExecutionBackend,
    /// The backend's isolation label.
    #[serde(default)]
    pub isolation: String,
    /// The approval outcome.
    #[serde(default)]
    pub approval: ApprovalDisclosure,
    /// Whether a process was started.
    #[serde(default)]
    pub started: bool,
    /// What the termination attempt observed.
    #[serde(default)]
    pub group_kill: GroupKill,
    /// Policy-carrying paths the command wrote, or the paths that changed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_writes: Vec<String>,
    /// The run id for a user shell or cron run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// Historical workspace-write label, not a persistent grant identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<String>,
    /// The roots snapshot fingerprint the posture froze.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roots_fingerprint: Option<String>,
    /// The workspace generation recorded with this execution posture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// The verdict level.
    pub level: RiskLevel,
    /// The rule set identifier.
    pub ruleset: String,
    /// Every rule that contributed.
    pub rule_ids: Vec<String>,
    /// SHA-256 of the request, cwd, and rule set.
    pub fingerprint: String,
    /// The spill outcome of a truncated `shell.exec` output (spec 52.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spill: Option<SpillAudit>,
    /// The write payload, present only on a `SessionWrite` event (spec 52.1
    /// rule 2, spec 52.5 §3 rule 7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_write: Option<SessionWriteAudit>,
}

/// The payload a `SessionWrite` event carries (spec 52.1 rule 2, spec 52.5 §3
/// rules 7 and 8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionWriteAudit {
    /// The process session written to.
    pub session: String,
    /// The redacted, folded, capped write text; absent when no text was sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// The whitelisted key names sent, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
    /// Whether the text was wrapped in bracketed paste markers.
    #[serde(default)]
    pub paste: bool,
}

/// The sink spec 47 implements.
pub trait ShellAuditSink: Send + Sync {
    /// Records one fact.
    fn record(&self, event: ShellAuditEvent);
}

/// A sink that discards every fact.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAudit;

impl ShellAuditSink for NoopAudit {
    fn record(&self, _event: ShellAuditEvent) {}
}

/// Resolves the frozen audit posture fields.
pub(super) fn posture_fields(
    policy: &super::types::CommandPolicy,
) -> (String, Option<String>, Option<String>, Option<u64>) {
    if let Some(posture) = policy.workspace_bound.as_ref() {
        (
            "workspace_bounded".to_owned(),
            Some("workspace_write".to_owned()),
            Some(policy.writable.fingerprint.clone()),
            Some(posture.workspace_generation),
        )
    } else {
        (policy.execution.isolation().to_owned(), None, None, None)
    }
}

/// Hashes the request shape, cwd, rule set, and writable-root view without
/// storing the command.
#[must_use]
pub fn fingerprint(request: &ShellRequest, cwd: &Path, ruleset: &str, writable: &str) -> String {
    let material = serde_json::json!({
        "argv": request.argv,
        "command": request.command,
        "cwd": cwd.to_string_lossy(),
        "ruleset": ruleset,
        "writable": writable,
    });
    sha256_hex(crate::context::canonical_json(&material).as_bytes())
}

/// The digest recorded with a `SessionWrite` event (spec 52.1 rule 2, spec
/// 52.5 §3 rule 7): the redacted text, key names, paste flag, and submit flag,
/// never the raw text.
#[must_use]
pub fn session_write_fingerprint(write: &SessionWriteAudit, submit: bool) -> String {
    let material = serde_json::json!({
        "session": write.session,
        "text": write.text.as_deref().unwrap_or(""),
        "keys": write.keys,
        "paste": write.paste,
        "submit": submit,
    });
    sha256_hex(crate::context::canonical_json(&material).as_bytes())
}
