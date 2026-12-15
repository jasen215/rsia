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
use super::types::{ExecutionBackend, RiskLevel, ShellOrigin, ShellRequest};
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
    /// The authorization the posture rests on: `workspace_write` (spec 276 §7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<String>,
    /// The roots snapshot fingerprint the posture froze.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roots_fingerprint: Option<String>,
    /// The workspace generation the authorization was checked against (spec 276 §7).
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

/// Resolves the `(isolation, authorization, roots_fingerprint)` audit fields
/// for a policy: bounded-posture values when `workspace_bound` is active, and
/// the backend's isolation with `None` posture fields otherwise (spec 276 §7).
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
