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
    /// A resident process session was declared, terminated, or evicted (spec
    /// 52.7 §3 rule 5).
    SessionLifecycle,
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
    /// The accepted policy baseline generation the check ran against
    /// (spec 325 §3.5.1); distinct from `generation`, the workspace posture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_baseline_gen: Option<u64>,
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
    /// The resident session lifecycle fact, present only on a
    /// `SessionLifecycle` event (spec 52.7 §3 rule 5, plan P-9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_lifecycle: Option<SessionLifecycleAudit>,
}

/// The lifecycle action a resident session audit records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLifecycleAction {
    /// The session was declared resident across turns.
    Resided,
    /// The session's termination was confirmed.
    Terminated,
    /// The session record and buffer were evicted.
    Evicted,
    /// A subagent handed the session to its parent Session (spec 52.9 §3
    /// rule 10).
    HandedOff,
    /// The session was declared `persist` at start (spec 52.10 §3 rule 7).
    PersistDeclared,
    /// A persist record was recovered after a daemon restart (spec 52.10 §3
    /// rule 5).
    Recovered,
    /// A recovered session was adopted by an action (spec 52.10 §3 rule 6).
    Adopted,
    /// A persist record's identity could not be confirmed (spec 52.10 §3 rule
    /// 5).
    Unconfirmed,
}

impl SessionLifecycleAction {
    /// The frozen audit spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Resided => "resided",
            Self::Terminated => "terminated",
            Self::Evicted => "evicted",
            Self::HandedOff => "handed_off",
            Self::PersistDeclared => "persist_declared",
            Self::Recovered => "recovered",
            Self::Adopted => "adopted",
            Self::Unconfirmed => "unconfirmed",
        }
    }
}

/// Why a terminated session record was evicted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionEvictionCause {
    /// The retention deadline passed (spec 52.7 §3 rule 1).
    Expired,
    /// The owner closed the session or its turn ended without residency (spec
    /// 52.7 §3 rule 8).
    Closed,
    /// The recorded pid no longer exists (spec 52.10 §3 rule 5).
    PidGone,
}

impl SessionEvictionCause {
    /// The frozen audit spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::Closed => "closed",
            Self::PidGone => "pid_gone",
        }
    }
}

/// The process session lifecycle fact one `SessionLifecycle` audit event
/// carries (spec 52.7 §3 rule 5, spec 52.9 §3 rule 10, plan P-9).
///
/// `source` and `reason` hold the frozen [`TerminationSource::as_str`] and
/// [`TerminationReason::as_str`] spellings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLifecycleAudit {
    /// The process session id.
    pub session: String,
    /// The current owner Session: the one that declared residency or, on a
    /// `HandedOff` event, the parent Session that received the record.
    pub owner: String,
    /// What happened to the record.
    pub action: SessionLifecycleAction,
    /// What ended the session, on a `Terminated` event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The termination reason, on a `Terminated` event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The residency TTL in milliseconds, on a resident record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
    /// The wall-clock deadline, on a resident record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    /// Why the record was evicted, on an `Evicted` event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<SessionEvictionCause>,
    /// The Session that handed the record over, on a `HandedOff` event (spec
    /// 52.9 §3 rule 10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_owner: Option<String>,
    /// The parent Session that received the record, on a `HandedOff` event
    /// (spec 52.9 §3 rule 10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_owner: Option<String>,
    /// The redacted handoff purpose, on a `HandedOff` event (spec 52.9 §3
    /// rule 10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl ShellAuditEvent {
    /// The one `SessionLifecycle` event a lifecycle audit produces (spec 52.7
    /// §3 rule 5, plan P-9).
    #[must_use]
    pub fn session_lifecycle(audit: SessionLifecycleAudit) -> Self {
        let fingerprint = session_lifecycle_fingerprint(&audit);
        Self {
            kind: ShellAuditKind::SessionLifecycle,
            origin: ShellOrigin::Agent,
            backend: ExecutionBackend::Process,
            isolation: ExecutionBackend::Process.isolation().to_owned(),
            approval: ApprovalDisclosure::NotRequired,
            started: false,
            group_kill: GroupKill::Unobserved,
            policy_writes: Vec::new(),
            run_id: None,
            authorization: None,
            roots_fingerprint: None,
            generation: None,
            policy_baseline_gen: None,
            level: RiskLevel::Low,
            ruleset: "rsia.shell.session.v1".to_owned(),
            rule_ids: vec!["shell.session.lifecycle".to_owned()],
            fingerprint,
            spill: None,
            session_write: None,
            session_lifecycle: Some(audit),
        }
    }
}

/// The digest recorded with a `SessionLifecycle` event: the lifecycle fact
/// without the raw command or output.
#[must_use]
pub fn session_lifecycle_fingerprint(audit: &SessionLifecycleAudit) -> String {
    let mut material = serde_json::json!({
        "session": audit.session,
        "owner": audit.owner,
        "action": audit.action,
        "source": audit.source,
        "reason": audit.reason,
        "ttl_ms": audit.ttl_ms,
        "expires_at_ms": audit.expires_at_ms,
        "cause": audit.cause,
    });
    // The handoff fields join the digest only on a `HandedOff` event, so the
    // fingerprint of every earlier lifecycle event stays byte for byte the
    // same (spec 52.9 §3 rule 10).
    if audit.action == SessionLifecycleAction::HandedOff {
        material["from_owner"] = serde_json::json!(audit.from_owner);
        material["to_owner"] = serde_json::json!(audit.to_owner);
        material["note"] = serde_json::json!(audit.note);
    }
    canonical_digest(&material)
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

/// The canonical JSON digest shared by the audit fingerprints.
fn canonical_digest(material: &serde_json::Value) -> String {
    sha256_hex(crate::context::canonical_json(material).as_bytes())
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
    canonical_digest(&material)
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
    canonical_digest(&material)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lifecycle_event_serializes_with_frozen_names_and_omits_absent_fields() {
        let audit = SessionLifecycleAudit {
            session: "ps-1".to_owned(),
            owner: "s-1".to_owned(),
            action: SessionLifecycleAction::Terminated,
            source: Some("ttl_sweep".to_owned()),
            reason: Some("timeout".to_owned()),
            ttl_ms: Some(60_000),
            expires_at_ms: Some(120_000),
            cause: None,
            from_owner: None,
            to_owner: None,
            note: None,
        };
        let event = ShellAuditEvent::session_lifecycle(audit.clone());
        let json = serde_json::to_value(&event).expect("serializes");
        assert_eq!(json["kind"], "session_lifecycle");
        let lifecycle = &json["session_lifecycle"];
        assert_eq!(lifecycle["session"], "ps-1");
        assert_eq!(lifecycle["owner"], "s-1");
        assert_eq!(lifecycle["action"], "terminated");
        assert_eq!(lifecycle["source"], "ttl_sweep");
        assert_eq!(lifecycle["reason"], "timeout");
        assert_eq!(lifecycle["ttl_ms"], 60_000);
        assert_eq!(lifecycle["expires_at_ms"], 120_000);
        assert!(lifecycle.get("cause").is_none(), "{lifecycle:?}");
        assert_eq!(event.kind, ShellAuditKind::SessionLifecycle);
        assert_eq!(
            serde_json::to_value(ShellAuditKind::SessionLifecycle).expect("kind"),
            "session_lifecycle"
        );
        assert_eq!(
            serde_json::to_value(SessionLifecycleAction::Resided).expect("action"),
            "resided"
        );
        assert_eq!(
            serde_json::to_value(SessionLifecycleAction::Evicted).expect("action"),
            "evicted"
        );
        assert_eq!(
            serde_json::to_value(SessionEvictionCause::Expired).expect("cause"),
            "expired"
        );
        assert_eq!(
            serde_json::to_value(SessionEvictionCause::Closed).expect("cause"),
            "closed"
        );

        // An event without a lifecycle fact omits the field entirely.
        let mut plain = event;
        plain.session_lifecycle = None;
        let json = serde_json::to_value(&plain).expect("serializes");
        assert!(json.get("session_lifecycle").is_none(), "{json:?}");
    }

    #[test]
    fn a_lifecycle_fingerprint_is_stable_and_changes_with_the_fact() {
        let base = SessionLifecycleAudit {
            session: "ps-1".to_owned(),
            owner: "s-1".to_owned(),
            action: SessionLifecycleAction::Resided,
            source: None,
            reason: None,
            ttl_ms: Some(60_000),
            expires_at_ms: Some(120_000),
            cause: None,
            from_owner: None,
            to_owner: None,
            note: None,
        };
        assert_eq!(
            session_lifecycle_fingerprint(&base),
            session_lifecycle_fingerprint(&base)
        );
        let mut other = base.clone();
        other.ttl_ms = Some(120_000);
        assert_ne!(
            session_lifecycle_fingerprint(&base),
            session_lifecycle_fingerprint(&other)
        );
    }

    #[test]
    fn a_handed_off_event_records_both_owners_and_the_note() {
        let audit = SessionLifecycleAudit {
            session: "ps-1".to_owned(),
            owner: "s-parent".to_owned(),
            action: SessionLifecycleAction::HandedOff,
            source: None,
            reason: None,
            ttl_ms: None,
            expires_at_ms: None,
            cause: None,
            from_owner: Some("s-child".to_owned()),
            to_owner: Some("s-parent".to_owned()),
            note: Some("run the dev server".to_owned()),
        };
        assert_eq!(audit.action.as_str(), "handed_off");
        assert_eq!(
            serde_json::to_value(SessionLifecycleAction::HandedOff).expect("action"),
            "handed_off"
        );
        let event = ShellAuditEvent::session_lifecycle(audit.clone());
        let json = serde_json::to_value(&event).expect("serializes");
        let lifecycle = &json["session_lifecycle"];
        assert_eq!(lifecycle["session"], "ps-1");
        assert_eq!(lifecycle["owner"], "s-parent");
        assert_eq!(lifecycle["action"], "handed_off");
        assert_eq!(lifecycle["from_owner"], "s-child");
        assert_eq!(lifecycle["to_owner"], "s-parent");
        assert_eq!(lifecycle["note"], "run the dev server");
        for absent in ["source", "reason", "ttl_ms", "expires_at_ms", "cause"] {
            assert!(lifecycle.get(absent).is_none(), "{absent}: {lifecycle:?}");
        }

        let mut other = audit.clone();
        other.note = Some("something else".to_owned());
        assert_ne!(
            session_lifecycle_fingerprint(&audit),
            session_lifecycle_fingerprint(&other)
        );
    }
}
