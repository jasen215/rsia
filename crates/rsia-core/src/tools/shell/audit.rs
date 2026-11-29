//! Audit facts for blocked and executed commands (spec 52 rule 15).
//!
//! Spec 47 owns the event store. This module only produces the structured,
//! secret-free facts it will record: the level, the rule set, every rule id,
//! and a digest of the request rather than its text.

use std::path::Path;

use super::capture::sha256_hex;
use super::types::{RiskLevel, ShellRequest};
use serde::{Deserialize, Serialize};

/// Which audit event this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellAuditKind {
    /// The command was refused before execution.
    Blocked,
    /// The command reached the executor.
    Executed,
}

/// One audit fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellAuditEvent {
    /// What happened.
    pub kind: ShellAuditKind,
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

/// Hashes the request shape, cwd, and rule set without storing the command.
#[must_use]
pub fn fingerprint(request: &ShellRequest, cwd: &Path, ruleset: &str) -> String {
    let material = serde_json::json!({
        "argv": request.argv,
        "command": request.command,
        "cwd": cwd.to_string_lossy(),
        "ruleset": ruleset,
    });
    sha256_hex(crate::context::canonical_json(&material).as_bytes())
}
