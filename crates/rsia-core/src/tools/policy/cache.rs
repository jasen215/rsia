//! The session-scoped approval cache and its frozen key (spec 45 §4).

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use rsia_extension::ToolId;
use rsia_protocol::SessionId;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::context::canonical::canonical_json;
use crate::context::turn_context::TurnContext;

use super::types::ToolPolicy;

/// Domain separator for the approval key.
const APPROVAL_KEY_PREFIX: &str = "rsia.approval/v1";

/// The SHA-256 key identifying one approved `(turn facts, tool, args)`.
///
/// The key freezes the approval root, agent, workspace, workspace generation,
/// the tool id, the preset generation, the approval policy, the approval policy
/// hash, and the canonical arguments. Any change to one of those facts changes
/// the key, so a stale approval never matches a changed turn (spec 45 §4).
///
/// The root session and the root policy hash come from the policy, so a
/// subagent shares its root's key while its own session identity differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApprovalKey([u8; 32]);

impl ApprovalKey {
    /// The lowercase hex digest the audit log records.
    #[must_use]
    pub fn hex(&self) -> String {
        let mut text = String::with_capacity(64);
        for byte in self.0 {
            use std::fmt::Write as _;
            let _ = write!(text, "{byte:02x}");
        }
        text
    }
}

/// Appends a length-prefixed UTF-8 string, so concatenation is unambiguous.
fn push_str(buffer: &mut Vec<u8>, text: &str) {
    buffer.extend_from_slice(&(text.len() as u64).to_le_bytes());
    buffer.extend_from_slice(text.as_bytes());
}

/// Appends an unsigned integer as 8 little-endian bytes.
fn push_u64(buffer: &mut Vec<u8>, value: u64) {
    buffer.extend_from_slice(&value.to_le_bytes());
}

/// Computes the approval key for one `(turn, policy, tool, args)` (spec 45 §4).
#[must_use]
pub fn approval_key(
    ctx: &TurnContext,
    policy: &ToolPolicy,
    tool_id: &ToolId,
    args: &Value,
) -> ApprovalKey {
    let mut buffer = Vec::new();
    push_str(&mut buffer, &policy.approval_root.to_string());
    push_str(&mut buffer, &ctx.agent_id().to_string());
    push_str(&mut buffer, &ctx.workspace_id().to_string());
    push_u64(&mut buffer, ctx.workspace_generation());
    push_str(&mut buffer, tool_id.as_str());
    push_str(&mut buffer, policy.execution.as_str());
    push_str(&mut buffer, policy.execution.isolation());
    push_u64(&mut buffer, policy.preset_generation);
    push_str(&mut buffer, policy.approval_policy.as_str());
    push_str(&mut buffer, policy.approval_policy_hash.as_str());
    push_str(&mut buffer, &canonical_json(args));

    let mut hasher = Sha256::new();
    hasher.update(APPROVAL_KEY_PREFIX.as_bytes());
    hasher.update(&buffer);
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    ApprovalKey(key)
}

/// An in-memory, session-scoped cache of approved keys (spec 45 §4).
///
/// Only approvals are inserted; a denial is never cached. The gate enforces
/// that rule, not this cache.
#[derive(Debug)]
pub struct ApprovalCache {
    sessions: Mutex<HashMap<SessionId, HashSet<ApprovalKey>>>,
}

impl ApprovalCache {
    /// An empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Whether `key` is already approved for `session`.
    #[must_use]
    pub fn contains(&self, session: SessionId, key: &ApprovalKey) -> bool {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&session)
            .is_some_and(|keys| keys.contains(key))
    }

    /// Records `key` as approved for `session`.
    pub fn insert(&self, session: SessionId, key: ApprovalKey) {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(session)
            .or_default()
            .insert(key);
    }

    /// Forgets every approval recorded for `session`.
    pub fn clear_session(&self, session: SessionId) {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&session);
    }

    /// Forgets every approval in every session.
    pub fn clear_all(&self) {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// The total number of cached approvals across all sessions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .map(HashSet::len)
            .sum()
    }

    /// Whether no approval is cached in any session.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for ApprovalCache {
    fn default() -> Self {
        Self::new()
    }
}
