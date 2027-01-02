//! The per-turn repeat guard for unanswered approval terminals (spec 335).
//!
//! The guard counts, for one turn, how many times each call identity ended
//! without an approval decision. After [`REPEAT_FAST_FAIL_THRESHOLD`] unanswered
//! terminals the next request for the same key is refused without waiting for
//! an approver. The table lives on the per-turn `ToolGate`, so a new turn
//! starts empty without any turn-end hook. The guard never grants anything:
//! it only stops waiting.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::Value;

use crate::context::canonical::canonical_json;
use crate::surface::sha256_hex_parts;
use crate::tools::shell::SHELL_EXEC_ID;

use super::summary::shell_command_text;
use super::types::ApprovalDenyReason;

/// Domain separator for the diagnostic digest of a repeat key.
const REPEAT_KEY_DIGEST_PREFIX: &str = "rsia.repeat-guard/v1";

/// The number of hex characters the diagnostic digest keeps.
const REPEAT_KEY_DIGEST_LEN: usize = 16;

/// How many unanswered terminals for one key make the next request fast-fail
/// (spec 335 §3 C3). A compile-time constant: there is no runtime validation.
pub const REPEAT_FAST_FAIL_THRESHOLD: u32 = 2;

/// One tool call identity counted by the repeat guard (spec 335 §3 C1).
///
/// The key is a plain pair used only in memory for one turn: it never enters
/// the approval cache, the wire, the audit history, or a rule file.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RepeatKey {
    /// The tool id the call runs under.
    pub tool_id: String,
    /// The shell command text, or the canonical JSON of the other arguments.
    pub identity: String,
}

impl RepeatKey {
    /// The lowercase hex digest the `approval.repeat_guard` line records.
    ///
    /// The log line is secret-free, so the identity never appears in one. The
    /// digest is the first [`REPEAT_KEY_DIGEST_LEN`] hex characters of the
    /// SHA-256 over `REPEAT_KEY_DIGEST_PREFIX` followed by the length-prefixed
    /// `tool_id` and `identity` (the same framing `approval_key` uses).
    #[must_use]
    pub fn digest(&self) -> String {
        let mut buffer = Vec::new();
        for text in [self.tool_id.as_str(), self.identity.as_str()] {
            buffer.extend_from_slice(&(text.len() as u64).to_le_bytes());
            buffer.extend_from_slice(text.as_bytes());
        }
        let hex = sha256_hex_parts(&[REPEAT_KEY_DIGEST_PREFIX.as_bytes(), buffer.as_slice()]);
        hex[..REPEAT_KEY_DIGEST_LEN].to_owned()
    }
}

/// The repeat key for one tool call (spec 335 §3 C1).
///
/// `shell_exec` keys on the command identity (`command` or `argv`, whichever
/// is present, the same text the approval summary shows) and ignores
/// non-command fields such as `cwd` or `timeout_ms`. Every other tool keys on
/// the canonical arguments. A `shell_exec` call with neither field cannot be
/// keyed: `None` means the guard stays out of the way.
#[must_use]
pub fn repeat_key(tool_id: &str, args: &Value) -> Option<RepeatKey> {
    let identity = if tool_id == SHELL_EXEC_ID {
        shell_command_text(args)?
    } else {
        canonical_json(args)
    };
    Some(RepeatKey {
        tool_id: tool_id.to_owned(),
        identity,
    })
}

/// What the guard decided before an approval request is created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The request may prompt the approver as usual.
    Proceed,
    /// The key already accumulated enough unanswered terminals.
    FastFail,
}

/// The guard's decision on one request together with the count it saw.
///
/// Carrying the count out of the same lock keeps the diagnostic line and the
/// threshold comparison on one snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entered {
    /// Whether the request may prompt.
    pub decision: Decision,
    /// The unanswered-terminal count for the key after `enter`.
    pub count: u32,
}

/// The per-turn table of unanswered approval terminals per call key.
#[derive(Debug, Default)]
pub struct RepeatGuard {
    counts: Mutex<HashMap<RepeatKey, u32>>,
}

impl RepeatGuard {
    /// Records that a request for `key` is entering the approval flow and
    /// decides whether it may prompt (spec 335 §3 C2, C3).
    ///
    /// A key that is not yet tracked is inserted with count zero, so the
    /// table grows only for calls that actually reached the approval flow.
    #[must_use]
    pub fn enter(&self, key: &RepeatKey) -> Entered {
        let mut counts = self.counts.lock().expect("repeat guard poisoned");
        let count = match counts.get_mut(key) {
            Some(count) => *count,
            None => {
                counts.insert(key.clone(), 0);
                0
            }
        };
        let decision = if count >= REPEAT_FAST_FAIL_THRESHOLD {
            Decision::FastFail
        } else {
            Decision::Proceed
        };
        Entered { decision, count }
    }

    /// Updates the table when an approval request reaches a terminal state
    /// (spec 335 §3 C2).
    ///
    /// A real denial removes the key, an unanswered terminal counts one, and
    /// `too_many_pending` leaves the table untouched.
    pub fn observe_terminal(&self, key: &RepeatKey, reason: ApprovalDenyReason) {
        let mut counts = self.counts.lock().expect("repeat guard poisoned");
        match reason {
            ApprovalDenyReason::Denied => {
                counts.remove(key);
            }
            ApprovalDenyReason::Timeout
            | ApprovalDenyReason::NoApprover
            | ApprovalDenyReason::RouteFailed
            | ApprovalDenyReason::Cancelled => match counts.get_mut(key) {
                Some(count) => *count += 1,
                None => {
                    counts.insert(key.clone(), 1);
                }
            },
            ApprovalDenyReason::TooManyPending => {}
            // Neither an emergency stop nor a lost race says anything about
            // this call, so the table stays as it was (spec 335 §5).
            ApprovalDenyReason::Estop | ApprovalDenyReason::Conflict => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::types::ApprovalDenyReason;
    use super::{Decision, Entered, RepeatGuard, RepeatKey, repeat_key};

    fn key(tool: &str, identity: &str) -> RepeatKey {
        RepeatKey {
            tool_id: tool.to_owned(),
            identity: identity.to_owned(),
        }
    }

    #[test]
    fn shell_keys_use_the_command_or_argv_identity_only() {
        let command_key = repeat_key(
            "shell.exec",
            &json!({
                "command": "cargo nextest run -p rsia-core --test fs_provider",
                "cwd": "/a",
                "timeout_ms": 1,
            }),
        )
        .expect("a command key");
        let moved = repeat_key(
            "shell.exec",
            &json!({
                "command": "cargo nextest run -p rsia-core --test fs_provider",
                "cwd": "/b",
                "timeout_ms": 9000,
            }),
        )
        .expect("a command key");
        assert_eq!(command_key, moved);
        assert_eq!(command_key.tool_id, "shell.exec");
        assert_eq!(
            command_key.identity,
            "cargo nextest run -p rsia-core --test fs_provider"
        );

        let argv_key =
            repeat_key("shell.exec", &json!({"argv": ["git", "add", "a"]})).expect("an argv key");
        assert_eq!(argv_key.identity, "git add a");
    }

    #[test]
    fn shell_keys_prefer_command_over_argv() {
        let both = repeat_key(
            "shell.exec",
            &json!({"command": "from-command", "argv": ["from", "argv"]}),
        )
        .expect("a key");
        assert_eq!(both.identity, "from-command");
    }

    #[test]
    fn shell_keys_fail_when_neither_command_nor_argv_is_present() {
        assert_eq!(repeat_key("shell.exec", &json!({"cwd": "/work"})), None);
        assert_eq!(repeat_key("shell.exec", &json!({"argv": [1]})), None);
        assert_eq!(repeat_key("shell.exec", &json!({"argv": ["ok", 2]})), None);
    }

    #[test]
    fn other_tools_use_canonical_json() {
        let first = repeat_key("fs.write", &json!({"a": 1, "b": 2})).expect("a key");
        let reordered = repeat_key("fs.write", &json!({"b": 2, "a": 1})).expect("a key");
        let other = repeat_key("fs.write", &json!({"a": 1})).expect("a key");
        assert_eq!(first, reordered);
        assert_ne!(first, other);
        assert_eq!(first.tool_id, "fs.write");
    }

    #[test]
    fn enter_inserts_zero_and_fast_fails_at_the_threshold() {
        let guard = RepeatGuard::default();
        let first = key("fs.write", "a");
        assert_eq!(
            guard.enter(&first),
            Entered {
                decision: Decision::Proceed,
                count: 0,
            },
            "a new key starts at zero"
        );
        guard.observe_terminal(&first, ApprovalDenyReason::Timeout);
        assert_eq!(
            guard.enter(&first),
            Entered {
                decision: Decision::Proceed,
                count: 1,
            }
        );
        guard.observe_terminal(&first, ApprovalDenyReason::Timeout);
        assert_eq!(
            guard.enter(&first),
            Entered {
                decision: Decision::FastFail,
                count: 2,
            },
            "fast fail does not change the count"
        );
    }

    #[test]
    fn unanswered_terminals_count_and_real_decisions_clear() {
        for reason in [
            ApprovalDenyReason::Timeout,
            ApprovalDenyReason::NoApprover,
            ApprovalDenyReason::RouteFailed,
            ApprovalDenyReason::Cancelled,
        ] {
            let guard = RepeatGuard::default();
            let k = key("fs.write", reason.as_str());
            guard.observe_terminal(&k, reason);
            assert_eq!(guard.enter(&k).count, 1, "{reason:?}");
            guard.observe_terminal(&k, reason);
            assert_eq!(guard.enter(&k).count, 2, "{reason:?}");
        }

        let guard = RepeatGuard::default();
        let k = key("fs.write", "a");
        guard.observe_terminal(&k, ApprovalDenyReason::Timeout);
        guard.observe_terminal(&k, ApprovalDenyReason::Denied);
        assert_eq!(guard.enter(&k).count, 0, "a real denial drops the key");
        guard.observe_terminal(&k, ApprovalDenyReason::TooManyPending);
        assert_eq!(guard.enter(&k).count, 0, "too_many_pending changes nothing");
        guard.observe_terminal(&k, ApprovalDenyReason::Timeout);
        guard.observe_terminal(&k, ApprovalDenyReason::Denied);
        assert_eq!(
            guard.enter(&k).count,
            0,
            "a real approval drops the key the same way"
        );
    }

    #[test]
    fn real_decisions_delete_only_their_own_key() {
        let guard = RepeatGuard::default();
        let a = key("fs.write", "a");
        let b = key("fs.write", "b");
        guard.observe_terminal(&a, ApprovalDenyReason::Timeout);
        guard.observe_terminal(&b, ApprovalDenyReason::Timeout);
        guard.observe_terminal(&b, ApprovalDenyReason::Timeout);
        guard.observe_terminal(&b, ApprovalDenyReason::Denied);
        assert_eq!(guard.enter(&a).count, 1);
        assert_eq!(guard.enter(&b).count, 0);
        assert_eq!(guard.enter(&a).decision, Decision::Proceed);
    }

    #[test]
    fn digest_is_sixteen_lowercase_hex_characters_per_key() {
        let a = key("shell.exec", "cargo test");
        let b = key("shell.exec", "cargo build");
        let a_digest = a.digest();
        assert_eq!(a_digest.len(), 16);
        assert!(
            a_digest
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_ne!(a_digest, b.digest());
        assert_eq!(a_digest, key("shell.exec", "cargo test").digest());
    }

    #[test]
    fn the_guard_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<RepeatGuard>();
    }
}
