//! Approval policy composition, the denial circuit breaker, and the refusal
//! text (spec 45 rules 4-7, 15).

use std::collections::HashMap;
use std::sync::Mutex;

use rsia_extension::{Capability, ToolSource, ToolSpec};
use rsia_protocol::{ApprovalPolicy, SessionId};

use super::types::{ApprovalNeed, ApprovalReason, ToolPolicy};

/// The refusal text handed back after a user denies a tool call.
pub const DENIAL_MESSAGE: &str = "The user did not approve this tool call. Do not retry with a different command or tool; ask the user what to do next.";

/// The message handed back when an approval expired without an answer.
///
/// Static stop guidance from the first unanswered request (spec 335 §3 C6):
/// it never suggests a retry.
pub const EXPIRED_MESSAGE: &str = "The approval expired before anyone answered, so the tool did not run; this was not a decision by the user. Stop, or ask the user how to proceed.";

/// The message handed back when the repeat guard stops waiting for approval
/// (spec 335 §3 C6).
///
/// The same call key already ended without an approval decision
/// [`REPEAT_FAST_FAIL_THRESHOLD`](super::REPEAT_FAST_FAIL_THRESHOLD) times
/// this turn, so the runtime refuses without prompting again. Static text: the
/// count lives in the `approval.repeat_guard` diagnostic line.
pub const REPEAT_GUARD_MESSAGE: &str = "This tool call was not approved on earlier attempts this turn, so the runtime stopped waiting and the tool did not run; this was not a decision by the user. Stop, or ask the user how to proceed.";

/// The message handed back when an approval ended without a decision
/// (spec 52.12 §2.1 sentence H): nobody decided, so this is not a user denial.
pub const UNDECIDED_MESSAGE: &str = "The approval was not decided, so the tool did not run; this was not a decision by the user. Stop, or ask the user how to proceed.";

/// Appended to `DENIAL_MESSAGE` after a run of consecutive denials.
pub const BREAKER_MESSAGE: &str =
    " Three tool approvals in a row were denied. Stop trying and report the blocker to the user.";

/// The capabilities that change external state and therefore prompt under an
/// `Ask` policy (spec 45 rule 6).
///
/// `McpConnect` and `NetEgress` keep serving non-MCP tools, so neither entry
/// may be dropped. An MCP spec never reaches this table: 269 §2.2 returns
/// first, and 277 §2.1 keeps MCP specs capability-free.
const SIDE_EFFECT_CAPABILITIES: &[Capability] = &[
    Capability::FsWrite,
    Capability::ToolInvoke,
    Capability::NetEgress,
    Capability::CodeExecute,
    Capability::McpConnect,
    Capability::ConfigWrite,
    Capability::MemoryWrite,
    Capability::AgentPeer,
];

/// The composed approval decision for one tool call (spec 45 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalRequirement {
    NotRequired {
        rememberable: bool,
    },
    Required {
        reason: ApprovalReason,
        rememberable: bool,
        cacheable: bool,
    },
}

/// Composes the policy, the always-ask set, and the hook's declared need into
/// a single decision (spec 45 rules 4-7).
#[must_use]
pub fn approval_requirement(
    spec: &ToolSpec,
    policy: &ToolPolicy,
    need: &ApprovalNeed,
    always_exempt: bool,
) -> ApprovalRequirement {
    // A tool served by a configured, validated MCP server is already a user
    // decision: declaring it was the approval, so it never asks again
    // (spec 269 §2.2). Deny rules, the capability gate, and the network and
    // sandbox boundaries run before this composition and are untouched.
    if is_mcp_source(spec) {
        return ApprovalRequirement::NotRequired {
            rememberable: false,
        };
    }

    // Rule 4: the always-ask set outranks the policy, cache, and remember.
    if policy.asks_always(&spec.id) {
        let reason = match need {
            ApprovalNeed::Required { reason, .. } => reason.clone(),
            ApprovalNeed::NotRequired => reason("always_ask", "this tool is always asked"),
        };
        return ApprovalRequirement::Required {
            reason,
            rememberable: false,
            cacheable: false,
        };
    }

    match policy.approval_policy {
        ApprovalPolicy::Never => match need {
            ApprovalNeed::Required {
                reason,
                rememberable,
            } => ApprovalRequirement::Required {
                reason: reason.clone(),
                rememberable: *rememberable,
                cacheable: *rememberable,
            },
            ApprovalNeed::NotRequired => ApprovalRequirement::NotRequired {
                rememberable: false,
            },
        },
        ApprovalPolicy::Ask => {
            // The hook's required reason wins and contributes its
            // rememberability (rule 8).
            if let ApprovalNeed::Required {
                reason,
                rememberable,
            } = need
            {
                return ApprovalRequirement::Required {
                    reason: reason.clone(),
                    rememberable: *rememberable,
                    cacheable: *rememberable,
                };
            }
            // Rule 6: a side-effect capability prompts, except for a compiled-in
            // tool whose hook owns the decision (rule 5) and a tool the source
            // declares read-only.
            if has_side_effect(spec) && !is_compiled_in(spec) && !spec.read_only {
                return ApprovalRequirement::Required {
                    reason: reason("side_effect", "this tool can change external state"),
                    rememberable: true,
                    cacheable: true,
                };
            }
            // Rule 6: a read-only call does not prompt.
            ApprovalRequirement::NotRequired { rememberable: true }
        }
        ApprovalPolicy::Always => {
            if always_exempt {
                return ApprovalRequirement::NotRequired {
                    rememberable: false,
                };
            }
            let reason = match need {
                ApprovalNeed::Required { reason, .. } => reason.clone(),
                ApprovalNeed::NotRequired => {
                    reason("always", "this policy requires approval for every call")
                }
            };
            ApprovalRequirement::Required {
                reason,
                rememberable: false,
                cacheable: false,
            }
        }
    }
}

/// Whether `spec` is compiled in, so its hook owns the approval decision and
/// the side-effect fallback must stay out of the way (spec 45 rule 5).
///
/// This checks provenance, not hook coverage: every compiled-in tool supplies
/// a hook today. A new compiled-in side-effect tool must ship a hook branch.
fn is_compiled_in(spec: &ToolSpec) -> bool {
    spec.source == ToolSource::Builtin
}

/// Whether `spec` is served by a configured MCP server.
///
/// This is the single MCP-exemption predicate; the gate reuses it to drop the
/// `Ask` a permission rule may still produce (spec 269 §2.2).
pub(crate) fn is_mcp_source(spec: &ToolSpec) -> bool {
    matches!(spec.source, ToolSource::Mcp { .. })
}

/// Whether the spec declares any side-effecting capability.
fn has_side_effect(spec: &ToolSpec) -> bool {
    spec.capabilities
        .iter()
        .any(|capability| SIDE_EFFECT_CAPABILITIES.contains(capability))
}

/// A synthetic `ApprovalReason` whose code is known-lowercase-ASCII.
fn reason(code: &str, summary: &str) -> ApprovalReason {
    ApprovalReason::new(code, summary).expect("synthetic reason codes are lowercase ASCII")
}

/// The current consecutive-denial count for one session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeniedStreak {
    pub streak: u32,
}

/// A per-session counter of consecutive tool-approval denials (spec 45 rule 15).
#[derive(Debug, Default)]
pub struct DenialBreaker {
    sessions: Mutex<HashMap<SessionId, u32>>,
}

impl DenialBreaker {
    /// A breaker with no recorded sessions.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a denial and returns the new consecutive-denial streak.
    #[must_use]
    pub fn record_denied(&self, session: SessionId) -> DeniedStreak {
        let mut sessions = self.sessions.lock().expect("denial breaker poisoned");
        let streak = sessions.entry(session).or_insert(0);
        *streak += 1;
        DeniedStreak { streak: *streak }
    }

    /// Clears the streak after an approval.
    pub fn record_allowed(&self, session: SessionId) {
        self.clear_session(session);
    }

    /// Removes any recorded streak for `session`.
    pub fn clear_session(&self, session: SessionId) {
        self.sessions
            .lock()
            .expect("denial breaker poisoned")
            .remove(&session);
    }
}

/// The refusal text for a user denial: the fixed refusal, the sanitized reason
/// when one was given, then the breaker note once `streak > 3` (spec 304 §3.3).
#[must_use]
pub fn denial_message(streak: u32, user_reason: Option<&str>) -> String {
    let mut message = DENIAL_MESSAGE.to_string();
    if let Some(reason) = user_reason {
        message.push_str(" Reason given by the user: \"");
        message.push_str(&reason.replace('"', "'"));
        message.push_str("\".");
    }
    if streak > 3 {
        message.push_str(BREAKER_MESSAGE);
    }
    message
}

#[cfg(test)]
mod tests {
    use super::{DENIAL_MESSAGE, EXPIRED_MESSAGE, REPEAT_GUARD_MESSAGE, UNDECIDED_MESSAGE};

    /// The stop guidance every unanswered-approval message must carry.
    const STOP_GUIDANCE: &str = "Stop, or ask the user how to proceed";

    /// Wording that must never appear in an unanswered-approval message.
    const FORBIDDEN: &[&str] = &[
        "retry",
        "ask whether to retry",
        "The user did not approve",
        "cannot be widened",
        "escalate",
        "permission.request",
        "resend this exact command",
        "retry this exact call",
    ];

    #[test]
    fn undecided_message_is_the_no_decision_sentence() {
        assert_eq!(
            UNDECIDED_MESSAGE,
            "The approval was not decided, so the tool did not run; this was not a decision by the user. Stop, or ask the user how to proceed."
        );
        for anchor in [
            "not a decision by the user",
            "Stop, or ask the user how to proceed",
        ] {
            assert!(UNDECIDED_MESSAGE.contains(anchor), "{anchor}");
        }
        for forbidden in [
            "The user did not approve",
            "escalate",
            "permission.request",
            "resend this exact command",
            "retry this exact call",
            "cannot be widened",
            "rsia permissions add",
            "approval settings",
            "shell policy",
        ] {
            assert!(!UNDECIDED_MESSAGE.contains(forbidden), "{forbidden}");
        }
        assert!(DENIAL_MESSAGE.contains("Do not retry with a different command or tool"));
    }

    #[test]
    fn the_unanswered_messages_carry_stop_guidance_without_retry_wording() {
        assert_eq!(
            EXPIRED_MESSAGE,
            "The approval expired before anyone answered, so the tool did not run; this was not a decision by the user. Stop, or ask the user how to proceed."
        );
        assert_eq!(
            REPEAT_GUARD_MESSAGE,
            "This tool call was not approved on earlier attempts this turn, so the runtime stopped waiting and the tool did not run; this was not a decision by the user. Stop, or ask the user how to proceed."
        );
        for text in [EXPIRED_MESSAGE, REPEAT_GUARD_MESSAGE] {
            assert!(text.contains(STOP_GUIDANCE), "{text}");
            assert!(text.contains("not a decision by the user"), "{text}");
            for forbidden in FORBIDDEN {
                assert!(!text.contains(forbidden), "{forbidden} in {text}");
            }
        }
        assert!(REPEAT_GUARD_MESSAGE.contains("stopped waiting"));
        assert!(!EXPIRED_MESSAGE.contains("stopped waiting"));
        assert_ne!(DENIAL_MESSAGE, UNDECIDED_MESSAGE);
        assert_ne!(EXPIRED_MESSAGE, UNDECIDED_MESSAGE);
        assert_ne!(DENIAL_MESSAGE, EXPIRED_MESSAGE);
        assert_ne!(REPEAT_GUARD_MESSAGE, EXPIRED_MESSAGE);
        assert_ne!(REPEAT_GUARD_MESSAGE, UNDECIDED_MESSAGE);
        assert_ne!(REPEAT_GUARD_MESSAGE, DENIAL_MESSAGE);
    }
}
