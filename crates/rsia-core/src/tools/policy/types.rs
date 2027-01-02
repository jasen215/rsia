//! Policy types and limit narrowing (spec 45 §3).

use std::collections::BTreeSet;

use rsia_extension::{Capability, Limits, ToolCall, ToolId, ToolSpec};
use rsia_protocol::{
    ApprovalPolicy, BlobRef, BotId, ChannelId, ConversationKey, GroupToolProfile, PeerId, PresetId,
    SessionId, TargetKind, ThreadId,
};
use serde::{Deserialize, Serialize};

use crate::context::turn_context::TurnContext;
use crate::permissions::{PermissionMatcher, PermissionScope};
use crate::tools::shell::ExecutionBackend;

use super::approval::ApprovalNotice;
use super::error::PolicyError;

/// The default approval wait: 60 seconds. `0` means immediate refusal, never
/// an unlimited wait (spec 45 rule 11).
pub const DEFAULT_APPROVAL_TIMEOUT_MS: u64 = 60_000;

/// The byte ceiling for an `approval.requested` summary (spec 45 rule 10).
pub const SUMMARY_MAX_BYTES: usize = 4096;

/// At most this many pending approvals per session (spec 45 rule 13).
pub const MAX_PENDING_APPROVALS_PER_SESSION: usize = 5;

/// Where this session's approval requests are routed (spec 45 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalRoute {
    /// The connections attached to the session, resolved at send time.
    Connection,
    /// A configured approver identified by name.
    Configured { approver_id: String },
    /// The channel conversation that originated the turn.
    Channel {
        channel_id: ChannelId,
        bot_id: BotId,
        target_kind: TargetKind,
        target_id: PeerId,
        thread_id: Option<ThreadId>,
    },
    /// No approver can answer.
    Unavailable,
}

impl ApprovalRoute {
    /// The channel route for the conversation `key` names.
    ///
    /// This is the only place the key-to-route mapping is spelled, so a later
    /// delivery seam cannot transpose `target_id` and `thread_id`.
    #[must_use]
    pub fn channel(key: &ConversationKey) -> Self {
        Self::Channel {
            channel_id: key.channel_id.clone(),
            bot_id: key.bot_id.clone(),
            target_kind: key.target_kind,
            target_id: key.target_id.clone(),
            thread_id: key.thread_id.clone(),
        }
    }

    /// The conversation key a channel route names, the inverse of [`channel`].
    ///
    /// Every other route answers `None`: it names no channel conversation.
    ///
    /// [`channel`]: ApprovalRoute::channel
    #[must_use]
    pub fn conversation(&self) -> Option<ConversationKey> {
        match self {
            Self::Channel {
                channel_id,
                bot_id,
                target_kind,
                target_id,
                thread_id,
            } => Some(ConversationKey {
                channel_id: channel_id.clone(),
                bot_id: bot_id.clone(),
                target_kind: *target_kind,
                target_id: target_id.clone(),
                thread_id: thread_id.clone(),
            }),
            _ => None,
        }
    }
}

/// The frozen per-turn permission facts (spec 45 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolPolicy {
    pub preset_id: PresetId,
    pub preset_generation: u64,
    pub capabilities: Vec<Capability>,
    pub approval_policy: ApprovalPolicy,
    /// Normalized: trimmed, non-empty, deduplicated, `"*"` first.
    pub always_ask: Vec<ToolId>,
    pub approval_route: ApprovalRoute,
    pub approval_timeout_ms: u64,
    /// The root session whose approval cache this policy shares.
    pub approval_root: SessionId,
    /// A subagent-specific anchor, or `None` on the root path.
    pub approval_anchor: Option<u64>,
    /// The root's frozen tool policy hash approvals are keyed by.
    pub approval_policy_hash: BlobRef,
    /// The frozen group posture, `None` for a client-origin turn (spec 110.2).
    pub group_profile: Option<GroupToolProfile>,
    /// The execution backend approvals are bound to.
    pub execution: ExecutionBackend,
}

impl ToolPolicy {
    /// Builds a policy, normalizing `always_ask` (spec 45 rule 4).
    #[must_use]
    #[allow(clippy::too_many_arguments)] // The frozen policy facts are distinct, not an interchangeable bag.
    pub fn new(
        preset_id: PresetId,
        preset_generation: u64,
        capabilities: Vec<Capability>,
        approval_policy: ApprovalPolicy,
        always_ask: Vec<String>,
        approval_route: ApprovalRoute,
        approval_timeout_ms: u64,
        approval_root: SessionId,
        approval_anchor: Option<u64>,
        approval_policy_hash: BlobRef,
        group_profile: Option<GroupToolProfile>,
        execution: ExecutionBackend,
    ) -> Self {
        Self {
            preset_id,
            preset_generation,
            capabilities,
            approval_policy,
            always_ask: normalize_always_ask(always_ask),
            approval_route,
            approval_timeout_ms,
            approval_root,
            approval_anchor,
            approval_policy_hash,
            group_profile,
            execution,
        }
    }

    /// Whether `id` is always asked: a `"*"` entry or an exact match.
    #[must_use]
    pub fn asks_always(&self, id: &ToolId) -> bool {
        self.always_ask
            .iter()
            .any(|entry| entry.as_str() == "*" || entry == id)
    }
}

/// Normalizes `always_ask`: trim, drop empties, deduplicate, `"*"` first.
#[must_use]
pub fn normalize_always_ask(always_ask: Vec<String>) -> Vec<ToolId> {
    let mut star = false;
    let mut ids: BTreeSet<ToolId> = BTreeSet::new();
    for raw in always_ask {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "*" {
            star = true;
        } else if let Ok(id) = ToolId::new(trimmed) {
            ids.insert(id);
        }
    }
    let mut normalized = Vec::with_capacity(ids.len() + usize::from(star));
    if star {
        normalized.push(ToolId::new("*").expect("\"*\" is a non-empty tool id"));
    }
    normalized.extend(ids);
    normalized
}

/// The approval need a tool declares after schema validation (spec 45 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalNeed {
    NotRequired,
    Required {
        reason: ApprovalReason,
        /// `false` means a client `remember=true` only applies this once.
        rememberable: bool,
    },
}

/// One rule the approval UI can offer to persist (spec 45.2 §3.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalSuggestion {
    /// The layer `a` writes. v1 always offers `Project`.
    pub scope: PermissionScope,
    /// The exact matcher the rule will carry.
    pub matcher: PermissionMatcher,
    /// A secret-free one-line summary for the approver.
    pub summary: String,
}

/// The approval metadata a tool hook returns beside its [`ApprovalNeed`]
/// (spec 45.2 §3.6).
///
/// `rememberable` means the UI may show `a`; `rule_resolvable` means a
/// persistent rule may let this call run without a prompt. The first implies
/// the second.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApprovalRequestMeta {
    pub rememberable: bool,
    pub rule_resolvable: bool,
    pub suggestions: Vec<ApprovalSuggestion>,
    /// The UI may offer `s`: a session grant is allowed, useful, and fits.
    ///
    /// The gate sets this after the rule layer decides; a hook leaves it
    /// `false` because it cannot see the rule snapshot or the grant store.
    pub session_rememberable: bool,
}

impl ApprovalRequestMeta {
    /// No `a` option and no rule may resolve the call.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// No `a` option, but a manually created rule may still resolve the call.
    ///
    /// This is the `unknown` and `opaque` row (spec 138 §3.6): the UI offers
    /// no one-key grant, while `rsia permissions add -- <command...>` still
    /// works for an operator who means it.
    #[must_use]
    pub fn rule_only() -> Self {
        Self {
            rememberable: false,
            rule_resolvable: true,
            suggestions: Vec::new(),
            session_rememberable: false,
        }
    }

    /// The metadata for a non-builtin side-effect tool with no hook verdict:
    /// `a` may persist an exact tool rule (spec 45.2 §3.6).
    ///
    /// A builtin-sensitive id (`shell.exec`, `fs.*`) yields [`Self::none`]:
    /// an allow rule for it would be a blanket grant.
    #[must_use]
    pub fn tool_suggestion(tool_id: &ToolId) -> Self {
        match crate::permissions::suggest_tool(tool_id) {
            Some(suggestion) => Self {
                rememberable: true,
                rule_resolvable: true,
                suggestions: vec![suggestion],
                session_rememberable: false,
            },
            None => Self::none(),
        }
    }
}

/// The complete hook verdict handed to the rule layer (spec 45.2 §2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalContext {
    pub need: ApprovalNeed,
    pub meta: ApprovalRequestMeta,
    /// The expanded argv for a shell call, published so `CommandPrefix` rules
    /// can match at the gate (spec 45.2 §3.6). `None` for every other tool and
    /// for a command launched through a shell.
    pub command: Option<Vec<String>>,
    /// The full command text for the approval surface (spec 45.4 §3).
    /// `Some` only for `shell.exec`; filesystem targets come from the
    /// classified paths instead.
    pub command_display: Option<String>,
}

impl ApprovalContext {
    /// The context for a tool that needs no approval and carries no command.
    #[must_use]
    pub fn not_required() -> Self {
        Self {
            need: ApprovalNeed::NotRequired,
            meta: ApprovalRequestMeta::none(),
            command: None,
            command_display: None,
        }
    }
}

/// Why an approval is required (spec 45 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalReason {
    /// Lowercase ASCII, e.g. `force_write`, `shell_operators`.
    pub code: String,
    /// A one-line summary for the approver, secret-free.
    pub summary: String,
}

impl ApprovalReason {
    /// Whether `code` is a non-empty lowercase-ASCII snake_case identifier.
    #[must_use]
    pub(crate) fn is_valid_code(code: &str) -> bool {
        !code.is_empty()
            && code
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    }

    /// Builds a reason, rejecting a `code` that is not a lowercase-ASCII
    /// snake_case identifier.
    pub fn new(code: impl Into<String>, summary: impl Into<String>) -> Result<Self, PolicyError> {
        let code = code.into();
        if !Self::is_valid_code(&code) {
            return Err(PolicyError::InvalidParams {
                field: "reason.code".to_string(),
            });
        }
        Ok(Self {
            code,
            summary: summary.into(),
        })
    }
}

/// Why an approval ended in refusal (spec 45 §3, rule 15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDenyReason {
    Denied,
    Timeout,
    Cancelled,
    NoApprover,
    RouteFailed,
    /// The session already holds the maximum pending approvals.
    TooManyPending,
    /// The emergency stop cancelled the prompt (spec 316.2 §3.2.4).
    Estop,
    /// A concurrent answer or a stale policy epoch won (spec 316.2 §3.2.4).
    Conflict,
}

impl ApprovalDenyReason {
    /// The frozen wire name carried in `details.reason`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Denied => "denied",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::NoApprover => "no_approver",
            Self::RouteFailed => "route_failed",
            Self::TooManyPending => "too_many_pending",
            Self::Estop => "estop",
            Self::Conflict => "conflict",
        }
    }
}

/// One validated tool invocation and its narrowing inputs (spec 45 §3).
#[derive(Debug, Clone, PartialEq)]
pub struct ToolInvocation<'a> {
    pub call: ToolCall,
    pub spec: &'a ToolSpec,
    pub policy: &'a ToolPolicy,
    pub turn_limits: Limits,
    pub request_limits: Option<Limits>,
    pub ctx: &'a TurnContext,
    pub notice: ApprovalNotice,
}

/// The narrowed limits handed to a tool (spec 45 rule 17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveLimits {
    /// `None` means no deadline; `Some(0)` is never produced.
    pub timeout_ms: Option<u64>,
    /// `None` means no output ceiling.
    pub max_output_bytes: Option<usize>,
}

/// Narrows the budget across the tool spec, the turn, and the request.
///
/// `spec.timeout_ms == 0` means no deadline; `u64::MAX` means unbounded;
/// `max_output_bytes == 0` means unlimited; every other value takes the
/// smallest. `request.timeout_ms == 0` is invalid (spec 45 rule 17).
pub fn effective_limits(
    spec: &ToolSpec,
    turn: Limits,
    request: Option<Limits>,
) -> Result<EffectiveLimits, PolicyError> {
    if let Some(request) = request
        && request.timeout_ms == 0
    {
        return Err(PolicyError::InvalidParams {
            field: "request_limits.timeout_ms".to_string(),
        });
    }

    let mut timeouts: Vec<u64> = Vec::with_capacity(3);
    if spec.timeout_ms != 0 && spec.timeout_ms != u64::MAX {
        timeouts.push(spec.timeout_ms);
    }
    if turn.timeout_ms != u64::MAX {
        timeouts.push(turn.timeout_ms);
    }
    if let Some(request) = request
        && request.timeout_ms != u64::MAX
    {
        timeouts.push(request.timeout_ms);
    }

    let mut outputs: Vec<usize> = Vec::with_capacity(3);
    if spec.max_output_bytes != 0 {
        outputs.push(spec.max_output_bytes);
    }
    if turn.max_output_bytes != 0 {
        outputs.push(turn.max_output_bytes);
    }
    if let Some(request) = request
        && request.max_output_bytes != 0
    {
        outputs.push(request.max_output_bytes);
    }

    Ok(EffectiveLimits {
        timeout_ms: timeouts.into_iter().min(),
        max_output_bytes: outputs.into_iter().min(),
    })
}
