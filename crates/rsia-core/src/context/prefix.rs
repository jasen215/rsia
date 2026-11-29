//! Wire-level prefix tracking for provider cache reuse (spec 35.1 §3.3).
//!
//! The tracker compares the actual outbound wire messages, never the internal
//! `SessionMessage` shape. A route, system, or tool change is attributed as a
//! known reason; only a prefix rewrite with no known reason counts toward the
//! harness warning.

use std::fmt;
use std::sync::{Mutex, PoisonError};

use rsia_protocol::SessionEvent;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::context::canonical_json;

/// The relationship between the previous and current outbound prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrefixState {
    /// There is no comparable previous outbound request.
    Unknown,
    /// The previous wire messages are a prefix of the current ones.
    Extended,
    /// The route or the prefix was rewritten.
    Changed,
}

impl PrefixState {
    /// The stable wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Extended => "extended",
            Self::Changed => "changed",
        }
    }
}

/// Why a prefix changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrefixChangeReason {
    /// A compaction rewrote the prefix without a tracker reset.
    ///
    /// The current compaction path resets the tracker instead, so the next
    /// call is `Unknown`; this value remains part of the wire vocabulary.
    Compaction,
    /// Emergency history trimming rewrote the prefix.
    Emergency,
    /// The system prompt changed.
    SystemChanged,
    /// The tool policy changed.
    ToolsChanged,
    /// The provider, account, or model route changed.
    RouteChanged,
    /// No caller supplied a reason; the harness may have rewritten the prefix.
    Unknown,
}

impl PrefixChangeReason {
    /// The stable wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compaction => "compaction",
            Self::Emergency => "emergency",
            Self::SystemChanged => "system_changed",
            Self::ToolsChanged => "tools_changed",
            Self::RouteChanged => "route_changed",
            Self::Unknown => "unknown",
        }
    }
}

/// The history-prefix diagnostics carried by `context.built`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryPrefix {
    /// The sequence number of the first outbound history entry.
    pub first_seq: u64,
    /// The sequence number of the last outbound history entry.
    pub last_seq: u64,
    /// The number of outbound history entries.
    pub history_entry_count: usize,
    /// The number of wire messages after `map_messages`.
    pub wire_message_count: usize,
    /// The rolling hash over the outbound history wire messages.
    pub prefix_hash: [u8; 32],
    /// The relationship to the previous outbound request.
    pub state: PrefixState,
}

/// One observation request from the model-call path.
pub struct PrefixRequest<'a> {
    /// The provider/account/model route key.
    pub route: &'a str,
    /// The system prompt hash.
    pub system_prompt_hash: &'a str,
    /// The tool policy hash.
    pub tool_policy_hash: &'a str,
    /// The full outbound wire messages, including system and snapshot.
    pub wire_messages: &'a [Value],
    /// The outbound history wire messages alone.
    pub history_wire_messages: &'a [Value],
    /// The first outbound history seq.
    pub first_seq: u64,
    /// The last outbound history seq.
    pub last_seq: u64,
    /// The number of outbound history entries.
    pub history_entry_count: usize,
    /// The observation time, in Unix milliseconds.
    pub now_ms: u64,
    /// The caller's reason when the prefix changed.
    pub explicit_reason: PrefixChangeReason,
}

/// What one observation found.
#[derive(Debug, Clone)]
pub struct PrefixObservation {
    /// The history-prefix diagnostics.
    pub history: HistoryPrefix,
    /// The change reason; only `Some` when the state is `Changed`.
    pub reason: Option<PrefixChangeReason>,
    /// The previous full wire-message count.
    pub previous_wire_message_count: usize,
    /// The current full wire-message count.
    pub current_wire_message_count: usize,
    /// Whether the system prompt hash changed.
    pub system_changed: bool,
    /// Whether the tool policy hash changed.
    pub tools_changed: bool,
    /// Whether the route key changed.
    pub route_changed: bool,
    /// Whether this observation should emit `context.prefix_changed`.
    pub emit_diagnostic: bool,
    /// Whether this observation should emit `context.prefix_changed_warning`.
    pub emit_warning: bool,
}

#[derive(Debug, Clone)]
struct PrefixSnapshot {
    route: String,
    system_prompt_hash: String,
    tool_policy_hash: String,
    wire_hashes: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiagnosticKey {
    reason: PrefixChangeReason,
    first_seq: u64,
    last_seq: u64,
    route: String,
    system_prompt_hash: String,
    tool_policy_hash: String,
}

/// The in-memory last outbound request for one Session.
pub struct PrefixTracker {
    previous: Mutex<Option<PrefixSnapshot>>,
    last_diagnostic: Mutex<Option<(DiagnosticKey, u64)>>,
    harness_changes: Mutex<u8>,
}

impl PrefixTracker {
    /// A tracker with no previous request.
    #[must_use]
    pub fn detached() -> Self {
        Self {
            previous: Mutex::new(None),
            last_diagnostic: Mutex::new(None),
            harness_changes: Mutex::new(0),
        }
    }

    /// Forgets the previous outbound request.
    ///
    /// A successful compaction rewrites the prefix, so the next call has no
    /// comparable predecessor and is reported as `Unknown` (spec §3.3).
    pub fn reset(&self) {
        *lock(&self.previous) = None;
        *lock(&self.last_diagnostic) = None;
        *lock(&self.harness_changes) = 0;
    }

    /// Observes one outbound request and reports its prefix state.
    pub fn observe(&self, request: PrefixRequest<'_>) -> PrefixObservation {
        let wire_hashes: Vec<[u8; 32]> = request.wire_messages.iter().map(hash_message).collect();
        let history_hash = rolling_hash(request.history_wire_messages);
        let previous = lock(&self.previous).take();

        let route_changed = previous
            .as_ref()
            .is_some_and(|previous| previous.route != request.route);
        let system_changed = previous
            .as_ref()
            .is_some_and(|previous| previous.system_prompt_hash != request.system_prompt_hash);
        let tools_changed = previous
            .as_ref()
            .is_some_and(|previous| previous.tool_policy_hash != request.tool_policy_hash);

        let state = match previous.as_ref() {
            None => PrefixState::Unknown,
            Some(_) if route_changed || system_changed || tools_changed => PrefixState::Changed,
            Some(previous) if is_prefix(&previous.wire_hashes, &wire_hashes) => {
                PrefixState::Extended
            }
            Some(_) => PrefixState::Changed,
        };

        let reason = match state {
            PrefixState::Changed if route_changed => Some(PrefixChangeReason::RouteChanged),
            PrefixState::Changed if system_changed => Some(PrefixChangeReason::SystemChanged),
            PrefixState::Changed if tools_changed => Some(PrefixChangeReason::ToolsChanged),
            PrefixState::Changed => Some(request.explicit_reason),
            PrefixState::Unknown | PrefixState::Extended => None,
        };

        let previous_wire_message_count = previous
            .as_ref()
            .map_or(0, |previous| previous.wire_hashes.len());
        *lock(&self.previous) = Some(PrefixSnapshot {
            route: request.route.to_owned(),
            system_prompt_hash: request.system_prompt_hash.to_owned(),
            tool_policy_hash: request.tool_policy_hash.to_owned(),
            wire_hashes,
        });

        let mut emit_warning = false;
        {
            let mut changes = lock(&self.harness_changes);
            match (state, reason) {
                (PrefixState::Changed, Some(PrefixChangeReason::Unknown)) => {
                    *changes = changes.saturating_add(1);
                    if *changes >= 3 {
                        emit_warning = true;
                        *changes = 0;
                    }
                }
                _ => *changes = 0,
            }
        }

        let emit_diagnostic = state == PrefixState::Changed
            && match &reason {
                Some(reason) => self.deduplicate(*reason, &request),
                None => false,
            };

        PrefixObservation {
            history: HistoryPrefix {
                first_seq: request.first_seq,
                last_seq: request.last_seq,
                history_entry_count: request.history_entry_count,
                wire_message_count: request.history_wire_messages.len(),
                prefix_hash: history_hash,
                state,
            },
            reason,
            previous_wire_message_count,
            current_wire_message_count: request.wire_messages.len(),
            system_changed,
            tools_changed,
            route_changed,
            emit_diagnostic,
            emit_warning,
        }
    }

    fn deduplicate(&self, reason: PrefixChangeReason, request: &PrefixRequest<'_>) -> bool {
        let key = DiagnosticKey {
            reason,
            first_seq: request.first_seq,
            last_seq: request.last_seq,
            route: request.route.to_owned(),
            system_prompt_hash: request.system_prompt_hash.to_owned(),
            tool_policy_hash: request.tool_policy_hash.to_owned(),
        };
        let mut last = lock(&self.last_diagnostic);
        if let Some((previous, at)) = last.as_ref()
            && *previous == key
            && request
                .now_ms
                .checked_sub(*at)
                .is_some_and(|elapsed| elapsed <= 60_000)
        {
            return false;
        }
        *last = Some((key, request.now_ms));
        true
    }
}

impl Default for PrefixTracker {
    fn default() -> Self {
        Self::detached()
    }
}

impl fmt::Debug for PrefixTracker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_previous = lock(&self.previous).is_some();
        let changes = *lock(&self.harness_changes);
        formatter
            .debug_struct("PrefixTracker")
            .field("has_previous", &has_previous)
            .field("harness_changes", &changes)
            .finish()
    }
}

/// Builds the `context.prefix_changed` event, when this observation asks for one.
#[must_use]
pub fn diagnostic_event(observation: &PrefixObservation) -> Option<SessionEvent> {
    if !observation.emit_diagnostic {
        return None;
    }
    let reason = observation.reason.unwrap_or(PrefixChangeReason::Unknown);
    Some(SessionEvent::Custom {
        kind: "context.prefix_changed".into(),
        payload: json!({
            "previous_wire_message_count": observation.previous_wire_message_count,
            "current_wire_message_count": observation.current_wire_message_count,
            "first_seq": observation.history.first_seq,
            "last_seq": observation.history.last_seq,
            "reason": reason.as_str(),
            "system_changed": observation.system_changed,
            "tools_changed": observation.tools_changed,
            "route_changed": observation.route_changed,
        }),
        display: false,
    })
}

/// Builds the `context.prefix_changed_warning` event, when this observation asks for one.
#[must_use]
pub fn warning_event(observation: &PrefixObservation) -> Option<SessionEvent> {
    if !observation.emit_warning {
        return None;
    }
    let reason = observation.reason.unwrap_or(PrefixChangeReason::Unknown);
    Some(SessionEvent::Custom {
        kind: "context.prefix_changed_warning".into(),
        payload: json!({
            "consecutive": 3,
            "first_seq": observation.history.first_seq,
            "last_seq": observation.history.last_seq,
            "reason": reason.as_str(),
        }),
        display: false,
    })
}

fn hash_message(message: &Value) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(canonical_json(message).as_bytes());
    hasher.finalize().into()
}

fn rolling_hash(messages: &[Value]) -> [u8; 32] {
    let mut previous = [0u8; 32];
    for message in messages {
        let mut hasher = Sha256::new();
        hasher.update(previous);
        hasher.update(canonical_json(message).as_bytes());
        previous = hasher.finalize().into();
    }
    previous
}

fn is_prefix(previous: &[[u8; 32]], current: &[[u8; 32]]) -> bool {
    previous.len() <= current.len() && previous == &current[..previous.len()]
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
