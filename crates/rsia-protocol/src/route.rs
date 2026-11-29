//! The route contract (p124 §3): frozen candidates, per-attempt outcomes, and
//! the two audit kinds.
//!
//! A `RoutePlan` is resolved once when a turn starts and frozen on the
//! `TurnContext`; the routing layer tries its entries in order and records one
//! `route.attempt` per attempt plus one `route.decision` per turn. Both kinds
//! are whitelisted but always written with `display: false`.

use serde::{Deserialize, Serialize};

use crate::{TurnId, TurnUsage};

/// The `Custom.kind` of one attempt at a candidate.
pub const ROUTE_ATTEMPT_KIND: &str = "route.attempt";

/// The `Custom.kind` of the per-turn route summary.
pub const ROUTE_DECISION_KIND: &str = "route.decision";

/// The default attempt budget, including the preferred candidate.
pub const DEFAULT_ROUTE_ATTEMPTS: u8 = 3;

/// One endpoint-and-model pair a turn may use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateRef {
    /// The provider the attempt talks to.
    pub provider_id: String,
    /// The model requested from that provider.
    pub model: String,
}

/// A model capability a candidate must declare to be attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteCapability {
    /// The model accepts tool definitions.
    Tools,
    /// The model accepts image content.
    Vision,
}

/// Why a candidate was not attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteSkip {
    /// The model lacks a required capability or context window.
    Capability,
    /// The candidate is cooling down after a retryable failure.
    Cooldown,
    /// The candidate is outside the agent's provider grant.
    OutsideGrant,
    /// The candidate's credential could not be resolved.
    CredentialMissing,
}

/// The terminal class of a failed attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteFailure {
    /// The connection could not be established.
    Connect,
    /// The provider rejected the credential.
    Auth,
    /// The provider asked the caller to slow down.
    RateLimited,
    /// The provider's quota is exhausted, so waiting cannot help.
    QuotaExceeded,
    /// The provider returned a server error.
    ServerError,
    /// The provider rejected the request because the context is too large.
    ContextOverflow,
    /// The attempt timed out.
    Timeout,
    /// The turn was cancelled before the attempt finished.
    Cancelled,
}

/// What happened to one candidate in this turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RouteAttemptOutcome {
    /// The candidate produced the first model-visible delta.
    Committed,
    /// The candidate failed before any delta; another may be tried.
    FailedBeforeDelta {
        /// The terminal failure class.
        reason: RouteFailure,
    },
    /// The candidate failed after a delta; the turn ends without switching.
    FailedAfterDelta {
        /// The terminal failure class.
        reason: RouteFailure,
    },
    /// The candidate was not attempted.
    Skipped {
        /// The reason the candidate was skipped.
        reason: RouteSkip,
    },
}

/// The payload of one `route.attempt` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteAttemptPayload {
    /// The candidate the attempt targeted.
    pub candidate: CandidateRef,
    /// What happened.
    pub outcome: RouteAttemptOutcome,
    /// Wall time the attempt took, when one was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    /// Usage attributed to the attempt, when one was measured or estimated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<TurnUsage>,
    /// The reasoning effort actually sent, when the turn had one (p60.20).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
}

/// The payload of the per-turn `route.decision` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDecisionPayload {
    /// The turn the decision belongs to.
    pub turn_id: TurnId,
    /// The order this turn considered, as frozen in its context.
    pub order: Vec<CandidateRef>,
    /// The index in `order` of the candidate that produced the first delta.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed: Option<usize>,
}

/// One frozen candidate, with the reason it is skipped when known up front.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntry {
    /// The candidate to attempt.
    pub candidate: CandidateRef,
    /// A skip reason resolved when the plan was built.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip: Option<RouteSkip>,
}

/// The route plan frozen on a turn's context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePlan {
    /// The attempt budget, including the preferred candidate.
    #[serde(default = "default_route_attempts")]
    pub max_attempts: u8,
    /// The candidates in configuration order, each with its resolved skip.
    pub entries: Vec<RouteEntry>,
}

impl RoutePlan {
    /// Whether the plan carries no candidates.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The candidate order, ignoring skip reasons.
    pub fn order(&self) -> Vec<CandidateRef> {
        self.entries
            .iter()
            .map(|entry| entry.candidate.clone())
            .collect()
    }
}

fn default_route_attempts() -> u8 {
    DEFAULT_ROUTE_ATTEMPTS
}
