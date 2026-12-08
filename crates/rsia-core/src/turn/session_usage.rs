//! Session-level usage: the read-only fold of each turn's `turn.end.usage`
//! (spec 59 §3). The values here never enter a protocol event; only the
//! derived `session.warning` carries a slice of them.

use serde::{Deserialize, Serialize};

use rsia_protocol::{Budget, SessionId, TurnId, TurnUsage};

/// The percentage of a Session limit at which exactly one warning is sent.
pub const WARNING_THRESHOLD_PERCENT: u8 = 80;

/// The schema tag of the `turns.usage_json` wrapper.
pub const TURN_USAGE_SCHEMA: &str = "rsia.turn-usage/v2";

/// The previous schema tag; a v1 row's cache counters are unknown.
pub const TURN_USAGE_SCHEMA_V1: &str = "rsia.turn-usage/v1";

/// The `session.warning` code for a Session budget threshold.
pub const BUDGET_THRESHOLD_CODE: &str = "budget.threshold";

/// One Session's accumulated used amounts. The fields are usage, not limits.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionUsage {
    /// Used amounts, aggregated per [`SessionBudgetDimension`].
    pub budget: Budget,
    /// Cache reads observed by 38/39; `None` means at least one turn was unknown.
    pub cache_read_tokens: Option<u64>,
    /// Cache writes observed by 38/39; `None` means at least one turn was unknown.
    pub cache_write_tokens: Option<u64>,
    /// Reported reasoning tokens across contributing turns.
    pub reasoning_tokens: Option<u64>,
    /// Turns with a stored usage value.
    pub completed_turns: u32,
    /// Turns whose usage came from an estimate at least once.
    pub estimated_turns: u32,
    /// True when a rebuild skipped a row it could not decode.
    pub degraded: bool,
}

/// One Session-level alert dimension. Unlike p39's enforcement enum, it covers
/// every `Budget` field; only [`Self::ALERTABLE`] may warn in v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionBudgetDimension {
    /// Input tokens.
    TokensIn,
    /// Output tokens.
    TokensOut,
    /// Active model-call wall time.
    WallTimeMs,
    /// Dispatched tool calls.
    ToolCalls,
    /// Network bytes; no v1 producer.
    NetworkBytes,
    /// Sandbox fuel; no v1 producer.
    SandboxFuel,
    /// Peak sandbox memory; no v1 producer.
    SandboxMemoryBytes,
    /// Cost in micros; no v1 producer.
    CostMicros,
}

impl SessionBudgetDimension {
    /// Every dimension, in `Budget` field order.
    pub const ALL: [Self; 8] = [
        Self::TokensIn,
        Self::TokensOut,
        Self::WallTimeMs,
        Self::ToolCalls,
        Self::NetworkBytes,
        Self::SandboxFuel,
        Self::SandboxMemoryBytes,
        Self::CostMicros,
    ];

    /// The dimensions v1 may warn for.
    pub const ALERTABLE: [Self; 4] = [
        Self::TokensIn,
        Self::TokensOut,
        Self::WallTimeMs,
        Self::ToolCalls,
    ];

    /// The wire name, identical to the matching `Budget` field.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TokensIn => "tokens_in",
            Self::TokensOut => "tokens_out",
            Self::WallTimeMs => "wall_time_ms",
            Self::ToolCalls => "tool_calls",
            Self::NetworkBytes => "network_bytes",
            Self::SandboxFuel => "sandbox_fuel",
            Self::SandboxMemoryBytes => "sandbox_memory_bytes",
            Self::CostMicros => "cost_micros",
        }
    }

    /// The used amount this dimension names.
    #[must_use]
    pub fn used(self, usage: &SessionUsage) -> u64 {
        match self {
            Self::TokensIn => usage.budget.tokens_in,
            Self::TokensOut => usage.budget.tokens_out,
            Self::WallTimeMs => usage.budget.wall_time_ms,
            Self::ToolCalls => u64::from(usage.budget.tool_calls),
            Self::NetworkBytes => usage.budget.network_bytes,
            Self::SandboxFuel => usage.budget.sandbox_fuel,
            Self::SandboxMemoryBytes => usage.budget.sandbox_memory_bytes,
            Self::CostMicros => usage.budget.cost_micros,
        }
    }

    /// The limit this dimension names. Zero means "no limit".
    #[must_use]
    pub fn limit(self, limits: &Budget) -> u64 {
        match self {
            Self::TokensIn => limits.tokens_in,
            Self::TokensOut => limits.tokens_out,
            Self::WallTimeMs => limits.wall_time_ms,
            Self::ToolCalls => u64::from(limits.tool_calls),
            Self::NetworkBytes => limits.network_bytes,
            Self::SandboxFuel => limits.sandbox_fuel,
            Self::SandboxMemoryBytes => limits.sandbox_memory_bytes,
            Self::CostMicros => limits.cost_micros,
        }
    }

    /// Whether v1 may warn for this dimension.
    #[must_use]
    pub fn alertable(self) -> bool {
        Self::ALERTABLE.contains(&self)
    }
}

/// One threshold warning, before it becomes a `session.warning` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetWarning {
    /// Which limit was reached.
    pub dimension: SessionBudgetDimension,
    /// The amount used when the warning was decided.
    pub used: u64,
    /// The current limit for the dimension.
    pub limit: u64,
    /// Always [`WARNING_THRESHOLD_PERCENT`] in v1.
    pub threshold_percent: u8,
}

/// Whether `used` reached `WARNING_THRESHOLD_PERCENT` of `limit`.
///
/// A zero limit means "no limit" and never reaches the threshold. The
/// comparison is widened to `u128` so a huge `u64` pair cannot overflow.
#[must_use]
pub fn threshold_reached(used: u64, limit: u64) -> bool {
    limit > 0 && u128::from(used) * 100 >= u128::from(limit) * u128::from(WARNING_THRESHOLD_PERCENT)
}

/// Whether `limits` configures at least one Session dimension v1 enforces.
///
/// A dimension with no producer is never enforced (spec 59.1 §4.3 rule 2), so a
/// `Budget` that only sets, say, `cost_micros` is not an active Session budget.
#[must_use]
pub fn session_limit_active(limits: &Budget) -> bool {
    SessionBudgetDimension::ALERTABLE
        .iter()
        .any(|dimension| dimension.limit(limits) > 0)
}

impl SessionUsage {
    /// Returns the first enforced Session dimension at or above its positive limit.
    pub fn exceeded(&self, limits: &Budget) -> Option<SessionBudgetDimension> {
        SessionBudgetDimension::ALERTABLE
            .into_iter()
            .find(|dimension| {
                let limit = dimension.limit(limits);
                limit != 0 && dimension.used(self) >= limit
            })
    }

    /// Remaining output for one request with a Session output limit.
    ///
    /// `model_cap` is the ceiling the caller already derived from the turn's
    /// remaining output and the model's own limit. The result never exceeds it,
    /// so one call cannot pass both the Session ceiling and the model ceiling
    /// (spec 59.1 §4.3 rule 4).
    pub fn output_cap(&self, limits: &Budget, model_cap: u64) -> u64 {
        if limits.tokens_out == 0 {
            model_cap
        } else {
            limits
                .tokens_out
                .saturating_sub(self.budget.tokens_out)
                .min(model_cap)
        }
    }

    /// Remaining active wall time, or unlimited when unset.
    pub fn remaining_wall(&self, limits: &Budget) -> u64 {
        if limits.wall_time_ms == 0 {
            u64::MAX
        } else {
            limits.wall_time_ms.saturating_sub(self.budget.wall_time_ms)
        }
    }

    /// The view with one turn added, used at a turn checkpoint before the turn
    /// is committed. The current turn is added once, never per model call.
    ///
    /// `sandbox_memory_bytes` takes the peak, unlike [`super::Meter::record`],
    /// which sums calls within one turn. The two folds must not be aligned:
    /// a turn's calls are additive, but a Session's turns are not for a peak.
    #[must_use]
    pub fn plus_turn(&self, turn: &TurnUsage) -> Self {
        let mut total = self.clone();
        total.budget.tokens_in = total.budget.tokens_in.saturating_add(turn.budget.tokens_in);
        total.budget.tokens_out = total
            .budget
            .tokens_out
            .saturating_add(turn.budget.tokens_out);
        total.budget.wall_time_ms = total
            .budget
            .wall_time_ms
            .saturating_add(turn.budget.wall_time_ms);
        total.budget.tool_calls = total
            .budget
            .tool_calls
            .saturating_add(turn.budget.tool_calls);
        total.budget.network_bytes = total
            .budget
            .network_bytes
            .saturating_add(turn.budget.network_bytes);
        total.budget.sandbox_fuel = total
            .budget
            .sandbox_fuel
            .saturating_add(turn.budget.sandbox_fuel);
        total.budget.sandbox_memory_bytes = total
            .budget
            .sandbox_memory_bytes
            .max(turn.budget.sandbox_memory_bytes);
        total.budget.cost_micros = total
            .budget
            .cost_micros
            .saturating_add(turn.budget.cost_micros);
        if total.completed_turns == 0 {
            total.reasoning_tokens = turn.reasoning_tokens;
            total.cache_read_tokens = turn.cache_read_tokens;
            total.cache_write_tokens = turn.cache_write_tokens;
        } else {
            total.reasoning_tokens = fold_cache(total.reasoning_tokens, turn.reasoning_tokens);
            total.cache_read_tokens = fold_cache(total.cache_read_tokens, turn.cache_read_tokens);
            total.cache_write_tokens =
                fold_cache(total.cache_write_tokens, turn.cache_write_tokens);
        }
        total.completed_turns = total.completed_turns.saturating_add(1);
        total.estimated_turns = total
            .estimated_turns
            .saturating_add(u32::from(turn.estimated));
        total
    }

    /// Fold another Session's usage into this one. Used by the daemon to add
    /// each direct child's own fold to its parent (spec 87.2 §3.6).
    ///
    /// Every additive amount is summed and `sandbox_memory_bytes` keeps the
    /// peak, matching [`Self::plus_turn`]. `degraded` is sticky.
    #[must_use]
    pub fn plus_session(&self, other: &Self) -> Self {
        let mut total = self.clone();
        total.budget.tokens_in = total
            .budget
            .tokens_in
            .saturating_add(other.budget.tokens_in);
        total.budget.tokens_out = total
            .budget
            .tokens_out
            .saturating_add(other.budget.tokens_out);
        total.budget.wall_time_ms = total
            .budget
            .wall_time_ms
            .saturating_add(other.budget.wall_time_ms);
        total.budget.tool_calls = total
            .budget
            .tool_calls
            .saturating_add(other.budget.tool_calls);
        total.budget.network_bytes = total
            .budget
            .network_bytes
            .saturating_add(other.budget.network_bytes);
        total.budget.sandbox_fuel = total
            .budget
            .sandbox_fuel
            .saturating_add(other.budget.sandbox_fuel);
        total.budget.sandbox_memory_bytes = total
            .budget
            .sandbox_memory_bytes
            .max(other.budget.sandbox_memory_bytes);
        total.budget.cost_micros = total
            .budget
            .cost_micros
            .saturating_add(other.budget.cost_micros);
        if total.completed_turns == 0 {
            total.reasoning_tokens = other.reasoning_tokens;
            total.cache_read_tokens = other.cache_read_tokens;
            total.cache_write_tokens = other.cache_write_tokens;
        } else if other.completed_turns > 0 {
            total.reasoning_tokens = fold_cache(total.reasoning_tokens, other.reasoning_tokens);
            total.cache_read_tokens = fold_cache(total.cache_read_tokens, other.cache_read_tokens);
            total.cache_write_tokens =
                fold_cache(total.cache_write_tokens, other.cache_write_tokens);
        }
        total.completed_turns = total.completed_turns.saturating_add(other.completed_turns);
        total.estimated_turns = total.estimated_turns.saturating_add(other.estimated_turns);
        total.degraded |= other.degraded;
        total
    }

    /// Fold a set of distinct turn values. `degraded` is the rebuild's own
    /// finding and is carried through unchanged.
    #[must_use]
    pub fn from_turn_values<'a>(
        values: impl IntoIterator<Item = &'a TurnUsage>,
        degraded: bool,
    ) -> Self {
        let mut total = Self::default();
        for value in values {
            total = total.plus_turn(value);
        }
        total.degraded = degraded;
        total
    }
}

fn fold_cache(accumulated: Option<u64>, incoming: Option<u64>) -> Option<u64> {
    match (accumulated, incoming) {
        (Some(total), Some(value)) => Some(total.saturating_add(value)),
        _ => None,
    }
}

/// The Session-level read/write port. The daemon implements it; storage
/// supplies the `turns` row.
pub trait SessionMeter: Send + Sync {
    /// Observe one durable `turn.end`. Repeating the same `(session, turn)`
    /// replaces its value and never adds.
    ///
    /// Returns `false` when only memory was updated because the row write
    /// failed. The caller logs that and lets the turn finish.
    fn observe_turn_end(&self, session: SessionId, turn: TurnId, usage: &TurnUsage) -> bool;

    /// The current fold. An unknown Session is zero with `degraded = false`.
    fn usage(&self, session: SessionId) -> SessionUsage;
}

/// The versioned wrapper stored in `turns.usage_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnUsageEnvelope {
    /// Always [`TURN_USAGE_SCHEMA`].
    pub schema: String,
    /// The turn's usage.
    pub usage: TurnUsage,
}

impl TurnUsageEnvelope {
    /// Wrap one turn's usage in the current schema version.
    #[must_use]
    pub fn new(usage: &TurnUsage) -> Self {
        Self {
            schema: TURN_USAGE_SCHEMA.to_owned(),
            usage: usage.clone(),
        }
    }
}
