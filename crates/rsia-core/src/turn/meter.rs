//! The metering, clock, and identifier seams (spec 38 §3).
//!
//! The loop never reads the system clock or mints a ULID directly: both are
//! injected so a test can pin them. Metering is per turn and additive, because
//! one turn may make more than one model call.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use rsia_protocol::{Budget, MessageId, Timestamp, TurnId, TurnUsage};

/// Per-turn usage accumulation, owned by feature 59 in production.
pub trait Meter: Send + Sync {
    /// Adds one model call's usage to `turn`.
    fn record(&self, turn: TurnId, delta: &TurnUsage);

    /// The turn's accumulated usage; the default value when unknown.
    fn usage(&self, turn: TurnId) -> TurnUsage;
}

/// The in-process meter: a mutex-guarded map from turn to usage.
#[derive(Debug, Default)]
pub struct TurnMeter {
    turns: Mutex<HashMap<TurnId, TurnSample>>,
}

#[derive(Debug, Clone)]
struct TurnSample {
    /// The additive amounts and flags accumulated by earlier calls.
    usage: TurnUsage,
    /// `None` before any call, then `Some(Some(sum))` or `Some(None)` once a
    /// call reported an unknown cache count.
    cache_read: Option<Option<u64>>,
    /// See [`Self::cache_read`].
    cache_write: Option<Option<u64>>,
}

impl TurnSample {
    fn new() -> Self {
        Self {
            usage: default_usage(),
            cache_read: None,
            cache_write: None,
        }
    }
}

impl TurnMeter {
    /// An empty meter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl Meter for TurnMeter {
    fn record(&self, turn: TurnId, delta: &TurnUsage) {
        let mut turns = self.turns.lock().unwrap_or_else(PoisonError::into_inner);
        let sample = turns.entry(turn).or_insert_with(TurnSample::new);
        let total = &mut sample.usage;
        total.budget.tokens_in = total
            .budget
            .tokens_in
            .saturating_add(delta.budget.tokens_in);
        total.budget.tokens_out = total
            .budget
            .tokens_out
            .saturating_add(delta.budget.tokens_out);
        total.budget.wall_time_ms = total
            .budget
            .wall_time_ms
            .saturating_add(delta.budget.wall_time_ms);
        total.budget.tool_calls = total
            .budget
            .tool_calls
            .saturating_add(delta.budget.tool_calls);
        total.budget.network_bytes = total
            .budget
            .network_bytes
            .saturating_add(delta.budget.network_bytes);
        total.budget.sandbox_fuel = total
            .budget
            .sandbox_fuel
            .saturating_add(delta.budget.sandbox_fuel);
        total.budget.sandbox_memory_bytes = total
            .budget
            .sandbox_memory_bytes
            .saturating_add(delta.budget.sandbox_memory_bytes);
        total.budget.cost_micros = total
            .budget
            .cost_micros
            .saturating_add(delta.budget.cost_micros);
        sample.cache_read = fold_cache(sample.cache_read, delta.cache_read_tokens);
        sample.cache_write = fold_cache(sample.cache_write, delta.cache_write_tokens);
        if delta.attempts > 0 {
            total.reasoning_tokens = if total.attempts == 0 {
                delta.reasoning_tokens
            } else {
                total
                    .reasoning_tokens
                    .zip(delta.reasoning_tokens)
                    .map(|(total, value)| total.saturating_add(value))
            };
            total.attempts = total.attempts.saturating_add(delta.attempts);
        }
        total.estimated |= delta.estimated;
    }

    fn usage(&self, turn: TurnId) -> TurnUsage {
        self.turns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&turn)
            .map(|sample| {
                let mut usage = sample.usage.clone();
                usage.cache_read_tokens = sample.cache_read.flatten();
                usage.cache_write_tokens = sample.cache_write.flatten();
                usage
            })
            .unwrap_or_else(default_usage)
    }
}

fn default_usage() -> TurnUsage {
    TurnUsage {
        budget: Budget::default(),
        cache_read_tokens: None,
        cache_write_tokens: None,
        reasoning_tokens: None,
        attempts: 0,
        estimated: false,
    }
}

fn fold_cache(accumulated: Option<Option<u64>>, delta: Option<u64>) -> Option<Option<u64>> {
    Some(match (accumulated, delta) {
        (None, value) => value,
        (Some(None), _) | (_, None) => None,
        (Some(Some(total)), Some(value)) => Some(total.saturating_add(value)),
    })
}

/// The loop's only time source.
pub trait Clock: Send + Sync {
    /// The current instant.
    fn now(&self) -> Timestamp;
}

/// The wall clock, in Unix milliseconds.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
            });
        Timestamp::from_millis(millis)
    }
}

/// The loop's only message-identifier source.
pub trait IdSource: Send + Sync {
    /// A fresh identifier for the assistant message this turn will write.
    fn message_id(&self) -> MessageId;
}

/// A fresh ULID for each call.
#[derive(Debug, Clone, Copy, Default)]
pub struct UlidIdSource;

impl IdSource for UlidIdSource {
    fn message_id(&self) -> MessageId {
        MessageId::new()
    }
}
