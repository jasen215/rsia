//! Candidate cooldowns for the routing layer (p124 §3 rule 14).
//!
//! Health is one in-memory table from candidate to a cooldown deadline. Only
//! the routing layer reads or writes it: a switchable failure cools the
//! candidate for ten seconds by default, an `Retry-After` hint replaces that
//! value up to a minute, and one success clears it immediately.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use rsia_protocol::CandidateRef;

/// The cooldown applied when the provider gives no `Retry-After` hint.
pub const DEFAULT_ROUTE_COOLDOWN_MS: u64 = 10_000;

/// The longest cooldown a server may impose, in milliseconds.
pub const MAX_ROUTE_COOLDOWN_MS: u64 = 60_000;

/// The process-wide candidate cooldown table.
///
/// Keys are `(provider_id, model)`, so two candidates on one provider cool
/// independently. A deadline is an absolute Unix-millisecond instant; the
/// table never reads a clock itself.
#[derive(Debug, Default)]
pub struct RouteCooldowns {
    deadlines: Mutex<BTreeMap<(String, String), u64>>,
}

impl RouteCooldowns {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `candidate` is still cooling at `now_ms`.
    #[must_use]
    pub fn is_cooling(&self, candidate: &CandidateRef, now_ms: u64) -> bool {
        lock(&self.deadlines)
            .get(&key(candidate))
            .is_some_and(|deadline| now_ms < *deadline)
    }

    /// Cools `candidate` until `now_ms` plus the hint, default, or cap.
    pub fn cool(&self, candidate: &CandidateRef, now_ms: u64, retry_after_ms: Option<u64>) {
        let cooldown = retry_after_ms
            .unwrap_or(DEFAULT_ROUTE_COOLDOWN_MS)
            .min(MAX_ROUTE_COOLDOWN_MS);
        lock(&self.deadlines).insert(key(candidate), now_ms.saturating_add(cooldown));
    }

    /// Clears any cooldown on `candidate`, after one successful call.
    pub fn clear(&self, candidate: &CandidateRef) {
        lock(&self.deadlines).remove(&key(candidate));
    }
}

fn key(candidate: &CandidateRef) -> (String, String) {
    (candidate.provider_id.clone(), candidate.model.clone())
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate() -> CandidateRef {
        CandidateRef {
            provider_id: "a".into(),
            model: "m".into(),
        }
    }

    #[test]
    fn a_default_cooldown_lasts_ten_seconds() {
        let table = RouteCooldowns::new();
        table.cool(&candidate(), 1_000, None);
        assert!(table.is_cooling(&candidate(), 10_999));
        assert!(!table.is_cooling(&candidate(), 11_000));
    }

    #[test]
    fn retry_after_is_honored_up_to_sixty_seconds() {
        let table = RouteCooldowns::new();
        table.cool(&candidate(), 0, Some(5_000));
        assert!(table.is_cooling(&candidate(), 4_999));
        assert!(!table.is_cooling(&candidate(), 5_000));
        table.cool(&candidate(), 0, Some(120_000));
        assert!(table.is_cooling(&candidate(), 59_999));
        assert!(!table.is_cooling(&candidate(), 60_000));
    }

    #[test]
    fn a_success_clears_the_cooldown() {
        let table = RouteCooldowns::new();
        table.cool(&candidate(), 0, None);
        table.clear(&candidate());
        assert!(!table.is_cooling(&candidate(), 0));
    }

    #[test]
    fn candidates_are_independent() {
        let table = RouteCooldowns::new();
        let other = CandidateRef {
            provider_id: "b".into(),
            model: "m".into(),
        };
        table.cool(&candidate(), 0, None);
        assert!(!table.is_cooling(&other, 0));
    }
}
