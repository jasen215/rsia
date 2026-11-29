//! Pending requests and resend policy for idempotent retry after resume.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsia_protocol::{IDEMPOTENCY_WINDOW_MS, IdempotencyKey, Timestamp};
use serde_json::{Value, json};
use tokio::sync::oneshot;

use crate::{ClientError, PendingRequest};

/// Unix clock in milliseconds, saturated to `i64::MAX` and defaulting to 0 if
/// the system clock is before the epoch.
pub(crate) fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or_default()
}

/// What the resend policy decided for one pending slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetryDecision {
    /// Resend the request with the same key.
    Retry,
    /// The caller must live with the original result (or its absence) because
    /// resending could no longer be answered idempotently.
    ReturnOriginal,
}

/// Whether `slot` should be resent `next_delay` from now (`now` in millis).
pub(crate) fn decide(slot: &PendingSlot, now: i64, next_delay: Duration) -> RetryDecision {
    if !slot.sent.load(Ordering::SeqCst) {
        return RetryDecision::Retry;
    }
    if slot.key.is_none() {
        return RetryDecision::ReturnOriginal;
    }
    let sent_at = slot
        .sent_at
        .lock()
        .unwrap()
        .unwrap_or(Timestamp::from_millis(now));
    let deadline = sent_at.as_millis().saturating_add(IDEMPOTENCY_WINDOW_MS);
    if deadline >= now.saturating_add(next_delay.as_millis() as i64) {
        RetryDecision::Retry
    } else {
        RetryDecision::ReturnOriginal
    }
}

/// One in-flight command and the state that decides whether it is resent.
pub(crate) struct PendingSlot {
    /// Stable identity within the session; the caller strips the slot by token.
    pub(crate) token: u64,
    pub(crate) method: String,
    pub(crate) params: Value,
    pub(crate) key: Option<IdempotencyKey>,
    pub(crate) sent: AtomicBool,
    pub(crate) sent_at: Mutex<Option<Timestamp>>,
    pub(crate) started_at: Mutex<i64>,
    pub(crate) last_error: Mutex<Option<ClientError>>,
    pub(crate) abandoned: AtomicBool,
    /// Whether a request task is currently driving this slot. Set when the task
    /// is spawned and cleared when its result arrives, so a slot is never sent
    /// twice on one connection (a resend plus a queued `Command::Request`).
    pub(crate) in_flight: AtomicBool,
    /// Connection epoch of the last spawn. A slot is sent at most once per
    /// connection, even if its task finished (so `in_flight` is clear) before a
    /// still-queued `Command::Request` for it is read.
    pub(crate) last_epoch: AtomicU64,
    pub(crate) reply: Mutex<Option<oneshot::Sender<Result<Value, ClientError>>>>,
}

impl PendingSlot {
    /// Build a slot in its initial state. Both a restored and a fresh slot go
    /// through here so their defaults cannot diverge.
    fn new(
        token: u64,
        method: String,
        params: Value,
        key: Option<IdempotencyKey>,
        sent: bool,
        sent_at: Option<Timestamp>,
    ) -> Self {
        Self {
            token,
            method,
            params,
            key,
            sent: AtomicBool::new(sent),
            sent_at: Mutex::new(sent_at),
            started_at: Mutex::new(now_millis()),
            last_error: Mutex::new(None),
            abandoned: AtomicBool::new(false),
            in_flight: AtomicBool::new(false),
            last_epoch: AtomicU64::new(0),
            reply: Mutex::new(None),
        }
    }

    /// Record the start of a fresh send attempt.
    pub(crate) fn begin_attempt(&self) {
        *self.started_at.lock().unwrap() = now_millis();
    }

    /// Mark the request as written; the first write pins `sent_at`, never later
    /// than the attempt that observed it.
    pub(crate) fn mark_sent(&self) {
        self.sent.store(true, Ordering::SeqCst);
        let mut sent_at = self.sent_at.lock().unwrap();
        if sent_at.is_none() {
            let started = *self.started_at.lock().unwrap();
            *sent_at = Some(Timestamp::from_millis(started));
        }
    }

    /// Deliver `result` to the waiting caller; a failed send is ignored because
    /// the caller dropped the future and the Drop guard removed the slot.
    pub(crate) fn reply(&self, result: Result<Value, ClientError>) {
        if let Some(sender) = self.reply.lock().unwrap().take() {
            let _ = sender.send(result);
        }
    }

    /// The public snapshot of this slot.
    pub(crate) fn public(&self) -> PendingRequest {
        PendingRequest {
            method: self.method.clone(),
            params: self.params.clone(),
            idempotency_key: self.key.clone(),
            sent: self.sent.load(Ordering::SeqCst),
            sent_at: *self.sent_at.lock().unwrap(),
        }
    }
}

/// The live set of pending slots, token-addressed, plus the next free token.
#[derive(Default)]
pub(crate) struct PendingSet {
    map: HashMap<u64, Arc<PendingSlot>>,
    next_token: u64,
}

impl PendingSet {
    /// Rebuild a set carried across a reconnect from a persisted snapshot.
    /// Slots restart with no reply sender; their `sent`/`sent_at` are copied.
    /// The key is reconciled with `params` first: `slot.key` always names the
    /// key a resend would put on the wire.
    pub(crate) fn from_state(requests: Vec<PendingRequest>) -> Self {
        let mut set = PendingSet::default();
        for request in requests {
            let token = set.next_token;
            set.next_token += 1;
            let (params, key) = reconcile_key(request.params, request.idempotency_key);
            let slot = PendingSlot::new(
                token,
                request.method,
                params,
                key,
                request.sent,
                request.sent_at,
            );
            set.map.insert(token, Arc::new(slot));
        }
        set
    }

    /// Add a new pending request and return its slot.
    pub(crate) fn insert(
        &mut self,
        method: String,
        params: Value,
        key: Option<IdempotencyKey>,
    ) -> Arc<PendingSlot> {
        let token = self.next_token;
        self.next_token += 1;
        let slot = Arc::new(PendingSlot::new(token, method, params, key, false, None));
        self.map.insert(token, Arc::clone(&slot));
        slot
    }

    /// Remove and abandon the slot with `token`, returning it if present.
    pub(crate) fn remove(&mut self, token: u64) -> Option<Arc<PendingSlot>> {
        let slot = self.map.remove(&token)?;
        slot.abandoned.store(true, Ordering::SeqCst);
        Some(slot)
    }

    /// The slot for `token`, if still present.
    pub(crate) fn get(&self, token: u64) -> Option<Arc<PendingSlot>> {
        self.map.get(&token).cloned()
    }

    /// Every live slot.
    pub(crate) fn slots(&self) -> Vec<Arc<PendingSlot>> {
        self.map.values().cloned().collect()
    }

    /// Drop every live slot. Dropping a slot drops its reply sender, so waiting
    /// callers observe `Closed`.
    pub(crate) fn clear(&mut self) {
        self.map.clear();
    }

    /// Public snapshots of every live slot.
    pub(crate) fn snapshot(&self) -> Vec<PendingRequest> {
        self.slots().into_iter().map(|slot| slot.public()).collect()
    }

    /// The number of live slots (test-only).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
}

/// Reconcile the two copies of an idempotency key carried by a snapshot.
///
/// `params["idempotency_key"]` is what a resend puts on the wire and `slot.key`
/// is what the resend policy consults. A persisted caller can supply either one
/// alone, so prefer the explicit key and write it into `params`, or derive the
/// key from `params` when it is the only copy.
fn reconcile_key(params: Value, key: Option<IdempotencyKey>) -> (Value, Option<IdempotencyKey>) {
    match key {
        Some(key) => {
            let mut params = params;
            if let Value::Object(map) = &mut params {
                map.insert("idempotency_key".to_string(), json!(key.as_str()));
            }
            (params, Some(key))
        }
        None => {
            let derived = params
                .get("idempotency_key")
                .and_then(Value::as_str)
                .and_then(|text| IdempotencyKey::parse(text).ok());
            (params, derived)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rsia_protocol::IdempotencyKey;

    use super::{PendingSet, RetryDecision, decide, now_millis};
    use crate::PendingRequest;

    fn insert(
        sent: bool,
        key: Option<&str>,
        sent_at: Option<i64>,
    ) -> super::Arc<super::PendingSlot> {
        let mut set = PendingSet::default();
        let slot = set.insert(
            "turn.start".to_string(),
            serde_json::json!({"protocol_version": "1.0"}),
            key.map(|key| IdempotencyKey::parse(key).unwrap()),
        );
        if sent {
            slot.sent.store(true, std::sync::atomic::Ordering::SeqCst);
            *slot.sent_at.lock().unwrap() = sent_at.map(rsia_protocol::Timestamp::from_millis);
        }
        slot
    }

    #[test]
    fn not_sent_is_always_retried() {
        assert_eq!(
            decide(
                &insert(false, None, None),
                now_millis(),
                Duration::from_secs(1)
            ),
            RetryDecision::Retry
        );
    }

    #[test]
    fn sent_without_a_key_is_never_retried() {
        assert_eq!(
            decide(
                &insert(true, None, Some(now_millis())),
                now_millis(),
                Duration::ZERO
            ),
            RetryDecision::ReturnOriginal
        );
    }

    #[test]
    fn sent_with_a_key_is_retried_until_the_window_closes() {
        let now = now_millis();
        let slot = insert(true, Some("op-1"), Some(now - 60_000));
        assert_eq!(
            decide(&slot, now, Duration::from_secs(1)),
            RetryDecision::Retry
        );
        let slot = insert(true, Some("op-2"), Some(now - 599_000));
        assert_eq!(
            decide(&slot, now, Duration::from_secs(5)),
            RetryDecision::ReturnOriginal
        );
        let slot = insert(true, Some("op-3"), Some(now));
        assert_eq!(
            decide(&slot, now, Duration::from_secs(700)),
            RetryDecision::ReturnOriginal
        );
    }

    #[test]
    fn snapshots_carry_the_public_fields_and_removal_is_by_token() {
        let mut set = PendingSet::default();
        let slot = set.insert("turn.start".to_string(), serde_json::json!({}), None);
        slot.begin_attempt();
        assert!(
            matches!(set.snapshot().as_slice(), [pending] if pending.method == "turn.start" && !pending.sent)
        );
        assert_eq!(
            set.remove(slot.token).map(|slot| slot.token),
            Some(slot.token)
        );
        assert_eq!(set.len(), 0);
    }

    #[test]
    fn from_state_reconciles_the_key_with_params_in_both_directions() {
        let key = IdempotencyKey::parse("op-9").unwrap();
        let set = PendingSet::from_state(vec![PendingRequest {
            method: "turn.start".to_string(),
            params: serde_json::json!({ "idempotency_key": "stale" }),
            idempotency_key: Some(key.clone()),
            sent: false,
            sent_at: None,
        }]);
        let slot = set.get(0).expect("restored slot");
        assert_eq!(slot.key.as_ref(), Some(&key));
        assert_eq!(slot.params["idempotency_key"], "op-9");

        let set = PendingSet::from_state(vec![PendingRequest {
            method: "turn.start".to_string(),
            params: serde_json::json!({ "idempotency_key": "op-7" }),
            idempotency_key: None,
            sent: true,
            sent_at: Some(rsia_protocol::Timestamp::from_millis(1)),
        }]);
        let slot = set.get(0).expect("restored slot");
        assert_eq!(
            slot.key.as_ref().map(IdempotencyKey::as_str),
            Some("op-7"),
            "a key present only in params must become the slot key"
        );
    }
}
