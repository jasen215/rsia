//! Idempotent command execution over a pluggable store.
//!
//! Feature 15 defines the contract. This module supplies the port, a
//! per-process in-memory store for tests and pre-SQLite wiring, and the
//! execute/replay/conflict sequence from spec 15 §4. Feature 21 provides the
//! SQLite-backed implementation of [`IdempotencyStore`].

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use rsia_protocol::{
    AgentId, DomainError, ErrorCode, IDEMPOTENCY_WINDOW_MS, IdempotencyDecision, IdempotencyEntry,
    IdempotencyKey, IdempotencyRecord, Timestamp, decide, request_hash, result_hash,
};
use serde_json::{Value, json};

/// A command carrying an idempotency key.
pub struct IdempotentCommand<'a> {
    pub agent_id: AgentId,
    pub key: &'a IdempotencyKey,
    pub method: &'a str,
    pub params: &'a Value,
}

/// Storage for idempotency records, scoped by `(agent_id, key)`.
pub trait IdempotencyStore {
    /// Look up a record for this agent and key.
    fn get(
        &self,
        agent_id: AgentId,
        key: &IdempotencyKey,
    ) -> Result<Option<IdempotencyEntry>, DomainError>;

    /// Write a record and its result.
    fn put(&self, entry: IdempotencyEntry) -> Result<(), DomainError>;

    /// Remove expired records and return how many were removed.
    fn purge_expired(&self, now: Timestamp) -> Result<usize, DomainError>;
}

/// The in-memory key: the agent plus the key text.
type Entries = HashMap<(AgentId, String), IdempotencyEntry>;

/// A process-local store. Not shared across processes; feature 21 replaces it.
#[derive(Debug, Default)]
pub struct MemoryIdempotencyStore {
    entries: Mutex<Entries>,
}

impl MemoryIdempotencyStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<MutexGuard<'_, Entries>, DomainError> {
        self.entries
            .lock()
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "idempotency store poisoned"))
    }
}

impl IdempotencyStore for MemoryIdempotencyStore {
    fn get(
        &self,
        agent_id: AgentId,
        key: &IdempotencyKey,
    ) -> Result<Option<IdempotencyEntry>, DomainError> {
        Ok(self
            .lock()?
            .get(&(agent_id, key.as_str().to_string()))
            .cloned())
    }

    fn put(&self, entry: IdempotencyEntry) -> Result<(), DomainError> {
        let key = (entry.record().agent_id.clone(), entry.record().key.clone());
        self.lock()?.insert(key, entry);
        Ok(())
    }

    fn purge_expired(&self, now: Timestamp) -> Result<usize, DomainError> {
        let mut entries = self.lock()?;
        let before = entries.len();
        entries.retain(|_, entry| entry.record().expires_at > now);
        Ok(before - entries.len())
    }
}

/// Run a command under its idempotency key (spec 15 §4).
///
/// On `Execute`, the closure runs once, and only a successful result is
/// stored. The lookup and the write are not one atomic transaction here;
/// the SQLite store (feature 21) owns that guarantee.
pub fn execute<S, F>(
    store: &S,
    now: Timestamp,
    command: &IdempotentCommand<'_>,
    run: F,
) -> Result<Value, DomainError>
where
    S: IdempotencyStore,
    F: FnOnce() -> Result<Value, DomainError>,
{
    let hash = request_hash(command.agent_id.clone(), command.method, command.params);
    let existing = store.get(command.agent_id.clone(), command.key)?;
    match decide(now, &hash, existing.as_ref()) {
        IdempotencyDecision::Replay(result) => Ok(result),
        IdempotencyDecision::Conflict { method } => Err(DomainError::new(
            ErrorCode::VersionConflict,
            "version conflict",
        )
        .with_details(json!({ "method": method }))),
        IdempotencyDecision::Execute => {
            let result = run()?;
            let expires_at = now
                .checked_add_millis(IDEMPOTENCY_WINDOW_MS)
                .ok_or_else(|| {
                    DomainError::new(ErrorCode::InternalError, "idempotency expiry overflow")
                })?;
            let record = IdempotencyRecord {
                key: command.key.as_str().to_string(),
                agent_id: command.agent_id.clone(),
                method: command.method.to_string(),
                request_hash: hash,
                result_hash: result_hash(&result),
                expires_at,
            };
            store.put(IdempotencyEntry::new(record, result.clone())?)?;
            Ok(result)
        }
    }
}
