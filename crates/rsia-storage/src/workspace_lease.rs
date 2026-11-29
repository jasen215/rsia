//! The SQLite-backed workspace write lease (spec 51).
//!
//! Uniqueness is guaranteed by `idx_workspace_leases_scope` over
//! `(workspace_id, checkout_root)`: a workspace may hold one live lease per
//! checkout root, and the empty string is the workspace-wide fallback key.
//! Correctness never depends on an application-level "check then insert".
//! Every mutation runs in one `BEGIN IMMEDIATE` transaction and maps backend
//! failures to [`LeaseError::Unavailable`], never to a conflict.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use rusqlite::{Transaction, TransactionBehavior, params};
use ulid::Ulid;

use rsia_protocol::{DomainError, ErrorCode, SessionId, Timestamp, WorkspaceId};

use crate::index::SqliteIndex;

/// The production lease lifetime: 30 minutes.
pub const DEFAULT_LEASE_TTL: Duration = Duration::from_secs(30 * 60);

/// A storage-local lease identifier.
///
/// This is deliberately not one of the protocol ULID identifiers: clients only
/// ever see the holder's `session_id` and `expires_at` (spec 51 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseId(pub Ulid);

impl LeaseId {
    /// A fresh identifier from the current time.
    pub fn new() -> Self {
        Self(Ulid::new())
    }

    /// Parse a 26-character Crockford Base32 ULID.
    pub fn parse(text: &str) -> Result<Self, DomainError> {
        Ulid::from_string(text).map(Self).map_err(|_| {
            DomainError::new(ErrorCode::Validation_, "invalid ulid")
                .with_details(serde_json::json!({ "field": "lease_id" }))
        })
    }
}

impl Default for LeaseId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for LeaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy {
                holder_session_id,
                expires_at,
            } => {
                f.write_str("workspace lease is busy")?;
                if let Some(holder) = holder_session_id {
                    write!(f, " holder={holder}")?;
                }
                if let Some(expires) = expires_at {
                    write!(f, " expires_at={}", expires.0)?;
                }
                Ok(())
            }
            Self::NotHolder => f.write_str("workspace lease is not held by this session"),
            Self::Unavailable { detail } => {
                write!(f, "workspace lease backend unavailable: {detail}")
            }
        }
    }
}

/// The kind of access a lease grants. Only writes take a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseMode {
    /// Exclusive write access to the workspace.
    Write,
}

impl LeaseMode {
    /// The stored string form.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Write => "write",
        }
    }

    /// Decode a stored string form, or `None` when it is not a known mode.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        match text {
            "write" => Some(Self::Write),
            _ => None,
        }
    }
}

/// A live lease over one workspace checkout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceLease {
    /// The storage-local lease id.
    pub id: LeaseId,
    /// The leased workspace.
    pub workspace_id: WorkspaceId,
    /// The canonical checkout root the target lives under, or `None` for the
    /// workspace-wide fallback key.
    pub checkout_root: Option<String>,
    /// The session that holds the lease.
    pub session_id: SessionId,
    /// What the lease grants.
    pub mode: LeaseMode,
    /// When the holder acquired the lease. A legacy row with a `NULL`
    /// `acquired_at` reports the current `now` instead.
    pub acquired_at: Timestamp,
    /// When the lease expires, in wall-clock Unix milliseconds.
    pub expires_at: Timestamp,
}

/// Why a lease operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseError {
    /// Another, still-valid session holds the workspace lease.
    Busy {
        /// The session that currently holds the lease, when known.
        holder_session_id: Option<SessionId>,
        /// When the current lease expires, when known.
        expires_at: Option<Timestamp>,
    },
    /// The row is gone, or the lease id and session id do not both match.
    NotHolder,
    /// The lease backend could not answer. Callers must surface a retryable
    /// failure instead of pretending the workspace is busy.
    Unavailable {
        /// The rendered backend failure.
        detail: String,
    },
}

/// The workspace lease manager (spec 51 §3).
pub trait LeaseManager: Send + Sync {
    /// Takes (or idempotently extends) the write lease for `ws` at
    /// `checkout_root`. `None` is the workspace-wide fallback key.
    fn acquire(
        &self,
        ws: WorkspaceId,
        checkout_root: Option<&str>,
        session: SessionId,
        now: Timestamp,
    ) -> Result<WorkspaceLease, LeaseError>;

    /// Extends the lease when `session` still holds `lease`.
    fn renew(
        &self,
        lease: LeaseId,
        session: SessionId,
        now: Timestamp,
    ) -> Result<WorkspaceLease, LeaseError>;

    /// Releases the lease when `session` still holds `lease`.
    fn release(&self, lease: LeaseId, session: SessionId) -> Result<(), LeaseError>;

    /// A snapshot of every lease row, for sweepers to renew or release row by
    /// row.
    fn holders(&self) -> Result<Vec<WorkspaceLease>, LeaseError>;

    /// Deletes every row held by `session` and returns the count. Missing rows
    /// are `Ok(0)`, not an error.
    fn release_session(&self, session: SessionId) -> Result<u64, LeaseError>;

    /// Deletes every row with `expires_at <= now` and returns the count.
    ///
    /// A row with a `NULL` expiry counts as expired, because it carries no
    /// proof of a live lease.
    fn reclaim(&self, now: Timestamp) -> Result<u64, LeaseError>;

    /// Deletes every row at daemon startup and returns the count.
    fn clear_on_startup(&self) -> Result<u64, LeaseError>;
}

/// A [`LeaseManager`] over a shared [`SqliteIndex`].
pub struct SqliteLeaseManager {
    index: Arc<SqliteIndex>,
    ttl: Duration,
}

impl SqliteLeaseManager {
    /// A manager with the production [`DEFAULT_LEASE_TTL`].
    pub fn new(index: Arc<SqliteIndex>) -> Self {
        Self::with_ttl(index, DEFAULT_LEASE_TTL)
    }

    /// A manager with an injected lease lifetime.
    pub fn with_ttl(index: Arc<SqliteIndex>, ttl: Duration) -> Self {
        Self { index, ttl }
    }

    fn ttl_millis(&self) -> i64 {
        i64::try_from(self.ttl.as_millis()).unwrap_or(i64::MAX)
    }
}

impl LeaseManager for SqliteLeaseManager {
    fn acquire(
        &self,
        ws: WorkspaceId,
        checkout_root: Option<&str>,
        session: SessionId,
        now: Timestamp,
    ) -> Result<WorkspaceLease, LeaseError> {
        let workspace = ws.to_string();
        let checkout = scope_key(checkout_root);
        let session_id = session.to_string();
        let ttl = self.ttl_millis();
        let mut guard = self.index.lock();
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;
        let lease = acquire_in(&tx, &workspace, checkout, &session_id, now, ttl)?;
        tx.commit().map_err(unavailable)?;
        Ok(lease)
    }

    fn renew(
        &self,
        lease: LeaseId,
        session: SessionId,
        now: Timestamp,
    ) -> Result<WorkspaceLease, LeaseError> {
        let lease_id = lease.to_string();
        let session_id = session.to_string();
        let ttl = self.ttl_millis();
        let mut guard = self.index.lock();
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;

        let stored = read_row_by_id_in(&tx, &lease_id)?.ok_or(LeaseError::NotHolder)?;
        if stored.session_id.as_deref() != Some(session_id.as_str()) {
            return Err(LeaseError::NotHolder);
        }

        // An expired row stays renewable by its original holder: the expiry only
        // ever moves forward and never shrinks.
        let new_expiry = stored
            .expires_at
            .unwrap_or(i64::MIN)
            .max(now.0.saturating_add(ttl));
        if stored.expires_at != Some(new_expiry) {
            tx.execute(
                "UPDATE workspace_leases SET expires_at = ?1 WHERE id = ?2",
                params![new_expiry, lease_id],
            )
            .map_err(unavailable)?;
        }

        let acquired_at = stored.acquired_at.unwrap_or(now.0);
        let renewed = lease_from_stored_at(&stored, acquired_at, new_expiry)?;
        tx.commit().map_err(unavailable)?;
        Ok(renewed)
    }

    fn holders(&self) -> Result<Vec<WorkspaceLease>, LeaseError> {
        let mut guard = self.index.lock();
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(unavailable)?;
        let stored_rows: Vec<StoredLease> = {
            let mut statement = tx
                .prepare(
                    "SELECT id, workspace_id, checkout_root, session_id, mode, expires_at, acquired_at \
                     FROM workspace_leases",
                )
                .map_err(unavailable)?;
            let rows = statement.query_map([], decode_row).map_err(unavailable)?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .map_err(unavailable)?
        };
        tx.commit().map_err(unavailable)?;
        stored_rows.into_iter().map(lease_from_stored).collect()
    }

    fn release_session(&self, session: SessionId) -> Result<u64, LeaseError> {
        let session_id = session.to_string();
        let mut guard = self.index.lock();
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;
        let deleted = tx
            .execute(
                "DELETE FROM workspace_leases WHERE session_id = ?1",
                [&session_id],
            )
            .map_err(unavailable)?;
        tx.commit().map_err(unavailable)?;
        Ok(u64::try_from(deleted).unwrap_or(u64::MAX))
    }

    fn release(&self, lease: LeaseId, session: SessionId) -> Result<(), LeaseError> {
        let lease_id = lease.to_string();
        let session_id = session.to_string();
        let mut guard = self.index.lock();
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;

        let deleted = tx
            .execute(
                "DELETE FROM workspace_leases WHERE id = ?1 AND session_id = ?2",
                params![lease_id, session_id],
            )
            .map_err(unavailable)?;
        if deleted == 0 {
            // Not deleted: either another session holds this id, or the row is
            // already gone, in which case the release is idempotent.
            let exists: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM workspace_leases WHERE id = ?1)",
                    [&lease_id],
                    |row| row.get(0),
                )
                .map_err(unavailable)?;
            if exists {
                return Err(LeaseError::NotHolder);
            }
        }

        tx.commit().map_err(unavailable)?;
        Ok(())
    }

    fn reclaim(&self, now: Timestamp) -> Result<u64, LeaseError> {
        let mut guard = self.index.lock();
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;
        let deleted = tx
            .execute(
                "DELETE FROM workspace_leases \
                 WHERE expires_at IS NULL OR expires_at <= ?1",
                [now.0],
            )
            .map_err(unavailable)?;
        tx.commit().map_err(unavailable)?;
        Ok(u64::try_from(deleted).unwrap_or(u64::MAX))
    }

    fn clear_on_startup(&self) -> Result<u64, LeaseError> {
        let mut guard = self.index.lock();
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;
        let deleted = tx
            .execute("DELETE FROM workspace_leases", [])
            .map_err(unavailable)?;
        tx.commit().map_err(unavailable)?;
        Ok(u64::try_from(deleted).unwrap_or(u64::MAX))
    }
}

/// The one-transaction acquire algorithm (spec 51 §3 rule 2 and 3).
fn acquire_in(
    tx: &Transaction<'_>,
    workspace: &str,
    checkout: &str,
    session: &str,
    now: Timestamp,
    ttl: i64,
) -> Result<WorkspaceLease, LeaseError> {
    // Reclaim this scope's expired row first so the conflicting insert below
    // sees an empty slot instead of a stale holder.
    tx.execute(
        "DELETE FROM workspace_leases \
         WHERE workspace_id = ?1 AND checkout_root = ?2 \
           AND (expires_at IS NULL OR expires_at <= ?3)",
        params![workspace, checkout, now.0],
    )
    .map_err(unavailable)?;

    let id = LeaseId::new();
    let expires = now.0.saturating_add(ttl);
    tx.execute(
        "INSERT INTO workspace_leases \
             (id, workspace_id, checkout_root, session_id, mode, expires_at, acquired_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         ON CONFLICT(workspace_id, checkout_root) DO NOTHING",
        params![
            id.to_string(),
            workspace,
            checkout,
            session,
            LeaseMode::Write.as_str(),
            expires,
            now.0
        ],
    )
    .map_err(unavailable)?;

    let stored = read_row_for(tx, workspace, checkout)?.ok_or_else(|| LeaseError::Unavailable {
        detail: "workspace lease row vanished inside its own transaction".into(),
    })?;

    if stored.session_id.as_deref() != Some(session) {
        return Err(LeaseError::Busy {
            holder_session_id: stored
                .session_id
                .as_deref()
                .map(SessionId::parse)
                .transpose()
                .map_err(|error| LeaseError::Unavailable {
                    detail: format!("stored lease holder: {error}"),
                })?,
            expires_at: stored.expires_at.map(Timestamp),
        });
    }

    // Same session: keep the existing id and acquired_at, and only ever push
    // the expiry forward (a backward clock must not shorten it).
    let new_expiry = stored.expires_at.unwrap_or(i64::MIN).max(expires);
    if stored.expires_at != Some(new_expiry) {
        tx.execute(
            "UPDATE workspace_leases SET expires_at = ?3 \
             WHERE workspace_id = ?1 AND checkout_root = ?2",
            params![workspace, checkout, new_expiry],
        )
        .map_err(unavailable)?;
    }
    let acquired_at = stored.acquired_at.unwrap_or(now.0);
    lease_from_stored_at(&stored, acquired_at, new_expiry)
}

/// The stored form of a lease's checkout key: the empty string is the
/// workspace-wide fallback, never `NULL`.
fn scope_key(checkout_root: Option<&str>) -> &str {
    checkout_root.unwrap_or("")
}

struct StoredLease {
    id: Option<String>,
    workspace_id: Option<String>,
    checkout_root: Option<String>,
    session_id: Option<String>,
    mode: Option<String>,
    expires_at: Option<i64>,
    acquired_at: Option<i64>,
}

/// Convert a decoded row into a public lease at the given timestamps, mapping
/// the stored empty checkout key back to `None`.
fn lease_from_stored_at(
    stored: &StoredLease,
    acquired_at: i64,
    expires_at: i64,
) -> Result<WorkspaceLease, LeaseError> {
    let id = stored
        .id
        .as_deref()
        .ok_or_else(|| LeaseError::Unavailable {
            detail: "workspace lease row has no id".into(),
        })?;
    let workspace = stored
        .workspace_id
        .as_deref()
        .ok_or_else(|| LeaseError::Unavailable {
            detail: "workspace lease row has no workspace id".into(),
        })?;
    let session = stored
        .session_id
        .as_deref()
        .ok_or_else(|| LeaseError::Unavailable {
            detail: "workspace lease row has no session id".into(),
        })?;
    Ok(WorkspaceLease {
        id: parse_lease_id(id)?,
        workspace_id: parse_workspace(workspace)?,
        checkout_root: stored.checkout_root.clone().filter(|root| !root.is_empty()),
        session_id: parse_session(session)?,
        mode: parse_mode(stored.mode.as_deref())?,
        acquired_at: Timestamp(acquired_at),
        expires_at: Timestamp(expires_at),
    })
}

/// Convert a decoded row into a public lease, filling `acquired_at` from the
/// row or its expiry as a last resort.
fn lease_from_stored(stored: StoredLease) -> Result<WorkspaceLease, LeaseError> {
    let acquired_at = stored.acquired_at.or(stored.expires_at).unwrap_or(0);
    let expires_at = stored.expires_at.ok_or_else(|| LeaseError::Unavailable {
        detail: "workspace lease row has no expiry".into(),
    })?;
    lease_from_stored_at(&stored, acquired_at, expires_at)
}

fn read_row_for(
    tx: &Transaction<'_>,
    workspace: &str,
    checkout: &str,
) -> Result<Option<StoredLease>, LeaseError> {
    use rusqlite::OptionalExtension;

    tx.query_row(
        "SELECT id, workspace_id, checkout_root, session_id, mode, expires_at, acquired_at \
         FROM workspace_leases WHERE workspace_id = ?1 AND checkout_root = ?2",
        params![workspace, checkout],
        decode_row,
    )
    .optional()
    .map_err(unavailable)
}

fn read_row_by_id_in(
    tx: &Transaction<'_>,
    lease_id: &str,
) -> Result<Option<StoredLease>, LeaseError> {
    use rusqlite::OptionalExtension;

    tx.query_row(
        "SELECT id, workspace_id, checkout_root, session_id, mode, expires_at, acquired_at \
         FROM workspace_leases WHERE id = ?1",
        [lease_id],
        decode_row,
    )
    .optional()
    .map_err(unavailable)
}

/// Decode one `workspace_leases` row selected in `StoredLease` column order.
fn decode_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredLease> {
    Ok(StoredLease {
        id: row.get(0)?,
        workspace_id: row.get(1)?,
        checkout_root: row.get(2)?,
        session_id: row.get(3)?,
        mode: row.get(4)?,
        expires_at: row.get(5)?,
        acquired_at: row.get(6)?,
    })
}

fn parse_lease_id(text: &str) -> Result<LeaseId, LeaseError> {
    LeaseId::parse(text).map_err(|error| LeaseError::Unavailable {
        detail: format!("stored lease id {text}: {error}"),
    })
}

fn parse_workspace(text: &str) -> Result<WorkspaceId, LeaseError> {
    WorkspaceId::parse(text).map_err(|error| LeaseError::Unavailable {
        detail: format!("stored workspace id {text}: {error}"),
    })
}

fn parse_session(text: &str) -> Result<SessionId, LeaseError> {
    SessionId::parse(text).map_err(|error| LeaseError::Unavailable {
        detail: format!("stored session id {text}: {error}"),
    })
}

fn parse_mode(text: Option<&str>) -> Result<LeaseMode, LeaseError> {
    match text {
        Some(raw) => LeaseMode::parse(raw).ok_or_else(|| LeaseError::Unavailable {
            detail: format!("stored lease mode {raw}"),
        }),
        None => Ok(LeaseMode::Write),
    }
}

fn unavailable(error: rusqlite::Error) -> LeaseError {
    LeaseError::Unavailable {
        detail: error.to_string(),
    }
}
