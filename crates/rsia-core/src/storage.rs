//! The C3 storage contract: the store ports the kernel injects and the errors
//! they report (spec 03 §4, spec 20 §3).
//!
//! The traits are ports only. `rsia-core` names them so the kernel never holds
//! a concrete backend; `rsia-storage` implements them over JSONL and SQLite.
//! `append` may return success only after the event is durable. `read_from`
//! returns events in log order, starting at the requested `seq`.

use std::path::PathBuf;

use thiserror::Error;

use rsia_protocol::{BlobRef, Event, SessionId};

/// Append-only access to one session's authoritative event log.
pub trait EventStore: Send + Sync {
    /// Append an event and return its `seq`.
    ///
    /// The implementation must reject a `seq` that is not `last_seq + 1` and
    /// must not return until the event survives a crash.
    fn append(&self, event: Event) -> Result<u64, StorageError>;

    /// Read at most `limit` events whose `seq` is at least `seq`.
    ///
    /// An unknown session or an empty log is an empty vector, not an error.
    fn read_from(
        &self,
        session: SessionId,
        seq: u64,
        limit: usize,
    ) -> Result<Vec<Event>, StorageError>;
}

/// A storage failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StorageError {
    /// The event's sequence is not the next one in this session's log.
    #[error("event log gap: last seq {last_seq}, new seq {seq}")]
    EventLogGap { last_seq: u64, seq: u64 },
    /// The device or quota is out of space; nothing was committed.
    #[error("storage full at {}", path.display())]
    StorageFull { path: PathBuf },
    /// The last line was written only partially; recovery must truncate it.
    #[error("torn tail in {}", path.display())]
    TornTail { path: PathBuf },
    /// A complete line does not parse.
    #[error("corrupt event line {line} in {}", path.display())]
    CorruptLine { path: PathBuf, line: u64 },
    /// The process may not read or write the path.
    #[error("permission denied: {}", path.display())]
    PermissionDenied { path: PathBuf },
    /// Any other I/O failure.
    #[error("i/o error at {}: {detail}", path.display())]
    Io { path: PathBuf, detail: String },
    /// An in-process lock was poisoned.
    #[error("lock poisoned: {detail}")]
    Lock { detail: String },
    /// The event could not be serialized.
    #[error("event serialization failed: {detail}")]
    Serialization { detail: String },
    /// A blob reference names no file under `blobs/`.
    #[error("blob {} is missing", blob.as_str())]
    BlobNotFound {
        /// The missing reference.
        blob: BlobRef,
    },
    /// A blob's bytes do not hash to the reference that named it.
    #[error("blob {} failed its digest check", blob.as_str())]
    BlobCorrupt {
        /// The reference whose bytes were read.
        blob: BlobRef,
    },
    /// The database was written by a newer binary than this one.
    #[error("database schema version {found} is newer than {supported}; upgrade rsia")]
    SchemaTooNew { found: u32, supported: u32 },
    /// A migration failed; its transaction rolled back.
    #[error("migration {version} failed: {detail}")]
    MigrationFailed { version: u32, detail: String },
    /// Any SQLite failure, flattened so the error stays `Clone + PartialEq`.
    #[error("database error: {detail}")]
    Database { detail: String },
}
