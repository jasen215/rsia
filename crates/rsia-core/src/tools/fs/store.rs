//! The read-record port and the per-turn `fs` tool configuration (spec 49 §3).
//!
//! The daemon builds one [`FsToolConfig`] per turn from the frozen workspace
//! roots, cwd, session, workspace, and redaction policy. The tool never
//! rereads the workspace row and never accepts an extra root from arguments.

use std::path::PathBuf;
use std::sync::Arc;

use rsia_extension::tool::output::RedactionPolicy;
use rsia_protocol::security::ReadScope;
use rsia_protocol::{SessionId, WorkspaceId};

use super::FsError;
use super::path::FsRoots;
use super::types::ReadRecord;
use super::write::lease::{FileChangeSink, WriteLease};
use super::write::lock::WriteLocks;
use crate::tools::policy::PolicyClock;

/// A failure from the [`ReadRecordStore`] backend.
///
/// The error carries a flat `detail` so it stays `Clone + PartialEq + Eq` and
/// a store failure never changes the content a read returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadStoreError {
    /// The backend rejected the operation.
    Backend {
        /// The rendered backend failure.
        detail: String,
    },
}

/// Persistence for the `file_reads` rows spec 50's write gate consults.
pub trait ReadRecordStore: Send + Sync {
    /// Loads the record for one session and canonical path.
    ///
    /// # Errors
    ///
    /// Returns [`ReadStoreError`] when the backend cannot be read.
    fn get(
        &self,
        session: SessionId,
        canonical_path: &str,
    ) -> Result<Option<ReadRecord>, ReadStoreError>;

    /// Inserts or replaces the record for its session and canonical path.
    ///
    /// # Errors
    ///
    /// Returns [`ReadStoreError`] when the backend cannot be written.
    fn upsert(&self, record: &ReadRecord) -> Result<(), ReadStoreError>;

    /// Removes the record for one session and canonical path.
    ///
    /// This exists so a failed [`ReadRecordStore::upsert`] can drop the stale
    /// row instead of leaving an older, more permissive coverage behind. A
    /// missing row is not an error.
    ///
    /// # Errors
    ///
    /// Returns [`ReadStoreError`] when the backend cannot be written.
    fn delete(&self, session: SessionId, canonical_path: &str) -> Result<(), ReadStoreError>;

    /// Removes every record for `canonical_path` in `workspace` except the one
    /// owned by `keep`, returning the session ids whose records were removed.
    ///
    /// A write invalidates what other sessions read of the old version. The
    /// writer keeps its own fresh baseline; every other session in the same
    /// workspace must read the file again before it may write it. Records in
    /// another workspace, or for another path, are untouched. A missing row is
    /// not an error.
    ///
    /// # Errors
    ///
    /// Returns [`ReadStoreError`] when the backend cannot be read or written.
    fn delete_others(
        &self,
        workspace: WorkspaceId,
        canonical_path: &str,
        keep: SessionId,
    ) -> Result<Vec<SessionId>, ReadStoreError>;
}

/// One external read the full-disk view served (spec 309 §2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalReadEvent {
    /// The read scope that authorized the read.
    pub read_scope: ReadScope,
    /// The canonical path that was read or listed.
    pub canonical: String,
}

/// Receives one [`ExternalReadEvent`] per external read.
pub trait ExternalReadSink: Send + Sync {
    /// Records one external read.
    fn record(&self, event: ExternalReadEvent);
}

/// A sink for callers with no audit surface.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopExternalReadSink;

impl ExternalReadSink for NoopExternalReadSink {
    fn record(&self, _event: ExternalReadEvent) {}
}

/// Everything one `fs` tool call needs to resolve, record, and serialize.
#[derive(Clone)]
pub struct FsToolConfig {
    /// The frozen workspace roots.
    pub roots: FsRoots,
    /// The frozen session cwd used to resolve relative paths.
    pub cwd: PathBuf,
    /// The session this call belongs to.
    pub session_id: SessionId,
    /// The workspace the roots belong to.
    pub workspace_id: WorkspaceId,
    /// The read-record backend.
    pub store: Arc<dyn ReadRecordStore>,
    /// The clock stamped on records.
    pub clock: Arc<dyn PolicyClock>,
    /// The redaction policy applied to file content.
    pub redaction: RedactionPolicy,
    /// The cross-session write lease.
    pub lease: Arc<dyn WriteLease>,
    /// The sink that learns about changed files.
    pub notifier: Arc<dyn FileChangeSink>,
    /// The per-canonical-path lock table.
    pub write_locks: Arc<WriteLocks>,
    /// Whether a missing read baseline reports [`FsError::StaleRead`].
    ///
    /// A subagent shares the read gate with its siblings, so the loser of a
    /// write race has its record deleted by the winner. The child reports that
    /// as a stale read (spec 87.2 AC-15) while an ordinary session keeps
    /// [`FsError::FileNotRead`].
    pub missing_baseline_is_stale: bool,
    /// Whether the full-disk read view may open canonical paths outside every
    /// frozen root (spec 309 §3.2); derived once from `ReadScope::is_full_disk`.
    pub full_disk_read: bool,
    /// Where successful external reads are reported (spec 309 §2.1).
    pub external_read_audit: Arc<dyn ExternalReadSink>,
}

impl FsToolConfig {
    /// Reports one external read the full-disk view served (spec 309 §2.1).
    pub fn audit_external_read(&self, canonical: String) {
        self.external_read_audit.record(ExternalReadEvent {
            read_scope: ReadScope::FullDisk,
            canonical,
        });
    }

    /// Shapes a failed write-baseline check for this turn's role.
    ///
    /// A normal session keeps [`FsError::FileNotRead`]; a subagent turn maps a
    /// missing baseline to [`FsError::StaleRead`] with no current hash.
    #[must_use]
    pub fn write_baseline_error(&self, error: FsError) -> FsError {
        match error {
            FsError::FileNotRead { path } if self.missing_baseline_is_stale => FsError::StaleRead {
                path,
                current_hash: None,
            },
            other => other,
        }
    }
}
