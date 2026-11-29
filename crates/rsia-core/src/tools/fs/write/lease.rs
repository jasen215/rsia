//! The write lease and file-change notification ports (spec 50).
//!
//! A [`WriteLease`] decides whether one session may write in a workspace while
//! another session is already writing there. A [`FileChangeSink`] tells the
//! daemon that a write changed a path so other sessions can invalidate what
//! they believe about it. Both are ports: production implementations live
//! outside this crate.

use rsia_protocol::{SessionId, Timestamp, WorkspaceId};

/// A failure from the [`FileChangeSink`] backend.
///
/// The error carries a flat `detail` so it stays `Clone + PartialEq + Eq` and a
/// notification failure never changes the content a write returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkError {
    /// The rendered backend failure.
    pub detail: String,
}

/// Announces that a session was invalidated by a write to `canonical_path`.
pub trait FileChangeSink: Send + Sync {
    /// Records that the invalidated `session` should observe `canonical_path`
    /// changed.
    ///
    /// `session` is the session whose read record was deleted and which
    /// receives `file.changed`, never the writer. The writer rebuilds its own
    /// baseline and is not notified. `canonical_path` is the absolute canonical
    /// path.
    ///
    /// # Errors
    ///
    /// Returns [`SinkError`] when the backend cannot record the change.
    fn file_changed(&self, session: SessionId, canonical_path: &str) -> Result<(), SinkError>;
}

/// Why a [`WriteLease::acquire`] failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseError {
    /// Another session holds this checkout's write lease.
    Busy {
        /// The session that currently holds the checkout's write lease, when known.
        holder_session_id: Option<SessionId>,
        /// When the current lease expires, when known.
        expires_at: Option<Timestamp>,
    },
    /// The lease backend itself is unavailable.
    ///
    /// This is not a conflict: the caller must surface a retryable tool
    /// failure instead of telling the model that another session holds the
    /// checkout's write lease.
    Unavailable {
        /// The rendered backend failure.
        detail: String,
    },
}

/// The cross-session write lease for a workspace.
pub trait WriteLease: Send + Sync {
    /// Takes the write lease for `workspace` on behalf of `session`.
    ///
    /// `checkout_root` is the canonical git checkout root holding the target,
    /// or `None` for a path outside every checkout. A busy result keeps its
    /// meaning; the caller decides whether to surface the scope in the details.
    ///
    /// # Errors
    ///
    /// Returns [`LeaseError::Busy`] when another session holds an unexpired
    /// lease for the workspace, and [`LeaseError::Unavailable`] when the
    /// backend cannot answer.
    fn acquire(
        &self,
        workspace: WorkspaceId,
        checkout_root: Option<&str>,
        session: SessionId,
    ) -> Result<(), LeaseError>;
}
