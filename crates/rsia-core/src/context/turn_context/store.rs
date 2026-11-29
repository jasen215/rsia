//! The storage seam for turn contexts (spec 37 §4, §6).
//!
//! A turn is only allowed to start once its context row, payload, and blobs are
//! durable, so the caller needs one interface that both writes the snapshot and
//! reads it back. That interface lives here, next to the values it moves; this
//! crate performs no IO and does not depend on `rsia-storage`. The storage crate
//! supplies the SQLite and filesystem implementation.
//!
//! Reads are the only fact source for a restored turn: every blob is re-hashed
//! through [`FrozenPrompt::from_payload`], so a missing or tampered body fails
//! the read rather than silently falling back to the workspace.

use std::path::PathBuf;
use std::sync::Arc;

use rsia_protocol::{BlobRef, SessionId, TurnContextId};
use thiserror::Error;

use super::context::{TurnBuild, TurnContext};
use super::payload::FrozenPrompt;

/// The `schema` value of the JSON wrapper stored in `turn_contexts.payload`.
///
/// The row wrapper is versioned separately from the payload file
/// ([`super::PROMPT_CONTEXT_SCHEMA`]): a row can be read without touching the
/// payload, and either document may gain fields without moving its version.
pub const TURN_CONTEXT_ROW_SCHEMA: &str = "rsia.turn-context/v2";

/// A restored turn context together with the exact prompt inputs it froze.
///
/// Both halves are shared as `Arc` because the rest of the turn reads the same
/// immutable values.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredTurnContext {
    /// The immutable turn context.
    pub context: Arc<TurnContext>,
    /// The frozen prompt inputs restored from the payload and its blobs.
    pub frozen: Arc<FrozenPrompt>,
}

/// Why a turn context could not be written or restored.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TurnContextStoreError {
    /// A file under the data root could not be created, written, or read.
    #[error("turn context i/o error at {}: {detail}", path.display())]
    Io {
        /// The path that failed.
        path: PathBuf,
        /// The underlying failure.
        detail: String,
    },
    /// A document could not be encoded or decoded.
    #[error("turn context serialization error: {detail}")]
    Serialization {
        /// The underlying failure.
        detail: String,
    },
    /// A required row, payload, or blob does not exist.
    #[error("{what} {id} was not found")]
    NotFound {
        /// What is missing, for example `turn_context_payload`.
        what: &'static str,
        /// The id or hash that named it.
        id: String,
    },
    /// A blob's bytes do not hash to the reference that named them.
    #[error("frozen blob {} does not match its content", blob.as_str())]
    BlobMismatch {
        /// The reference whose bytes disagree.
        blob: BlobRef,
    },
    /// The context row could not be inserted or updated.
    #[error("turn context row write failed: {detail}")]
    RowWriteFailed {
        /// The underlying failure.
        detail: String,
    },
    /// The context row could not be read or decoded.
    #[error("turn context row read failed: {detail}")]
    RowReadFailed {
        /// The underlying failure.
        detail: String,
    },
}

/// Durable storage for turn contexts, independent of the backend.
///
/// The trait is object safe: the daemon holds `Arc<dyn TurnContextStore>`.
/// Implementations write the blobs first, then the payload, then the row, so a
/// row never points at a payload that does not exist.
pub trait TurnContextStore: Send + Sync {
    /// Persist a built turn context: blobs, then payload, then row.
    ///
    /// # Errors
    ///
    /// [`TurnContextStoreError::Io`] for a filesystem failure,
    /// [`TurnContextStoreError::Serialization`] for an unencodable document, and
    /// [`TurnContextStoreError::RowWriteFailed`] when the row insert fails.
    /// A row failure is reported after the payload was written; the orphan
    /// sweep removes a row whose `turn.start` event never landed.
    fn save(&self, build: &TurnBuild) -> Result<(), TurnContextStoreError>;

    /// The newest non-orphan context of `session`, or `None` when the session
    /// has no usable row.
    ///
    /// # Errors
    ///
    /// Propagates a row read failure and any payload or blob failure.
    fn latest(
        &self,
        session: SessionId,
    ) -> Result<Option<StoredTurnContext>, TurnContextStoreError>;

    /// The newest non-orphan context of `session`, without reading its payload.
    ///
    /// Stale detection compares only fields carried by the row. Reading and
    /// re-hashing every frozen body just to compare five scalars would add a
    /// payload read and N blob reads to every turn start.
    ///
    /// # Errors
    ///
    /// Propagates a row read failure.
    fn latest_context(
        &self,
        session: SessionId,
    ) -> Result<Option<Arc<TurnContext>>, TurnContextStoreError>;

    /// The context `id` of `session`, with its payload and blobs verified.
    ///
    /// # Errors
    ///
    /// [`TurnContextStoreError::NotFound`] when the row, payload, or a blob is
    /// missing, and [`TurnContextStoreError::BlobMismatch`] when a body does not
    /// hash to its reference.
    fn load(
        &self,
        session: SessionId,
        id: TurnContextId,
    ) -> Result<StoredTurnContext, TurnContextStoreError>;

    /// The prompt inputs frozen for `id`, without needing its session.
    ///
    /// # Errors
    ///
    /// The same failures as [`Self::load`].
    fn frozen(&self, id: TurnContextId) -> Result<FrozenPrompt, TurnContextStoreError>;

    /// Mark every row that has no `turn.start` event as an orphan.
    ///
    /// # Returns
    ///
    /// The number of rows changed. An orphan row is hidden from
    /// [`Self::latest`], so a failed turn start never shadows a later turn.
    ///
    /// # Errors
    ///
    /// [`TurnContextStoreError::RowWriteFailed`] when the update fails.
    fn mark_orphans(&self) -> Result<u64, TurnContextStoreError>;
}

#[cfg(test)]
mod tests {
    use super::TurnContextStore;

    #[test]
    fn the_store_trait_is_object_safe() {
        // Compiles only while every method is callable through a trait object.
        let store: Option<&dyn TurnContextStore> = None;
        assert!(store.is_none());
    }
}
