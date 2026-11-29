//! The storage implementation of [`TurnContextStore`] (spec 37 §4).
//!
//! A saved turn context is three durable artifacts: the blobs its payload
//! references, the payload file, and the `turn_contexts` row. [`save`] writes
//! them in that order, so a row never names a payload that was not published.
//! Reads are verification reads: the row is decoded, the payload is checked
//! against its schema and context id, and every blob is re-hashed.
//!
//! [`latest`] hides orphan rows, so a turn whose `turn.start` event never
//! landed cannot shadow the next turn. [`frozen`] restores one turn by id
//! alone, which is what a resumed turn needs to keep sending the bytes it
//! froze.
//!
//! [`save`]: TurnContextStore::save
//! [`latest`]: TurnContextStore::latest
//! [`frozen`]: TurnContextStore::frozen

mod payload_io;
mod row;

use std::sync::Arc;

use rsia_core::context::turn_context::{
    FrozenPrompt, StoredTurnContext, TurnBuild, TurnContext, TurnContextStore,
    TurnContextStoreError,
};
use rsia_protocol::{SessionId, TurnContextId};

use crate::index::SqliteIndex;
use crate::paths::DataPaths;

/// A turn context store over the data root and the SQLite index.
#[derive(Debug)]
pub struct SqliteTurnContextStore {
    paths: DataPaths,
    index: Arc<SqliteIndex>,
}

impl SqliteTurnContextStore {
    /// Build a store over resolved data paths and a shared index handle.
    ///
    /// The store creates the directories it needs on first write; the caller
    /// does not have to run the layout ensure step first.
    #[must_use]
    pub fn new(paths: DataPaths, index: Arc<SqliteIndex>) -> Self {
        Self { paths, index }
    }
}

impl TurnContextStore for SqliteTurnContextStore {
    fn save(&self, build: &TurnBuild) -> Result<(), TurnContextStoreError> {
        payload_io::write_payload(&self.paths, build)?;
        row::save_row(&self.index, build)
    }

    fn latest(
        &self,
        session: SessionId,
    ) -> Result<Option<StoredTurnContext>, TurnContextStoreError> {
        let Some(context) = row::latest_context(&self.index, session)? else {
            return Ok(None);
        };
        let frozen = payload_io::read_payload(&self.paths, context.session_id(), context.id())?;
        Ok(Some(StoredTurnContext {
            context: Arc::new(context),
            frozen: Arc::new(frozen),
        }))
    }

    fn latest_context(
        &self,
        session: SessionId,
    ) -> Result<Option<Arc<TurnContext>>, TurnContextStoreError> {
        row::latest_context(&self.index, session).map(|context| context.map(Arc::new))
    }

    fn load(
        &self,
        session: SessionId,
        id: TurnContextId,
    ) -> Result<StoredTurnContext, TurnContextStoreError> {
        let context = row::context_by_id(&self.index, session, id)?;
        let frozen = payload_io::read_payload(&self.paths, context.session_id(), context.id())?;
        Ok(StoredTurnContext {
            context: Arc::new(context),
            frozen: Arc::new(frozen),
        })
    }

    fn frozen(&self, id: TurnContextId) -> Result<FrozenPrompt, TurnContextStoreError> {
        let session = row::session_for_id(&self.index, id)?;
        payload_io::read_payload(&self.paths, session, id)
    }

    fn mark_orphans(&self) -> Result<u64, TurnContextStoreError> {
        row::mark_orphans(&self.index)
    }
}
