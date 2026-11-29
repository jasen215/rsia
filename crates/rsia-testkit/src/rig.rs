//! One-call construction of a test dependency graph.

use std::sync::Arc;

use rsia_core::EventStore;
use rsia_storage::JsonlEventStore;
use tokio::io::DuplexStream;

use crate::scripted::ScriptedProvider;
use crate::scripted::ScriptedTurn;
use crate::temp::TempDataDir;
use crate::transport::MemoryTransport;

/// A temporary root, event store, scripted provider, and memory pair.
pub struct TestRig {
    /// JSONL event store rooted under `data`.
    pub store: Arc<dyn EventStore>,
    /// Scripted provider.
    pub provider: Arc<ScriptedProvider>,
    /// Connected memory endpoints.
    pub pair: (DuplexStream, DuplexStream),
    /// Temporary data root; removed on drop unless persisted.
    pub data: TempDataDir,
}

impl TestRig {
    /// Builds the graph.
    ///
    /// # Panics
    ///
    /// Panics when the temporary root cannot be created.
    #[must_use]
    pub fn new(turns: Vec<ScriptedTurn>) -> Self {
        let data = TempDataDir::new("rsia-testkit-rig-");
        let store: Arc<dyn EventStore> =
            Arc::new(JsonlEventStore::open(data.root().join("sessions")));
        let provider = Arc::new(ScriptedProvider::new(turns));
        let pair = MemoryTransport::pair();
        Self {
            store,
            provider,
            pair,
            data,
        }
    }
}
