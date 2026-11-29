//! The per-file lock table shared by the write tools (spec 50).
//!
//! Two writes to the same canonical path must not interleave inside one
//! process. [`WriteLocks`] hands out one `Arc<Mutex<()>>` per canonical path so
//! both callers lock the same mutex no matter when they ask.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// A process-wide table of per-canonical-path lock handles.
#[derive(Debug, Default)]
pub struct WriteLocks {
    handlers: Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>,
}

impl WriteLocks {
    /// Creates an empty lock table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the lock handle for `canonical`, creating it on first use.
    ///
    /// The returned `Arc` is the same allocation for every call with an equal
    /// path, so callers synchronize by locking it.
    #[must_use]
    pub fn handle(&self, canonical: &Path) -> Arc<Mutex<()>> {
        let mut handlers = self
            .handlers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(handlers.entry(canonical.to_path_buf()).or_default())
    }
}
