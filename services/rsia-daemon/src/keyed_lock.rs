//! Per-key serialization slots shared by the daemon's stores.
//!
//! A store clones the key's slot out from under the map mutex, then waits on
//! the slot's own lock, so no store call runs while the map is held. A slot is
//! dropped once the caller's handle is the only one left.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::sync::lock;

/// One mutex per key, created on first use and pruned when idle.
pub(crate) struct KeyedLock<K> {
    slots: Mutex<BTreeMap<K, Arc<Mutex<()>>>>,
}

impl<K> KeyedLock<K> {
    /// An empty table.
    pub(crate) fn new() -> Self {
        Self {
            slots: Mutex::new(BTreeMap::new()),
        }
    }
}

impl<K: Ord + Clone> KeyedLock<K> {
    /// The key's slot, cloned out before its own lock is taken.
    pub(crate) fn slot(&self, key: K) -> Arc<Mutex<()>> {
        let mut slots = lock(&self.slots);
        Arc::clone(slots.entry(key.clone()).or_default())
    }

    /// Drops the key's slot once no other handle holds it.
    pub(crate) fn prune(&self, key: K) {
        let mut slots = lock(&self.slots);
        let idle = slots
            .get(&key)
            .is_some_and(|slot| Arc::strong_count(slot) == 1);
        if idle {
            slots.remove(&key);
        }
    }
}
