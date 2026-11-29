//! The probe cache (spec 53 §4.4 item 20, §4.5).
//!
//! One probe result is kept per key. The key is the platform, the requested
//! backend, the mode, the sorted canonical workspace roots, and the
//! configuration hash, so a new workspace, mode, or configuration forces a new
//! self-test. The full report and the selected sandbox are stored together: a
//! caller that receives the report must receive the same sandbox, or it could
//! enforce a policy the report does not describe.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rsia_protocol::{BlobRef, SandboxMode};
use tokio::sync::Mutex as AsyncMutex;

use super::service::SandboxSession;
use super::{BackendPreference, Platform, ProbeError, ProbeReport, SandboxConfig};
use crate::domain::WorkspaceRoot;

/// The identity of one cached probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProbeKey {
    platform: Platform,
    requested: BackendPreference,
    mode: SandboxMode,
    roots: Vec<PathBuf>,
    config_hash: BlobRef,
}

impl ProbeKey {
    /// Build the key for one prepare call.
    ///
    /// A root that cannot be canonicalized keeps its configured spelling; the
    /// ruleset builder rejects it with a configuration error before the probe
    /// selects anything, so the cache identity never silently collapses two
    /// distinct roots.
    pub(crate) fn new(
        platform: Platform,
        config: &SandboxConfig,
        roots: &[WorkspaceRoot],
        mode: SandboxMode,
    ) -> Self {
        let mut paths: Vec<PathBuf> = roots
            .iter()
            .map(|root| std::fs::canonicalize(&root.path).unwrap_or_else(|_| root.path.clone()))
            .collect();
        paths.sort();
        Self {
            platform,
            requested: config.backend,
            mode,
            roots: paths,
            config_hash: config.hash(),
        }
    }
}

/// One cached entry.
struct Cached {
    key: ProbeKey,
    session: SandboxSession,
}

/// The most recent completed probe, tagged with the mode it ran under.
struct Latest {
    mode: SandboxMode,
    report: Arc<ProbeReport>,
}

/// The single-entry probe cache.
pub(crate) struct ProbeCache {
    entry: AsyncMutex<Option<Cached>>,
    latest: Mutex<Option<Latest>>,
    dirty: AtomicBool,
}

impl ProbeCache {
    /// An empty cache.
    pub(crate) fn new() -> Self {
        Self {
            entry: AsyncMutex::new(None),
            latest: Mutex::new(None),
            dirty: AtomicBool::new(false),
        }
    }

    /// Return the cached session for `key`, or run `probe` under the lock.
    ///
    /// The lock is held across the probe so two concurrent prepares for the
    /// same key run exactly one self-test.
    ///
    /// # Errors
    ///
    /// Returns whatever `probe` returns.
    pub(crate) async fn get_or_probe<F, Fut>(
        &self,
        key: ProbeKey,
        probe: F,
    ) -> Result<SandboxSession, ProbeError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<SandboxSession, ProbeError>>,
    {
        let mut entry = self.entry.lock().await;
        if self.dirty.swap(false, Ordering::AcqRel) {
            *entry = None;
            self.clear_latest();
        }
        if let Some(cached) = entry.as_ref()
            && cached.key == key
        {
            return Ok(cached.session.clone());
        }
        let session = probe().await?;
        // An invalidate during the probe wins. Drop the entry, which may hold a
        // session for a different key that the invalidation was meant to
        // retire: the caller still gets this session, but nothing is cached and
        // an old key cannot be served from it later.
        if self.dirty.swap(false, Ordering::AcqRel) {
            *entry = None;
            self.clear_latest();
            return Ok(session);
        }
        self.store_latest(key.mode, Arc::clone(&session.report));
        *entry = Some(Cached {
            key,
            session: session.clone(),
        });
        Ok(session)
    }

    /// The report of the cached session, if a probe has completed.
    pub(crate) fn latest(&self) -> Option<Arc<ProbeReport>> {
        self.latest_entry().map(|latest| Arc::clone(&latest.report))
    }

    /// The report of the cached session when the last probe ran under `mode`.
    ///
    /// A report from another mode describes a different ruleset, so it cannot
    /// speak for this one; the caller gets `None` rather than a mislabelled
    /// fact set.
    pub(crate) fn latest_for(&self, mode: SandboxMode) -> Option<Arc<ProbeReport>> {
        if self.dirty.load(Ordering::Acquire) {
            return None;
        }
        self.lock_latest()
            .as_ref()
            .filter(|latest| latest.mode == mode)
            .map(|latest| Arc::clone(&latest.report))
    }

    fn latest_entry(&self) -> Option<Latest> {
        if self.dirty.load(Ordering::Acquire) {
            return None;
        }
        self.lock_latest().as_ref().map(|latest| Latest {
            mode: latest.mode,
            report: Arc::clone(&latest.report),
        })
    }

    /// Drop the cached session. The next prepare probes again.
    pub(crate) fn invalidate(&self) {
        self.dirty.store(true, Ordering::Release);
        self.clear_latest();
    }

    fn lock_latest(&self) -> std::sync::MutexGuard<'_, Option<Latest>> {
        self.latest
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn store_latest(&self, mode: SandboxMode, report: Arc<ProbeReport>) {
        *self.lock_latest() = Some(Latest { mode, report });
    }

    fn clear_latest(&self) {
        *self.lock_latest() = None;
    }
}
