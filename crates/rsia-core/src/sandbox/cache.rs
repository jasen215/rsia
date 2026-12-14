//! The probe cache (spec 53 §4.4 item 20, §4.5).
//!
//! One probe result is kept per key. The key is the platform, the requested
//! backend, the mode, the sorted canonical workspace roots, and the
//! configuration hash, so a new workspace, mode, or configuration forces a new
//! self-test. The full report and the selected sandbox are stored together: a
//! caller that receives the report must receive the same sandbox, or it could
//! enforce a policy the report does not describe.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rsia_protocol::{BlobRef, SandboxMode};
use tokio::sync::Mutex as AsyncMutex;

use super::service::SandboxSession;
use super::{BackendPreference, Platform, ProbeError, ProbeReport, SandboxBackend, SandboxConfig};
use crate::domain::WorkspaceRoot;

/// The identity of one cached probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProbeKey {
    platform: Platform,
    requested: BackendPreference,
    mode: SandboxMode,
    roots: Vec<PathBuf>,
    data_root: PathBuf,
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
        data_root: &Path,
    ) -> Self {
        let mut paths: Vec<PathBuf> = roots
            .iter()
            .map(|root| std::fs::canonicalize(&root.path).unwrap_or_else(|_| root.path.clone()))
            .collect();
        paths.sort();
        // Keep the configured spelling: a service may build the first key
        // before the data root exists and later keys after it does. Resolving
        // then would split one service into two keys on `/var` -> `/private/var`.
        let data_root = data_root.to_path_buf();
        Self {
            platform,
            requested: config.backend,
            mode,
            roots: paths,
            data_root,
            config_hash: config.hash(),
        }
    }
}

/// One cached entry.
struct Cached {
    key: ProbeKey,
    session: SandboxSession,
    /// `Some` only for a failed report; `None` means the entry never expires.
    retry_at: Option<Instant>,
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
    failed_ttl: Duration,
}

/// How long a probe that selected no sandbox may be served before a retry.
const FAILED_REPORT_TTL: Duration = Duration::from_secs(60);

impl ProbeCache {
    /// An empty cache.
    pub(crate) fn new() -> Self {
        Self::with_failed_ttl(FAILED_REPORT_TTL)
    }

    /// An empty cache that retries a failed report after `failed_ttl`.
    ///
    /// A test seam; production always uses [`FAILED_REPORT_TTL`].
    pub(crate) fn with_failed_ttl(failed_ttl: Duration) -> Self {
        Self {
            entry: AsyncMutex::new(None),
            latest: Mutex::new(None),
            dirty: AtomicBool::new(false),
            failed_ttl,
        }
    }

    /// Change the failed-report TTL without discarding cached state.
    pub(crate) fn set_failed_ttl(&mut self, failed_ttl: Duration) {
        self.failed_ttl = failed_ttl;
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
            && cached
                .retry_at
                .is_none_or(|retry_at| Instant::now() < retry_at)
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
        let retry_at = failed_report_retry_at(&session.report, self.failed_ttl);
        *entry = Some(Cached {
            key,
            session: session.clone(),
            retry_at,
        });
        Ok(session)
    }

    /// The report of the cached session, if a probe has completed.
    ///
    /// This is a last-completed-probe snapshot: a failed report stays visible
    /// after its retry deadline until the next prepare replaces it. The
    /// deadline permits a re-probe; it does not invalidate the status fact.
    pub(crate) fn latest(&self) -> Option<Arc<ProbeReport>> {
        self.latest_entry().map(|latest| Arc::clone(&latest.report))
    }

    /// The report of the cached session when the last probe ran under `mode`.
    ///
    /// A report from another mode describes a different ruleset, so it cannot
    /// speak for this one; the caller gets `None` rather than a mislabelled
    /// fact set. A failed report past its retry deadline is still the last
    /// completed fact; the deadline only lets the next prepare replace it.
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

/// When a report that selected no sandbox becomes eligible for another probe.
///
/// An explicit `backend = none` is the requested answer, not a failure, so it
/// never retries. A successful report keeps the existing cache semantics.
fn failed_report_retry_at(report: &ProbeReport, failed_ttl: Duration) -> Option<Instant> {
    let failed =
        report.selected == SandboxBackend::None && report.requested != BackendPreference::None;
    failed.then(|| Instant::now() + failed_ttl)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use rsia_extension::SandboxEnforcement;
    use rsia_protocol::{SandboxMode, Timestamp};

    use super::{ProbeCache, ProbeKey};
    use crate::sandbox::{
        BackendPreference, NetworkEgress, Platform, ProbeReport, SandboxBackend, SandboxConfig,
        SandboxDimensions, SandboxSession,
    };

    fn report(
        requested: BackendPreference,
        selected: SandboxBackend,
        config: &SandboxConfig,
    ) -> ProbeReport {
        ProbeReport {
            requested,
            selected,
            enforcement: if selected == SandboxBackend::None {
                SandboxEnforcement::Unavailable
            } else {
                SandboxEnforcement::Partial
            },
            dimensions: SandboxDimensions::full(),
            attempts: Vec::new(),
            fallback: false,
            abi: None,
            kernel: None,
            platform: "linux".to_owned(),
            probed_at: Timestamp::from_millis(0),
            config_hash: config.hash(),
            network_egress: NetworkEgress::Deny,
            bridge: None,
        }
    }

    fn session(report: ProbeReport) -> SandboxSession {
        SandboxSession {
            report: Arc::new(report),
            sandbox: None,
        }
    }

    fn key(config: &SandboxConfig) -> ProbeKey {
        ProbeKey::new(
            Platform::Linux,
            config,
            &[],
            SandboxMode::WorkspaceWrite,
            Path::new("/data"),
        )
    }

    #[test]
    fn the_probe_key_includes_the_private_temp_base() {
        let config = SandboxConfig::default();
        let left = ProbeKey::new(
            Platform::Linux,
            &config,
            &[],
            SandboxMode::WorkspaceWrite,
            Path::new("/data/a"),
        );
        let right = ProbeKey::new(
            Platform::Linux,
            &config,
            &[],
            SandboxMode::WorkspaceWrite,
            Path::new("/data/b"),
        );
        assert_ne!(left, right);
    }

    #[cfg(unix)]
    #[test]
    fn the_probe_key_does_not_move_when_the_data_root_appears() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let data = link.join("data");
        let config = SandboxConfig::default();
        let before = ProbeKey::new(
            Platform::Linux,
            &config,
            &[],
            SandboxMode::WorkspaceWrite,
            &data,
        );
        std::fs::create_dir_all(&data).unwrap();
        let after = ProbeKey::new(
            Platform::Linux,
            &config,
            &[],
            SandboxMode::WorkspaceWrite,
            &data,
        );
        assert_eq!(before, after, "one service keeps one probe key");
    }

    fn failed(config: &SandboxConfig) -> ProbeReport {
        report(BackendPreference::Auto, SandboxBackend::None, config)
    }

    fn recovered(config: &SandboxConfig) -> ProbeReport {
        report(BackendPreference::Auto, SandboxBackend::Seatbelt, config)
    }

    #[tokio::test]
    async fn a_failed_report_is_served_until_its_ttl_expires() {
        let config = SandboxConfig::default();
        let cache = ProbeCache::with_failed_ttl(Duration::from_millis(500));
        let key = key(&config);
        let probes = AtomicUsize::new(0);
        let failure = session(failed(&config));

        let first = cache
            .get_or_probe(key.clone(), || async {
                probes.fetch_add(1, Ordering::SeqCst);
                Ok(failure.clone())
            })
            .await
            .unwrap();
        assert_eq!(first.report.selected, SandboxBackend::None);

        let second = cache
            .get_or_probe(key, || async {
                probes.fetch_add(1, Ordering::SeqCst);
                Ok(session(recovered(&config)))
            })
            .await
            .unwrap();
        assert_eq!(second.report.selected, SandboxBackend::None);
        assert_eq!(probes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_expired_failed_report_is_probed_again_and_replaced() {
        let config = SandboxConfig::default();
        let cache = ProbeCache::with_failed_ttl(Duration::from_millis(500));
        let key = key(&config);
        let probes = AtomicUsize::new(0);

        cache
            .get_or_probe(key.clone(), || async {
                probes.fetch_add(1, Ordering::SeqCst);
                Ok(session(failed(&config)))
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;

        let recovered = cache
            .get_or_probe(key.clone(), || async {
                probes.fetch_add(1, Ordering::SeqCst);
                Ok(session(recovered(&config)))
            })
            .await
            .unwrap();
        assert_eq!(recovered.report.selected, SandboxBackend::Seatbelt);
        assert_eq!(probes.load(Ordering::SeqCst), 2);

        let cached = cache
            .get_or_probe(key, || async {
                probes.fetch_add(1, Ordering::SeqCst);
                Ok(session(failed(&config)))
            })
            .await
            .unwrap();
        assert_eq!(cached.report.selected, SandboxBackend::Seatbelt);
        assert_eq!(probes.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_still_failing_report_restarts_its_ttl() {
        let config = SandboxConfig::default();
        let cache = ProbeCache::with_failed_ttl(Duration::from_millis(500));
        let key = key(&config);
        let probes = AtomicUsize::new(0);

        cache
            .get_or_probe(key.clone(), || async {
                probes.fetch_add(1, Ordering::SeqCst);
                Ok(session(failed(&config)))
            })
            .await
            .unwrap();
        assert_eq!(probes.load(Ordering::SeqCst), 1);

        tokio::time::sleep(Duration::from_millis(600)).await;
        cache
            .get_or_probe(key.clone(), || async {
                probes.fetch_add(1, Ordering::SeqCst);
                Ok(session(failed(&config)))
            })
            .await
            .unwrap();
        assert_eq!(probes.load(Ordering::SeqCst), 2);

        cache
            .get_or_probe(key.clone(), || async {
                probes.fetch_add(1, Ordering::SeqCst);
                Ok(session(recovered(&config)))
            })
            .await
            .unwrap();
        assert_eq!(probes.load(Ordering::SeqCst), 2);

        tokio::time::sleep(Duration::from_millis(600)).await;
        cache
            .get_or_probe(key, || async {
                probes.fetch_add(1, Ordering::SeqCst);
                Ok(session(recovered(&config)))
            })
            .await
            .unwrap();
        assert_eq!(probes.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn a_successful_report_is_not_reprobed_after_the_ttl() {
        let config = SandboxConfig::default();
        let cache = ProbeCache::with_failed_ttl(Duration::from_millis(10));
        let key = key(&config);
        let probes = AtomicUsize::new(0);

        cache
            .get_or_probe(key.clone(), || async {
                probes.fetch_add(1, Ordering::SeqCst);
                Ok(session(recovered(&config)))
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let cached = cache
            .get_or_probe(key, || async {
                probes.fetch_add(1, Ordering::SeqCst);
                Ok(session(failed(&config)))
            })
            .await
            .unwrap();
        assert_eq!(cached.report.selected, SandboxBackend::Seatbelt);
        assert_eq!(probes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_explicit_none_report_is_not_reprobed_after_the_ttl() {
        let config = SandboxConfig::default();
        let cache = ProbeCache::with_failed_ttl(Duration::from_millis(10));
        let key = key(&config);
        let probes = AtomicUsize::new(0);
        let explicit = session(report(
            BackendPreference::None,
            SandboxBackend::None,
            &config,
        ));

        cache
            .get_or_probe(key.clone(), || async {
                probes.fetch_add(1, Ordering::SeqCst);
                Ok(explicit.clone())
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let cached = cache
            .get_or_probe(key, || async {
                probes.fetch_add(1, Ordering::SeqCst);
                Ok(session(recovered(&config)))
            })
            .await
            .unwrap();
        assert_eq!(cached.report.selected, SandboxBackend::None);
        assert_eq!(probes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_expired_failure_is_probed_once_by_concurrent_callers() {
        let config = SandboxConfig::default();
        let cache = ProbeCache::with_failed_ttl(Duration::from_millis(500));
        let key = key(&config);
        let probes = AtomicUsize::new(0);

        cache
            .get_or_probe(key.clone(), || async {
                probes.fetch_add(1, Ordering::SeqCst);
                Ok(session(failed(&config)))
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        probes.store(0, Ordering::SeqCst);

        let first = cache.get_or_probe(key.clone(), || async {
            probes.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(10)).await;
            Ok(session(recovered(&config)))
        });
        let second = cache.get_or_probe(key, || async {
            probes.fetch_add(1, Ordering::SeqCst);
            Ok(session(recovered(&config)))
        });
        let (first, second) = tokio::join!(first, second);
        assert_eq!(first.unwrap().report.selected, SandboxBackend::Seatbelt);
        assert_eq!(second.unwrap().report.selected, SandboxBackend::Seatbelt);
        assert_eq!(probes.load(Ordering::SeqCst), 1);
    }
}
