#![allow(dead_code, unused_imports)]
//! The daemon model-limit cache: positive TTLs, negative caching, conditional
//! revalidation, and header observation (spec 32.1 §3.4, §3.5, §3.8).
//!
//! Every test drives the catalog seam with a scripted transport-free catalog
//! and a cache path under the process temp directory, so the assertions cover
//! the same decision order a turn-start resolution follows.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rsia_core::config::{CatalogCapabilities, ModelSpec, ProviderConfig};
use rsia_core::context::model_limits::{
    CatalogModelLimits, CatalogStatus, ModelLimitSource, ModelLimitsObserver, ModelRoute,
    ObservedHeaders,
};
use rsia_daemon::model_limits::ModelLimitsService;
use rsia_extension::{CredentialHandle, SeamFuture};
use rsia_provider::catalog::{CatalogOutcome, ModelCatalog};

#[tokio::test]
async fn a_fresh_catalog_is_reused_for_300_seconds() {
    let catalog = CountingCatalog::new(CatalogOutcome::Updated {
        limits: catalog_limits(131_072),
        capabilities: CatalogCapabilities::default(),
        etag: None,
    });
    let service = ModelLimitsService::new(temp_path(), Some(Arc::new(catalog.clone())));
    let route = route();
    let first = service
        .resolve(&route, &provider(1_000_000), "m", None, 1_000)
        .await;
    let second = service
        .resolve(&route, &provider(1_000_000), "m", None, 300_999)
        .await;
    assert_eq!(catalog.calls.load(Ordering::SeqCst), 1);
    assert_eq!(first.limits.context_window, 131_072);
    assert_eq!(second.limits.context_window, 131_072);
    assert_eq!(second.catalog_status, CatalogStatus::Fresh);
}

#[tokio::test]
async fn a_404_is_cached_for_24_hours() {
    let catalog = CountingCatalog::new(CatalogOutcome::NoFields);
    let service = ModelLimitsService::new(temp_path(), Some(Arc::new(catalog.clone())));
    let route = route();
    service
        .resolve(&route, &provider(1_000_000), "m", None, 0)
        .await;
    service
        .resolve(&route, &provider(1_000_000), "m", None, 86_399_000)
        .await;
    assert_eq!(catalog.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        service
            .resolve(&route, &provider(1_000_000), "m", None, 86_400_001)
            .await
            .catalog_status,
        CatalogStatus::Miss
    );
}

#[tokio::test]
async fn a_401_is_retried_after_60_seconds() {
    let catalog = CountingCatalog::new(CatalogOutcome::Unauthorized);
    let service = ModelLimitsService::new(temp_path(), Some(Arc::new(catalog.clone())));
    let route = route();
    service
        .resolve(&route, &provider(1_000_000), "m", None, 0)
        .await;
    service
        .resolve(&route, &provider(1_000_000), "m", None, 59_999)
        .await;
    assert_eq!(catalog.calls.load(Ordering::SeqCst), 1);
    service
        .resolve(&route, &provider(1_000_000), "m", None, 60_001)
        .await;
    assert_eq!(catalog.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_timeout_or_5xx_is_retried_after_300_seconds() {
    let catalog = CountingCatalog::new(CatalogOutcome::Unavailable);
    let service = ModelLimitsService::new(temp_path(), Some(Arc::new(catalog.clone())));
    let route = route();
    service
        .resolve(&route, &provider(1_000_000), "m", None, 0)
        .await;
    service
        .resolve(&route, &provider(1_000_000), "m", None, 299_999)
        .await;
    assert_eq!(catalog.calls.load(Ordering::SeqCst), 1);
    service
        .resolve(&route, &provider(1_000_000), "m", None, 300_001)
        .await;
    assert_eq!(catalog.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_304_extends_the_ttl_without_changing_values() {
    let catalog = QueueCatalog::new(vec![
        CatalogOutcome::Updated {
            limits: catalog_limits(131_072),
            capabilities: CatalogCapabilities::default(),
            etag: Some("\"a\"".into()),
        },
        CatalogOutcome::NotModified,
    ]);
    let service = ModelLimitsService::new(temp_path(), Some(Arc::new(catalog)));
    let route = route();
    let first = service
        .resolve(&route, &provider(1_000_000), "m", None, 0)
        .await;
    let second = service
        .resolve(&route, &provider(1_000_000), "m", None, 300_001)
        .await;
    assert_eq!(second.limits.context_window, first.limits.context_window);
    assert_eq!(second.catalog_status, CatalogStatus::Revalidated);
}

#[tokio::test]
async fn an_etag_change_forces_one_refresh_and_keeps_old_values_on_failure() {
    let catalog = QueueCatalog::new(vec![
        CatalogOutcome::Updated {
            limits: catalog_limits(131_072),
            capabilities: CatalogCapabilities::default(),
            etag: Some("\"a\"".into()),
        },
        CatalogOutcome::Unavailable,
    ]);
    let service = ModelLimitsService::new(temp_path(), Some(Arc::new(catalog)));
    let route = route();
    service
        .resolve(&route, &provider(1_000_000), "m", None, 0)
        .await;
    service.observe_headers(&route, headers_with_etag("\"b\""));
    let next = service
        .resolve(&route, &provider(1_000_000), "m", None, 1_000)
        .await;
    assert_eq!(next.limits.context_window, 131_072);
    assert_eq!(next.catalog_status, CatalogStatus::Stale);
}

#[tokio::test]
async fn a_header_raises_the_next_resolution() {
    let service = ModelLimitsService::new(temp_path(), None);
    let route = route();
    let first = service.resolve_cached(&route, &provider(128_000), "m", 0);
    assert_eq!(first.limits.context_window, 128_000);
    service.observe_headers(
        &route,
        ObservedHeaders {
            context_window: Some(1_000_000),
            max_completion_tokens: None,
            models_etag: None,
            invalid: Vec::new(),
        },
    );
    let next = service.resolve_cached(&route, &provider(128_000), "m", 1_000);
    assert_eq!(next.limits.context_window, 1_000_000);
    assert_eq!(next.limits.window_source, ModelLimitSource::Header);
}

#[tokio::test]
async fn a_corrupt_or_v1_cache_is_rebuilt() {
    let path = temp_path();
    std::fs::write(&path, b"{not json").unwrap();
    let service = ModelLimitsService::new(
        path.clone(),
        Some(Arc::new(CountingCatalog::new(CatalogOutcome::NoFields))),
    );
    let resolution = service.resolve(&route(), &provider(0), "m", None, 0).await;
    assert_eq!(resolution.limits.context_window, 128_000);
    assert!(resolution.limits.fallback);

    std::fs::write(&path, br#"{"version":1,"entries":{}}"#).unwrap();
    let service = ModelLimitsService::new(path, None);
    assert_eq!(
        service
            .resolve_cached(&route(), &provider(0), "m", 0)
            .limits
            .context_window,
        128_000
    );
}

#[tokio::test]
async fn a_config_window_change_clears_calibration() {
    let service = ModelLimitsService::new(temp_path(), None);
    let route = route();
    let first = service.resolve_cached(&route, &provider(128_000), "m", 0);
    let cell = service.calibration_cell(&route, first.calibration);
    cell.record_success(200_000, 100_000);

    let kept = service.resolve_cached(&route, &provider(128_000), "m", 1);
    assert_eq!(kept.calibration.samples, 1);
    assert_eq!(kept.calibration.observed_input_max, Some(200_000));

    let changed = service.resolve_cached(&route, &provider(64_000), "m", 2);
    assert_eq!(changed.calibration.samples, 0);
    assert_eq!(changed.calibration.estimate_ratio, 1.0);
    assert_eq!(changed.calibration.observed_input_max, None);
}

#[tokio::test]
async fn needs_fetch_follows_the_positive_ttl() {
    let catalog = CountingCatalog::new(CatalogOutcome::Updated {
        limits: catalog_limits(131_072),
        capabilities: CatalogCapabilities::default(),
        etag: None,
    });
    let service = ModelLimitsService::new(temp_path(), Some(Arc::new(catalog)));
    let route = route();
    assert!(service.needs_fetch(&route, 0));
    service
        .resolve(&route, &provider(1_000_000), "m", None, 0)
        .await;
    assert!(!service.needs_fetch(&route, 100));
    assert!(service.needs_fetch(&route, 300_001));

    let without_catalog = ModelLimitsService::new(temp_path(), None);
    assert!(!without_catalog.needs_fetch(&route, 0));
}

#[tokio::test]
async fn an_etag_without_a_stored_catalog_etag_does_not_force_a_refresh() {
    let catalog = CountingCatalog::new(CatalogOutcome::Updated {
        limits: catalog_limits(131_072),
        capabilities: CatalogCapabilities::default(),
        etag: None,
    });
    let service = ModelLimitsService::new(temp_path(), Some(Arc::new(catalog.clone())));
    let route = route();
    service
        .resolve(&route, &provider(1_000_000), "m", None, 0)
        .await;
    service.observe_headers(&route, headers_with_etag("\"x\""));
    let next = service
        .resolve(&route, &provider(1_000_000), "m", None, 1_000)
        .await;
    assert_eq!(next.limits.context_window, 131_072);
    assert_eq!(catalog.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_changed_seen_etag_forces_exactly_one_refresh() {
    let catalog = QueueCatalog::new(vec![
        CatalogOutcome::Updated {
            limits: catalog_limits(131_072),
            capabilities: CatalogCapabilities::default(),
            etag: None,
        },
        CatalogOutcome::Updated {
            limits: catalog_limits(262_144),
            capabilities: CatalogCapabilities::default(),
            etag: Some("\"w\"".into()),
        },
    ]);
    let service = ModelLimitsService::new(temp_path(), Some(Arc::new(catalog.clone())));
    let route = route();
    service
        .resolve(&route, &provider(1_000_000), "m", None, 0)
        .await;

    service.observe_headers(&route, headers_with_etag("\"x\""));
    service.observe_headers(&route, headers_with_etag("\"y\""));
    let second = service
        .resolve(&route, &provider(1_000_000), "m", None, 1_000)
        .await;
    assert_eq!(second.limits.context_window, 262_144);
    assert_eq!(catalog.calls.load(Ordering::SeqCst), 2);

    let third = service
        .resolve(&route, &provider(1_000_000), "m", None, 2_000)
        .await;
    assert_eq!(third.limits.context_window, 262_144);
    assert_eq!(catalog.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn the_observer_trait_updates_the_cached_headers() {
    let service = ModelLimitsService::new(temp_path(), None);
    let route = route();
    let observer: &dyn ModelLimitsObserver = &service;
    observer.observe_headers(
        &route,
        ObservedHeaders {
            context_window: Some(200_000),
            max_completion_tokens: None,
            models_etag: None,
            invalid: Vec::new(),
        },
    );
    let resolution = service.resolve_cached(&route, &provider(128_000), "m", 0);
    assert_eq!(resolution.limits.context_window, 200_000);
    assert_eq!(resolution.limits.window_source, ModelLimitSource::Header);
}

#[tokio::test]
async fn a_cached_capability_is_reported_and_survives_a_failure() {
    let catalog = QueueCatalog::new(vec![
        CatalogOutcome::Updated {
            limits: catalog_limits(131_072),
            capabilities: CatalogCapabilities { vision: Some(true) },
            etag: None,
        },
        CatalogOutcome::Unavailable,
    ]);
    let service = ModelLimitsService::new(temp_path(), Some(Arc::new(catalog)));
    let route = route();
    let first = service
        .resolve(&route, &provider(1_000_000), "m", None, 0)
        .await;
    assert_eq!(
        first.catalog_capabilities,
        CatalogCapabilities { vision: Some(true) }
    );
    assert_eq!(
        service.catalog_capabilities(&route),
        Some(CatalogCapabilities { vision: Some(true) })
    );
    let second = service
        .resolve(&route, &provider(1_000_000), "m", None, 300_001)
        .await;
    assert_eq!(
        second.catalog_capabilities,
        CatalogCapabilities { vision: Some(true) }
    );
    assert_eq!(second.catalog_status, CatalogStatus::Stale);
}

#[tokio::test]
async fn an_entry_without_capabilities_reports_none() {
    let service = ModelLimitsService::new(temp_path(), None);
    let route = route();
    service.resolve_cached(&route, &provider(1_000_000), "m", 0);
    assert_eq!(service.catalog_capabilities(&route), None);
}

#[tokio::test]
async fn a_capability_survives_a_window_only_refresh() {
    let catalog = QueueCatalog::new(vec![
        CatalogOutcome::Updated {
            limits: catalog_limits(131_072),
            capabilities: CatalogCapabilities { vision: Some(true) },
            etag: None,
        },
        CatalogOutcome::Updated {
            limits: catalog_limits(131_072),
            capabilities: CatalogCapabilities::default(),
            etag: None,
        },
    ]);
    let service = ModelLimitsService::new(temp_path(), Some(Arc::new(catalog)));
    let route = route();
    service
        .resolve(&route, &provider(1_000_000), "m", None, 0)
        .await;
    let refreshed = service
        .resolve(&route, &provider(1_000_000), "m", None, 300_001)
        .await;
    assert_eq!(
        refreshed.catalog_capabilities,
        CatalogCapabilities { vision: Some(true) }
    );
    assert_eq!(
        service.catalog_capabilities(&route),
        Some(CatalogCapabilities { vision: Some(true) })
    );
}

#[tokio::test]
async fn a_capability_only_entry_is_a_fresh_catalog_answer() {
    let catalog = QueueCatalog::new(vec![CatalogOutcome::Updated {
        limits: CatalogModelLimits::default(),
        capabilities: CatalogCapabilities {
            vision: Some(false),
        },
        etag: None,
    }]);
    let service = ModelLimitsService::new(temp_path(), Some(Arc::new(catalog)));
    let route = route();
    let resolution = service
        .resolve(&route, &provider(1_000_000), "m", None, 0)
        .await;
    assert_eq!(resolution.catalog_status, CatalogStatus::Fresh);
    assert_eq!(
        resolution.catalog_capabilities,
        CatalogCapabilities {
            vision: Some(false)
        }
    );
}

/// A catalog that returns one fixed outcome and counts every fetch.
#[derive(Clone)]
struct CountingCatalog {
    outcome: CatalogOutcome,
    calls: Arc<AtomicUsize>,
}

impl CountingCatalog {
    fn new(outcome: CatalogOutcome) -> Self {
        Self {
            outcome,
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl ModelCatalog for CountingCatalog {
    fn fetch<'a>(
        &'a self,
        _provider: &'a ProviderConfig,
        _model: &'a str,
        _etag: Option<&'a str>,
        _credential: Option<&CredentialHandle>,
    ) -> SeamFuture<'a, CatalogOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let outcome = self.outcome.clone();
        Box::pin(async move { outcome })
    }
}

/// A catalog that answers from a fixed queue, then reports `Unavailable`.
#[derive(Clone)]
struct QueueCatalog {
    outcomes: Arc<Mutex<VecDeque<CatalogOutcome>>>,
    calls: Arc<AtomicUsize>,
}

impl QueueCatalog {
    fn new(outcomes: Vec<CatalogOutcome>) -> Self {
        Self {
            outcomes: Arc::new(Mutex::new(outcomes.into())),
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl ModelCatalog for QueueCatalog {
    fn fetch<'a>(
        &'a self,
        _provider: &'a ProviderConfig,
        _model: &'a str,
        _etag: Option<&'a str>,
        _credential: Option<&CredentialHandle>,
    ) -> SeamFuture<'a, CatalogOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let outcome = self
            .outcomes
            .lock()
            .ok()
            .and_then(|mut queue| queue.pop_front())
            .unwrap_or(CatalogOutcome::Unavailable);
        Box::pin(async move { outcome })
    }
}

fn catalog_limits(context_window: u32) -> CatalogModelLimits {
    CatalogModelLimits {
        context_window: Some(context_window),
        ..CatalogModelLimits::default()
    }
}

fn route() -> ModelRoute {
    ModelRoute::new("p", "https://api.example.com/v1", "m", None)
}

fn provider(context_window: u32) -> ProviderConfig {
    ProviderConfig {
        provider_id: "p".into(),
        kind: "openai_compatible".into(),
        base_url: "https://api.example.com/v1".into(),
        models: vec![ModelSpec {
            model: "m".into(),
            label: None,
            context_window,
            max_output_tokens: 8192,
            capabilities: None,
            reasoning: None,
        }],
        secret_ref: None,
        oauth: None,
        native_compaction: None,
        compat: Default::default(),
        timeouts: Default::default(),
        retry: Default::default(),
    }
}

fn headers_with_etag(etag: &str) -> ObservedHeaders {
    ObservedHeaders {
        context_window: None,
        max_completion_tokens: None,
        models_etag: Some(etag.to_string()),
        invalid: Vec::new(),
    }
}

fn temp_path() -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::SeqCst);
    // Include the clock so a recycled process id cannot read a cache document
    // a previous run left under the same name.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    std::env::temp_dir().join(format!(
        "rsia-model-limits-{}-{counter}-{nanos}.json",
        std::process::id()
    ))
}
