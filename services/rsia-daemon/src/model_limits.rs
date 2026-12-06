//! The daemon's resolved model-limit cache (spec 32.1 §3.4, §3.5, §3.8).
//!
//! [`ModelLimitsService`] owns `~/.rsia/cache/model_limits.json`. It decides
//! when a catalog read is worth making, merges configuration, catalog, and
//! observed headers through [`resolve_model_limits`], and persists the result
//! per route. A broken cache or a failed catalog read never fails a turn: the
//! service falls back to configuration and the conservative family window.
//!
//! The cache is loaded lazily on first use. The mutex is never held across the
//! catalog `await`: the service snapshots the entry, releases the lock, awaits,
//! then re-locks and re-reads before merging.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use rsia_core::config::{
    CatalogCapabilities, CatalogTrust, ModelSpec, ProviderConfig, ProviderKind,
};
use rsia_core::context::model_limits::{
    CacheEntry, CatalogDiagnostic, CatalogFailureKind, CatalogModelLimits, CatalogStatus,
    LimitsInput, ModelCalibration, ModelCalibrationCell, ModelCalibrationSink, ModelLimitSource,
    ModelLimits, ModelLimitsCache, ModelLimitsObserver, ModelRoute, ObservedHeaders,
    classify_endpoint, default_context_window, default_output_tokens, resolve_model_limits,
};
use rsia_extension::CredentialHandle;
use rsia_provider::catalog::{CatalogOutcome, ModelCatalog};
use rsia_storage::paths::PlatformFs;

/// The positive catalog TTL: a successful read is reused for five minutes.
const POSITIVE_TTL_MS: u64 = 300_000;
/// A missing or unreadable catalog entry is cached for a day.
const NO_FIELDS_TTL_MS: u64 = 86_400_000;
/// A rejected credential is retried after a minute.
const UNAUTHORIZED_TTL_MS: u64 = 60_000;
/// A timeout or server failure backs off for five minutes.
const UNAVAILABLE_TTL_MS: u64 = 300_000;

/// One route's resolved limits, calibration, catalog outcome, and diagnostics.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelLimitsResolution {
    /// The limits a turn freezes.
    pub limits: ModelLimits,
    /// The route's usage calibration.
    pub calibration: ModelCalibration,
    /// How the catalog resolution ended.
    pub catalog_status: CatalogStatus,
    /// The catalog capabilities cached for this route.
    pub catalog_capabilities: CatalogCapabilities,
    /// Every merge conflict the resolver observed.
    pub diagnostics: Vec<CatalogDiagnostic>,
    /// The provider the resolution was made for.
    pub provider_id: String,
    /// The model the resolution was made for.
    pub model: String,
    /// The turn configuration generation the prefetch resolved against.
    ///
    /// The sync paths leave this `None`; only turn-start prefetch knows the
    /// generation it read, and the start path uses it to reject a resolution
    /// that a configuration change made stale.
    pub config_generation: Option<u64>,
}

impl ModelLimitsResolution {
    /// Attaches the configuration generation this resolution was made against.
    #[must_use]
    pub fn with_config_generation(mut self, generation: u64) -> Self {
        self.config_generation = Some(generation);
        self
    }
}

/// The process-wide model-limit cache and its optional catalog seam.
pub struct ModelLimitsService {
    inner: Arc<Inner>,
    catalog: Option<Arc<dyn ModelCatalog>>,
}

/// The persisted state shared with calibration sinks.
struct Inner {
    path: PathBuf,
    state: Mutex<CacheState>,
}

/// The lazily loaded cache document.
struct CacheState {
    document: ModelLimitsCache,
    loaded: bool,
}

/// A calibration sink that writes back into one route's cache entry.
struct CacheCalibrationSink {
    inner: Arc<Inner>,
    route: ModelRoute,
}

impl ModelLimitsService {
    /// Builds a service over the cache path and an optional catalog.
    ///
    /// The catalog is optional because a provider may be configured without a
    /// metadata endpoint; reads are then reported as [`CatalogStatus::Disabled`].
    #[must_use]
    pub fn new(path: PathBuf, catalog: Option<Arc<dyn ModelCatalog>>) -> Self {
        Self {
            inner: Arc::new(Inner {
                path,
                state: Mutex::new(CacheState {
                    document: ModelLimitsCache::empty(),
                    loaded: false,
                }),
            }),
            catalog,
        }
    }

    /// Resolves one route, reading the catalog when the cache says it is due.
    ///
    /// The lock is released before the catalog await and re-acquired before
    /// merging, so a concurrent turn cannot deadlock or be lost.
    pub async fn resolve(
        &self,
        route: &ModelRoute,
        provider: &ProviderConfig,
        model: &str,
        credential: Option<&CredentialHandle>,
        now_ms: u64,
    ) -> ModelLimitsResolution {
        let available = self.catalog_available(provider);
        let (needed, etag) = {
            let mut state = lock_state(&self.inner.state);
            ensure_loaded(&self.inner.path, &mut state);
            let entry = state.document.get(route);
            (
                available && fetch_needed(entry, now_ms),
                entry.and_then(|entry| entry.etag.clone()),
            )
        };

        let outcome = if needed {
            match self.catalog.as_deref() {
                Some(catalog) => Some(
                    catalog
                        .fetch(provider, model, etag.as_deref(), credential)
                        .await,
                ),
                None => None,
            }
        } else {
            None
        };

        let mut state = lock_state(&self.inner.state);
        ensure_loaded(&self.inner.path, &mut state);
        let had_entry = state.document.entries.contains_key(&route.key());
        let entry = state.document.entries.entry(route.key()).or_default();
        let catalog_status = match outcome {
            Some(outcome) => apply_outcome(entry, &outcome, now_ms),
            None => cached_status(available, had_entry.then_some(&*entry), now_ms),
        };
        let (limits, diagnostics) = merge_entry(entry, provider, model);
        let calibration = entry.calibration();
        let catalog_capabilities = entry.capabilities;
        persist(&self.inner.path, &state.document);

        ModelLimitsResolution {
            limits,
            calibration,
            catalog_status,
            catalog_capabilities,
            diagnostics,
            provider_id: route.provider_id.clone(),
            model: route.model.clone(),
            config_generation: None,
        }
    }

    /// Performs the same merge without any network access.
    ///
    /// This is the synchronous turn-start path used when no prefetch ran.
    pub fn resolve_cached(
        &self,
        route: &ModelRoute,
        provider: &ProviderConfig,
        model: &str,
        now_ms: u64,
    ) -> ModelLimitsResolution {
        let available = self.catalog_available(provider);
        let mut state = lock_state(&self.inner.state);
        ensure_loaded(&self.inner.path, &mut state);
        let had_entry = state.document.entries.contains_key(&route.key());
        let entry = state.document.entries.entry(route.key()).or_default();
        let catalog_status = cached_status(available, had_entry.then_some(&*entry), now_ms);
        let (limits, diagnostics) = merge_entry(entry, provider, model);
        let calibration = entry.calibration();
        let catalog_capabilities = entry.capabilities;
        persist(&self.inner.path, &state.document);

        ModelLimitsResolution {
            limits,
            calibration,
            catalog_status,
            catalog_capabilities,
            diagnostics,
            provider_id: route.provider_id.clone(),
            model: route.model.clone(),
            config_generation: None,
        }
    }

    /// Whether the next [`Self::resolve`] would read the catalog.
    ///
    /// Turn-start prefetch uses this to avoid resolving a credential that the
    /// cache makes unnecessary.
    #[must_use]
    pub fn needs_fetch(&self, route: &ModelRoute, now_ms: u64) -> bool {
        if self.catalog.is_none() {
            return false;
        }
        let mut state = lock_state(&self.inner.state);
        ensure_loaded(&self.inner.path, &mut state);
        fetch_needed(state.document.get(route), now_ms)
    }

    /// The capabilities cached for a route, when the catalog named one.
    ///
    /// Both a named capability and a named denial are returned
    /// (`vision: Some(true)` and `vision: Some(false)`); only a cache entry
    /// that never received a capability field yields `None`.
    ///
    /// Reads only the local cache: no network access, so a cold route simply
    /// offers nothing and the resolver falls back to configuration and the
    /// kind default.
    #[must_use]
    pub fn catalog_capabilities(&self, route: &ModelRoute) -> Option<CatalogCapabilities> {
        let mut state = lock_state(&self.inner.state);
        ensure_loaded(&self.inner.path, &mut state);
        let entry = state.document.get(route)?;
        (!entry.capabilities.is_empty()).then_some(entry.capabilities)
    }

    /// Stores the limit headers one provider response carried for this route.
    ///
    /// A changed model-list ETag forces exactly one refresh on the next
    /// resolution. Limits are not re-resolved here.
    pub fn observe_headers(&self, route: &ModelRoute, headers: ObservedHeaders) {
        let mut state = lock_state(&self.inner.state);
        ensure_loaded(&self.inner.path, &mut state);
        let entry = state.document.entries.entry(route.key()).or_default();
        if headers.context_window.is_some() {
            entry.header_context_window = headers.context_window;
        }
        if headers.max_completion_tokens.is_some() {
            entry.header_max_completion_tokens = headers.max_completion_tokens;
        }
        if let Some(etag) = headers.models_etag {
            // Force only on a real two-sided observation: a stored catalog ETag
            // that changed, or a previously seen header ETag that changed.
            // Seeing a header for the first time is not evidence the catalog
            // moved, so it must not bypass the negative backoff every turn.
            let changed = match entry.etag.as_deref() {
                Some(saved) => saved != etag,
                None => entry
                    .models_etag_seen
                    .as_deref()
                    .is_some_and(|seen| seen != etag),
            };
            if changed {
                entry.force_catalog_refresh = true;
            }
            entry.models_etag_seen = Some(etag);
        }
        for name in headers.invalid {
            tracing::debug!(header = name, "ignoring unusable model-limit header");
        }
    }

    /// Builds the per-turn calibration cell for one route.
    ///
    /// The cell starts from the supplied calibration and writes every
    /// successful sample back into the same cache entry.
    #[must_use]
    pub fn calibration_cell(
        &self,
        route: &ModelRoute,
        calibration: ModelCalibration,
    ) -> Arc<ModelCalibrationCell> {
        let sink = CacheCalibrationSink {
            inner: Arc::clone(&self.inner),
            route: route.clone(),
        };
        Arc::new(ModelCalibrationCell::with_sink(calibration, Arc::new(sink)))
    }

    /// Whether this provider has a catalog path the service can read.
    fn catalog_available(&self, provider: &ProviderConfig) -> bool {
        self.catalog.is_some() && ProviderKind::parse(&provider.kind).is_some()
    }
}

impl ModelLimitsObserver for ModelLimitsService {
    fn observe_headers(&self, route: &ModelRoute, headers: ObservedHeaders) {
        ModelLimitsService::observe_headers(self, route, headers);
    }
}

impl ModelCalibrationSink for CacheCalibrationSink {
    fn persist(&self, calibration: &ModelCalibration) {
        let mut state = lock_state(&self.inner.state);
        ensure_loaded(&self.inner.path, &mut state);
        let entry = state.document.entries.entry(self.route.key()).or_default();
        entry.observed_input_min = calibration.observed_input_min;
        entry.observed_input_max = calibration.observed_input_max;
        entry.estimate_ratio = calibration.estimate_ratio;
        entry.samples = calibration.samples;
        entry.observed_at = Some(now_millis());
        persist(&self.inner.path, &state.document);
    }
}

/// The configuration values one model declares.
struct ConfigValues {
    window: Option<u32>,
    max_output_tokens: u32,
    catalog_trust: CatalogTrust,
    output_counts_in_window: bool,
}

/// Reads the configuration half of the merge for one model.
fn config_values(provider: &ProviderConfig, model: &str) -> ConfigValues {
    let spec = provider.models.iter().find(|spec| spec.model == model);
    ConfigValues {
        window: spec.and_then(ModelSpec::declared_window),
        max_output_tokens: spec.and_then(ModelSpec::declared_output).unwrap_or(0),
        catalog_trust: provider.compat.catalog_trust,
        output_counts_in_window: provider.compat.output_counts_in_window,
    }
}

/// Merges the cached raw sources into the resolved fields and returns the
/// limits plus the resolver's diagnostics.
///
/// A changed configuration window discards calibration, because the old
/// samples were measured against a different claim. The route key already
/// separates base URL, model, and account changes.
fn merge_entry(
    entry: &mut CacheEntry,
    provider: &ProviderConfig,
    model: &str,
) -> (ModelLimits, Vec<CatalogDiagnostic>) {
    let config = config_values(provider, model);
    if entry.config_window != config.window {
        entry.observed_input_min = None;
        entry.observed_input_max = None;
        entry.estimate_ratio = 1.0;
        entry.samples = 0;
    }
    entry.config_window = config.window;

    let catalog = entry_catalog(entry);
    let header = entry_header(entry);
    let endpoint_family = classify_endpoint(&provider.base_url);
    let input = LimitsInput {
        model,
        config_window: config.window.unwrap_or(0),
        config_max_output_tokens: config.max_output_tokens,
        catalog: catalog.as_ref(),
        catalog_trust: config.catalog_trust,
        output_counts_in_window: config.output_counts_in_window,
        header: header.as_ref(),
        endpoint_family,
    };

    let (limits, diagnostics) = match resolve_model_limits(input) {
        Ok(outcome) => (outcome.limits, outcome.diagnostics),
        Err(error) => {
            tracing::warn!(
                model,
                error = %error,
                "model limits are unusable; keeping a conservative fallback"
            );
            (
                fallback_limits(
                    config
                        .window
                        .unwrap_or_else(|| default_context_window(model, endpoint_family)),
                    config.max_output_tokens,
                ),
                Vec::new(),
            )
        }
    };

    entry.model_max_output_tokens = limits.model_max_output_tokens;
    entry.turn_output_reservation = limits.turn_output_reservation;
    entry.max_input_tokens = limits.max_input_tokens;
    entry.output_counts_in_window = limits.output_counts_in_window;
    entry.input_limit = limits.input_limit;
    entry.window_source = limits.window_source;
    entry.input_source = limits.input_source;
    entry.source = ModelLimitSource::aggregate(limits.window_source, limits.input_source);
    entry.fallback = limits.fallback;
    entry.endpoint_family = endpoint_family;

    for diagnostic in &diagnostics {
        tracing::debug!(
            model,
            diagnostic = diagnostic.as_str(),
            "model-limit merge conflict"
        );
    }

    (limits, diagnostics)
}

/// The raw catalog fields an entry still carries.
fn entry_catalog(entry: &CacheEntry) -> Option<CatalogModelLimits> {
    if entry.catalog_window.is_none()
        && entry.catalog_max_input_tokens.is_none()
        && entry.catalog_max_completion_tokens.is_none()
    {
        return None;
    }
    Some(CatalogModelLimits {
        context_window: entry.catalog_window,
        max_input_tokens: entry.catalog_max_input_tokens,
        max_completion_tokens: entry.catalog_max_completion_tokens,
    })
}

/// The raw header fields an entry still carries.
fn entry_header(entry: &CacheEntry) -> Option<ObservedHeaders> {
    if entry.header_context_window.is_none() && entry.header_max_completion_tokens.is_none() {
        return None;
    }
    Some(ObservedHeaders {
        context_window: entry.header_context_window,
        max_completion_tokens: entry.header_max_completion_tokens,
        models_etag: None,
        invalid: Vec::new(),
    })
}

/// A conservative fallback used only when the resolver rejects the inputs.
///
/// The caller resolves an unset window with the same static helpers the
/// resolver uses, so the fallback agrees with the success path on which
/// static window applies to a model.
///
/// Invariant: `window` is made positive before subtraction and `output` is
/// clamped to at most the window, so the final subtraction cannot underflow.
/// A zero `configured_output` means "unset", so the static formula supplies
/// the ceiling instead of collapsing to a single token.
fn fallback_limits(window: u32, configured_output: u32) -> ModelLimits {
    let window = window.max(1);
    let output = if configured_output > 0 {
        configured_output.clamp(1, window)
    } else {
        default_output_tokens(window).clamp(1, window)
    };
    ModelLimits {
        context_window: window,
        model_max_output_tokens: output,
        max_input_tokens: None,
        output_counts_in_window: true,
        turn_output_reservation: output,
        input_limit: window - output,
        window_source: ModelLimitSource::Static,
        input_source: ModelLimitSource::Static,
        fallback: true,
    }
}

/// Applies one catalog outcome to the entry and returns its status.
fn apply_outcome(entry: &mut CacheEntry, outcome: &CatalogOutcome, now_ms: u64) -> CatalogStatus {
    let had_catalog = has_catalog_facts(entry);
    entry.force_catalog_refresh = false;
    match outcome {
        CatalogOutcome::Updated {
            limits,
            capabilities,
            etag,
        } => {
            entry.catalog_window = limits.context_window;
            entry.catalog_max_input_tokens = limits.max_input_tokens;
            entry.catalog_max_completion_tokens = limits.max_completion_tokens;
            // A response that named no capability (Ollama's `/api/ps`
            // short-circuit, or a `/models` entry without a modality field)
            // says nothing about the capability learned earlier; keep it.
            if !capabilities.is_empty() {
                entry.capabilities = *capabilities;
            }
            entry.etag = etag.clone();
            entry.catalog_fetched_at = Some(now_ms);
            entry.negative_until = None;
            entry.negative_kind = None;
            CatalogStatus::Fresh
        }
        CatalogOutcome::NotModified => {
            entry.catalog_fetched_at = Some(now_ms);
            entry.negative_until = None;
            entry.negative_kind = None;
            CatalogStatus::Revalidated
        }
        CatalogOutcome::NoFields => {
            tracing::debug!("model catalog reported no usable fields; negative-caching the miss");
            set_negative(
                entry,
                now_ms,
                NO_FIELDS_TTL_MS,
                CatalogFailureKind::NoFields,
            );
            if had_catalog {
                CatalogStatus::Stale
            } else {
                CatalogStatus::Miss
            }
        }
        CatalogOutcome::Unauthorized => {
            tracing::debug!("model catalog rejected the credential; backing off");
            set_negative(
                entry,
                now_ms,
                UNAUTHORIZED_TTL_MS,
                CatalogFailureKind::Unauthorized,
            );
            if had_catalog {
                CatalogStatus::Stale
            } else {
                CatalogStatus::Error
            }
        }
        CatalogOutcome::Unavailable => {
            tracing::debug!("model catalog is unavailable; backing off");
            set_negative(
                entry,
                now_ms,
                UNAVAILABLE_TTL_MS,
                CatalogFailureKind::Unavailable,
            );
            if had_catalog {
                CatalogStatus::Stale
            } else {
                CatalogStatus::Error
            }
        }
    }
}

/// Records a negative-cache window for one failure class.
fn set_negative(entry: &mut CacheEntry, now_ms: u64, ttl_ms: u64, kind: CatalogFailureKind) {
    entry.negative_until = Some(now_ms.saturating_add(ttl_ms));
    entry.negative_kind = Some(kind);
}

/// Whether this entry requires a catalog read now.
///
/// The order is forced refresh, positive TTL, then the negative window.
fn fetch_needed(entry: Option<&CacheEntry>, now_ms: u64) -> bool {
    let Some(entry) = entry else {
        return true;
    };
    if entry.force_catalog_refresh {
        return true;
    }
    if let Some(fetched_at) = entry.catalog_fetched_at
        && now_ms < fetched_at.saturating_add(POSITIVE_TTL_MS)
    {
        return false;
    }
    if entry.negative_until.is_some_and(|until| now_ms < until) {
        return false;
    }
    true
}

/// The status of a cached entry when no read was made.
///
/// `catalog_status` reports whether the shared catalog entry is usable, so it
/// covers capabilities too: an entry that holds only capabilities is still a
/// catalog answer, even while `model_window_source` remains `Config`.
fn cached_status(
    catalog_available: bool,
    entry: Option<&CacheEntry>,
    now_ms: u64,
) -> CatalogStatus {
    if !catalog_available {
        return CatalogStatus::Disabled;
    }
    let Some(entry) = entry else {
        return CatalogStatus::NotConfigured;
    };
    let had_catalog = has_catalog_facts(entry);
    if entry.negative_until.is_some_and(|until| now_ms < until) {
        return if had_catalog {
            CatalogStatus::Stale
        } else {
            negative_status(entry.negative_kind)
        };
    }
    let Some(fetched_at) = entry.catalog_fetched_at else {
        return if had_catalog {
            CatalogStatus::Stale
        } else {
            CatalogStatus::NotConfigured
        };
    };
    if now_ms < fetched_at.saturating_add(POSITIVE_TTL_MS) && had_catalog {
        CatalogStatus::Fresh
    } else if had_catalog {
        CatalogStatus::Stale
    } else {
        CatalogStatus::NotConfigured
    }
}

/// Whether the entry holds any catalog fact, window or capability.
fn has_catalog_facts(entry: &CacheEntry) -> bool {
    entry_catalog(entry).is_some() || !entry.capabilities.is_empty()
}

/// Maps a cached failure class to its reported status.
fn negative_status(kind: Option<CatalogFailureKind>) -> CatalogStatus {
    match kind {
        Some(CatalogFailureKind::NoFields) => CatalogStatus::Miss,
        Some(CatalogFailureKind::Unauthorized | CatalogFailureKind::Unavailable) | None => {
            CatalogStatus::Error
        }
    }
}

/// Loads the document on first use.
///
/// A missing file is an empty document. A corrupt, unreadable, or non-v2 file
/// is logged and also becomes an empty document: the cache is rebuilt instead
/// of failing the turn.
fn ensure_loaded(path: &Path, state: &mut CacheState) {
    if state.loaded {
        return;
    }
    state.loaded = true;
    match std::fs::read(path) {
        Ok(bytes) => match ModelLimitsCache::parse(&bytes) {
            Some(document) => state.document = document,
            None => {
                tracing::warn!(path = %path.display(), "ignoring unusable model-limit cache");
                state.document = ModelLimitsCache::empty();
            }
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "cannot read model-limit cache");
        }
    }
}

/// Writes the document through the storage layer's atomic writer.
///
/// Every failure is logged and swallowed: cache persistence never fails a turn.
fn persist(path: &Path, document: &ModelLimitsCache) {
    let bytes = match document.encode() {
        Ok(bytes) => bytes,
        Err(error) => {
            tracing::warn!(%error, "cannot encode model-limit cache");
            return;
        }
    };
    if let Some(parent) = path.parent()
        && let Err(error) = std::fs::create_dir_all(parent)
    {
        tracing::warn!(path = %parent.display(), %error, "cannot create cache directory");
        return;
    }
    if let Err(error) = PlatformFs::write_atomic(path, &bytes) {
        tracing::warn!(path = %path.display(), %error, "cannot replace model-limit cache");
    }
}

/// Locks the cache state, recovering from a poisoned lock.
///
/// The guarded value is a plain document; an earlier panic cannot leave it
/// inconsistent, so recovery keeps the daemon serving.
fn lock_state(state: &Mutex<CacheState>) -> MutexGuard<'_, CacheState> {
    match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// The current Unix time in milliseconds, or zero before the epoch.
fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            elapsed.as_millis().min(u128::from(u64::MAX)) as u64
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_output_uses_the_static_formula_when_config_is_unset() {
        let unset = fallback_limits(8_192, 0);
        assert_eq!(unset.model_max_output_tokens, 4_096);
        assert_eq!(unset.turn_output_reservation, 4_096);
        assert_eq!(unset.input_limit, 4_096);

        let explicit = fallback_limits(8_192, 2_048);
        assert_eq!(explicit.model_max_output_tokens, 2_048);
        assert_eq!(explicit.input_limit, 6_144);
    }
}
