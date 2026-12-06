//! Model context limits and usage calibration (spec 32.1).
//!
//! This module is pure: it defines the resolved limits a turn freezes, the
//! per-route calibration learned from successful usage, the merge of
//! configuration, catalog, and headers, and the diagnostic projection of both.
//! Provider and persistence wiring lives elsewhere.

mod cache;
mod family;
mod observe;
mod resolve;
mod types;

pub use cache::{
    CacheEntry, CatalogFailureKind, MODEL_LIMITS_CACHE_VERSION, ModelLimitsCache, ModelRoute,
    account_fingerprint, normalize_base_url,
};
pub use family::{default_context_window, default_output_tokens};
pub use observe::{ModelCalibrationCell, ModelCalibrationSink, ModelLimitsObserver};
pub use resolve::{
    CatalogDiagnostic, CatalogModelLimits, EndpointFamily, LimitsInput, LimitsOutcome, MAX_WINDOW,
    MIN_HEADER_WINDOW, classify_endpoint, host_of, resolve_model_limits,
};
pub use types::{
    CatalogStatus, ModelCalibration, ModelLimitDiagnostics, ModelLimitSource, ModelLimits,
    ObservedHeaders,
};
