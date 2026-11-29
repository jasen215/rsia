//! Response-header observation and the per-turn calibration cell.
//!
//! The provider calls [`ModelLimitsObserver::observe_headers`] for every
//! response. The turn holds one [`ModelCalibrationCell`], reads it with
//! [`ModelCalibrationCell::snapshot`], and records successful usage through it.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use super::cache::ModelRoute;
use super::types::{ModelCalibration, ObservedHeaders};

/// Receives the limit-related headers of every provider response.
pub trait ModelLimitsObserver: Send + Sync {
    /// Observes one response's headers for this route.
    fn observe_headers(&self, route: &ModelRoute, headers: ObservedHeaders);
}

/// Persists calibration after a successful call.
pub trait ModelCalibrationSink: Send + Sync {
    /// Writes the calibration for the sink's route.
    fn persist(&self, calibration: &ModelCalibration);
}

/// The mutable calibration one turn shares, plus an optional persistence sink.
///
/// A detached cell keeps calibration in memory only; a cell with a sink writes
/// every successful sample back to the cache through it.
pub struct ModelCalibrationCell {
    calibration: Mutex<ModelCalibration>,
    sink: Option<Arc<dyn ModelCalibrationSink>>,
}

impl ModelCalibrationCell {
    /// A cell that never persists.
    #[must_use]
    pub fn detached(calibration: ModelCalibration) -> Self {
        Self {
            calibration: Mutex::new(calibration),
            sink: None,
        }
    }

    /// A cell that persists every successful sample through `sink`.
    #[must_use]
    pub fn with_sink(calibration: ModelCalibration, sink: Arc<dyn ModelCalibrationSink>) -> Self {
        Self {
            calibration: Mutex::new(calibration),
            sink: Some(sink),
        }
    }

    /// The current calibration.
    #[must_use]
    pub fn snapshot(&self) -> ModelCalibration {
        self.lock().clone()
    }

    /// Records one successful call and persists it when a sink is attached.
    ///
    /// The sink runs after the lock is released, so a sink that reads the same
    /// cell cannot deadlock.
    pub fn record_success(&self, prompt_tokens_total: u64, preflight_estimate: u64) {
        let calibration = {
            let mut guard = self.lock();
            guard.record_success(prompt_tokens_total, preflight_estimate);
            guard.clone()
        };
        if let Some(sink) = &self.sink {
            sink.persist(&calibration);
        }
    }

    /// Locks the calibration, recovering from a poisoned lock.
    ///
    /// The guarded value is a plain `ModelCalibration`, so an earlier panic
    /// cannot leave it inconsistent; recovery keeps the turn going.
    fn lock(&self) -> MutexGuard<'_, ModelCalibration> {
        match self.calibration.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

impl fmt::Debug for ModelCalibrationCell {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ModelCalibrationCell")
            .field("calibration", &self.snapshot())
            .field("has_sink", &self.sink.is_some())
            .finish()
    }
}
