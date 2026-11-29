//! The resolved model limits, usage calibration, and their diagnostics.

use serde::{Deserialize, Serialize};

use crate::config::CapabilitySource;

/// Where a resolved window or input limit came from.
///
/// [`ModelLimitSource::Mixed`] is only produced by the cache aggregate `source`
/// field; it is never a `window_source` or `input_source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelLimitSource {
    /// An explicit configuration declaration.
    #[default]
    Config,
    /// The provider's model catalog.
    Catalog,
    /// A provider response header.
    Header,
    /// A conservative built-in default.
    Static,
    /// The aggregate of differing window and input sources.
    Mixed,
}

impl ModelLimitSource {
    /// The wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Catalog => "catalog",
            Self::Header => "header",
            Self::Static => "static",
            Self::Mixed => "mixed",
        }
    }

    /// The aggregate source stored in the cache: the shared source when the
    /// window and input sources agree, [`Self::Mixed`] when they differ.
    ///
    /// `mixed` is only ever an aggregate; it is never a window or input source.
    #[must_use]
    pub fn aggregate(window: Self, input: Self) -> Self {
        if window == input { window } else { Self::Mixed }
    }
}

/// The outcome of an attempted model-catalog resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogStatus {
    /// No catalog endpoint is configured for this provider.
    #[default]
    NotConfigured,
    /// The catalog was fetched this turn.
    Fresh,
    /// A conditional request confirmed the cached catalog.
    Revalidated,
    /// The cached catalog was used without a successful refresh.
    Stale,
    /// The catalog endpoint reported the model as missing.
    Miss,
    /// The catalog request failed.
    Error,
    /// Catalog reads are disabled for this provider.
    Disabled,
}

impl CatalogStatus {
    /// The wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotConfigured => "not_configured",
            Self::Fresh => "fresh",
            Self::Revalidated => "revalidated",
            Self::Stale => "stale",
            Self::Miss => "miss",
            Self::Error => "error",
            Self::Disabled => "disabled",
        }
    }
}

/// The limits a turn freezes for its model calls.
///
/// `input_limit` is the turn-level ceiling computed from
/// `turn_output_reservation`; each model call reclaims output it did not
/// reserve through [`ModelLimits::call_input_limit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelLimits {
    /// The model's full context window.
    pub context_window: u32,
    /// The model's maximum output tokens.
    pub model_max_output_tokens: u32,
    /// The merged catalog input cap, when one applies.
    pub max_input_tokens: Option<u32>,
    /// Whether output tokens count against `context_window`. Defaults to true.
    pub output_counts_in_window: bool,
    /// The largest output any model call in this turn may reserve.
    pub turn_output_reservation: u32,
    /// The turn-level input ceiling, for UI and compaction.
    pub input_limit: u32,
    /// Where `context_window` came from.
    pub window_source: ModelLimitSource,
    /// Where the input limit came from.
    pub input_source: ModelLimitSource,
    /// Whether a conservative default was used.
    pub fallback: bool,
}

impl ModelLimits {
    /// Builds limits from configured values alone, for restored payloads that
    /// predate frozen limits.
    #[must_use]
    pub fn from_config(context_window: u32, model_max_output_tokens: u32) -> Self {
        Self {
            context_window,
            model_max_output_tokens,
            max_input_tokens: None,
            output_counts_in_window: true,
            turn_output_reservation: model_max_output_tokens,
            input_limit: context_window.saturating_sub(model_max_output_tokens),
            window_source: ModelLimitSource::Config,
            input_source: ModelLimitSource::Config,
            fallback: false,
        }
    }

    /// The input ceiling for one model call.
    ///
    /// A catalog input cap already excludes output, so it is returned without
    /// subtracting the reservation again. When output is not part of the
    /// window, the whole window is available to input. Otherwise the call's own
    /// reservation is subtracted, falling back to the turn reservation when the
    /// call reserves nothing.
    #[must_use]
    pub fn call_input_limit(&self, reserved_output_tokens: u32) -> u32 {
        if let Some(cap) = self.max_input_tokens {
            return self.context_window.min(cap);
        }
        if !self.output_counts_in_window {
            return self.context_window;
        }
        let reserved = if reserved_output_tokens > 0 {
            reserved_output_tokens
        } else {
            self.turn_output_reservation
        };
        self.context_window.saturating_sub(reserved)
    }
}

/// What successful usage actually consumed, per route.
///
/// The observed bounds are diagnostic only; they never change the resolved
/// window. `estimate_ratio` tracks how far the local preflight estimate is from
/// the provider's reported prompt tokens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelCalibration {
    /// The smallest observed successful prompt token count.
    pub observed_input_min: Option<u32>,
    /// The largest observed successful prompt token count.
    pub observed_input_max: Option<u32>,
    /// The EMA of `actual / estimated`, initialized to 1.0 and clamped.
    pub estimate_ratio: f64,
    /// How many successful samples fed the EMA.
    pub samples: u32,
}

impl Default for ModelCalibration {
    fn default() -> Self {
        Self {
            observed_input_min: None,
            observed_input_max: None,
            estimate_ratio: 1.0,
            samples: 0,
        }
    }
}

impl ModelCalibration {
    /// Records a successful call whose prompt usage is known.
    ///
    /// A zero prompt total is not a measurement: it means the provider
    /// reported no usage, not that the turn sent no tokens. A zero preflight
    /// estimate carries no ratio information and is ignored the same way.
    /// Oversized token counts saturate at `u32::MAX` so the diagnostic bounds
    /// keep an operand.
    pub fn record_success(&mut self, prompt_tokens_total: u64, preflight_estimate: u64) {
        if prompt_tokens_total == 0 || preflight_estimate == 0 {
            return;
        }
        let observed = u32::try_from(prompt_tokens_total).unwrap_or(u32::MAX);
        self.observed_input_min = Some(
            self.observed_input_min
                .map_or(observed, |minimum| minimum.min(observed)),
        );
        self.observed_input_max = Some(
            self.observed_input_max
                .map_or(observed, |maximum| maximum.max(observed)),
        );

        let ratio = prompt_tokens_total as f64 / preflight_estimate as f64;
        self.estimate_ratio = (0.8 * self.estimate_ratio + 0.2 * ratio).clamp(0.5, 2.0);
        self.samples = self.samples.saturating_add(1);
    }

    /// The multiplier applied to a preflight estimate.
    ///
    /// During cold start the factor never shrinks below 1.0; after three
    /// samples it may shrink, but no further than 0.8.
    #[must_use]
    pub fn estimate_factor(&self) -> f64 {
        let raised = self.estimate_ratio * 1.05;
        if self.samples < 3 {
            raised.max(1.0)
        } else {
            raised.clamp(0.8, 2.0)
        }
    }

    /// Whether observed usage exceeded the resolved window.
    #[must_use]
    pub fn observed_above_window(&self, window: u32) -> bool {
        self.observed_input_max
            .is_some_and(|maximum| maximum > window)
    }
}

/// The limit-related keys of the `context.built` event.
///
/// The event's legacy `model_limit_source` key is projected from
/// `model_input_source`; it has no separate field here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelLimitDiagnostics {
    /// The resolved context window.
    pub model_context_window: u32,
    /// The turn-level input ceiling.
    pub model_input_limit: u32,
    /// The turn-level output reservation.
    pub model_output_reservation: u32,
    /// Where the window came from.
    pub model_window_source: ModelLimitSource,
    /// Where the input limit came from.
    pub model_input_source: ModelLimitSource,
    /// The calibration EMA.
    pub estimate_ratio: f64,
    /// The calibration multiplier.
    pub estimate_factor: f64,
    /// Whether a conservative default was used.
    pub fallback: bool,
    /// Whether observed usage exceeded the window.
    pub observed_above_window: bool,
    /// The catalog resolution outcome.
    pub catalog_status: CatalogStatus,
    /// Where the vision capability came from (p32.6).
    #[serde(default)]
    pub model_capability_vision_source: CapabilitySource,
}

impl ModelLimitDiagnostics {
    /// Projects resolved limits and calibration into event diagnostics.
    #[must_use]
    pub fn new(
        limits: &ModelLimits,
        calibration: &ModelCalibration,
        catalog_status: CatalogStatus,
        vision_source: CapabilitySource,
    ) -> Self {
        Self {
            model_context_window: limits.context_window,
            model_input_limit: limits.input_limit,
            model_output_reservation: limits.turn_output_reservation,
            model_window_source: limits.window_source,
            model_input_source: limits.input_source,
            estimate_ratio: calibration.estimate_ratio,
            estimate_factor: calibration.estimate_factor(),
            fallback: limits.fallback,
            observed_above_window: calibration.observed_above_window(limits.context_window),
            catalog_status,
            model_capability_vision_source: vision_source,
        }
    }
}

/// Values parsed from one provider response's limit headers.
///
/// The resolver consumes this before the observer trait exists, so it is
/// defined with the types rather than with the cache. `invalid` names the
/// headers that were present but could not be used.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObservedHeaders {
    /// The reported context window, when present and in range.
    pub context_window: Option<u32>,
    /// The reported maximum completion tokens, when present and in range.
    pub max_completion_tokens: Option<u32>,
    /// The model catalog ETag reported by the response.
    pub models_etag: Option<String>,
    /// Header names that were present but unusable.
    pub invalid: Vec<&'static str>,
}
