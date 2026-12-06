//! The one projection of configured model limits for display (spec 225 §3.5).
//!
//! A turn freezes the authoritative limits from the catalog and response
//! headers; this module answers the narrower question the catalogue and UI
//! ask: what the deployment declares, or the static default when it declares
//! nothing.

use rsia_core::config::ModelSpec;
use rsia_core::context::model_limits::{
    EndpointFamily, default_context_window, default_output_tokens,
};

/// The window and output ceiling to display for one configured model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DisplayLimits {
    /// The declared window, or the static default for the model.
    pub(crate) context_window: u32,
    /// The declared output ceiling, or the static formula over the window.
    pub(crate) max_output_tokens: u32,
}

/// Resolve what one configured model should display.
///
/// A declared value wins; an unset window falls back to the model family and
/// then the endpoint family, and an unset output ceiling to the static
/// formula over that window.
#[must_use]
pub(crate) fn display_limits(spec: &ModelSpec, endpoint: EndpointFamily) -> DisplayLimits {
    let context_window = spec
        .declared_window()
        .unwrap_or_else(|| default_context_window(&spec.model, endpoint));
    let max_output_tokens = spec
        .declared_output()
        .unwrap_or_else(|| default_output_tokens(context_window));
    DisplayLimits {
        context_window,
        max_output_tokens,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(context_window: u32, max_output_tokens: u32) -> ModelSpec {
        ModelSpec {
            model: "unknown-model".to_string(),
            label: None,
            context_window,
            max_output_tokens,
            capabilities: None,
            reasoning: None,
        }
    }

    #[test]
    fn display_limits_uses_config_then_static_defaults() {
        assert_eq!(
            display_limits(&spec(0, 0), EndpointFamily::Remote),
            DisplayLimits {
                context_window: 128_000,
                max_output_tokens: 32_768,
            }
        );
        assert_eq!(
            display_limits(&spec(8_192, 0), EndpointFamily::Remote),
            DisplayLimits {
                context_window: 8_192,
                max_output_tokens: 4_096,
            }
        );
        assert_eq!(
            display_limits(&spec(8_192, 2_048), EndpointFamily::Remote),
            DisplayLimits {
                context_window: 8_192,
                max_output_tokens: 2_048,
            }
        );
        let mut family = spec(0, 0);
        family.model = "deepseek/deepseek-flash".to_string();
        assert_eq!(
            display_limits(&family, EndpointFamily::Remote),
            DisplayLimits {
                context_window: 1_000_000,
                max_output_tokens: 32_768,
            }
        );
    }
}
