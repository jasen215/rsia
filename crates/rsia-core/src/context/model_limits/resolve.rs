//! Merging configuration, provider catalog, and response headers into the
//! limits a turn freezes (spec 32.1 §3.2).
//!
//! The merge is pure arithmetic. Windows and input caps only ever come from
//! stable sources; usage and overflow errors never participate. The result
//! carries the diagnostics that explain every value that was overridden or
//! ignored.

use serde::{Deserialize, Serialize};

use crate::config::CatalogTrust;
use crate::context::budget::{BudgetShortfall, ContextBudgetError};

use super::family::{default_context_window, default_output_tokens};
use super::types::{ModelLimitSource, ModelLimits, ObservedHeaders};

/// The smallest context window a response header may report.
pub const MIN_HEADER_WINDOW: u32 = 1_024;
/// The largest context window any source may produce.
pub const MAX_WINDOW: u32 = 10_000_000;

/// The limits a provider reports for one model.
///
/// Every field is optional: a catalog entry may report only the window, only
/// the output ceiling, or both caps. Zero values are treated as absent by the
/// resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CatalogModelLimits {
    /// The model's advertised context window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u32>,
    /// The advertised input-token cap, excluding output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_input_tokens: Option<u32>,
    /// The advertised output-token ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_completion_tokens: Option<u32>,
}

/// The conservative default family an endpoint belongs to.
///
/// The family only supplies a fallback window when configuration, catalog, and
/// headers are all silent. It is not a claim about the model's real capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointFamily {
    /// A remote endpoint; the conservative default is 128k.
    #[default]
    Remote,
    /// A loopback OpenAI-compatible server; the default is 32k.
    LocalOpenAiCompatible,
    /// A loopback Ollama server; the default is 4k.
    Ollama,
}

impl EndpointFamily {
    /// The conservative context window for this family.
    #[must_use]
    pub const fn default_context_window(self) -> u32 {
        match self {
            Self::Remote => 128_000,
            Self::LocalOpenAiCompatible => 32_768,
            Self::Ollama => 4_096,
        }
    }
}

/// Classifies a provider base URL into a conservative-default family.
///
/// A loopback host on port `11434` is [`EndpointFamily::Ollama`]; any other
/// loopback host is [`EndpointFamily::LocalOpenAiCompatible`]; everything else
/// is [`EndpointFamily::Remote`]. `localhost`, `127.0.0.1`, `::1`, and `[::1]`
/// are loopback.
#[must_use]
pub fn classify_endpoint(base_url: &str) -> EndpointFamily {
    let (host, port) = split_host_port(base_url);
    if is_loopback(host) {
        if port == Some(11_434) {
            EndpointFamily::Ollama
        } else {
            EndpointFamily::LocalOpenAiCompatible
        }
    } else {
        EndpointFamily::Remote
    }
}

fn is_loopback(host: &str) -> bool {
    ["localhost", "127.0.0.1", "::1"]
        .iter()
        .any(|loopback| host.eq_ignore_ascii_case(loopback))
}

/// Splits a base URL into its host and optional port without a URL crate.
///
/// Userinfo and paths are discarded. A bracketed IPv6 host keeps its brackets
/// stripped, and an unbracketed host is split on its port only when it has a
/// single colon, so raw IPv6 addresses are not mistaken for `host:port`.
fn split_host_port(base_url: &str) -> (&str, Option<u16>) {
    let authority = base_url
        .split_once("://")
        .map_or(base_url, |(_, rest)| rest);
    let authority = authority.split('/').next().unwrap_or(authority);
    let authority = authority.rsplit('@').next().unwrap_or(authority);

    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse().ok());
            return (host, port);
        }
        return (authority, None);
    }

    if authority.matches(':').count() == 1
        && let Some((host, port)) = authority.split_once(':')
    {
        return (host, port.parse().ok());
    }

    (authority, None)
}

/// The host of a base URL: userinfo, port, path, and IPv6 brackets removed.
///
/// Detecting a provider by host (the OpenRouter attribution headers, spec
/// 32.5 §3.3) must agree with the endpoint classifier about what a host is,
/// so both read this one splitter.
#[must_use]
pub fn host_of(base_url: &str) -> &str {
    split_host_port(base_url).0
}

/// Everything the resolver needs to freeze one turn's limits.
#[derive(Debug, Clone, Copy)]
pub struct LimitsInput<'a> {
    /// The model identifier; only the static family table reads it.
    pub model: &'a str,
    /// The configured context window; `0` means unset.
    pub config_window: u32,
    /// The configured output ceiling; `0` means unset.
    pub config_max_output_tokens: u32,
    /// The provider's catalog entry for the model, when one is available.
    pub catalog: Option<&'a CatalogModelLimits>,
    /// How much the catalog is trusted.
    pub catalog_trust: CatalogTrust,
    /// Whether model output counts against the context window.
    pub output_counts_in_window: bool,
    /// The most recent response headers, when present.
    pub header: Option<&'a ObservedHeaders>,
    /// The endpoint family, used only for the conservative default.
    pub endpoint_family: EndpointFamily,
}

/// A diagnostic explaining a merge decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogDiagnostic {
    /// An authoritative catalog window was smaller than the configuration.
    CatalogShrink,
    /// An authoritative catalog window was larger than the configuration.
    CatalogRaise,
    /// An advisory catalog window was smaller and was ignored.
    CatalogShrinkIgnored,
    /// An advisory catalog window was larger and was ignored.
    CatalogRaiseIgnored,
    /// A response header window was smaller and was ignored.
    HeaderShrinkIgnored,
    /// A response header window was outside the usable range.
    HeaderOutOfRange,
}

impl CatalogDiagnostic {
    /// The wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CatalogShrink => "catalog_shrink",
            Self::CatalogRaise => "catalog_raise",
            Self::CatalogShrinkIgnored => "catalog_shrink_ignored",
            Self::CatalogRaiseIgnored => "catalog_raise_ignored",
            Self::HeaderShrinkIgnored => "header_shrink_ignored",
            Self::HeaderOutOfRange => "header_out_of_range",
        }
    }
}

/// The frozen limits and the diagnostics that explain them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitsOutcome {
    /// The resolved limits a turn freezes.
    pub limits: ModelLimits,
    /// Every source conflict the merge observed.
    pub diagnostics: Vec<CatalogDiagnostic>,
}

/// Merges configuration, catalog, and headers into one turn's limits.
///
/// The order is spec 32.1 §3.2: the configured window, the catalog window
/// according to [`CatalogTrust`], then an upward-only header correction, then
/// the model-family or endpoint-family default as a last resort. The output
/// ceiling is the minimum positive candidate across configuration, catalog, and
/// headers; when every candidate is absent it comes from the static formula
/// over the resolved window.
///
/// # Errors
///
/// Returns [`ContextBudgetError::ContextBudgetTooSmall`] when the window
/// leaves no room for input.
pub fn resolve_model_limits(input: LimitsInput<'_>) -> Result<LimitsOutcome, ContextBudgetError> {
    let mut diagnostics = Vec::new();

    let config_window = nonzero(input.config_window);
    let catalog_window = input
        .catalog
        .and_then(|catalog| catalog.context_window)
        .and_then(nonzero);
    let catalog_output = input
        .catalog
        .and_then(|catalog| catalog.max_completion_tokens)
        .and_then(nonzero);
    let header_output = input
        .header
        .and_then(|header| header.max_completion_tokens)
        .filter(|value| (MIN_HEADER_WINDOW..=MAX_WINDOW).contains(value));

    let advisory_with_config =
        input.catalog_trust == CatalogTrust::Advisory && config_window.is_some();
    // Under advisory trust an explicit window claim wins, so the catalog input
    // cap is ignored as well (spec 32.1 §3.2).
    let catalog_input_cap = if advisory_with_config {
        None
    } else {
        input
            .catalog
            .and_then(|catalog| catalog.max_input_tokens)
            .and_then(nonzero)
    };

    let mut fallback = false;
    let (mut window, mut window_source) = match (input.catalog_trust, config_window, catalog_window)
    {
        (CatalogTrust::Authoritative, _, Some(catalog)) => (catalog, ModelLimitSource::Catalog),
        (CatalogTrust::Authoritative, Some(configured), None) => {
            (configured, ModelLimitSource::Config)
        }
        (CatalogTrust::Advisory, Some(configured), _) => (configured, ModelLimitSource::Config),
        (CatalogTrust::Advisory, None, Some(catalog)) => (catalog, ModelLimitSource::Catalog),
        (CatalogTrust::Authoritative, None, None) | (CatalogTrust::Advisory, None, None) => {
            fallback = true;
            (
                default_context_window(input.model, input.endpoint_family),
                ModelLimitSource::Static,
            )
        }
    };

    match input.catalog_trust {
        CatalogTrust::Authoritative => {
            if let (Some(configured), Some(catalog)) = (config_window, catalog_window) {
                if catalog < configured {
                    diagnostics.push(CatalogDiagnostic::CatalogShrink);
                } else if catalog > configured {
                    diagnostics.push(CatalogDiagnostic::CatalogRaise);
                }
            }
        }
        CatalogTrust::Advisory => {
            if let (Some(configured), Some(catalog)) = (config_window, catalog_window) {
                if catalog < configured {
                    diagnostics.push(CatalogDiagnostic::CatalogShrinkIgnored);
                } else if catalog > configured {
                    diagnostics.push(CatalogDiagnostic::CatalogRaiseIgnored);
                }
            }
        }
    }

    if let Some(header_window) = input.header.and_then(|header| header.context_window) {
        if !(MIN_HEADER_WINDOW..=MAX_WINDOW).contains(&header_window) {
            diagnostics.push(CatalogDiagnostic::HeaderOutOfRange);
        } else if header_window > window {
            window = header_window;
            window_source = ModelLimitSource::Header;
            fallback = false;
        } else if header_window < window {
            diagnostics.push(CatalogDiagnostic::HeaderShrinkIgnored);
        }
    }
    window = window.min(MAX_WINDOW);

    let model_max_output_tokens = [
        nonzero(input.config_max_output_tokens),
        catalog_output,
        header_output,
    ]
    .into_iter()
    .flatten()
    .min()
    .unwrap_or_else(|| default_output_tokens(window));
    let turn_output_reservation = model_max_output_tokens;

    let (input_limit, input_source) = if let Some(cap) = catalog_input_cap {
        (window.min(cap), ModelLimitSource::Catalog)
    } else if input.output_counts_in_window {
        let room = i64::from(window) - i64::from(turn_output_reservation);
        if room <= 0 {
            return Err(no_room_for_input(window, turn_output_reservation));
        }
        (room as u32, window_source)
    } else {
        (window, window_source)
    };
    let input_limit = input_limit.min(window);
    if input_limit == 0 {
        return Err(no_room_for_input(window, turn_output_reservation));
    }

    Ok(LimitsOutcome {
        limits: ModelLimits {
            context_window: window,
            model_max_output_tokens,
            max_input_tokens: catalog_input_cap,
            output_counts_in_window: input.output_counts_in_window,
            turn_output_reservation,
            input_limit,
            window_source,
            input_source,
            fallback,
        },
        diagnostics,
    })
}

fn nonzero(value: u32) -> Option<u32> {
    (value > 0).then_some(value)
}

/// The shortfall when the window has no room left for input.
///
/// Invariant: `needed` is the resolved output reservation and `available` is
/// the resolved window, both of which are positive here.
fn no_room_for_input(window: u32, reservation: u32) -> ContextBudgetError {
    ContextBudgetError::ContextBudgetTooSmall(BudgetShortfall {
        reason: "model window has no room for input",
        needed: reservation as usize,
        available: window as usize,
        tool_count: None,
        tool_table_bytes: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_ollama_uses_its_port() {
        assert_eq!(
            classify_endpoint("http://localhost:11434/v1"),
            EndpointFamily::Ollama
        );
        assert_eq!(
            classify_endpoint("http://LOCALHOST:11434/v1"),
            EndpointFamily::Ollama
        );
        assert_eq!(
            classify_endpoint("http://127.0.0.1:11434"),
            EndpointFamily::Ollama
        );
        assert_eq!(
            classify_endpoint("http://[::1]:11434/v1"),
            EndpointFamily::Ollama
        );
    }

    #[test]
    fn other_loopback_ports_are_local_openai_compatible() {
        assert_eq!(
            classify_endpoint("http://localhost:8080/v1"),
            EndpointFamily::LocalOpenAiCompatible
        );
        assert_eq!(
            classify_endpoint("http://LocalHost:8080/v1"),
            EndpointFamily::LocalOpenAiCompatible
        );
        assert_eq!(
            classify_endpoint("http://[::1]/v1"),
            EndpointFamily::LocalOpenAiCompatible
        );
        assert_eq!(
            classify_endpoint("http://127.0.0.1"),
            EndpointFamily::LocalOpenAiCompatible
        );
    }

    #[test]
    fn remote_and_lookalike_hosts_are_remote() {
        assert_eq!(
            classify_endpoint("https://api.example.com/v1"),
            EndpointFamily::Remote
        );
        assert_eq!(
            classify_endpoint("https://localhost.example.com/v1"),
            EndpointFamily::Remote
        );
        assert_eq!(
            classify_endpoint("https://user@127.0.0.1.example.com/v1"),
            EndpointFamily::Remote
        );
    }
}
