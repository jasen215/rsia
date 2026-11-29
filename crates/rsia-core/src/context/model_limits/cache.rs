//! Route identity and the v2 `model_limits.json` document (spec 32.1 §3.8).
//!
//! A route is `(provider_id, normalized_base_url, model, account_fingerprint)`.
//! The account fingerprint is a truncated hash: no email, API key, or account
//! name is stored. The document is versioned and the codec is total: a v1,
//! corrupt, or schema-less file parses to `None` instead of failing a turn.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::CatalogCapabilities;
use crate::surface::sha256_hex_parts;

use super::resolve::EndpointFamily;
use super::types::{ModelCalibration, ModelLimitSource};

/// The only cache document version this module reads or writes.
pub const MODEL_LIMITS_CACHE_VERSION: u32 = 2;

/// The characters kept from the account fingerprint's SHA-256 hex digest.
const FINGERPRINT_HEX_LEN: usize = 12;

/// One model route: the cache and calibration keys.
///
/// Build routes through [`ModelRoute::new`], which normalizes the URL and
/// hashes the account ref; a struct literal can skip both.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ModelRoute {
    /// The provider identifier from configuration.
    pub provider_id: String,
    /// The base URL with its scheme and authority lowercased, path preserved,
    /// and trailing slashes removed.
    pub normalized_base_url: String,
    /// The model identifier as requested.
    pub model: String,
    /// The truncated account fingerprint, or the hash of `anon`.
    pub account_fingerprint: String,
}

impl ModelRoute {
    /// Builds a route, normalizing the base URL and hashing the account ref.
    #[must_use]
    pub fn new(provider_id: &str, base_url: &str, model: &str, secret_ref: Option<&str>) -> Self {
        let normalized_base_url = normalize_base_url(base_url);
        let account_fingerprint =
            account_fingerprint(provider_id, &normalized_base_url, secret_ref);
        Self {
            provider_id: provider_id.to_string(),
            normalized_base_url,
            model: model.to_string(),
            account_fingerprint,
        }
    }

    /// The cache key: the four route fields joined with `|`.
    #[must_use]
    pub fn key(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.provider_id, self.normalized_base_url, self.model, self.account_fingerprint
        )
    }
}

/// Normalizes a provider base URL for route identity.
///
/// The scheme and authority are lowercased and every trailing `/` is removed.
/// The path keeps its case: `/v1` and `/V1` remain different endpoints.
#[must_use]
pub fn normalize_base_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    let (scheme, rest) = match trimmed.split_once("://") {
        Some((scheme, rest)) => (Some(scheme), rest),
        None => (None, trimmed),
    };
    let (authority, path) = match rest.find('/') {
        Some(index) => rest.split_at(index),
        None => (rest, ""),
    };
    // Only the host is case-insensitive. Any userinfo before the last `@` is
    // kept byte-for-byte.
    let (userinfo, host) = match authority.rsplit_once('@') {
        Some((userinfo, host)) => (Some(userinfo), host),
        None => (None, authority),
    };
    let host = host.to_ascii_lowercase();
    let authority = match userinfo {
        Some(userinfo) => format!("{userinfo}@{host}"),
        None => host,
    };
    let path = path.trim_end_matches('/');
    match scheme {
        Some(scheme) => format!("{}://{authority}{path}", scheme.to_ascii_lowercase()),
        None => format!("{authority}{path}"),
    }
}

/// The first 12 lowercase hex characters of
/// `sha256(provider_id || normalized_base_url || secret_ref)`.
///
/// An absent secret ref hashes as `anon`, so anonymous providers still get a
/// stable route key without storing any account material.
#[must_use]
pub fn account_fingerprint(
    provider_id: &str,
    normalized_base_url: &str,
    secret_ref: Option<&str>,
) -> String {
    let secret = secret_ref.unwrap_or("anon");
    // Reuse the crate's lowercase SHA-256 hex helper instead of a second codec.
    let digest = sha256_hex_parts(&[
        provider_id.as_bytes(),
        normalized_base_url.as_bytes(),
        secret.as_bytes(),
    ]);
    digest.chars().take(FINGERPRINT_HEX_LEN).collect()
}

/// How a failed catalog lookup is cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogFailureKind {
    /// The response had no usable fields, including 404 and non-JSON bodies.
    NoFields,
    /// Credentials were rejected (401/403); retried quickly.
    Unauthorized,
    /// The lookup timed out or the server failed (5xx).
    Unavailable,
}

/// One route's cached resolution, raw sources, and calibration.
///
/// The resolved fields are what [`CacheEntry::limits`] rebuilds; the raw
/// catalog and header values keep the next merge from losing provenance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CacheEntry {
    /// The configured window, when one was declared.
    pub config_window: Option<u32>,
    /// The catalog's advertised window, when one was seen.
    pub catalog_window: Option<u32>,
    /// The merged, resolved input cap.
    pub max_input_tokens: Option<u32>,
    /// The resolved output ceiling.
    pub model_max_output_tokens: u32,
    /// The turn-level output reservation.
    pub turn_output_reservation: u32,
    /// Whether output tokens count against the window.
    pub output_counts_in_window: bool,
    /// The turn-level input ceiling.
    pub input_limit: u32,
    /// Where the window came from.
    pub window_source: ModelLimitSource,
    /// Where the input limit came from.
    pub input_source: ModelLimitSource,
    /// The aggregate of the two sources; `mixed` when they differ.
    pub source: ModelLimitSource,
    /// Whether a conservative default was used.
    pub fallback: bool,
    /// The smallest observed successful prompt token count.
    pub observed_input_min: Option<u32>,
    /// The largest observed successful prompt token count.
    pub observed_input_max: Option<u32>,
    /// The calibration EMA of `actual / estimated`.
    pub estimate_ratio: f64,
    /// How many successful samples fed the EMA.
    pub samples: u32,
    /// The catalog entry's advertised input cap.
    pub catalog_max_input_tokens: Option<u32>,
    /// The catalog entry's advertised output ceiling.
    pub catalog_max_completion_tokens: Option<u32>,
    /// The last reported window header.
    pub header_context_window: Option<u32>,
    /// The last reported output-ceiling header.
    pub header_max_completion_tokens: Option<u32>,
    /// The last reported model-list ETag header.
    pub models_etag_seen: Option<String>,
    /// The catalog's advertised capabilities.
    #[serde(default, skip_serializing_if = "CatalogCapabilities::is_empty")]
    pub capabilities: CatalogCapabilities,
    /// The catalog ETag saved for conditional requests.
    pub etag: Option<String>,
    /// When the catalog was last fetched, in Unix milliseconds.
    pub catalog_fetched_at: Option<u64>,
    /// When calibration was last written, in Unix milliseconds.
    pub observed_at: Option<u64>,
    /// Set when an observed ETag differs from the saved catalog ETag.
    pub force_catalog_refresh: bool,
    /// The end of a negative-cache window, in Unix milliseconds.
    pub negative_until: Option<u64>,
    /// The class of the cached failure.
    pub negative_kind: Option<CatalogFailureKind>,
    /// The endpoint family used for the conservative default.
    pub endpoint_family: EndpointFamily,
}

impl Default for CacheEntry {
    fn default() -> Self {
        Self {
            config_window: None,
            catalog_window: None,
            max_input_tokens: None,
            model_max_output_tokens: 0,
            turn_output_reservation: 0,
            output_counts_in_window: true,
            input_limit: 0,
            window_source: ModelLimitSource::Config,
            input_source: ModelLimitSource::Config,
            source: ModelLimitSource::Config,
            fallback: false,
            observed_input_min: None,
            observed_input_max: None,
            estimate_ratio: 1.0,
            samples: 0,
            catalog_max_input_tokens: None,
            catalog_max_completion_tokens: None,
            header_context_window: None,
            header_max_completion_tokens: None,
            models_etag_seen: None,
            capabilities: CatalogCapabilities::default(),
            etag: None,
            catalog_fetched_at: None,
            observed_at: None,
            force_catalog_refresh: false,
            negative_until: None,
            negative_kind: None,
            endpoint_family: EndpointFamily::Remote,
        }
    }
}

impl CacheEntry {
    /// Rebuilds the calibration carried by this route.
    #[must_use]
    pub fn calibration(&self) -> ModelCalibration {
        ModelCalibration {
            observed_input_min: self.observed_input_min,
            observed_input_max: self.observed_input_max,
            estimate_ratio: self.estimate_ratio,
            samples: self.samples,
        }
    }
}

/// The `model_limits.json` v2 document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelLimitsCache {
    /// The document version; only [`MODEL_LIMITS_CACHE_VERSION`] is read.
    pub version: u32,
    /// Resolved entries keyed by [`ModelRoute::key`].
    #[serde(default)]
    pub entries: BTreeMap<String, CacheEntry>,
}

impl Default for ModelLimitsCache {
    fn default() -> Self {
        Self::empty()
    }
}

impl ModelLimitsCache {
    /// An empty v2 document.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            version: MODEL_LIMITS_CACHE_VERSION,
            entries: BTreeMap::new(),
        }
    }

    /// Parses a document, returning `None` for a v1, corrupt, or schema-less
    /// file. Never panics: a broken cache is rebuilt, not propagated.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let mut document: Self = serde_json::from_slice(bytes).ok()?;
        if document.version != MODEL_LIMITS_CACHE_VERSION {
            return None;
        }
        // The aggregate is derived state: never trust a stored `source`.
        for entry in document.entries.values_mut() {
            entry.source = ModelLimitSource::aggregate(entry.window_source, entry.input_source);
        }
        Some(document)
    }

    /// Serializes the document as JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns the serializer error; the document is plain JSON data.
    pub fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    /// This route's entry, when one exists.
    #[must_use]
    pub fn get(&self, route: &ModelRoute) -> Option<&CacheEntry> {
        self.entries.get(&route.key())
    }

    /// This route's entry for mutation, when one exists.
    #[must_use]
    pub fn get_mut(&mut self, route: &ModelRoute) -> Option<&mut CacheEntry> {
        self.entries.get_mut(&route.key())
    }

    /// Inserts or replaces this route's entry.
    pub fn insert(&mut self, route: &ModelRoute, entry: CacheEntry) -> Option<CacheEntry> {
        self.entries.insert(route.key(), entry)
    }
}
