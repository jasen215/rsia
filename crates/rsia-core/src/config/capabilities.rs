//! Effective model capabilities (spec 32.6 §3.1).
//!
//! Capabilities merge in one direction only: an explicit configuration
//! declaration always wins, the provider catalog fills an undeclared value,
//! and the kind default is the last resort. `Tools` never comes from the
//! catalog.

use serde::{Deserialize, Serialize};

use super::schema::{ModelCapability, ModelSpec};

/// The capabilities a provider catalog reports for one model.
///
/// This version carries only `vision`; later modalities extend the struct.
/// [`CatalogCapabilities::default`] means "the catalog offered no capability
/// field", which is different from an explicit `vision: Some(false)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CatalogCapabilities {
    /// Whether the model accepts image input, when the catalog declares it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vision: Option<bool>,
}

impl CatalogCapabilities {
    /// Whether the catalog offered no capability field at all.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.vision.is_none()
    }
}

/// Where a resolved capability came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilitySource {
    /// An explicit `ModelSpec.capabilities` declaration.
    Config,
    /// The provider's model catalog.
    Catalog,
    /// The kind default.
    #[default]
    Default,
}

impl CapabilitySource {
    /// The wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Catalog => "catalog",
            Self::Default => "default",
        }
    }
}

/// The effective capabilities a turn freezes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveCapabilities {
    /// Whether the model may be sent tools.
    pub tools: bool,
    /// Whether the model accepts image input.
    pub vision: bool,
    /// Where `vision` came from.
    pub vision_source: CapabilitySource,
}

impl Default for EffectiveCapabilities {
    fn default() -> Self {
        Self {
            tools: true,
            vision: false,
            vision_source: CapabilitySource::Default,
        }
    }
}

/// Resolves the effective capabilities for one model.
///
/// The declaration list only **enables** capabilities; every flag it does not
/// mention keeps its default, so `["vision"]` alone means "image input on,
/// tools stay on" (32.6 §3.1 v2, owner revision 2026-11-23: synthesis is less
/// surprising than forcing `["tools", "vision"]` pairs). Only an undeclared
/// `None` consults the catalog, and only for `vision`; `tools` cannot be
/// disabled through this key.
#[must_use]
pub fn resolve_effective_capabilities(
    spec: &ModelSpec,
    catalog: Option<&CatalogCapabilities>,
) -> EffectiveCapabilities {
    let declared = spec.capabilities.as_deref();
    let tools = true;
    let (vision, vision_source) = match declared {
        Some(list) => (
            list.contains(&ModelCapability::Vision),
            CapabilitySource::Config,
        ),
        None => match catalog.and_then(|capabilities| capabilities.vision) {
            Some(vision) => (vision, CapabilitySource::Catalog),
            None => (false, CapabilitySource::Default),
        },
    };
    EffectiveCapabilities {
        tools,
        vision,
        vision_source,
    }
}

/// The catalog capabilities resolved for every configured route candidate.
///
/// The route plan is a pure function, so it receives this snapshot instead of
/// reading the cache. Lookup is a linear scan: a route has at most eight
/// candidates, and a scan allocates nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapabilitySnapshot {
    entries: Vec<CapabilityEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CapabilityEntry {
    provider_id: String,
    model: String,
    capabilities: CatalogCapabilities,
}

impl CapabilitySnapshot {
    /// Records the catalog capabilities for one route, replacing an earlier
    /// entry for the same `(provider_id, model)`.
    pub fn insert(
        &mut self,
        provider_id: impl Into<String>,
        model: impl Into<String>,
        capabilities: CatalogCapabilities,
    ) {
        let provider_id = provider_id.into();
        let model = model.into();
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.provider_id == provider_id && entry.model == model)
        {
            entry.capabilities = capabilities;
            return;
        }
        self.entries.push(CapabilityEntry {
            provider_id,
            model,
            capabilities,
        });
    }

    /// The catalog capabilities for one route, when one was recorded.
    #[must_use]
    pub fn catalog(&self, provider_id: &str, model: &str) -> Option<&CatalogCapabilities> {
        self.entries
            .iter()
            .find(|entry| entry.provider_id == provider_id && entry.model == model)
            .map(|entry| &entry.capabilities)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::schema::{ModelCapability, ModelSpec};

    fn spec(capabilities: Option<Vec<ModelCapability>>) -> ModelSpec {
        ModelSpec {
            model: "m".into(),
            label: None,
            context_window: 1000,
            max_output_tokens: 100,
            capabilities,
            reasoning: None,
        }
    }

    #[test]
    fn a_declaration_without_vision_blocks_the_catalog() {
        let effective = resolve_effective_capabilities(
            &spec(Some(vec![ModelCapability::Tools])),
            Some(&CatalogCapabilities { vision: Some(true) }),
        );
        assert!(effective.tools);
        assert!(!effective.vision);
        assert_eq!(effective.vision_source, CapabilitySource::Config);
    }

    #[test]
    fn a_vision_declaration_synthesizes_tools() {
        // Spec 32.6 §3.1 v2: the list only enables, so `["vision"]` alone is
        // a complete declaration — tools keep their on default.
        let effective =
            resolve_effective_capabilities(&spec(Some(vec![ModelCapability::Vision])), None);
        assert!(effective.tools);
        assert!(effective.vision);
        assert_eq!(effective.vision_source, CapabilitySource::Config);
    }

    #[test]
    fn an_undeclared_vision_is_filled_from_the_catalog() {
        let effective = resolve_effective_capabilities(
            &spec(None),
            Some(&CatalogCapabilities { vision: Some(true) }),
        );
        assert!(effective.tools);
        assert!(effective.vision);
        assert_eq!(effective.vision_source, CapabilitySource::Catalog);
    }

    #[test]
    fn an_explicit_empty_declaration_enables_nothing_and_blocks_the_catalog() {
        let effective = resolve_effective_capabilities(
            &spec(Some(vec![])),
            Some(&CatalogCapabilities { vision: Some(true) }),
        );
        assert!(effective.tools);
        assert!(!effective.vision);
        assert_eq!(effective.vision_source, CapabilitySource::Config);
    }

    #[test]
    fn an_absent_catalog_falls_back_to_the_kind_default() {
        let effective = resolve_effective_capabilities(&spec(None), None);
        assert!(effective.tools);
        assert!(!effective.vision);
        assert_eq!(effective.vision_source, CapabilitySource::Default);
    }

    #[test]
    fn an_explicit_catalog_denial_wins_over_the_default() {
        let effective = resolve_effective_capabilities(
            &spec(None),
            Some(&CatalogCapabilities {
                vision: Some(false),
            }),
        );
        assert!(!effective.vision);
        assert_eq!(effective.vision_source, CapabilitySource::Catalog);
    }

    #[test]
    fn a_vision_only_declaration_synthesizes_tools() {
        let effective =
            resolve_effective_capabilities(&spec(Some(vec![ModelCapability::Vision])), None);
        assert!(effective.tools);
        assert!(effective.vision);
    }

    #[test]
    fn the_snapshot_looks_up_by_provider_and_model() {
        let mut snapshot = CapabilitySnapshot::default();
        snapshot.insert(
            "a",
            "vision-model",
            CatalogCapabilities { vision: Some(true) },
        );
        assert_eq!(
            snapshot.catalog("a", "vision-model"),
            Some(&CatalogCapabilities { vision: Some(true) })
        );
        assert_eq!(snapshot.catalog("a", "other"), None);
    }
}
