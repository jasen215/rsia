//! Single-step model reference resolution (spec 148 §3).
//!
//! An agent names a model either literally or through a deployment alias. A
//! literal id wins over a same-named alias, an alias resolves to exactly one
//! binding (never chained), and an alias only applies inside its own provider.
//! Resolution is pure: the catalog is the only source of model truth.

use std::collections::{BTreeMap, BTreeSet};

use super::ConfigError;
use super::apply::ModelCatalog;
use super::schema::{DeploymentConfig, ModelBinding, ModelDefault, ProviderConfig};

/// Why a model reference could not be resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelReferenceError {
    /// The catalog has no such model under the requested provider.
    UnknownModel {
        /// Provider the model was looked up under.
        provider_id: String,
        /// The unresolved model id.
        model: String,
    },
    /// The alias exists but belongs to a different provider.
    AliasProviderMismatch {
        /// The alias that was requested.
        alias: String,
        /// Provider the reference was resolved under.
        expected_provider_id: String,
        /// Provider the alias is bound to.
        alias_provider_id: String,
    },
}

/// Resolve `model` under `provider_id` to a concrete catalog binding.
///
/// A literal catalog model wins over an alias with the same name. Otherwise the
/// alias resolves once, in its own provider, and its target must exist in the
/// catalog; alias targets that name another alias are not followed.
///
/// # Errors
///
/// Returns [`ModelReferenceError::AliasProviderMismatch`] when the alias exists
/// but is bound to another provider, and [`ModelReferenceError::UnknownModel`]
/// otherwise.
pub fn resolve_model_reference(
    provider_id: &str,
    model: &str,
    aliases: &BTreeMap<String, ModelBinding>,
    catalog: &dyn ModelCatalog,
) -> Result<ModelBinding, ModelReferenceError> {
    if catalog.has_model(provider_id, model) {
        return Ok(ModelBinding {
            provider_id: provider_id.to_owned(),
            model: model.to_owned(),
        });
    }
    if let Some(alias) = aliases.get(model) {
        if alias.provider_id != provider_id {
            return Err(ModelReferenceError::AliasProviderMismatch {
                alias: model.to_owned(),
                expected_provider_id: provider_id.to_owned(),
                alias_provider_id: alias.provider_id.clone(),
            });
        }
        if catalog.has_model(&alias.provider_id, &alias.model) {
            return Ok(alias.clone());
        }
        return Err(ModelReferenceError::UnknownModel {
            provider_id: alias.provider_id.clone(),
            model: alias.model.clone(),
        });
    }
    Err(ModelReferenceError::UnknownModel {
        provider_id: provider_id.to_owned(),
        model: model.to_owned(),
    })
}

/// The provider list of one deployment, viewed as a [`ModelCatalog`].
struct DeploymentCatalog<'a> {
    providers: &'a [ProviderConfig],
}

impl ModelCatalog for DeploymentCatalog<'_> {
    fn provider_exists(&self, provider_id: &str) -> bool {
        self.providers
            .iter()
            .any(|provider| provider.provider_id == provider_id)
    }

    fn has_model(&self, provider_id: &str, model: &str) -> bool {
        self.providers
            .iter()
            .find(|provider| provider.provider_id == provider_id)
            .is_some_and(|provider| provider.models.iter().any(|spec| spec.model == model))
    }
}

/// Expand every model reference in `deployment` to a concrete catalog pair.
///
/// The alias table is validated first, then `[model].default_model`, each
/// `[agents.<id>].model.model`, and each route candidate are resolved once
/// through [`resolve_model_reference`]. The `model_aliases` table itself is
/// left untouched, so the pass is idempotent.
///
/// # Errors
///
/// Returns `ConfigInvalid` naming the offending field: provider ids are
/// checked before any lookup, alias defects name `model_aliases[.<name>...]`,
/// and reference defects name their own dotted path.
pub fn expand_model_aliases(deployment: &mut DeploymentConfig) -> Result<(), ConfigError> {
    check_provider_ids(&deployment.providers)?;
    let catalog = DeploymentCatalog {
        providers: &deployment.providers,
    };
    validate_alias_table(&deployment.model_aliases, &catalog)?;
    let aliases = &deployment.model_aliases;
    if let Some(default) = &mut deployment.model {
        ensure_provider(
            &catalog,
            &default.default_provider,
            "model.default_provider",
        )?;
        let resolved = resolve_model_reference(
            &default.default_provider,
            &default.default_model,
            aliases,
            &catalog,
        )
        .map_err(|error| reference_error(error, "model.default_model"))?;
        *default = ModelDefault {
            default_provider: resolved.provider_id,
            default_model: resolved.model,
        };
    }
    for (id, agent) in &mut deployment.agents {
        if let Some(binding) = &mut agent.model {
            ensure_provider(
                &catalog,
                &binding.provider_id,
                &format!("agents.{id}.model.provider_id"),
            )?;
            *binding =
                resolve_model_reference(&binding.provider_id, &binding.model, aliases, &catalog)
                    .map_err(|error| reference_error(error, format!("agents.{id}.model.model")))?;
        }
        if let Some(route) = &mut agent.route {
            for (index, candidate) in route.candidates.iter_mut().enumerate() {
                ensure_provider(
                    &catalog,
                    &candidate.provider_id,
                    &format!("agents.{id}.route.candidates.{index}.provider_id"),
                )?;
                let resolved = resolve_model_reference(
                    &candidate.provider_id,
                    &candidate.model,
                    aliases,
                    &catalog,
                )
                .map_err(|error| {
                    reference_error(error, format!("agents.{id}.route.candidates.{index}.model"))
                })?;
                candidate.provider_id = resolved.provider_id;
                candidate.model = resolved.model;
            }
        }
    }
    Ok(())
}

/// Every provider id must be non-empty and appear once.
fn check_provider_ids(providers: &[ProviderConfig]) -> Result<(), ConfigError> {
    let mut seen = BTreeSet::new();
    for provider in providers {
        let id = provider.provider_id.as_str();
        if id.trim().is_empty() {
            return Err(ConfigError::invalid(
                "providers",
                "a provider entry has an empty provider_id",
            ));
        }
        if !seen.insert(id) {
            return Err(ConfigError::invalid(
                "providers",
                format!("provider {id:?} is not unique"),
            ));
        }
    }
    Ok(())
}

/// Validate the alias table itself, in table-key order.
fn validate_alias_table(
    aliases: &BTreeMap<String, ModelBinding>,
    catalog: &DeploymentCatalog<'_>,
) -> Result<(), ConfigError> {
    for (name, binding) in aliases {
        if !is_alias_slug(name) {
            return Err(ConfigError::invalid(
                "model_aliases",
                format!("model alias {name:?} must match ^[a-z][a-z0-9_-]{{0,31}}$"),
            ));
        }
        let field = format!("model_aliases.{name}");
        if binding.provider_id.trim().is_empty() || binding.model.trim().is_empty() {
            return Err(ConfigError::invalid(
                field,
                format!("model alias {name:?} must name both a provider and a model"),
            ));
        }
        if !catalog.provider_exists(&binding.provider_id) {
            return Err(ConfigError::invalid(
                format!("{field}.provider_id"),
                format!(
                    "model alias {name:?} targets provider {:?}, which does not exist",
                    binding.provider_id
                ),
            ));
        }
        if !catalog.has_model(&binding.provider_id, &binding.model) {
            return Err(ConfigError::invalid(
                format!("{field}.model"),
                format!(
                    "model alias {name:?} targets model {:?}, which is not listed under provider {:?}",
                    binding.model, binding.provider_id
                ),
            ));
        }
        if catalog.has_model(&binding.provider_id, name) {
            return Err(ConfigError::invalid(
                field,
                format!(
                    "model alias {name:?} shadows a model id listed under provider {:?}",
                    binding.provider_id
                ),
            ));
        }
    }
    Ok(())
}

/// `^[a-z][a-z0-9_-]{0,31}$`, compared byte for byte.
fn is_alias_slug(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return false;
    };
    first.is_ascii_lowercase()
        && rest.len() <= 31
        && rest.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

/// Require `provider_id` to exist, attributing the failure to `field`.
fn ensure_provider(
    catalog: &DeploymentCatalog<'_>,
    provider_id: &str,
    field: &str,
) -> Result<(), ConfigError> {
    if catalog.provider_exists(provider_id) {
        return Ok(());
    }
    Err(ConfigError::invalid(
        field,
        format!("provider {provider_id:?} does not exist"),
    ))
}

/// Map a resolver failure onto the reference's own field path.
fn reference_error(error: ModelReferenceError, field: impl Into<String>) -> ConfigError {
    let message = match error {
        ModelReferenceError::UnknownModel { provider_id, model } => {
            format!("model {model} is not listed under provider {provider_id}")
        }
        ModelReferenceError::AliasProviderMismatch {
            alias,
            expected_provider_id,
            alias_provider_id,
        } => format!(
            "alias {alias:?} targets provider {alias_provider_id:?}, but this reference names provider {expected_provider_id:?}"
        ),
    };
    ConfigError::invalid(field, message)
}
