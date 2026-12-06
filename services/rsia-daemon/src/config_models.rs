//! The `config.models` read-only catalogue (spec 60.1 §3.6).
//!
//! The catalogue is a projection of the published snapshot: it lists the
//! configured `(provider, model)` pairs in file order, marks the pair the
//! agent resolves to, and states where that pair came from. It never publishes
//! configuration and never reads a credential.

use std::collections::BTreeSet;
use std::sync::Arc;

use rsia_core::config::{
    AgentConfig, ConfigError, ModelSpec, ProviderConfig, PublicationSnapshot, ReasoningConfig,
    ReasoningEffort, effective_reasoning,
};
use rsia_core::context::model_limits::classify_endpoint;
use rsia_protocol::{
    AgentId, ConfigModelsParams, DomainError, ErrorCode, ErrorObject, ModelCatalogView,
    ModelChoiceView, ModelSourceView,
};
use serde_json::Value;

use crate::model_display::display_limits;
use crate::publication::ConfigService;
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};

/// The two deployment paths whose env override changes the default pair.
const MODEL_DEFAULT_PATHS: [&str; 2] = ["model.default_provider", "model.default_model"];

/// Expand the snapshot into the catalogue for one agent.
///
/// `choices` follows provider order then model order, with no sorting or
/// deduplication. `current` is always one of `choices`, except when `choices`
/// is empty.
///
/// # Errors
///
/// Returns `NotFound_` when the agent is absent from the snapshot,
/// `ConfigInvalid` for a duplicate pair, and `ConfigInvalid` when the resolved
/// pair is not in the catalogue.
pub fn catalog(
    snapshot: &PublicationSnapshot,
    agent_id: AgentId,
) -> Result<ModelCatalogView, ConfigError> {
    let agent = snapshot
        .agents()
        .get(&agent_id)
        .ok_or_else(|| ConfigError::not_found("agent", agent_id.to_string()))?;

    let mut choices = Vec::new();
    let mut seen = BTreeSet::new();
    for provider in &snapshot.deployment.providers {
        for spec in &provider.models {
            if !seen.insert((provider.provider_id.as_str(), spec.model.as_str())) {
                return Err(ConfigError::invalid(
                    "providers",
                    "duplicate provider/model pair",
                ));
            }
            choices.push(choice_view(provider, spec));
        }
    }

    let source = source(agent, &snapshot.overridden_paths);
    let current = if choices.is_empty() {
        None
    } else {
        let (provider_id, model) = selected_pair(agent, snapshot)?;
        let current = choices
            .iter()
            .find(|choice| choice.provider_id == provider_id && choice.model == model)
            .cloned();
        match current {
            Some(choice) => Some(choice),
            None => {
                return Err(ConfigError::invalid(
                    "model",
                    format!("model pair {provider_id}/{model} is not in the catalogue"),
                ));
            }
        }
    };

    Ok(ModelCatalogView {
        current,
        source,
        choices,
    })
}

/// The pair the agent resolves to, or `ConfigInvalid` when the deployment
/// supplies no default and the agent binds nothing.
fn selected_pair(
    agent: &AgentConfig,
    snapshot: &PublicationSnapshot,
) -> Result<(String, String), ConfigError> {
    match &agent.model {
        Some(binding) => Ok((binding.provider_id.clone(), binding.model.clone())),
        None => deployment_pair(snapshot)
            .ok_or_else(|| ConfigError::invalid("model", "no model pair configured")),
    }
}

/// Where the current pair came from (spec 60.1 §3.6 rule 4).
fn source(agent: &AgentConfig, overridden_paths: &[String]) -> ModelSourceView {
    match &agent.model {
        Some(_) => ModelSourceView::AgentPinned,
        None if default_is_overridden(overridden_paths) => ModelSourceView::EnvOverride,
        None => ModelSourceView::DeploymentDefault,
    }
}

/// Whether an environment override replaced either `[model]` default key.
fn default_is_overridden(overridden_paths: &[String]) -> bool {
    overridden_paths
        .iter()
        .any(|path| MODEL_DEFAULT_PATHS.contains(&path.as_str()))
}

/// The deployment-resolved pair, with env already applied by the publication.
#[must_use]
pub fn deployment_pair(snapshot: &PublicationSnapshot) -> Option<(String, String)> {
    snapshot.deployment.model.as_ref().map(|default| {
        (
            default.default_provider.clone(),
            default.default_model.clone(),
        )
    })
}

/// Whether the deployment pair came from env or from `[model]`.
#[must_use]
pub fn deployment_source(snapshot: &PublicationSnapshot) -> ModelSourceView {
    if default_is_overridden(&snapshot.overridden_paths) {
        ModelSourceView::EnvOverride
    } else {
        ModelSourceView::DeploymentDefault
    }
}

/// One catalogue row. Only label, resolved sizes, and effort cross the wire;
/// secrets and other provider fields stay in the snapshot.
fn choice_view(provider: &ProviderConfig, spec: &ModelSpec) -> ModelChoiceView {
    let limits = display_limits(spec, classify_endpoint(&provider.base_url));
    ModelChoiceView {
        provider_id: provider.provider_id.clone(),
        model: spec.model.clone(),
        label: spec.label.clone(),
        context_window: limits.context_window,
        max_output_tokens: limits.max_output_tokens,
        effort: effective_reasoning(spec).map(|effective| effective.effort.as_str().to_string()),
        supported: supported_levels(spec),
        capabilities: spec
            .capabilities
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|capability| capability.as_str().to_string())
            .collect(),
    }
}

/// The levels the picker may offer for `spec`, in canonical order.
///
/// A model without a `reasoning` block has no configured default (a product
/// profile may supply one) but accepts all four (p60.20 §3.2, v1.4).
fn supported_levels(spec: &ModelSpec) -> Vec<String> {
    let levels = spec.reasoning.as_ref().map_or_else(
        || ReasoningEffort::ALL.to_vec(),
        ReasoningConfig::effective_levels,
    );
    levels
        .into_iter()
        .map(|level| level.as_str().to_string())
        .collect()
}

/// `config.models` (spec 60.1 §3.6).
pub struct ConfigModelsHandler {
    config: Arc<ConfigService>,
}

impl ConfigModelsHandler {
    /// A handler over the process configuration service.
    pub fn new(shared: Arc<crate::router::DaemonShared>) -> Self {
        Self {
            config: Arc::clone(&shared.config),
        }
    }
}

impl Handler for ConfigModelsHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: ConfigModelsParams = serde_json::from_value(params).map_err(|_| {
                ErrorObject::from_code(
                    ErrorCode::InvalidParams,
                    ErrorCode::InvalidParams.default_message(),
                )
            })?;
            let (snapshot, _generation) = self
                .config
                .snapshot_for_agent(&params.agent_id)
                .map_err(|error| ErrorObject::from(DomainError::from(error)))?;
            let view = catalog(&snapshot, params.agent_id)
                .map_err(|error| ErrorObject::from(DomainError::from(error)))?;
            serde_json::to_value(&view).map_err(|_| {
                ErrorObject::from_code(
                    ErrorCode::InternalError,
                    ErrorCode::InternalError.default_message(),
                )
            })
        })
    }
}
