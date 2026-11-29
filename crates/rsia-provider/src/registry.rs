//! Provider construction and the deployment's provider set (spec 32 rules 5-6).

use std::collections::BTreeMap;
use std::sync::Arc;

use rsia_core::config::{DeploymentConfig, ProviderConfig, RetryPolicy};
use rsia_core::context::model_limits::ModelLimitsObserver;
use rsia_extension::Provider;

use crate::client::OpenAiCompatibleProvider;
use crate::diagnostics::ProviderDiagnostics;
use crate::transport::Transport;

/// Builds providers from configuration.
pub struct ProviderBuilder {
    /// The HTTP transport shared by every instance.
    pub transport: Arc<dyn Transport>,
    /// The diagnostics sink shared by every instance.
    pub diagnostics: Arc<dyn ProviderDiagnostics>,
    /// Receives the limit headers of every provider response.
    pub limits_observer: Option<Arc<dyn ModelLimitsObserver>>,
}

impl ProviderBuilder {
    /// Build one provider with its configured retry policy.
    ///
    /// # Errors
    ///
    /// Returns the same error `OpenAiCompatibleProvider::new` returns.
    pub fn build(
        &self,
        config: &ProviderConfig,
    ) -> Result<Arc<dyn Provider>, rsia_extension::ProviderError> {
        self.build_with_retry(config, config.retry.clone())
    }

    /// Build one provider with an explicit retry policy.
    ///
    /// # Errors
    ///
    /// Returns the same error `OpenAiCompatibleProvider::new` returns.
    pub fn build_with_retry(
        &self,
        config: &ProviderConfig,
        retry: RetryPolicy,
    ) -> Result<Arc<dyn Provider>, rsia_extension::ProviderError> {
        let mut provider = OpenAiCompatibleProvider::new(
            Arc::new(config.clone()),
            Arc::clone(&self.transport),
            Arc::clone(&self.diagnostics),
        )?
        .with_retry_override(retry);
        if let Some(observer) = &self.limits_observer {
            provider = provider.with_limits_observer(Arc::clone(observer));
        }
        Ok(Arc::new(provider))
    }
}

/// One immutable registration: the config and the instance built from it.
#[derive(Clone)]
pub struct ProviderSnapshot {
    /// The configuration this instance was built from.
    pub config: Arc<ProviderConfig>,
    /// The running provider.
    pub provider: Arc<dyn Provider>,
}

/// Every provider of one deployment, keyed by `provider_id`.
pub type ProviderSet = Arc<BTreeMap<String, ProviderSnapshot>>;

/// Build every provider of a deployment into a [`ProviderSet`].
///
/// Every key equals `snapshot.config.provider_id`. A duplicate id cannot reach
/// this function because deployment validation rejects it first.
///
/// # Errors
///
/// Returns the constructor error of the first provider that fails; one bad
/// entry fails the whole set.
pub fn build_set<E>(
    deployment: &DeploymentConfig,
    build: impl Fn(&ProviderConfig) -> Result<Arc<dyn Provider>, E>,
) -> Result<ProviderSet, E> {
    let mut set = BTreeMap::new();
    for config in &deployment.providers {
        let provider = build(config)?;
        set.insert(
            config.provider_id.clone(),
            ProviderSnapshot {
                config: Arc::new(config.clone()),
                provider,
            },
        );
    }
    Ok(Arc::new(set))
}

/// Builds a [`ProviderSet`] from a deployment.
///
/// The registry holds no state of its own: a publication replaces the whole
/// set rather than mutating an entry.
pub struct ProviderRegistry;

impl ProviderRegistry {
    /// Build every deployment provider, keyed by `provider_id`.
    ///
    /// Every key equals `snapshot.config.provider_id`. A duplicate id cannot
    /// reach this function because deployment validation rejects it first.
    ///
    /// # Errors
    ///
    /// Returns the constructor error of the first provider that fails; one bad
    /// entry fails the whole set.
    pub fn from_deployment(
        deployment: &DeploymentConfig,
        builder: &ProviderBuilder,
    ) -> Result<ProviderSet, rsia_extension::ProviderError> {
        build_set(deployment, |config| builder.build(config))
    }
}
