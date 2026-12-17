use crate::publication::ConfigServiceError;
use rsia_protocol::PresetId;
use rsia_provider::config::{DeploymentView, resolve_model_reference};
use rsia_storage::registry::active_preset_generation;

pub(super) fn model(
    view: &DeploymentView,
    provider: Option<&str>,
    model: Option<&str>,
) -> Result<Option<(String, String)>, ConfigServiceError> {
    match (provider, model) {
        (None, None) => Ok(None),
        (Some(provider), Some(model)) => {
            if view.provider(provider).is_none() {
                return Err(ConfigServiceError::Validation {
                    field: "provider",
                    message: "unknown provider; add a [[providers]] entry first".into(),
                });
            }
            let resolved = resolve_model_reference(provider, model, &view.model_aliases, view)
                .map_err(|_| ConfigServiceError::Validation {
                    field: "model",
                    message: "model is not available for the named provider".into(),
                })?;
            Ok(Some((resolved.provider_id, resolved.model)))
        }
        _ => Err(ConfigServiceError::InvalidParams {
            field: "params.provider",
            message: "provider and model must be given together".into(),
        }),
    }
}
pub(super) fn preset(
    requested: Option<&PresetId>,
    index: &rsia_storage::SqliteIndex,
) -> Result<PresetId, ConfigServiceError> {
    let id = requested.copied().unwrap_or_else(PresetId::standard);
    if active_preset_generation(index, id)
        .map_err(|_| ConfigServiceError::Internal("preset storage read failed".into()))?
        .is_none()
    {
        return Err(ConfigServiceError::Validation {
            field: "preset",
            message: "preset is not available".into(),
        });
    }
    Ok(id)
}
