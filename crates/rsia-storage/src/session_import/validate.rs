//! Validating a bound header against the registry (spec 27.2 §3.2 step 4).

use rsia_protocol::{PresetRef, SessionHeader};

use crate::registry::{Registry, RegistryError};

/// The outcome of checking one fully bound header.
pub(super) enum BindingCheck {
    /// Every referenced row exists; this is the pinned prompt hash.
    Valid { prompt_hash: String },
    /// The header has the wrong shape for validation; callers already run
    /// `validate_binding`, so this is a defensive bucket.
    InvalidHeader,
    /// The agent or workspace does not exist.
    Orphan,
    /// The preset generation cannot be read.
    MissingPreset,
    /// The workspace generation definition cannot be read.
    MissingWorkspaceGeneration,
    /// The registry itself failed; stop and retry next startup.
    Unavailable,
}

/// Check agent, workspace generation, then the pinned preset hash.
///
/// `NotFound` (and any malformed data) is classified by the call site; only a
/// registry `Storage` error means the registry is unavailable.
pub(super) fn check_binding(registry: &dyn Registry, header: &SessionHeader) -> BindingCheck {
    let (
        Some(agent_id),
        Some(workspace_id),
        Some(workspace_generation),
        Some(preset_id),
        Some(preset_generation),
    ) = (
        header.agent_id.clone(),
        header.workspace_id.clone(),
        header.workspace_generation,
        header.preset_id,
        header.preset_generation,
    )
    else {
        return BindingCheck::InvalidHeader;
    };

    if let Err(error) = registry.get_agent(agent_id) {
        return classify(error, BindingCheck::Orphan);
    }
    if let Err(error) = registry.resolve_workspace_generation(workspace_id, workspace_generation) {
        return classify(error, BindingCheck::MissingWorkspaceGeneration);
    }
    match registry.prompt_hash(PresetRef {
        preset_id,
        generation: preset_generation,
    }) {
        Ok(hash) => BindingCheck::Valid {
            prompt_hash: hash.as_str().to_string(),
        },
        Err(error) => classify(error, BindingCheck::MissingPreset),
    }
}

fn classify(error: RegistryError, fallback: BindingCheck) -> BindingCheck {
    match error {
        RegistryError::Storage(_) => BindingCheck::Unavailable,
        _ => fallback,
    }
}
