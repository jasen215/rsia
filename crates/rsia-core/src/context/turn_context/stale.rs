//! Stale-context detection on resume (spec 37 rule 5).
//!
//! A restored turn keeps running against its frozen snapshot. Only the *next*
//! turn re-discovers, and it must name what changed. The groups are compared in
//! the rule's declaration order, and `(provider, model)` is one group even when
//! both halves changed, so a caller records one `turn.context_stale` event per
//! changed group.
//!
//! `prompt_inputs_hash` and `tool_policy_hash` are deliberately absent:
//! recomputing either requires re-reading the workspace, which rule 4 forbids
//! on restore.

use rsia_protocol::{BlobRef, SessionEvent, WorkspaceId};
use serde_json::json;

use super::context::TurnContext;

/// One group of restored facts that no longer matches the current value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleField {
    /// The persisted configuration generation moved.
    ConfigGeneration,
    /// The selected provider or model changed.
    ProviderModel,
    /// The working directory changed.
    Cwd,
    /// The workspace id or its definition generation changed.
    Workspace,
    /// The bound preset's prompt hash changed.
    PresetPromptHash,
}

impl StaleField {
    /// The stable diagnostic name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConfigGeneration => "config_generation",
            Self::ProviderModel => "provider_model",
            Self::Cwd => "cwd",
            Self::Workspace => "workspace",
            Self::PresetPromptHash => "preset_prompt_hash",
        }
    }
}

/// The current values a restored [`TurnContext`] is compared against.
///
/// The caller reads these from the session binding, the current configuration,
/// and the current workspace row; nothing here is recomputed from the
/// workspace contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnContextFacts {
    /// The current persisted configuration generation.
    pub config_generation: u64,
    /// The current provider id.
    pub provider: String,
    /// The current model string.
    pub model: String,
    /// The current working directory.
    pub cwd: String,
    /// The current workspace id.
    pub workspace_id: WorkspaceId,
    /// The current workspace definition generation.
    pub workspace_generation: u64,
    /// The current bound preset's prompt hash.
    pub preset_prompt_hash: BlobRef,
}

/// The changed rule-5 groups, in declaration order.
///
/// An empty result means the restored context is still current. The groups are
/// compared exactly as the rule states: `provider` and `model` jointly, and
/// `workspace_id` with `workspace_generation` jointly.
#[must_use]
pub fn stale_fields(context: &TurnContext, current: &TurnContextFacts) -> Vec<StaleField> {
    let mut stale = Vec::new();
    if context.config_generation() != current.config_generation {
        stale.push(StaleField::ConfigGeneration);
    }
    if (context.provider(), context.model()) != (current.provider.as_str(), current.model.as_str())
    {
        stale.push(StaleField::ProviderModel);
    }
    if context.cwd() != current.cwd {
        stale.push(StaleField::Cwd);
    }
    if context.workspace_id() != current.workspace_id
        || context.workspace_generation() != current.workspace_generation
    {
        stale.push(StaleField::Workspace);
    }
    if context.preset_prompt_hash() != &current.preset_prompt_hash {
        stale.push(StaleField::PresetPromptHash);
    }
    stale
}

/// The non-displayed diagnostic event for one changed group.
#[must_use]
pub fn stale_event(field: StaleField) -> SessionEvent {
    SessionEvent::Custom {
        kind: "turn.context_stale".to_string(),
        payload: json!({ "field": field.as_str() }),
        display: false,
    }
}
