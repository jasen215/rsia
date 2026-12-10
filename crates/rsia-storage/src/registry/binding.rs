//! The immutable session binding read (spec 27 §3.1, plan Task 9).
//!
//! A session pins six values at creation time. Reading them back re-resolves the
//! pinned workspace generation and preset generation rather than trusting the
//! `sessions` row's own copies, and never falls back to the current workspace or
//! the agent's default preset.

use rsia_core::domain::SessionBinding;
use rsia_protocol::SessionId;

use super::{RegistryError, RegistryService};

impl RegistryService {
    /// Read one session's pinned binding. The workspace generation resolves
    /// before the preset generation, matching the create-time order.
    pub(crate) fn session_binding(&self, id: SessionId) -> Result<SessionBinding, RegistryError> {
        let session = self
            .session_row(id)?
            .ok_or_else(|| RegistryError::NotFound {
                what: "session",
                id: id.to_string(),
            })?;
        self.resolve_workspace_generation(
            session.workspace_id.clone(),
            session.workspace_generation,
        )?;
        let preset_prompt_hash =
            self.prompt_hash_of_generation(session.preset_id, session.preset_generation)?;
        Ok(SessionBinding {
            agent_id: session.agent_id.clone(),
            workspace_id: session.workspace_id.clone(),
            workspace_generation: session.workspace_generation,
            preset_id: session.preset_id,
            preset_generation: session.preset_generation,
            preset_prompt_hash,
            security_profile: session.security_profile.clone(),
        })
    }
}
