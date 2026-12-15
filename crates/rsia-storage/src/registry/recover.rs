//! Missing display lists are empty; identity remains in generation files.
use super::{RegistryError, RegistryService};
use rsia_protocol::WorkspaceListFile;

impl RegistryService {
    pub(crate) fn recover_missing_workspace_list(
        &self,
    ) -> Result<WorkspaceListFile, RegistryError> {
        Ok(self.load_workspace_list_if_present()?.unwrap_or_default())
    }
}
