use super::{RegistryError, RegistryService, db};
use rsia_protocol::{WorkspaceId, WorkspaceTrust};

impl RegistryService {
    pub(crate) fn workspace_trust_value(
        &self,
        id: &WorkspaceId,
    ) -> Result<WorkspaceTrust, RegistryError> {
        Ok(self.workspace_trust_get(id)?.unwrap_or_default())
    }
    pub(crate) fn workspace_trust_get(
        &self,
        id: &WorkspaceId,
    ) -> Result<Option<WorkspaceTrust>, RegistryError> {
        self.index
            .with_connection(|conn| {
                let value: Option<String> = conn
                    .query_row(
                        "SELECT trust FROM workspace_trust WHERE workspace_id = ?1",
                        [id.to_string()],
                        |row| row.get(0),
                    )
                    .optional()?;
                Ok(value.map(|value| WorkspaceTrust::parse(&value).unwrap_or_default()))
            })
            .map_err(db)
    }
    pub(crate) fn workspace_trust_set(
        &self,
        id: &WorkspaceId,
        trust: WorkspaceTrust,
    ) -> Result<Option<WorkspaceTrust>, RegistryError> {
        let old = self.workspace_trust_get(id)?;
        self.index.with_connection(|conn| conn.execute("INSERT INTO workspace_trust (workspace_id, trust, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(workspace_id) DO UPDATE SET trust=excluded.trust, updated_at=excluded.updated_at", rusqlite::params![id.to_string(), trust.as_str(), self.now().as_millis()])).map(|_| old).map_err(db)
    }
}
use rusqlite::OptionalExtension;
