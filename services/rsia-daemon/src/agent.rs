//! The `agent.list`, `agent.get`, and `preset.resolve` handlers (spec 134).
//!
//! The registry owns the projected Agent rows and preset resolution. This
//! module only decodes the parameters, maps the wire views, and translates
//! `RegistryError` onto the frozen error codes.
//!
//! An Agent has no directory: `AgentView.root` is the data root. Content lives
//! under `workspaces/<id>/` and at the data root itself (spec 34.2).

use std::path::PathBuf;

use rsia_protocol::{
    AgentGetParams, AgentListParams, AgentSummary, AgentView, Page, PresetId, PresetRef,
    PresetResolveParams,
};
use rsia_storage::registry::MAX_LIMIT;
use serde_json::Value;

use crate::handlers::{RegistryHandle, decode_params, encode, registry, wire};
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};

/// `agent.list`.
pub struct AgentListHandler {
    registry: RegistryHandle,
}

impl AgentListHandler {
    /// A handler reading the registry.
    #[must_use]
    pub fn new(registry: RegistryHandle) -> Self {
        Self { registry }
    }
}

impl Handler for AgentListHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let registry = registry(&self.registry)?;
            let params: AgentListParams = decode_params(params)?;
            let page = registry
                .list_agents(params.cursor, MAX_LIMIT)
                .map_err(wire)?;
            let mut items = Vec::with_capacity(page.items.len());
            for agent in page.items {
                let default_preset_id = agent.default_preset_id.unwrap_or_else(PresetId::standard);
                let presets = registry
                    .list_presets(agent.id.clone(), None, MAX_LIMIT)
                    .map_err(wire)?;
                let preset_generation = presets
                    .items
                    .iter()
                    .find(|preset| preset.preset_id == default_preset_id)
                    .map_or(0, |preset| preset.generation);
                items.push(AgentSummary {
                    agent_id: agent.id,
                    name: agent.name,
                    default_preset_id,
                    preset_generation,
                });
            }
            encode(Page {
                items,
                next_cursor: page.next_cursor,
                has_more: page.has_more,
            })
        })
    }
}

/// `agent.get`.
pub struct AgentGetHandler {
    registry: RegistryHandle,
    data_root: PathBuf,
}

impl AgentGetHandler {
    /// A handler reading the registry and projecting the data root.
    #[must_use]
    pub fn new(registry: RegistryHandle, data_root: PathBuf) -> Self {
        Self {
            registry,
            data_root,
        }
    }
}

impl Handler for AgentGetHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let registry = registry(&self.registry)?;
            let params: AgentGetParams = decode_params(params)?;
            let agent = registry.get_agent(params.agent_id).map_err(wire)?;
            let default_preset_id = agent.default_preset_id.unwrap_or_else(PresetId::standard);
            let page = registry
                .list_presets(agent.id.clone(), None, MAX_LIMIT)
                .map_err(wire)?;
            let presets = page
                .items
                .into_iter()
                .map(|summary| PresetRef {
                    preset_id: summary.preset_id,
                    generation: summary.generation,
                })
                .collect::<Vec<_>>();
            let preset_generation = presets
                .iter()
                .find(|preset| preset.preset_id == default_preset_id)
                .map_or(0, |preset| preset.generation);
            encode(AgentView {
                agent_id: agent.id.clone(),
                name: agent.name,
                default_preset_id,
                preset_generation,
                root: self.data_root.display().to_string(),
                presets,
            })
        })
    }
}

/// `preset.resolve`.
pub struct PresetResolveHandler {
    registry: RegistryHandle,
}

impl PresetResolveHandler {
    /// A handler resolving against the given registry.
    #[must_use]
    pub fn new(registry: RegistryHandle) -> Self {
        Self { registry }
    }
}

impl Handler for PresetResolveHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let registry = registry(&self.registry)?;
            let params: PresetResolveParams = decode_params(params)?;
            let resolved = registry
                .resolve_preset(params.agent_id, params.preset)
                .map_err(wire)?;
            encode(resolved)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use rsia_core::domain::WorkspaceMode;
    use rsia_protocol::{AgentId, ErrorCode, ErrorObject};
    use rsia_storage::registry::{MAX_LIMIT, Registry, RegistryService};
    use rsia_storage::{Overrides, resolve as resolve_paths};
    use serde_json::json;
    use tempfile::TempDir;

    use super::*;
    use crate::connection::NotificationQueue;

    struct Fixture {
        _temp: TempDir,
        registry: Arc<dyn Registry>,
        data_root: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let temp = tempfile::tempdir().expect("tempdir");
            let paths = resolve_paths(&Overrides {
                root: Some(temp.path().join("data")),
                socket: None,
            })
            .expect("paths");
            let data_root = paths.root.clone();
            let registry: Arc<dyn Registry> =
                Arc::new(RegistryService::open(paths).expect("registry"));
            Self {
                _temp: temp,
                registry,
                data_root,
            }
        }

        fn create(&self, name: &str, default_preset_id: Option<PresetId>) {
            let id = AgentId::parse("agent-a").unwrap();
            let mut agent = rsia_testkit::agent_config(id.clone(), name);
            agent.workspace_mode = WorkspaceMode::Follow;
            agent.default_preset_id = default_preset_id;
            rsia_testkit::seed_agent(self.registry.as_ref(), id, agent).expect("agent");
        }

        fn seed(&self, id: &str, name: &str) {
            let id = AgentId::parse(id).unwrap();
            rsia_testkit::seed_agent(
                self.registry.as_ref(),
                id.clone(),
                rsia_testkit::agent_config(id, name),
            )
            .expect("agent");
        }

        fn get(&self) -> AgentGetHandler {
            AgentGetHandler::new(Some(Arc::clone(&self.registry)), self.data_root.clone())
        }

        fn list(&self) -> AgentListHandler {
            AgentListHandler::new(Some(Arc::clone(&self.registry)))
        }

        fn resolve_preset(&self) -> PresetResolveHandler {
            PresetResolveHandler::new(Some(Arc::clone(&self.registry)))
        }
    }

    async fn call<H: Handler>(handler: &H, params: Value) -> Result<Value, ErrorObject> {
        let (outbound, _inbound) = NotificationQueue::channel();
        let conn = ConnectionContext::new(1, outbound);
        handler.handle(params, &RequestMeta::default(), &conn).await
    }

    #[tokio::test]
    async fn agent_get_returns_the_registered_agent() {
        let fixture = Fixture::new();
        fixture.create("Scout", None);
        let view = call(&fixture.get(), json!({"agent_id": "agent-a"}))
            .await
            .unwrap();
        assert_eq!(view["agent_id"], json!("agent-a"));
        assert_eq!(view["name"], "Scout");
        assert_eq!(view["default_preset_id"], json!(PresetId::standard()));
        assert_eq!(
            view["root"].as_str().expect("root"),
            fixture.data_root.display().to_string(),
            "an Agent has no directory, so the root is the data root"
        );
        let presets = view["presets"].as_array().expect("presets");
        assert!(
            presets
                .iter()
                .any(|preset| preset["preset_id"] == json!(PresetId::standard()))
        );
    }

    #[tokio::test]
    async fn agent_get_reports_not_found_for_an_unknown_id() {
        let fixture = Fixture::new();
        let unknown = AgentId::parse("unknown").unwrap();
        let error = call(&fixture.get(), json!({"agent_id": unknown.to_string()}))
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::NotFound_.number());
    }

    #[tokio::test]
    async fn agent_list_returns_a_page_of_summaries() {
        let fixture = Fixture::new();
        fixture.seed("agent-a", "Scout");
        fixture.seed("agent-b", "Other");

        let value = call(&fixture.list(), json!({})).await.unwrap();
        let items = value["items"].as_array().expect("items");
        assert_eq!(items.len(), 2);
        let ids: Vec<&str> = items
            .iter()
            .map(|item| item["agent_id"].as_str().expect("agent_id"))
            .collect();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&"agent-a") && ids.contains(&"agent-b"));
        let scout = items
            .iter()
            .find(|item| item["agent_id"] == json!("agent-a"))
            .expect("agent-a");
        assert_eq!(scout["name"], "Scout");
        assert_eq!(scout["default_preset_id"], json!(PresetId::standard()));
        assert_eq!(value["has_more"], json!(false));
    }

    #[tokio::test]
    async fn agent_list_pages_more_than_one_max_limit_page() {
        let fixture = Fixture::new();
        let total = usize::from(MAX_LIMIT) + 1;
        let mut agents = BTreeMap::new();
        for number in 0..total {
            let id = AgentId::parse(&format!("agent-{number:03}")).unwrap();
            agents.insert(
                id.clone(),
                rsia_testkit::agent_config(id, &format!("Agent {number}")),
            );
        }
        fixture.registry.project_agents(&agents).expect("project");

        let first = call(&fixture.list(), json!({})).await.unwrap();
        assert_eq!(
            first["items"].as_array().expect("items").len(),
            usize::from(MAX_LIMIT)
        );
        assert_eq!(first["has_more"], json!(true));
        let cursor = first["next_cursor"]
            .as_str()
            .expect("a next cursor")
            .to_owned();

        let second = call(&fixture.list(), json!({ "cursor": cursor }))
            .await
            .unwrap();
        assert_eq!(second["items"].as_array().expect("items").len(), 1);
        assert_eq!(second["has_more"], json!(false));
        assert_eq!(second["next_cursor"], json!(null));
    }

    #[tokio::test]
    async fn agent_list_resolves_a_non_standard_default_preset_generation() {
        let fixture = Fixture::new();
        let id = AgentId::parse("agent-a").unwrap();
        let mut agent = rsia_testkit::agent_config(id.clone(), "Scout");
        agent.default_preset_id = Some(PresetId::minimal());
        agent.allowed_preset_ids = vec![PresetId::minimal()];
        rsia_testkit::seed_agent(fixture.registry.as_ref(), id.clone(), agent).expect("agent");

        let expected = fixture
            .registry
            .list_presets(id.clone(), None, MAX_LIMIT)
            .expect("presets")
            .items
            .into_iter()
            .find(|preset| preset.preset_id == PresetId::minimal())
            .expect("the minimal preset row")
            .generation;
        assert!(expected > 0);

        let value = call(&fixture.list(), json!({})).await.unwrap();
        let item = &value["items"][0];
        assert_eq!(item["agent_id"], json!("agent-a"));
        assert_eq!(item["default_preset_id"], json!(PresetId::minimal()));
        assert_eq!(item["preset_generation"], json!(expected));
    }

    #[tokio::test]
    async fn preset_resolve_returns_the_agent_default() {
        let fixture = Fixture::new();
        fixture.create("Scout", Some(PresetId::minimal()));
        let value = call(&fixture.resolve_preset(), json!({"agent_id": "agent-a"}))
            .await
            .unwrap();
        assert_eq!(value["preset"]["preset_id"], json!(PresetId::minimal()));
    }
}
