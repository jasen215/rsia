//! Agent creation through the shared, locked publication, followed by idempotent personal/direct workspace preparation.
mod config;
mod drafts;
mod personal;
mod toml_document;
mod toml_edit;
mod workspace;
use crate::{
    permissions::PermissionService,
    publication::{
        ConfigService, ConfigServiceError,
        apply::{CreateAgentMetadata, CreateAgentTransform, PreparedApply},
    },
    router::{ConnectionContext, DaemonShared, Handler, HandlerFuture, RequestMeta},
};
use rsia_core::config::name_key;
use rsia_protocol::{AgentCreateParams, AgentCreateView, ErrorCode, ErrorObject};
use rsia_provider::config::parse_deployment;
use serde_json::Value;
use std::{path::Path, sync::Arc};
use toml_document::{AgentTable, AppendDocument};
use toml_edit::{derive_bot_id, unique_bot_id};

pub struct AgentCreateHandler {
    shared: Arc<DaemonShared>,
    config: Arc<ConfigService>,
    permissions: Option<Arc<PermissionService>>,
}
impl AgentCreateHandler {
    pub fn new(shared: Arc<DaemonShared>) -> Self {
        Self {
            config: shared.config.clone(),
            permissions: shared.turn.as_ref().map(|t| t.permissions.clone()),
            shared,
        }
    }
}
impl Handler for AgentCreateHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            if !meta.local_operator {
                return Err(ErrorObject::from_code(
                    ErrorCode::Forbidden,
                    "agent.create requires a local operator",
                ));
            }
            let params: AgentCreateParams = crate::handlers::decode_params(params)?;
            let personal_id = params
                .personal
                .then(|| rsia_protocol::WorkspaceId::parse_user(params.agent_id.as_str()))
                .transpose()
                .map_err(ErrorObject::from)?;
            let personal_root = personal_id
                .as_ref()
                .map(|id| self.shared.paths.root.join("workspaces").join(id.as_str()));
            let agent_id = params.agent_id;
            let mut direct_materialize: Option<(String, rsia_protocol::WorkspaceId)> = None;
            let created = self
                .config
                .create_agent(|text| {
                    let view = parse_deployment(text, Path::new("config.toml")).map_err(|_| {
                        ConfigServiceError::Invalid(rsia_core::config::ConfigError::invalid(
                            "config.toml",
                            "config.toml is not valid TOML; run `rsia config validate`",
                        ))
                    })?;
                    let name = params.name.as_deref().unwrap_or(agent_id.as_str());
                    if view.agents.contains_key(&agent_id) {
                        return Err(ConfigServiceError::Conflict {
                            reason: "agent_exists",
                            message: "agent already exists; choose another id".into(),
                        });
                    }
                    if view
                        .agents
                        .values()
                        .any(|a| name_key(&a.name) == name_key(name))
                    {
                        return Err(ConfigServiceError::Conflict {
                            reason: "agent_name_taken",
                            message: "agent name already exists; choose another name".into(),
                        });
                    }
                    let model =
                        config::model(&view, params.provider.as_deref(), params.model.as_deref())?;
                    let preset = config::preset(params.preset.as_ref(), &self.shared.index)?;
                    let (workspace_id, direct_path) = if params.personal {
                        (personal_id.clone(), None)
                    } else {
                        params
                            .workspace
                            .as_deref()
                            .map(|h| workspace::resolve(self.shared.registry.as_ref(), h))
                            .transpose()?
                            .map_or((None, None), |(id, direct)| (Some(id), direct))
                    };
                    personal_root.as_deref().map(personal::gate).transpose()?;
                    if let (Some(root), Some(id)) = (&direct_path, &workspace_id) {
                        workspace::gate_direct(
                            self.shared.registry.as_ref(),
                            root,
                            id,
                            &self.shared.paths.root,
                        )?;
                        direct_materialize = Some((root.clone(), id.clone()));
                    }
                    let direct = direct_path.is_some();
                    let default_workspace = personal_root
                        .clone()
                        .or_else(|| direct_path.clone().map(Into::into));
                    let default_workspace = default_workspace
                        .as_deref()
                        .map(|path| path.to_string_lossy().into_owned());
                    let mut document = AppendDocument::new(text)?.agent(&AgentTable {
                        agent_id: &agent_id,
                        name: params.name.as_deref(),
                        workspace_mode: if params.personal || (workspace_id.is_some() && !direct) {
                            "fixed"
                        } else {
                            "follow"
                        },
                        default_workspace_id: if direct { None } else { workspace_id.as_ref() },
                        default_workspace: default_workspace.as_deref(),
                        preset_id: &preset,
                        model: model.as_ref().map(|(p, m)| (p.as_str(), m.as_str())),
                    })?;
                    let bot_id = if let Some(ws) = workspace_id.as_ref() {
                        let base = derive_bot_id(agent_id.as_str());
                        let bot = unique_bot_id(&document.bot_ids()?, &base).ok_or_else(|| {
                            ConfigServiceError::Conflict {
                                reason: "bot_id_exhausted",
                                message: "no free feishu bot id is available".into(),
                            }
                        })?;
                        document = document.bot(&bot, &agent_id, ws)?;
                        Some(bot)
                    } else {
                        None
                    };
                    let master_disabled =
                        document.master_enabled()?.is_some_and(|enabled| !enabled);
                    let content = document.finish();
                    Ok(CreateAgentTransform {
                        prepared: PreparedApply {
                            content: Some(content),
                            pending_workspace: if params.personal || direct {
                                workspace_id.clone()
                            } else {
                                None
                            },
                            pending_bot_id: if params.personal || direct {
                                bot_id.clone()
                            } else {
                                None
                            },
                        },
                        metadata: CreateAgentMetadata {
                            workspace_id,
                            bot_id,
                            master_disabled,
                        },
                    })
                })
                .map_err(|e| create_error(e, &agent_id))?;
            let soul_written = if let (Some(root), Some(id)) = (&personal_root, &personal_id) {
                Some(
                    personal::prepare(
                        self.shared.registry.as_ref(),
                        root,
                        id,
                        &agent_id,
                        params.name.as_deref().unwrap_or(agent_id.as_str()),
                    )
                    .map_err(|e| {
                        personal::post_commit_error(e, "personal workspace preparation")
                    })?,
                )
            } else {
                None
            };
            if let Some((root, id)) = &direct_materialize {
                personal::prepare_direct(
                    &self.shared.paths,
                    self.shared.registry.as_ref(),
                    Path::new(root),
                    id,
                )
                .map_err(|e| personal::post_commit_error(e, "direct workspace preparation"))?;
            }
            if let Some(permissions) = &self.permissions {
                permissions.clear_session_grants(None);
            }
            crate::handlers::encode(AgentCreateView {
                agent_id,
                workspace_id: created.metadata.workspace_id,
                bot_id: created.metadata.bot_id,
                enabled: false,
                generation: created.outcome.generation.to_string(),
                config_path: self
                    .shared
                    .paths
                    .root
                    .join("config.toml")
                    .to_string_lossy()
                    .into_owned(),
                master_disabled: created.metadata.master_disabled,
                soul_written,
            })
        })
    }
}
fn create_error(error: ConfigServiceError, id: &rsia_protocol::AgentId) -> ErrorObject {
    let recovery = matches!(
        error,
        ConfigServiceError::Invalid(_) | ConfigServiceError::ApplyFailed(_)
    );
    let mut error = error.to_error_object();
    if recovery {
        error.message = format!(
            "config unchanged; fix the named agent table for `{id}` and any generated bot, then rerun `rsia agent create`. {}",
            error.message
        );
    }
    error
}
