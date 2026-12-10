//! The setup execution path (spec 134 §3.5).
//!
//! One [`Runner`] executes the steps a [`super::plan::SetupPlan`] leaves
//! unsatisfied, in the ruled order `Daemon → Root → values → Workspace →
//! Agent id → config write → Agent verify → Bindings → Verify`. It writes
//! `config.toml` only through the daemon (`config.apply`); the Agent exists
//! only as its `[agents.<id>]` table, then both sides are re-read to render
//! the report.

use std::io;
use std::path::{Path, PathBuf};

use rsia_client::ClientError;
use rsia_protocol::{
    AgentId, AgentView, ConfigApplyView, ErrorCode, ErrorData, WorkspaceId, WorkspaceView,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::commands::CliError;
use crate::commands::agent_drafts::ensure_user_md;

use super::plan::{
    self, DEFAULT_AGENT_NAME, DaemonProbe, PlanInputs, RootState, SecretProbe, Selection, StepId,
    StepStatus, ValuePick,
};
use super::prompt::Prompter;
use super::report::{BindingsLine, Outcome, RunReport, SecretLine};
use super::secret;
use super::state::{self, LocalState};

/// The conflict a differing `config.toml` produces without `--force`.
const CONFIG_CONFLICT: &str = "config.toml differs; pass --force to replace it";

/// One run's state and dependencies.
pub struct Runner<'a> {
    /// The connection preflight opened.
    pub client: &'a rsia_client::Client,
    /// The data root the run applies to.
    pub root: &'a Path,
    /// The prompting seam; unused when `interactive` is false.
    pub prompter: &'a mut dyn Prompter,
    /// Whether prompts are allowed.
    pub interactive: bool,
    /// Whether a differing configuration may be replaced.
    pub force: bool,
    /// The values this run resolved from flags and local documents.
    pub selection: Selection,
    /// The local documents read by preflight.
    pub local: LocalState,
}

/// Why one `agent.get` did not produce a view.
enum ReadAgent {
    /// The daemon has no Agent row yet.
    NotFound,
    /// The request failed for another reason.
    Failed(CliError),
}

impl Runner<'_> {
    /// Execute the plan and return the final report.
    ///
    /// # Errors
    ///
    /// A usage error when the root cannot be prepared or a prompted value is
    /// invalid, the conflict when `config.toml` differs without `--force`, and
    /// the projected daemon or I/O failure of a step that could not run.
    ///
    /// The Workspace is registered and `USER.md` is written before the one
    /// `config.apply` that creates the Agent. A failed apply therefore leaves
    /// the registered Workspace and `USER.md` behind but no Agent, because the
    /// Agent exists only in the published `[agents.<id>]` table.
    pub async fn run(&mut self) -> Result<RunReport, CliError> {
        // The Daemon step: preflight connected, so one health request proves
        // the connection still carries a live daemon.
        if self
            .client
            .request("daemon.health", json!({}))
            .await
            .is_err()
        {
            return Err(CliError::Unavailable(
                "the daemon did not answer daemon.health".to_owned(),
            ));
        }
        self.ensure_root()?;
        self.prompt_missing().await?;
        let workspace = self.ensure_workspace().await?;
        let agent = self.choose_agent(workspace.as_deref())?;
        let _ = ensure_user_md(self.root)?;
        let restart_required = self
            .write_config_if_needed(workspace.as_deref(), agent.as_ref())
            .await?;
        let agent = self.verify_agent(agent).await?;
        let bindings = self
            .ensure_bindings(workspace.as_deref(), agent.clone())
            .await?;
        self.report(agent, workspace, bindings, restart_required)
            .await
    }

    /// The Root step: create the root, make it private, and prove it writable.
    fn ensure_root(&self) -> Result<(), CliError> {
        std::fs::create_dir_all(self.root).map_err(|error| {
            CliError::Usage(format!("cannot create {}: {error}", self.root.display()))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(self.root, std::fs::Permissions::from_mode(0o700)).map_err(
                |error| {
                    CliError::Usage(format!(
                        "cannot make {} private: {error}",
                        self.root.display()
                    ))
                },
            )?;
        }
        let metadata = std::fs::metadata(self.root).map_err(|error| {
            CliError::Usage(format!("cannot inspect {}: {error}", self.root.display()))
        })?;
        if !metadata.is_dir() {
            return Err(CliError::Usage(format!(
                "{} is not a directory",
                self.root.display()
            )));
        }
        let probe = self.root.join(format!(
            ".init-probe.{}.{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |value| value.as_nanos())
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
        {
            Ok(file) => {
                drop(file);
                let _ = std::fs::remove_file(&probe);
                Ok(())
            }
            Err(error) => Err(CliError::Usage(format!(
                "{} is not writable: {error}",
                self.root.display()
            ))),
        }
    }

    /// Prompt for every value this run still needs, in the pinned order.
    ///
    /// Non-interactive runs prompt for nothing.
    async fn prompt_missing(&mut self) -> Result<(), CliError> {
        if !self.interactive {
            return Ok(());
        }
        if self.selection.provider.value().is_none() {
            let value = self.prompter.ask_line("provider id: ")?;
            plan::validate_provider(&value)?;
            self.selection.provider = ValuePick::Flag(value);
        }
        self.selection.fill_base_url_from_template();
        if self.selection.model.value().is_none() {
            let value = self.prompter.ask_line("model: ")?;
            plan::validate_value("model", &value)?;
            self.selection.model = ValuePick::Flag(value);
        }
        match &self.selection.base_url {
            ValuePick::None => {
                let value = self.prompter.ask_line("base url: ")?;
                plan::validate_base_url(&value)?;
                self.selection.base_url = ValuePick::Flag(value);
            }
            ValuePick::Default(default) => {
                let label = format!("base url [{default}]: ");
                let input = self.prompter.ask_line(&label)?;
                if !input.is_empty() {
                    plan::validate_base_url(&input)?;
                    self.selection.base_url = ValuePick::Flag(input);
                }
            }
            ValuePick::Flag(_) | ValuePick::Existing(_) => {}
        }
        self.selection.infer_no_secret();
        if self.selection.workspace.value().is_none() {
            let cwd = std::env::current_dir().map_err(|error| {
                CliError::Usage(format!("cannot read the current directory: {error}"))
            })?;
            let label = format!("workspace path [{}]: ", cwd.display());
            let input = self.prompter.ask_line(&label)?;
            let path = if input.is_empty() {
                cwd
            } else {
                PathBuf::from(input)
            };
            self.selection.workspace = ValuePick::Flag(super::canonical_workspace(&path)?);
        }
        if matches!(
            self.selection.agent_name,
            ValuePick::None | ValuePick::Default(_)
        ) {
            let label = format!("agent name [{DEFAULT_AGENT_NAME}]: ");
            let input = self.prompter.ask_line(&label)?;
            let name = if input.is_empty() {
                DEFAULT_AGENT_NAME.to_owned()
            } else {
                input
            };
            plan::validate_value("agent name", &name)?;
            self.selection.agent_name = ValuePick::Flag(name);
        }
        if !self.selection.no_secret && self.selection.secret_ref.value().is_none() {
            self.prompt_secret().await?;
        }
        Ok(())
    }

    /// The Secret step's source question.
    ///
    /// The default is the keychain, and the write is one `credential.put` on
    /// the connection the run already holds. A failed put fails the step: the
    /// run never falls back to a local store.
    async fn prompt_secret(&mut self) -> Result<(), CliError> {
        let provider = self
            .selection
            .provider
            .value()
            .cloned()
            .ok_or_else(|| CliError::Usage("missing --provider <value>".into()))?;
        let source = secret::default_source(&provider);
        let label = format!("store the API key in Keychain for {provider} now? [y/N] ");
        if self.prompter.ask_yes_no(&label)? {
            let value = self.prompter.ask_secret("api key: ")?;
            secret::put(self.client, &source, &value).await?;
            self.selection.secret_ref = ValuePick::Flag(source.ref_string());
        } else {
            eprintln!("write it later with rsia provider add {provider} --store");
        }
        Ok(())
    }

    /// Write the config once when Provider, Model, Secret, or the Agent table
    /// is unsatisfied.
    ///
    /// Returns whether the apply asked for a daemon restart.
    async fn write_config_if_needed(
        &mut self,
        workspace: Option<&str>,
        agent: Option<&AgentId>,
    ) -> Result<bool, CliError> {
        let (Some(handle), Some(agent_id)) = (workspace, agent) else {
            return Ok(false);
        };
        let workspace_id = WorkspaceId::parse(handle).map_err(|error| {
            CliError::Io(format!("invalid workspace handle {handle:?}: {error}"))
        })?;
        let plan = self.pre_plan().await;
        let satisfied = |id: StepId| plan.status(id) == Some(&StepStatus::Satisfied);
        // An unverified secret is already declared by a satisfied config, so
        // it does not justify rewriting the file.
        let secret_ok = matches!(
            plan.status(StepId::Secret),
            Some(StepStatus::Satisfied | StepStatus::Skipped | StepStatus::Unverified)
        );
        if satisfied(StepId::Provider)
            && satisfied(StepId::Model)
            && (secret_ok || self.selection.no_secret)
            && self.agent_table_matches(agent_id, &workspace_id)
        {
            return Ok(false);
        }
        let detected = rsia_provider::host_iana_time_zone();
        if detected.is_none() {
            eprintln!("WARN: could not detect the host IANA time zone; writing UTC");
        }
        let time_zone = crate::commands::init_content::init_time_zone(detected);
        let Some(canonical) =
            plan::canonical_config(&self.selection, agent_id, &workspace_id, &time_zone)
        else {
            return Ok(false);
        };
        let path = crate::commands::config::config_file(self.root);
        self.authorize_config_write(&canonical, &path)?;
        let value = self
            .client
            .request("config.apply", json!({ "content": canonical }))
            .await
            .map_err(CliError::from_client)?;
        let applied: ConfigApplyView = decode(value, "config.apply")?;
        // `config.apply` has no `restart_required` field: a cold path is the
        // signal that the new publication needs a daemon restart.
        Ok(!applied.cold_paths.is_empty())
    }

    /// Whether `config.toml` already carries the Agent table this run would
    /// write. Workspace, preset, name, and mode must all agree.
    fn agent_table_matches(&self, agent_id: &AgentId, workspace_id: &WorkspaceId) -> bool {
        let Some(existing) = self
            .local
            .deployment
            .as_ref()
            .and_then(|view| view.agents.get(agent_id))
        else {
            return false;
        };
        let name_ok = self
            .selection
            .agent_name
            .value()
            .is_none_or(|name| *name == existing.name);
        let preset = self
            .selection
            .preset
            .value()
            .copied()
            .unwrap_or_else(rsia_protocol::PresetId::standard);
        name_ok
            && existing.workspace_mode == rsia_provider::config::AgentWorkspaceMode::Follow
            && existing.default_workspace_id.as_ref() == Some(workspace_id)
            && existing.default_preset_id.as_ref() == Some(&preset)
    }

    /// The Workspace step: reuse a catalog entry or register the path.
    async fn ensure_workspace(&mut self) -> Result<Option<String>, CliError> {
        let Some(path) = self.selection.workspace.value().cloned() else {
            return Ok(None);
        };
        if let Some(entry) = self.local.catalog.by_root(&path).first() {
            return Ok(Some(entry.id.to_string()));
        }
        let text = path
            .to_str()
            .ok_or_else(|| {
                CliError::Usage(format!("workspace {} is not valid UTF-8", path.display()))
            })?
            .to_owned();
        let value = self
            .client
            .request("workspace.add", json!({ "path": text, "trust": "trusted" }))
            .await
            .map_err(CliError::from_client)?;
        let view: WorkspaceView = decode(value, "workspace.add")?;
        Ok(Some(view.handle))
    }

    /// The Agent identity: resolve the id and refuse every conflicting change.
    fn choose_agent(&self, workspace: Option<&str>) -> Result<Option<AgentId>, CliError> {
        let Some(handle) = workspace else {
            return Ok(None);
        };
        WorkspaceId::parse(handle).map_err(|error| {
            CliError::Io(format!("invalid workspace handle {handle:?}: {error}"))
        })?;
        let requested_id = self.selection.agent_id.value().cloned();
        let agent_id = match (self.local.agents.as_slice(), requested_id) {
            ([], Some(id)) => id,
            ([], None) => {
                return Err(CliError::Usage(
                    "cannot derive an agent id from the name; pass --agent-id".into(),
                ));
            }
            ([document], Some(id)) if id != document.agent_id => {
                return Err(conflict(
                    "agent id cannot change; delete and recreate the Agent",
                ));
            }
            ([document], _) => document.agent_id.clone(),
            (_, _) => {
                return Err(conflict(
                    "more than one Agent is configured; remove the extra [agents.<id>] tables",
                ));
            }
        };
        Ok(Some(agent_id))
    }

    /// The Agent step: re-read the local documents and confirm the daemon
    /// published the configured Agent.
    async fn verify_agent(&mut self, agent: Option<AgentId>) -> Result<Option<AgentId>, CliError> {
        let Some(agent_id) = agent else {
            return Ok(None);
        };
        self.local = state::read_local(self.root)?;
        match self.read_agent(agent_id.clone()).await {
            Ok(_) => {}
            Err(ReadAgent::NotFound) => {
                return Err(conflict("the daemon did not register the Agent"));
            }
            Err(ReadAgent::Failed(error)) => return Err(error),
        }
        Ok(Some(agent_id))
    }

    /// One `agent.get`, distinguishing a missing row from a failed request.
    async fn read_agent(&self, agent_id: AgentId) -> Result<AgentView, ReadAgent> {
        match self
            .client
            .request("agent.get", json!({ "agent_id": agent_id }))
            .await
        {
            Ok(value) => serde_json::from_value(value).map_err(|error| {
                ReadAgent::Failed(CliError::Io(format!("invalid agent.get result: {error}")))
            }),
            Err(ClientError::Server {
                code: ErrorCode::NotFound_,
                ..
            }) => Err(ReadAgent::NotFound),
            Err(error) => Err(ReadAgent::Failed(CliError::from_client(error))),
        }
    }

    /// The Bindings step: report a mismatch and offer the update interactively.
    async fn ensure_bindings(
        &mut self,
        workspace: Option<&str>,
        agent: Option<AgentId>,
    ) -> Result<BindingsLine, CliError> {
        let (Some(handle), Some(agent_id)) = (workspace, agent) else {
            return Ok(BindingsLine::Mismatch);
        };
        let current = self
            .local
            .catalog
            .entries()
            .iter()
            .find(|entry| entry.id.to_string() == handle)
            .and_then(|entry| entry.default_agent_id.clone());
        if current == Some(agent_id.clone()) {
            return Ok(BindingsLine::Consistent);
        }
        match current {
            Some(id) => eprintln!("workspace default agent {id}"),
            None => eprintln!("workspace default agent none"),
        }
        eprintln!("agent {agent_id}");
        if !self.interactive {
            return Ok(BindingsLine::Mismatch);
        }
        let label = format!("set workspace default agent to {agent_id}? [y/N] ");
        if !self.prompter.ask_yes_no(&label)? {
            return Ok(BindingsLine::Mismatch);
        }
        let value = self
            .client
            .request(
                "workspace.update",
                json!({ "handle": handle, "default_agent": agent_id.to_string() }),
            )
            .await
            .map_err(CliError::from_client)?;
        let _: WorkspaceView = decode(value, "workspace.update")?;
        Ok(BindingsLine::Consistent)
    }

    /// Re-read both sides and assemble the report.
    async fn report(
        &mut self,
        agent: Option<AgentId>,
        workspace: Option<String>,
        bindings: BindingsLine,
        restart_required: bool,
    ) -> Result<RunReport, CliError> {
        let local = state::read_local(self.root)?;
        let facts = state::daemon_reads(self.client, agent.clone(), workspace.as_deref()).await;
        let plan = plan::compute(&PlanInputs {
            root: self.root,
            root_state: RootState::Writable,
            daemon: DaemonProbe::Reachable,
            local: &local,
            selection: &self.selection,
            secret: self.secret_probe().await,
            force: self.force,
            verify: Some(facts.clone()),
        });
        let ready = plan
            .steps
            .iter()
            .filter(|step| step.required)
            .all(|step| step.status == StepStatus::Satisfied)
            && !restart_required;
        let result = if ready {
            Outcome::Ready
        } else {
            Outcome::Partial
        };
        let secret_line = match plan.status(StepId::Secret) {
            Some(StepStatus::Satisfied) => SecretLine::Present,
            Some(StepStatus::Skipped) => SecretLine::Skipped,
            _ => SecretLine::Unverified,
        };
        let next = self.next_commands(ready, restart_required, secret_line);
        Ok(RunReport {
            root: self.root.to_path_buf(),
            daemon: true,
            config: facts
                .config
                .as_ref()
                .map(|status| (status.saved.clone(), status.applied.clone())),
            provider: self.selection.provider.value().cloned(),
            model: self.selection.model.value().cloned(),
            secret: secret_line,
            preset: facts
                .agent
                .as_ref()
                .map(|view| view.default_preset_id.to_string())
                .or_else(|| self.selection.preset.value().map(ToString::to_string)),
            workspace,
            agent: agent.map(|id| id.to_string()),
            bindings,
            result,
            next,
        })
    }

    /// The `next` commands a partial result carries.
    fn next_commands(
        &self,
        ready: bool,
        restart_required: bool,
        secret: SecretLine,
    ) -> Vec<String> {
        if ready {
            return Vec::new();
        }
        let mut next = Vec::new();
        if restart_required {
            next.push("restart the daemon and rerun rsia init".to_owned());
        }
        if (self.selection.secret_ref.value().is_none() || secret == SecretLine::Unverified)
            && !next.iter().any(|line| line.contains("rsia init"))
        {
            next.push("rsia init".to_owned());
        }
        if next.is_empty() {
            next.push("rsia doctor".to_owned());
        }
        next
    }

    /// The plan before execution, using the local documents only.
    async fn pre_plan(&self) -> plan::SetupPlan {
        plan::compute(&PlanInputs {
            root: self.root,
            root_state: RootState::Writable,
            daemon: DaemonProbe::Reachable,
            local: &self.local,
            selection: &self.selection,
            secret: self.secret_probe().await,
            force: self.force,
            verify: None,
        })
    }

    /// The pinned authorization for any `config.apply`: `--force`, an absent
    /// file, or bytes identical to the content about to be sent.
    fn authorize_config_write(&self, content: &str, path: &Path) -> Result<(), CliError> {
        if self.force {
            return Ok(());
        }
        match std::fs::read(path) {
            Ok(bytes) if bytes == content.as_bytes() => Ok(()),
            Ok(_) => Err(conflict(CONFIG_CONFLICT)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(CliError::Io(format!(
                "cannot read {}: {error}",
                path.display()
            ))),
        }
    }

    /// The secret probe used by a plan computation.
    async fn secret_probe(&self) -> SecretProbe {
        if self.selection.secret_ref.value().is_none() {
            return SecretProbe::None;
        }
        super::secret_probe(Some(self.client), &self.selection).await
    }
}

fn conflict(message: &str) -> CliError {
    CliError::Server {
        data: ErrorData::for_code(ErrorCode::Conflict_, message),
    }
}

fn decode<T: DeserializeOwned>(value: Value, method: &str) -> Result<T, CliError> {
    serde_json::from_value(value)
        .map_err(|error| CliError::Io(format!("invalid {method} result: {error}")))
}
