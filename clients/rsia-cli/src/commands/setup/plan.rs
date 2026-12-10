//! The pure `SetupPlan` computation (spec 134 §3.3).
//!
//! [`compute`] reads nothing but its inputs: no filesystem, no clock, no
//! environment. Preflight gathers [`PlanInputs`] and the runner executes the
//! plan, so `--check` and a normal run agree on every step status.

use std::path::{Path, PathBuf};

use rsia_protocol::{
    AgentId, AgentView, ConfigStatusView, CredentialStateView, ModelCatalogView, PresetId,
    ResolvedPresetView,
};
use rsia_provider::config::{AgentWorkspaceMode, DeploymentView, ProviderView, valid_base_url};
use rsia_provider::secret::{SecretSource, is_valid_provider_id};
use rsia_provider::{base_url_is_loopback, provider_template};

use crate::cli::InitOptions;
use crate::commands::CliError;
use crate::commands::init_content::{ConfigContent, config_toml};

use super::state::{AgentDoc, LocalState};

/// The default Agent display name.
pub(crate) const DEFAULT_AGENT_NAME: &str = "Scout";

/// The ordered steps and the root they belong to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupPlan {
    /// The data root the plan applies to.
    pub root: PathBuf,
    /// Every step, in execution order.
    pub steps: Vec<SetupStep>,
}

impl SetupPlan {
    /// One step by id.
    #[must_use]
    pub fn step(&self, id: StepId) -> Option<&SetupStep> {
        self.steps.iter().find(|step| step.id == id)
    }

    /// One step's status by id.
    #[must_use]
    pub fn status(&self, id: StepId) -> Option<&StepStatus> {
        self.step(id).map(|step| &step.status)
    }
}

/// One step and how it currently stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupStep {
    /// Which step this is.
    pub id: StepId,
    /// Whether a missing or invalid step blocks `ready`.
    pub required: bool,
    /// What the planner decided.
    pub status: StepStatus,
    /// Where the value comes from.
    pub source: ValueSource,
}

/// The nine setup steps, in execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StepId {
    /// The data root.
    Root,
    /// The daemon connection.
    Daemon,
    /// The default provider entry.
    Provider,
    /// The default model.
    Model,
    /// The provider credential reference.
    Secret,
    /// The default Workspace.
    Workspace,
    /// The Agent document.
    Agent,
    /// The two default bindings.
    Bindings,
    /// The `ask`-runnable verification.
    Verify,
}

/// How a step currently stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepStatus {
    /// The step is complete.
    Satisfied,
    /// A value must be supplied or written.
    Missing,
    /// A value exists but cannot be used; the reason is reported.
    Invalid(String),
    /// The step is optional and left alone.
    Skipped,
    /// Presence could not be confirmed without a side effect.
    Unverified,
}

/// Where a step's value comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueSource {
    /// An explicit command-line flag.
    Flag,
    /// A value already on disk.
    Existing,
    /// A built-in default.
    Default,
    /// Interactive input.
    Prompt,
    /// The daemon environment.
    Env,
    /// The platform keychain.
    Keychain,
    /// A deployment-provided file.
    File,
}

/// Whether the data root can be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootState {
    /// The root exists and is writable.
    Writable,
    /// The root does not exist yet.
    Missing,
    /// The root exists but cannot be written.
    NotWritable(String),
}

/// The daemon health outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonProbe {
    /// `daemon.health` answered.
    Reachable,
    /// No daemon answered; the message says why.
    Unreachable(String),
}

/// What the secret probes could establish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretProbe {
    /// No probe ran.
    None,
    /// The daemon's `credential.status` entry for the selected reference.
    Daemon(CredentialStateView),
    /// The probe failed; presence cannot be confirmed.
    Failed(String),
}

/// A value that a flag, the disk, or a default may supply.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum ValuePick<T> {
    /// Nothing selected yet.
    #[default]
    None,
    /// Selected by a flag.
    Flag(T),
    /// Read from disk.
    Existing(T),
    /// A built-in default.
    Default(T),
}

impl<T> ValuePick<T> {
    /// The selected value, if any.
    #[must_use]
    pub fn value(&self) -> Option<&T> {
        match self {
            Self::None => None,
            Self::Flag(value) | Self::Existing(value) | Self::Default(value) => Some(value),
        }
    }

    /// Where the value came from.
    #[must_use]
    pub fn source(&self) -> ValueSource {
        match self {
            Self::None => ValueSource::Prompt,
            Self::Flag(_) => ValueSource::Flag,
            Self::Existing(_) => ValueSource::Existing,
            Self::Default(_) => ValueSource::Default,
        }
    }
}

/// The validated values a run will write.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Selection {
    /// The provider entry id.
    pub provider: ValuePick<String>,
    /// The default model string.
    pub model: ValuePick<String>,
    /// The OpenAI-compatible base URL.
    pub base_url: ValuePick<String>,
    /// The `secret_ref` written into the provider entry.
    pub secret_ref: ValuePick<String>,
    /// Whether the deployment needs no secret.
    pub no_secret: bool,
    /// The directory registered as the default Workspace.
    pub workspace: ValuePick<PathBuf>,
    /// The Agent display name.
    pub agent_name: ValuePick<String>,
    /// The Agent id.
    pub agent_id: ValuePick<AgentId>,
    /// The builtin preset.
    pub preset: ValuePick<PresetId>,
}

impl Selection {
    /// Validate flags and merge them with what is already on disk.
    ///
    /// `--preset` is [`PresetId::from_builtin_name`] first, then
    /// [`PresetId::parse`] accepted only when equal to `standard()`/`minimal()`;
    /// anything else is exit 2 with zero writes.
    ///
    /// # Errors
    ///
    /// [`CliError::Usage`] for any invalid flag value.
    pub fn from_flags(options: &InitOptions, local: &LocalState) -> Result<Self, CliError> {
        let provider = match options.provider.first() {
            Some(value) => {
                validate_provider(value)?;
                ValuePick::Flag(value.clone())
            }
            None => match single_provider(local) {
                Some(view) => ValuePick::Existing(view.provider_id.clone()),
                None => ValuePick::None,
            },
        };
        let selected_provider = provider.value().cloned();

        let model = match options.model.first() {
            Some(value) => {
                validate_value("model", value)?;
                ValuePick::Flag(value.clone())
            }
            None => selected_provider
                .as_deref()
                .and_then(|id| existing_model(local, id))
                .map(ValuePick::Existing)
                .unwrap_or(ValuePick::None),
        };

        let base_url = match options.base_url.first() {
            Some(value) => {
                validate_base_url(value)?;
                ValuePick::Flag(value.clone())
            }
            // A flag that names a *different* provider must not inherit the
            // configured provider's URL; only the same entry may be reused.
            None => match (selected_provider.as_deref(), single_provider(local)) {
                (Some(id), Some(view)) if view.provider_id == id => {
                    ValuePick::Existing(view.base_url.clone())
                }
                _ => ValuePick::None,
            },
        };

        let secret_ref = match options.secret_ref.first() {
            Some(value) => {
                validate_value("secret ref", value)?;
                // A `keychain:` reference names its owning provider inside the
                // value, so its syntax is checkable before the provider is known.
                let owner = selected_provider
                    .clone()
                    .unwrap_or_else(|| value.strip_prefix("keychain:").unwrap_or("").to_owned());
                SecretSource::parse(value, &owner)
                    .map_err(|error| CliError::Usage(error.to_string()))?;
                ValuePick::Flag(value.clone())
            }
            None => match (selected_provider.as_deref(), single_provider(local)) {
                (Some(id), Some(view)) if view.provider_id == id => view
                    .secret_ref
                    .clone()
                    .map(ValuePick::Existing)
                    .unwrap_or(ValuePick::None),
                _ => ValuePick::None,
            },
        };

        let workspace = match options.workspace.first() {
            Some(path) => ValuePick::Flag(path.clone()),
            None => ValuePick::None,
        };

        let agent_name = match options.agent_name.first() {
            Some(value) => {
                validate_value("agent name", value)?;
                ValuePick::Flag(value.clone())
            }
            None => match single_agent(local) {
                Some(document) => ValuePick::Existing(document.name.clone()),
                None => ValuePick::Default(DEFAULT_AGENT_NAME.to_owned()),
            },
        };

        let agent_id = match options.agent_id.first() {
            Some(id) => ValuePick::Flag(id.clone()),
            None => match single_agent(local) {
                Some(document) => ValuePick::Existing(document.agent_id.clone()),
                None => {
                    AgentId::suggest(agent_name.value().map_or("", std::string::String::as_str))
                        .and_then(|candidate| AgentId::parse(&candidate).ok())
                        .map_or(ValuePick::None, ValuePick::Default)
                }
            },
        };

        let preset = match options.preset.first() {
            Some(value) => ValuePick::Flag(parse_preset(value)?),
            None => match single_agent(local).and_then(|document| document.default_preset_id) {
                Some(id) => ValuePick::Existing(id),
                None => ValuePick::Default(PresetId::standard()),
            },
        };

        let mut selection = Self {
            provider,
            model,
            base_url,
            secret_ref,
            no_secret: options.no_secret > 0,
            workspace,
            agent_name,
            agent_id,
            preset,
        };
        selection.fill_base_url_from_template();
        selection.infer_no_secret();
        Ok(selection)
    }

    /// Fill a missing base URL from the provider template.
    pub fn fill_base_url_from_template(&mut self) {
        if self.base_url.value().is_none()
            && let Some(id) = self.provider.value()
            && let Some(template) = provider_template(id)
        {
            self.base_url = ValuePick::Default(template.default_base_url.to_owned());
        }
    }

    /// Infer the no-secret default for a resolved loopback URL. An explicit
    /// `secret_ref` always wins over the inference.
    pub fn infer_no_secret(&mut self) {
        if self.secret_ref.value().is_none()
            && self
                .base_url
                .value()
                .is_some_and(|url| base_url_is_loopback(url))
        {
            self.no_secret = true;
        }
    }
}

/// Everything the planner reads. No field is fetched by [`compute`].
pub struct PlanInputs<'a> {
    /// The data root the plan applies to.
    pub root: &'a Path,
    /// Whether that root can be written.
    pub root_state: RootState,
    /// The daemon health outcome.
    pub daemon: DaemonProbe,
    /// The local documents.
    pub local: &'a LocalState,
    /// The validated flags merged with the local documents.
    pub selection: &'a Selection,
    /// What the secret probes established.
    pub secret: SecretProbe,
    /// Whether a differing configuration may be replaced.
    pub force: bool,
    /// The read-only checks, when they have run.
    pub verify: Option<VerifyFacts>,
}

/// The outcome of the seven `ready` checks (spec 134 §3.4).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VerifyFacts {
    /// `config.status`.
    pub config: Option<ConfigStatusView>,
    /// `agent.get`.
    pub agent: Option<AgentView>,
    /// The handle `workspace.get` confirmed, used as a presence marker.
    pub workspace: Option<String>,
    /// `config.models`.
    pub models: Option<ModelCatalogView>,
    /// `preset.resolve`.
    pub preset: Option<ResolvedPresetView>,
    /// Checks that failed before they could produce a view.
    pub errors: Vec<String>,
}

/// Compute the plan from preflight facts.
#[must_use]
pub fn compute(input: &PlanInputs<'_>) -> SetupPlan {
    let deployment = input.local.deployment.as_ref();
    let secret = secret_step(input, deployment);
    let verify = verify_step(input, &secret);
    SetupPlan {
        root: input.root.to_path_buf(),
        steps: vec![
            setup_step(
                StepId::Root,
                true,
                match &input.root_state {
                    RootState::Writable => StepStatus::Satisfied,
                    RootState::Missing => StepStatus::Missing,
                    RootState::NotWritable(reason) => StepStatus::Invalid(reason.clone()),
                },
                ValueSource::Default,
            ),
            setup_step(
                StepId::Daemon,
                true,
                match &input.daemon {
                    DaemonProbe::Reachable => StepStatus::Satisfied,
                    // [`StepStatus::Missing`] carries no reason; the probe's
                    // message is reported by the runner's preflight.
                    DaemonProbe::Unreachable(_) => StepStatus::Missing,
                },
                ValueSource::Default,
            ),
            provider_step(input, deployment),
            model_step(input, deployment),
            secret,
            workspace_step(input),
            agent_step(input),
            bindings_step(input),
            verify,
        ],
    }
}

/// The canonical `config.toml` for a fully resolved selection, or `None` while
/// a required value is still unresolved.
///
/// Secret resolution is part of completeness: without `--no-secret` the
/// selection must name a `secret_ref` before a config can be rendered. The
/// resolved Agent id is also required, because `rsia init` writes the first
/// `[agents.<id>]` table.
#[must_use]
pub fn canonical_config(
    selection: &Selection,
    agent_id: &AgentId,
    time_zone: &str,
) -> Option<String> {
    let provider = selection.provider.value()?;
    let model = selection.model.value()?;
    let base_url = selection.base_url.value()?;
    let secret_ref = if selection.no_secret {
        None
    } else {
        Some(selection.secret_ref.value()?.as_str())
    };
    // A write command writes `name` only when the user named one, or when the
    // existing table carries a name that is not just the id.
    let agent_name = match &selection.agent_name {
        ValuePick::Flag(name) => Some(name.as_str()),
        ValuePick::Existing(name) if name.as_str() != agent_id.as_str() => Some(name.as_str()),
        _ => None,
    };
    let default_preset_id = selection
        .preset
        .value()
        .copied()
        .unwrap_or_else(PresetId::standard);
    Some(config_toml(&ConfigContent {
        provider_id: provider,
        model,
        base_url,
        secret_ref,
        agent_id: agent_id.clone(),
        agent_name,
        default_preset_id,
        time_zone,
    }))
}

/// `Some(message)` when a config write is needed, the selection is fully
/// resolved, the file exists, and `force` is false.
///
/// Callers turn the message into [`crate::commands::CliError::Server`] with
/// `Conflict_`. `LocalState` keeps the parsed projection, not the file bytes,
/// so "the bytes differ" is decided from the
/// provider/model/base-url/secret projection plus the Agent table; the
/// executing run re-checks the exact bytes before it applies.
#[must_use]
pub fn config_conflict(selection: &Selection, local: &LocalState, force: bool) -> Option<String> {
    if force {
        return None;
    }
    if local.config_error.is_some() {
        return Some("config.toml is invalid; pass --force to replace it".to_owned());
    }
    local.deployment.as_ref()?;
    if config_values_satisfied(selection, local) {
        return None;
    }
    Some("config.toml differs; pass --force to replace it".to_owned())
}

/// `Some(message)` when an explicit `--preset` differs from the existing
/// Agent's effective preset and `force` is false.
///
/// The planner marks the Agent step `Invalid` for the same case; preflight
/// turns it into Conflict 6 before any connection, because `verify_agent`
/// would otherwise leave the `[agents.<id>]` table untouched and report a
/// preset it did not write.
#[must_use]
pub fn preset_conflict(selection: &Selection, local: &LocalState, force: bool) -> Option<String> {
    if force {
        return None;
    }
    let ValuePick::Flag(selected) = &selection.preset else {
        return None;
    };
    let [document] = local.agents.as_slice() else {
        return None;
    };
    let existing = document
        .default_preset_id
        .unwrap_or_else(PresetId::standard);
    (*selected != existing)
        .then(|| format!("preset {selected} differs from {existing}; pass --force"))
}

/// `Some(message)` when an explicit `--agent-id` differs from the existing
/// Agent and `force` is false.
///
/// Preflight reports this before any connection so the root is untouched;
/// `choose_agent` keeps the same check as the post-connection defence.
#[must_use]
pub fn agent_id_conflict(selection: &Selection, local: &LocalState, force: bool) -> Option<String> {
    if force {
        return None;
    }
    let ValuePick::Flag(selected) = &selection.agent_id else {
        return None;
    };
    let [document] = local.agents.as_slice() else {
        return None;
    };
    (*selected != document.agent_id)
        .then(|| "agent id cannot change; delete and recreate the Agent".to_owned())
}

/// The existing deployment already carries what the selection would write.
///
/// An existing `default_workspace_id` is deliberately ignored: a legacy
/// binding does not make the table unsatisfied.
fn config_values_satisfied(selection: &Selection, local: &LocalState) -> bool {
    let Some(view) = local.deployment.as_ref() else {
        return false;
    };
    let Some(provider) = selection.provider.value() else {
        return false;
    };
    let Some(entry) = view
        .providers
        .iter()
        .find(|entry| entry.provider_id == *provider)
    else {
        return false;
    };
    let base_url_ok = selection
        .base_url
        .value()
        .is_some_and(|url| entry.base_url == *url);
    let model_ok = selection.model.value().is_some_and(|model| {
        view.default_model.as_deref() == Some(model.as_str())
            && entry.models.iter().any(|listed| listed == model)
    });
    let secret_ok = if selection.no_secret {
        true
    } else {
        match selection.secret_ref.value() {
            Some(value) => entry.secret_ref.as_deref() == Some(value.as_str()),
            None => entry.secret_ref.is_none(),
        }
    };
    let agent_ok = match view.agents.iter().collect::<Vec<_>>().as_slice() {
        [] => false,
        [(agent_id, agent)] => {
            selection
                .agent_id
                .value()
                .is_none_or(|selected| selected == *agent_id)
                && agent.workspace_mode == AgentWorkspaceMode::Follow
                && selection
                    .agent_name
                    .value()
                    .is_none_or(|name| *name == agent.name)
                && selection
                    .preset
                    .value()
                    .is_none_or(|preset| agent.default_preset_id.as_ref() == Some(preset))
        }
        // More than one Agent is a conflict `choose_agent` reports after the
        // connection, so preflight must not mask a missing daemon with it.
        _ => true,
    };
    base_url_ok && model_ok && secret_ok && agent_ok
}

fn setup_step(id: StepId, required: bool, status: StepStatus, source: ValueSource) -> SetupStep {
    SetupStep {
        id,
        required,
        status,
        source,
    }
}

fn provider_step(input: &PlanInputs<'_>, deployment: Option<&DeploymentView>) -> SetupStep {
    let source = input.selection.provider.source();
    if let Some(error) = &input.local.config_error {
        return setup_step(
            StepId::Provider,
            true,
            StepStatus::Invalid(error.clone()),
            source,
        );
    }
    let status = match input.selection.provider.value() {
        Some(id)
            if deployment.is_some_and(|view| {
                view.providers
                    .iter()
                    .any(|provider| provider.provider_id == *id)
            }) =>
        {
            StepStatus::Satisfied
        }
        Some(id) => match configured_provider_id(deployment) {
            Some(current)
                if current != *id && matches!(input.selection.provider, ValuePick::Flag(_)) =>
            {
                if input.force {
                    StepStatus::Missing
                } else {
                    StepStatus::Invalid(format!(
                        "configured provider {current:?} differs from {id:?}; pass --force"
                    ))
                }
            }
            _ => StepStatus::Missing,
        },
        None => StepStatus::Missing,
    };
    setup_step(StepId::Provider, true, status, source)
}

fn model_step(input: &PlanInputs<'_>, deployment: Option<&DeploymentView>) -> SetupStep {
    let selection = input.selection;
    let source = selection.model.source();
    if let Some(error) = &input.local.config_error {
        return setup_step(
            StepId::Model,
            true,
            StepStatus::Invalid(error.clone()),
            source,
        );
    }
    let status = match selection.model.value() {
        None => StepStatus::Missing,
        Some(model) => {
            let configured = deployment.and_then(|view| view.default_model.as_deref());
            if matches!(selection.model, ValuePick::Flag(_))
                && let Some(current) = configured
                && current != model
            {
                if input.force {
                    StepStatus::Missing
                } else {
                    StepStatus::Invalid(format!("model {model} differs; pass --force"))
                }
            } else {
                let listed = selection.provider.value().is_some_and(|id| {
                    deployment.is_some_and(|view| {
                        view.providers.iter().any(|provider| {
                            provider.provider_id == *id
                                && provider.models.iter().any(|entry| entry == model)
                        })
                    })
                });
                let defaults = selection.provider.value().is_some_and(|id| {
                    deployment.is_some_and(|view| {
                        view.default_provider.as_deref() == Some(id.as_str())
                            && view.default_model.as_deref() == Some(model.as_str())
                    })
                });
                if listed && defaults {
                    StepStatus::Satisfied
                } else {
                    StepStatus::Missing
                }
            }
        }
    };
    setup_step(StepId::Model, true, status, source)
}

fn secret_step(input: &PlanInputs<'_>, deployment: Option<&DeploymentView>) -> SetupStep {
    let selection = input.selection;
    let source = selection.secret_ref.source();
    if selection.no_secret {
        return setup_step(StepId::Secret, true, StepStatus::Skipped, source);
    }
    if let Some(error) = &input.local.config_error {
        return setup_step(
            StepId::Secret,
            true,
            StepStatus::Invalid(error.clone()),
            source,
        );
    }
    let Some(raw) = selection.secret_ref.value() else {
        return setup_step(StepId::Secret, true, StepStatus::Missing, source);
    };
    let owner = selection
        .provider
        .value()
        .cloned()
        .or_else(|| configured_provider_id(deployment))
        .unwrap_or_default();
    if let Err(error) = SecretSource::parse(raw, &owner) {
        return setup_step(
            StepId::Secret,
            true,
            StepStatus::Invalid(error.to_string()),
            source,
        );
    }
    if matches!(selection.secret_ref, ValuePick::Flag(_))
        && let Some(current) =
            configured_secret_ref(deployment, selection.provider.value().map(String::as_str))
        && current != raw
    {
        let status = if input.force {
            StepStatus::Missing
        } else {
            StepStatus::Invalid(format!(
                "configured secret ref {current} differs from {raw}; pass --force"
            ))
        };
        return setup_step(StepId::Secret, true, status, source);
    }
    let status = match &input.secret {
        SecretProbe::Daemon(CredentialStateView::Present) => StepStatus::Satisfied,
        SecretProbe::Daemon(CredentialStateView::Absent) => StepStatus::Missing,
        SecretProbe::Daemon(state) => StepStatus::Invalid(state_remediation(state, &owner)),
        SecretProbe::None | SecretProbe::Failed(_) => StepStatus::Unverified,
    };
    setup_step(StepId::Secret, true, status, source)
}

/// The one-line fix for a backend state `credential.status` reported.
///
/// Every state but `present`/`absent` needs the user to act on the backend, so
/// the plan names the state and the shortest route out of it.
fn state_remediation(state: &CredentialStateView, owner: &str) -> String {
    let store = format!("store:providers/{owner}");
    match state {
        CredentialStateView::Unsupported => {
            format!("secret backend unsupported; rerun with --secret-ref {store}")
        }
        CredentialStateView::Unavailable => format!(
            "secret backend unavailable; rerun with --secret-ref {store}, or run the daemon in a logged-in graphical session"
        ),
        CredentialStateView::Denied => "secret backend denied; authorize the daemon once in the graphical session, or delete the legacy entry and rerun".to_string(),
        CredentialStateView::Corrupt | CredentialStateView::Insecure => "the credential store under ~/.rsia/secrets is insecure or corrupt; fix permissions or restore it from backup".to_string(),
        CredentialStateView::Backend => {
            format!("secret backend failed; fix it and rerun rsia init, or rerun with --secret-ref {store}")
        }
        CredentialStateView::Present | CredentialStateView::Absent => {
            format!("secret state {}", state.as_str())
        }
    }
}

fn workspace_step(input: &PlanInputs<'_>) -> SetupStep {
    let selection = input.selection;
    let source = selection.workspace.source();
    if let Some(error) = &input.local.catalog_error {
        return setup_step(
            StepId::Workspace,
            true,
            StepStatus::Invalid(error.clone()),
            source,
        );
    }
    let status = match selection.workspace.value() {
        None => StepStatus::Missing,
        Some(path) => {
            if path.to_str().is_none() {
                StepStatus::Invalid(format!("workspace {} is not valid UTF-8", path.display()))
            }
            // The daemon registers canonicalized roots (`/var` is a symlink to
            // `/private/var` on macOS), so compare canonical forms on both
            // sides; a raw flag path would never match its own registration.
            else {
                let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
                if input
                    .local
                    .catalog
                    .by_root(&canonical)
                    .iter()
                    .any(|entry| entry.primary_root == canonical)
                {
                    StepStatus::Satisfied
                } else {
                    StepStatus::Missing
                }
            }
        }
    };
    setup_step(StepId::Workspace, true, status, source)
}

fn agent_step(input: &PlanInputs<'_>) -> SetupStep {
    let selection = input.selection;
    let source = selection.agent_name.source();
    if input.local.agents.len() > 1 {
        return setup_step(
            StepId::Agent,
            true,
            StepStatus::Invalid("more than one Agent is configured".into()),
            source,
        );
    }
    if matches!(&selection.agent_id, ValuePick::None) {
        return setup_step(
            StepId::Agent,
            true,
            StepStatus::Invalid("cannot derive an agent id from the name; pass --agent-id".into()),
            source,
        );
    }
    if let ValuePick::Flag(selected) = &selection.agent_id
        && let [document] = input.local.agents.as_slice()
        && *selected != document.agent_id
    {
        return setup_step(
            StepId::Agent,
            true,
            StepStatus::Invalid("agent id cannot change; delete and recreate the Agent".into()),
            source,
        );
    }
    let status = match input.local.agents.as_slice() {
        [] => StepStatus::Missing,
        [document] => {
            if let ValuePick::Flag(selected) = &selection.preset
                && let Some(existing) = document.default_preset_id
                && *selected != existing
                && !input.force
            {
                StepStatus::Invalid(format!(
                    "preset {selected} differs from {existing}; pass --force"
                ))
            } else if matches!(selection.agent_name, ValuePick::Flag(_))
                || selection
                    .agent_name
                    .value()
                    .is_some_and(|name| *name == document.name)
                || (matches!(selection.agent_name, ValuePick::Default(_))
                    && document.name == document.agent_id.as_str())
            {
                // An explicit `--agent-name` authorizes the rewrite.
                StepStatus::Satisfied
            } else {
                StepStatus::Missing
            }
        }
        _ => StepStatus::Invalid("more than one Agent is configured".into()),
    };
    setup_step(StepId::Agent, true, status, source)
}

fn bindings_step(input: &PlanInputs<'_>) -> SetupStep {
    let selection = input.selection;
    let entry = selection.workspace.value().and_then(|path| {
        input
            .local
            .catalog
            .entries()
            .iter()
            .find(|entry| entry.primary_root == *path)
    });
    let agent = match input.local.agents.as_slice() {
        [document] => Some(document.agent_id.clone()),
        _ => None,
    };
    let status = match (entry, agent) {
        (Some(entry), Some(agent)) if entry.default_agent_id.as_ref() == Some(&agent) => {
            StepStatus::Satisfied
        }
        // Optional: a mismatch never blocks `ready`.
        _ => StepStatus::Skipped,
    };
    setup_step(
        StepId::Bindings,
        false,
        status,
        if entry.is_some() {
            ValueSource::Existing
        } else {
            ValueSource::Default
        },
    )
}

fn verify_step(input: &PlanInputs<'_>, secret: &SetupStep) -> SetupStep {
    let status = match &input.verify {
        None => StepStatus::Missing,
        Some(facts) => {
            let config_ok = facts
                .config
                .as_ref()
                .is_some_and(|config| config.saved == config.applied && config.error.is_none());
            let models_ok = facts
                .models
                .as_ref()
                .is_some_and(|models| models.current.is_some());
            // Check 7 is owned by the Secret step; Verify only mirrors it, so a
            // secret the daemon cannot confirm never makes the run `ready`.
            let secret_ok = secret.status == StepStatus::Satisfied;
            let verified = config_ok
                && facts.agent.is_some()
                && facts.workspace.is_some()
                && models_ok
                && facts.preset.is_some()
                && facts.errors.is_empty()
                && secret_ok;
            if verified {
                StepStatus::Satisfied
            } else {
                StepStatus::Unverified
            }
        }
    };
    setup_step(StepId::Verify, true, status, ValueSource::Default)
}

/// The configured provider a flag would replace: the default, else the first.
fn configured_provider_id(deployment: Option<&DeploymentView>) -> Option<String> {
    let view = deployment?;
    view.default_provider.clone().or_else(|| {
        view.providers
            .first()
            .map(|provider| provider.provider_id.clone())
    })
}

/// The `secret_ref` written for the selected (or default) provider.
fn configured_secret_ref<'a>(
    deployment: Option<&'a DeploymentView>,
    provider_id: Option<&str>,
) -> Option<&'a str> {
    let view = deployment?;
    let provider = provider_id
        .and_then(|id| {
            view.providers
                .iter()
                .find(|provider| provider.provider_id == id)
        })
        .or_else(|| {
            view.default_provider.as_deref().and_then(|id| {
                view.providers
                    .iter()
                    .find(|provider| provider.provider_id == id)
            })
        })
        .or_else(|| view.providers.first())?;
    provider.secret_ref.as_deref()
}

/// The only configured provider, when the file has exactly one.
fn single_provider(local: &LocalState) -> Option<&ProviderView> {
    local
        .deployment
        .as_ref()
        .and_then(|view| match view.providers.as_slice() {
            [only] => Some(only),
            _ => None,
        })
}

/// The configured default model for `provider_id`, when it can be inferred
/// without a prompt.
fn existing_model(local: &LocalState, provider_id: &str) -> Option<String> {
    let view = local.deployment.as_ref()?;
    if view.default_provider.as_deref() == Some(provider_id)
        && let Some(model) = view.default_model.clone()
    {
        return Some(model);
    }
    view.providers
        .iter()
        .find(|provider| provider.provider_id == provider_id)
        .and_then(|provider| match provider.models.as_slice() {
            [only] => Some(only.clone()),
            _ => None,
        })
}

/// The only Agent document, when exactly one exists.
fn single_agent(local: &LocalState) -> Option<&AgentDoc> {
    match local.agents.as_slice() {
        [only] => Some(only),
        _ => None,
    }
}

pub(crate) fn validate_value(label: &str, value: &str) -> Result<(), CliError> {
    if value.is_empty()
        || value.trim() != value
        || value.contains(['"', '\\'])
        || value.chars().any(char::is_control)
    {
        return Err(CliError::Usage(format!(
            "{label} must be non-empty without quotes, backslashes, control characters, or surrounding whitespace"
        )));
    }
    Ok(())
}

/// The provider-id rule shared by the flag path and the prompt path.
pub(crate) fn validate_provider(value: &str) -> Result<(), CliError> {
    if is_valid_provider_id(value) {
        Ok(())
    } else {
        Err(CliError::Usage(
            "provider id must match [a-z0-9][a-z0-9_-]{0,63}".into(),
        ))
    }
}

/// The base-URL rule shared by the flag path and the prompt path.
pub(crate) fn validate_base_url(value: &str) -> Result<(), CliError> {
    validate_value("base url", value)?;
    if valid_base_url(value) {
        Ok(())
    } else {
        Err(CliError::Usage(
            "base url must start with http:// or https://".into(),
        ))
    }
}

fn parse_preset(value: &str) -> Result<PresetId, CliError> {
    if let Some(id) = PresetId::from_builtin_name(value) {
        return Ok(id);
    }
    if let Ok(id) = PresetId::parse(value)
        && (id == PresetId::standard() || id == PresetId::minimal())
    {
        return Ok(id);
    }
    Err(CliError::Usage(
        "--preset must be standard or minimal".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::GlobalArgs;
    use crate::workspace::Catalog;
    use rsia_protocol::{AgentId, WorkspaceId};

    const AGENT: &str = "agent-a";
    const WORKSPACE: &str = "workspace-a";
    const MODEL: &str = "kimi-k2.7-code-highspeed";
    const BASE_URL: &str = "https://api.moonshot.cn/v1";

    fn agent_id() -> AgentId {
        AgentId::parse(AGENT).expect("agent id")
    }

    fn input<'a>(local: &'a LocalState, selection: &'a Selection) -> PlanInputs<'a> {
        PlanInputs {
            root: Path::new("/tmp"),
            root_state: RootState::Writable,
            daemon: DaemonProbe::Unreachable("daemon is not running".into()),
            local,
            selection,
            secret: SecretProbe::None,
            force: false,
            verify: None,
        }
    }

    fn options() -> InitOptions {
        InitOptions {
            non_interactive: 1,
            check: 0,
            force: 0,
            no_secret: 0,
            preset: Vec::new(),
            provider: Vec::new(),
            model: Vec::new(),
            base_url: Vec::new(),
            secret_ref: Vec::new(),
            workspace: Vec::new(),
            agent_name: Vec::new(),
            agent_id: Vec::new(),
            connection: GlobalArgs::default(),
        }
    }

    fn deployment(provider: &str, model: &str, secret_ref: Option<&str>) -> DeploymentView {
        DeploymentView {
            default_provider: Some(provider.to_owned()),
            default_model: Some(model.to_owned()),
            providers: vec![ProviderView {
                provider_id: provider.to_owned(),
                base_url: BASE_URL.to_owned(),
                secret_ref: secret_ref.map(str::to_owned),
                oauth: None,
                models: vec![model.to_owned()],
            }],
            agents: std::collections::BTreeMap::from([(
                agent_id(),
                rsia_provider::config::DeploymentAgentView {
                    name: "Scout".into(),
                    workspace_mode: rsia_provider::config::AgentWorkspaceMode::Follow,
                    default_workspace_id: None,
                    default_preset_id: None,
                    allowed_preset_ids: Vec::new(),
                },
            )]),
            default_agent: None,
            model_aliases: std::collections::BTreeMap::new(),
            mcp_servers: Vec::new(),
        }
    }

    fn agent_document() -> AgentDoc {
        AgentDoc {
            agent_id: agent_id(),
            name: "Scout".into(),
            default_preset_id: None,
        }
    }

    fn catalog_with(primary_root: &str, default_agent_id: Option<AgentId>) -> Catalog {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("workspaces")).expect("workspace directory");
        std::fs::write(
            dir.path().join("workspaces/workspace_list.json"),
            serde_json::json!({
                "version": 1,
                "revision": 1,
                "workspaces": [{
                    "workspace_id": WORKSPACE,
                    "name": "project",
                    "primary_root": primary_root,
                    "roots": [{ "path": primary_root, "mode": "rw", "primary": true }],
                    "default_agent_id": default_agent_id,
                    "generation": 1,
                    "created_at": 0
                }]
            })
            .to_string(),
        )
        .expect("workspace list");
        Catalog::load(dir.path()).expect("catalog")
    }

    #[test]
    fn a_fresh_root_plans_every_required_step_as_missing() {
        let local = LocalState::default();
        let selection = Selection::default();
        let plan = compute(&input(&local, &selection));

        let ids: Vec<_> = plan.steps.iter().map(|step| step.id).collect();
        assert_eq!(
            ids,
            [
                StepId::Root,
                StepId::Daemon,
                StepId::Provider,
                StepId::Model,
                StepId::Secret,
                StepId::Workspace,
                StepId::Agent,
                StepId::Bindings,
                StepId::Verify
            ]
        );
        assert_eq!(plan.status(StepId::Provider), Some(&StepStatus::Missing));
        assert_eq!(plan.steps.iter().filter(|step| step.required).count(), 8);
        assert_eq!(plan.status(StepId::Bindings), Some(&StepStatus::Skipped));
    }

    #[test]
    fn a_provider_flag_does_not_inherit_another_providers_values() {
        let local = LocalState {
            deployment: Some(deployment("openai", "gpt-5", Some("keychain:openai"))),
            ..LocalState::default()
        };
        let options = InitOptions {
            provider: vec!["moonshot".into()],
            ..options()
        };

        let selection = Selection::from_flags(&options, &local).expect("selection");

        // The template default fills the URL; the configured `openai` entry's
        // URL and secret must not be inherited.
        assert_eq!(
            selection.base_url,
            ValuePick::Default("https://api.moonshot.cn/v1".into())
        );
        assert_eq!(selection.secret_ref, ValuePick::None);
        assert_eq!(selection.model, ValuePick::None);
    }

    #[test]
    fn an_existing_preset_difference_is_a_conflict_without_force() {
        let local = LocalState {
            agents: vec![agent_document()],
            ..LocalState::default()
        };
        let selection = Selection {
            preset: ValuePick::Flag(PresetId::minimal()),
            ..Selection::default()
        };

        assert_eq!(
            preset_conflict(&selection, &local, false),
            Some(format!(
                "preset {} differs from {}; pass --force",
                PresetId::minimal(),
                PresetId::standard()
            ))
        );
        assert_eq!(preset_conflict(&selection, &local, true), None);
    }

    #[test]
    fn existing_values_are_satisfied_with_source_existing() {
        let local = LocalState {
            deployment: Some(deployment("moonshot", MODEL, Some("keychain:moonshot"))),
            agents: vec![agent_document()],
            catalog: catalog_with("/tmp/project", Some(agent_id())),
            ..LocalState::default()
        };
        let selection = Selection {
            provider: ValuePick::Existing("moonshot".into()),
            model: ValuePick::Existing(MODEL.into()),
            base_url: ValuePick::Existing(BASE_URL.into()),
            secret_ref: ValuePick::Existing("keychain:moonshot".into()),
            workspace: ValuePick::Existing(PathBuf::from("/tmp/project")),
            agent_name: ValuePick::Existing("Scout".into()),
            agent_id: ValuePick::Existing(agent_id()),
            preset: ValuePick::Default(PresetId::standard()),
            no_secret: false,
        };
        let mut inputs = input(&local, &selection);
        inputs.daemon = DaemonProbe::Reachable;
        inputs.secret = SecretProbe::Daemon(CredentialStateView::Present);

        let plan = compute(&inputs);

        for id in [
            StepId::Provider,
            StepId::Model,
            StepId::Secret,
            StepId::Workspace,
            StepId::Agent,
        ] {
            assert_eq!(plan.status(id), Some(&StepStatus::Satisfied), "{id:?}");
            assert_eq!(
                plan.step(id).map(|step| step.source),
                Some(ValueSource::Existing),
                "{id:?}"
            );
        }
    }

    #[test]
    fn a_legacy_agent_binding_does_not_block_a_satisfied_config() {
        let project = tempfile::tempdir().expect("project");
        let mut view = deployment("moonshot", MODEL, Some("keychain:moonshot"));
        let agent = view
            .agents
            .get_mut(&agent_id())
            .expect("the deployment helper configures one agent");
        // AC-2: the selection resolves to workspace-a while the legacy table
        // is bound to workspace-b; the satisfied check must ignore the binding.
        agent.default_workspace_id = Some(WorkspaceId::parse("workspace-b").expect("workspace id"));
        agent.default_preset_id = Some(PresetId::standard());
        let local = LocalState {
            deployment: Some(view),
            catalog: catalog_with(project.path().to_str().expect("utf-8"), None),
            ..LocalState::default()
        };
        let selection = Selection {
            provider: ValuePick::Flag("moonshot".into()),
            model: ValuePick::Flag(MODEL.into()),
            base_url: ValuePick::Flag(BASE_URL.into()),
            secret_ref: ValuePick::Flag("keychain:moonshot".into()),
            agent_name: ValuePick::Default(DEFAULT_AGENT_NAME.into()),
            preset: ValuePick::Default(PresetId::standard()),
            workspace: ValuePick::Flag(project.path().to_path_buf()),
            ..Selection::default()
        };

        assert!(
            config_conflict(&selection, &local, false).is_none(),
            "a legacy binding must not force a rewrite"
        );
    }

    #[test]
    fn a_differing_provider_flag_is_invalid_without_force() {
        let local = LocalState {
            deployment: Some(deployment("openai", "gpt-5", None)),
            ..LocalState::default()
        };
        let selection = Selection {
            provider: ValuePick::Flag("moonshot".into()),
            ..Selection::default()
        };

        let plan = compute(&input(&local, &selection));

        assert_eq!(
            plan.status(StepId::Provider),
            Some(&StepStatus::Invalid(
                "configured provider \"openai\" differs from \"moonshot\"; pass --force".into()
            ))
        );
    }

    #[test]
    fn a_removed_env_secret_reference_is_invalid() {
        let local = LocalState::default();
        let selection = Selection {
            secret_ref: ValuePick::Flag("env:KIMI_API_KEY".into()),
            ..Selection::default()
        };

        let plan = compute(&input(&local, &selection));

        assert!(
            matches!(plan.status(StepId::Secret), Some(StepStatus::Invalid(_))),
            "{:?}",
            plan.status(StepId::Secret)
        );
    }

    #[test]
    fn no_secret_skips_the_secret_step() {
        let local = LocalState::default();
        let selection = Selection {
            no_secret: true,
            ..Selection::default()
        };

        let plan = compute(&input(&local, &selection));

        assert_eq!(plan.status(StepId::Secret), Some(&StepStatus::Skipped));
    }

    #[test]
    fn several_agent_documents_are_invalid() {
        let local = LocalState {
            agents: vec![
                agent_document(),
                AgentDoc {
                    agent_id: AgentId::parse("agent-b").unwrap(),
                    name: "Other".into(),
                    default_preset_id: None,
                },
            ],
            ..LocalState::default()
        };

        let plan = compute(&input(&local, &Selection::default()));

        assert_eq!(
            plan.status(StepId::Agent),
            Some(&StepStatus::Invalid(
                "more than one Agent is configured".into()
            ))
        );
    }

    #[test]
    fn a_parse_error_makes_the_config_steps_invalid() {
        let local = LocalState {
            config_error: Some("cannot parse config.toml: unexpected EOF".into()),
            ..LocalState::default()
        };

        let plan = compute(&input(&local, &Selection::default()));

        for id in [StepId::Provider, StepId::Model, StepId::Secret] {
            match plan.status(id) {
                Some(StepStatus::Invalid(reason)) => {
                    assert!(reason.contains("config.toml"), "{id:?}: {reason}");
                }
                other => panic!("{id:?} is {other:?}"),
            }
        }
    }

    #[test]
    fn a_corrupt_workspace_list_is_invalid_not_missing() {
        let local = LocalState {
            catalog_error: Some("cannot read workspace_list.json: expected value".into()),
            ..LocalState::default()
        };
        let selection = Selection {
            workspace: ValuePick::Flag(PathBuf::from("/tmp/project")),
            ..Selection::default()
        };

        let plan = compute(&input(&local, &selection));

        assert!(matches!(
            plan.status(StepId::Workspace),
            Some(StepStatus::Invalid(reason)) if reason.contains("workspace_list.json")
        ));
    }

    #[test]
    fn flags_are_validated_and_merged_with_the_local_config() {
        let local = LocalState {
            deployment: Some(deployment("moonshot", MODEL, Some("keychain:moonshot"))),
            agents: vec![agent_document()],
            ..LocalState::default()
        };

        let selection = Selection::from_flags(&options(), &local).expect("selection");

        assert_eq!(selection.provider, ValuePick::Existing("moonshot".into()));
        assert_eq!(selection.model, ValuePick::Existing(MODEL.into()));
        assert_eq!(selection.base_url, ValuePick::Existing(BASE_URL.into()));
        assert_eq!(
            selection.secret_ref,
            ValuePick::Existing("keychain:moonshot".into())
        );
        assert_eq!(selection.agent_name, ValuePick::Existing("Scout".into()));
        assert_eq!(selection.preset, ValuePick::Default(PresetId::standard()));
        assert_eq!(selection.workspace, ValuePick::None);
    }

    #[test]
    fn a_fresh_root_defaults_the_agent_and_preset() {
        let selection =
            Selection::from_flags(&options(), &LocalState::default()).expect("selection");

        assert_eq!(selection.provider, ValuePick::None);
        assert_eq!(selection.agent_name, ValuePick::Default("Scout".into()));
        assert_eq!(selection.preset, ValuePick::Default(PresetId::standard()));
    }

    #[test]
    fn only_the_two_builtin_presets_are_accepted() {
        let mut flags = options();
        flags.preset = vec!["minimal".into()];
        assert_eq!(
            Selection::from_flags(&flags, &LocalState::default())
                .expect("selection")
                .preset,
            ValuePick::Flag(PresetId::minimal())
        );

        flags.preset = vec![PresetId::standard().to_string()];
        assert_eq!(
            Selection::from_flags(&flags, &LocalState::default())
                .expect("selection")
                .preset,
            ValuePick::Flag(PresetId::standard())
        );

        flags.preset = vec!["personal".into()];
        let error = Selection::from_flags(&flags, &LocalState::default())
            .expect_err("a non-builtin preset is a usage error");
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn an_invalid_provider_id_is_a_usage_error() {
        let mut flags = options();
        flags.provider = vec!["Moonshot".into()];
        let error = Selection::from_flags(&flags, &LocalState::default())
            .expect_err("an invalid provider id is a usage error");
        assert_eq!(error.exit_code(), 2);
    }

    fn options_for(provider: &str, model: &str) -> InitOptions {
        let mut options = options();
        options.provider = vec![provider.into()];
        options.model = vec![model.into()];
        options
    }

    #[test]
    fn a_local_template_fills_the_base_url_and_skips_the_secret() {
        let selection =
            Selection::from_flags(&options_for("ollama", "llama3"), &LocalState::default())
                .expect("selection");
        assert_eq!(
            selection.base_url,
            ValuePick::Default("http://localhost:11434/v1".into())
        );
        assert!(selection.no_secret);
        let config = canonical_config(&selection, &agent_id(), "UTC").expect("config");
        assert!(config.contains("base_url = \"http://localhost:11434/v1\""));
        assert!(!config.contains("secret_ref"));
    }

    #[test]
    fn a_remote_template_fills_the_base_url_but_keeps_the_secret_step() {
        let selection =
            Selection::from_flags(&options_for("openai", "gpt-5"), &LocalState::default())
                .expect("selection");
        assert_eq!(
            selection.base_url,
            ValuePick::Default("https://api.openai.com/v1".into())
        );
        assert!(!selection.no_secret);
        assert!(canonical_config(&selection, &agent_id(), "UTC").is_none());
    }

    #[test]
    fn an_explicit_base_url_wins_over_the_template() {
        let mut options = options_for("ollama", "llama3");
        options.base_url = vec!["http://127.0.0.1:9999/v1".into()];
        let selection = Selection::from_flags(&options, &LocalState::default()).expect("selection");
        assert_eq!(
            selection.base_url,
            ValuePick::Flag("http://127.0.0.1:9999/v1".into())
        );
    }

    #[test]
    fn an_existing_provider_entry_keeps_its_base_url() {
        let local = LocalState {
            deployment: Some(deployment("ollama", "llama3", None)),
            ..LocalState::default()
        };
        let mut options = options_for("ollama", "llama3");
        options.provider.clear();
        let selection = Selection::from_flags(&options, &local).expect("selection");
        assert_eq!(selection.base_url, ValuePick::Existing(BASE_URL.into()));
    }

    #[test]
    fn an_explicit_secret_keeps_the_secret_step_on_a_loopback_url() {
        let mut options = options_for("ollama", "llama3");
        options.secret_ref = vec!["keychain:ollama".into()];
        let selection = Selection::from_flags(&options, &LocalState::default()).expect("selection");
        assert!(!selection.no_secret);
        assert_eq!(
            selection.secret_ref,
            ValuePick::Flag("keychain:ollama".into())
        );
    }
}
