//! `rsia init` as an orchestrated setup plan (spec 134).
//!
//! [`plan`] computes a [`plan::SetupPlan`] from validated flags and the local
//! files, and [`state`] reads those files. The computation is pure; the runner
//! that executes the plan is [`execute::Runner`], so a normal run and
//! `--check` agree on every step status.

mod daemon;
pub mod execute;
pub mod plan;
pub mod prompt;
pub mod report;
pub mod secret;
pub mod state;

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use rsia_client::Client;
use rsia_protocol::CredentialStateView;
use rsia_protocol::{ErrorCode, ErrorData};

use crate::cli::{InitOptions, OutputFlags, OutputMode};
use crate::commands::{CliError, connect_one_shot, credential, failure_envelope, write_json};

use self::execute::Runner;
use self::plan::{
    DaemonProbe, PlanInputs, RootState, SecretProbe, Selection, SetupPlan, StepId, StepStatus,
    ValuePick,
};
use self::prompt::{Prompter as _, TerminalPrompter};
use self::state::LocalState;

/// Run the setup command and return the process exit code.
pub async fn run(options: InitOptions) -> u8 {
    let output = options.connection.output;
    match execute(options).await {
        Ok(code) => code,
        Err(error) => {
            report_error(&error, output);
            error.exit_code()
        }
    }
}

/// Print a failure the way the output mode requires (spec 41 §3).
///
/// `--json` writes the failure envelope to stdout so the run stays a single
/// machine-readable value; every mode also writes the message to stderr.
pub fn report_error(error: &CliError, output: OutputFlags) {
    if output.mode == OutputMode::Json {
        write_json(&failure_envelope(error));
    }
    eprintln!("{error}");
}

async fn execute(options: InitOptions) -> Result<u8, CliError> {
    // Argument errors come first: `--socket` with or without `--root` is exit
    // 2, and `init` cannot derive its data root from a socket alone.
    options.connection.validate().map_err(CliError::from)?;
    if options.connection.socket.is_some() {
        return Err(CliError::Usage(
            "rsia init needs --root <data root>; --socket cannot name the data root".into(),
        ));
    }
    // Resolve the root before touching anything; `--check` never creates it.
    let root = options
        .connection
        .data_root()
        .map_err(|error| CliError::Usage(error.to_string()))?;
    let check = options.check > 0;
    let force = options.force > 0;

    let local = state::read_local(&root)?;
    let mut selection = Selection::from_flags(&options, &local)?;
    canonicalize_workspace(&mut selection, check)?;

    if !check {
        enforce_required(&options, &selection)?;
        // Conflict detection runs before any connection or write, so a refused
        // apply leaves the data root byte-for-byte unchanged.
        if local.config_error.is_some() && !force {
            return Err(conflict(
                "config.toml is invalid; pass --force to replace it",
            ));
        }
        if let Some(message) = plan::agent_id_conflict(&selection, &local, force) {
            return Err(conflict(&message));
        }
        if let Some(message) = plan::preset_conflict(&selection, &local, force) {
            return Err(conflict(&message));
        }
        if let Some(message) = plan::config_conflict(&selection, &local, force) {
            return Err(conflict(&message));
        }
        let client = match connect_one_shot(&options.connection).await {
            Ok(client) => client,
            Err(error) => match start_on_consent(&options, &root, &error).await? {
                StartOutcome::Started(client) => client,
                StartOutcome::Declined => {
                    return missing_daemon(&root, &error, options.connection.output);
                }
                StartOutcome::Failed(start_error) => {
                    return missing_daemon(&root, &start_error, options.connection.output);
                }
            },
        };
        let mut prompter = TerminalPrompter;
        let mut runner = Runner {
            client: &client,
            root: &root,
            prompter: &mut prompter,
            interactive: options.non_interactive == 0,
            force,
            selection,
            local,
        };
        let report = runner.run().await;
        let _ = client.close().await;
        return Ok(report::render_result(&report?, options.connection.output));
    }

    let setup = check_plan(&root, &options, &local, &selection, force).await;
    let values = step_values(&setup, &root, &selection, &local);
    Ok(report::render_check(
        &setup,
        &values,
        options.connection.output,
    ))
}

/// What [`start_on_consent`] decided to do about a missing daemon.
enum StartOutcome {
    Started(rsia_client::Client),
    Declined,
    Failed(CliError),
}

/// Ask a TTY user whether to start the daemon, and start it when they agree.
///
/// A non-interactive run never prompts, a `N` answer stays untouched, and
/// failures other than an unreachable socket (a version mismatch, for example)
/// are not fixed by a restart. Prompt failures, including an interrupt, keep
/// their own exit code instead of becoming a start failure.
async fn start_on_consent(
    options: &InitOptions,
    root: &Path,
    connect_error: &CliError,
) -> Result<StartOutcome, CliError> {
    if options.non_interactive > 0 || !matches!(connect_error, CliError::Unavailable(_)) {
        return Ok(StartOutcome::Declined);
    }
    let mut prompter = TerminalPrompter;
    if !prompter.ask_yes_no("daemon is not running; install the rsia service now? [y/N] ")? {
        return Ok(StartOutcome::Declined);
    }
    match daemon::start(root, &options.connection).await {
        Ok(client) => Ok(StartOutcome::Started(client)),
        Err(error) => Ok(StartOutcome::Failed(error)),
    }
}

/// The documented fallback: report the failure, print the start command, exit 3.
fn missing_daemon(root: &Path, error: &CliError, output: OutputFlags) -> Result<u8, CliError> {
    let failure = CliError::Unavailable(error.display_message());
    report_error(&failure, output);
    // `--json` keeps stdout a single envelope, so the command the user must run
    // goes to stderr with the error message.
    if output.mode == OutputMode::Json {
        eprintln!("rsia daemon run --foreground --root {}", root.display());
    } else {
        println!("rsia daemon run --foreground --root {}", root.display());
    }
    Ok(3)
}

/// Canonicalise an explicit `--workspace-root` when the path exists.
///
/// A non-check run rejects a missing or non-directory workspace as a usage
/// error; `--check` keeps the raw pick so the step can report it.
fn canonicalize_workspace(selection: &mut Selection, check: bool) -> Result<(), CliError> {
    let ValuePick::Flag(path) = &selection.workspace else {
        return Ok(());
    };
    let path = path.clone();
    match canonical_workspace(&path) {
        Ok(canonical) => {
            selection.workspace = ValuePick::Flag(canonical);
            Ok(())
        }
        Err(_) if check => Ok(()),
        Err(error) => Err(error),
    }
}

/// Canonicalise a workspace path and reject a missing path or a non-directory.
pub(crate) fn canonical_workspace(path: &Path) -> Result<PathBuf, CliError> {
    let canonical = std::fs::canonicalize(path).map_err(|error| {
        CliError::Usage(format!(
            "workspace {} is not usable: {error}",
            path.display()
        ))
    })?;
    if !canonical.is_dir() {
        return Err(CliError::Usage(format!(
            "workspace {} is not a directory",
            canonical.display()
        )));
    }
    Ok(canonical)
}

/// The non-interactive rule. `--check` never prompts, so it is exempt.
fn enforce_required(options: &InitOptions, selection: &Selection) -> Result<(), CliError> {
    if options.non_interactive == 0 && !std::io::stdin().is_terminal() {
        return Err(CliError::Usage(
            "init needs --non-interactive when stdin is not a terminal".into(),
        ));
    }
    if options.non_interactive > 0 {
        let required = [
            (!options.provider.is_empty(), "--provider <value>"),
            (!options.model.is_empty(), "--model <value>"),
            (selection.base_url.value().is_some(), "--base-url <value>"),
            (!options.workspace.is_empty(), "--workspace-root <path>"),
            (
                selection.secret_ref.value().is_some() || selection.no_secret,
                "--secret-ref <ref> or --no-secret",
            ),
        ];
        if let Some((_, flag)) = required.iter().find(|(present, _)| !present) {
            return Err(CliError::Usage(format!("missing {flag}")));
        }
    }
    Ok(())
}

/// Connect once, collect the read-only facts, and compute the plan.
async fn check_plan(
    root: &Path,
    options: &InitOptions,
    local: &LocalState,
    selection: &Selection,
    force: bool,
) -> SetupPlan {
    let root_state = root_state(root);
    let client = connect_one_shot(&options.connection).await.ok();
    let daemon = if client.is_some() {
        DaemonProbe::Reachable
    } else {
        DaemonProbe::Unreachable("the daemon did not answer".into())
    };
    let secret = secret_probe(client.as_ref(), selection).await;
    let verify = match &client {
        Some(client) => {
            let agent = match local.agents.as_slice() {
                [document] => Some(document.agent_id.clone()),
                _ => None,
            };
            let workspace = selection
                .workspace
                .value()
                .and_then(|path| {
                    local
                        .catalog
                        .by_root(path)
                        .first()
                        .map(|entry| entry.id.clone())
                })
                .map(|id| id.to_string());
            Some(state::daemon_reads(client, agent, workspace.as_deref()).await)
        }
        None => None,
    };
    if let Some(client) = &client {
        let _ = client.close().await;
    }
    plan::compute(&PlanInputs {
        root,
        root_state,
        daemon,
        local,
        selection,
        secret,
        force,
        verify,
    })
}

/// Whether the data root can be written; `--check` only inspects it.
fn root_state(root: &Path) -> RootState {
    match std::fs::metadata(root) {
        Ok(metadata) if metadata.is_dir() => RootState::Writable,
        Ok(_) => RootState::NotWritable(format!("{} is not a directory", root.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => RootState::Missing,
        Err(error) => {
            RootState::NotWritable(format!("{} cannot be inspected: {error}", root.display()))
        }
    }
}

/// Ask the daemon whether the selected reference is present.
///
/// `Ok` carries only presence, so a reference the view does not declare is
/// reported absent; an unreachable daemon leaves the step `Unverified`.
pub(crate) async fn secret_probe(client: Option<&Client>, selection: &Selection) -> SecretProbe {
    let Some(secret_ref) = selection.secret_ref.value() else {
        return SecretProbe::None;
    };
    let Some(client) = client else {
        return SecretProbe::Failed("daemon unreachable".to_owned());
    };
    match credential::status_on(client).await {
        Ok(view) => SecretProbe::Daemon(declared_state(&view, secret_ref)),
        Err(error) => SecretProbe::Failed(error.display_message()),
    }
}

/// The state the view reports for `secret_ref`.
///
/// One reference may be named by several consumers; a single `present` entry
/// settles it, and otherwise the first declared state is kept.
fn declared_state(
    view: &rsia_protocol::CredentialStatusView,
    secret_ref: &str,
) -> CredentialStateView {
    let mut declared = None;
    for entry in &view.entries {
        if entry.secret_ref == secret_ref {
            if entry.state == CredentialStateView::Present {
                return CredentialStateView::Present;
            }
            declared.get_or_insert(entry.state);
        }
    }
    declared.unwrap_or(CredentialStateView::Absent)
}

/// The displayed value of every step.
fn step_values(
    plan: &SetupPlan,
    root: &Path,
    selection: &Selection,
    local: &LocalState,
) -> BTreeMap<StepId, String> {
    let mut values = BTreeMap::new();
    values.insert(StepId::Root, root.display().to_string());
    values.insert(
        StepId::Daemon,
        if plan.status(StepId::Daemon) == Some(&StepStatus::Satisfied) {
            "ok"
        } else {
            "missing"
        }
        .to_owned(),
    );
    if let Some(value) = selection.provider.value() {
        values.insert(StepId::Provider, value.clone());
    }
    if let Some(value) = selection.model.value() {
        values.insert(StepId::Model, value.clone());
    }
    if let Some(value) = selection.secret_ref.value() {
        values.insert(StepId::Secret, value.clone());
    }
    if let Some(value) = selection.workspace.value() {
        values.insert(StepId::Workspace, value.display().to_string());
    }
    let agent = match local.agents.as_slice() {
        [document] => Some(document.agent_id.to_string()),
        _ => selection.agent_name.value().cloned(),
    };
    if let Some(agent) = agent {
        values.insert(StepId::Agent, agent);
    }
    values.insert(
        StepId::Bindings,
        if plan.status(StepId::Bindings) == Some(&StepStatus::Satisfied) {
            "consistent"
        } else {
            "mismatch"
        }
        .to_owned(),
    );
    values.insert(StepId::Verify, "-".to_owned());
    values
}

fn conflict(message: &str) -> CliError {
    CliError::Server {
        data: ErrorData::for_code(ErrorCode::Conflict_, message),
    }
}
