//! User service installation for launchd and systemd (spec 42).
//!
//! [`error`] owns the failure vocabulary, [`unit`] renders the two units and
//! resolves their paths, [`host`] holds the external-effect seams, [`path`]
//! cleans the install PATH for the unit, and [`control`] orchestrates status,
//! start, stop, and uninstall. [`activate`] starts an installed service from an
//! interactive client (spec 194).

mod activate;
mod control;
mod error;
mod host;
mod path;
mod unit;

#[cfg(test)]
pub(crate) mod test_seams;

pub use activate::ensure_started;

pub use control::{
    ControlFuture, InstallReport, POLL_INTERVAL, START_TIMEOUT, STOP_TIMEOUT, Service,
    ServiceControl, ServiceStatus, StderrSink, UnitConflict, stderr_sink_for,
};
pub use error::ServiceError;
pub use host::{
    CommandRunner, RunOutput, Signaller, SocketProbe, SocketState, SocketStateProbe, StateFuture,
    SystemRunner, SystemSignaller,
};
pub use unit::{
    LAUNCHD_LABEL, SYSTEMD_UNIT, ServiceManager, ServicePaths, ServiceSpec, UnitScope,
    launchd_plist, system_unit_path, systemd_unit,
};

use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use rsia_protocol::{ErrorCode, ErrorData};
use serde_json::json;

use crate::cli::{GlobalArgs, OutputMode, ServiceCommand};
use crate::commands::setup::prompt::{Prompter as _, TerminalPrompter};
use crate::commands::{CliError, failure_envelope, success_envelope, write_json};

/// Run one `service` verb and return the process exit code.
pub async fn run(command: ServiceCommand, connection: GlobalArgs) -> u8 {
    match run_command(command, &connection).await {
        Ok(code) => code,
        Err(error) => {
            if connection.output.mode == OutputMode::Json {
                write_json(&failure_envelope(&error));
            }
            eprintln!("{error}");
            error.exit_code()
        }
    }
}

/// Project a service failure into the CLI's frozen error envelope.
#[must_use]
pub fn cli_error(error: &ServiceError) -> CliError {
    match error {
        ServiceError::NotInstalled
        | ServiceError::ManagerUnavailable { .. }
        | ServiceError::StartFailed { .. }
        | ServiceError::UnitUnreadable { .. }
        | ServiceError::UnitTargetsOtherRoot { .. }
        | ServiceError::SystemUnitPresent { .. } => CliError::Unavailable(error.to_string()),
        ServiceError::UnitConflict { .. } => CliError::conflict("unit_exists", error.to_string()),
        ServiceError::PermissionDenied { .. } => CliError::Server {
            data: ErrorData::for_code(ErrorCode::Forbidden, error.to_string()),
        },
        _ => CliError::Io(error.to_string()),
    }
}

/// Project a service failure from an interactive activation (spec 194 §3.5).
///
/// Activation reports every start-side failure as unavailable (exit 3) so the
/// caller can install the service or run a foreground daemon. This differs
/// from [`cli_error`], which keeps the service commands' own exit classes.
#[must_use]
pub fn activation_error(error: ServiceError) -> CliError {
    match error {
        ServiceError::NotInstalled => CliError::Unavailable(
            "rsia: daemon is not running; run rsia init to install the service, or rsia service install"
                .to_string(),
        ),
        ServiceError::Unsupported => CliError::Unavailable(
            "no user service manager is available; start the daemon with `rsia daemon run --foreground`"
                .to_string(),
        ),
        failure @ ServiceError::ManagerFailed { .. } => CliError::Unavailable(format!(
            "{}; start the daemon with `rsia daemon run --foreground`",
            failure
        )),
        failure @ ServiceError::StartFailed { .. } => {
            CliError::Unavailable(format!("{}; run `rsia daemon start` to retry", failure))
        }
        other => CliError::Unavailable(other.to_string()),
    }
}

/// Build the production service for one data root.
///
/// The returned spec carries an empty `path`: this constructor serves verbs
/// that read or control an installed unit and must never render or write one.
/// Use [`service_to_install`] for `install` and `init`.
///
/// # Errors
///
/// [`ServiceError::Unsupported`] on a host with no user service manager, and
/// [`ServiceError::HomeUnavailable`] when `HOME` is unset.
pub fn service_for(root: &Path) -> Result<Service, ServiceError> {
    let paths = ServicePaths::from_environment()?;
    let spec = spec_for(root, String::new())?;
    Ok(Service::system(spec, paths))
}

/// Build the production service for one data root, capturing the PATH snapshot
/// the install process will write into the unit (spec 243).
///
/// # Errors
///
/// As [`service_for`].
pub fn service_to_install(root: &Path) -> Result<Service, ServiceError> {
    let paths = ServicePaths::from_environment()?;
    let spec = spec_for(root, current_service_path(&paths))?;
    Ok(Service::system(spec, paths))
}

/// The cleaned PATH of the installing process.
fn current_service_path(paths: &ServicePaths) -> String {
    let cwd = std::env::current_dir().ok();
    path::service_path(
        std::env::var_os("PATH").as_deref(),
        cwd.as_deref(),
        &paths.home,
    )
}

/// What `rsia status` reports about the service (spec 42 §4 behavior 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceView {
    pub service: String,
    pub state: String,
    pub logs: String,
    pub stderr: Option<String>,
}

/// Read the service state for `rsia status`; probing failures degrade to
/// `unknown` instead of failing the command.
#[must_use]
pub fn view(root: &Path) -> ServiceView {
    let fallback_logs = root.join("logs").display().to_string();
    let Some(manager) = ServiceManager::detect() else {
        return ServiceView {
            service: "none".to_string(),
            state: "unknown".to_string(),
            logs: fallback_logs,
            stderr: None,
        };
    };
    let Ok(service) = service_for(root) else {
        return ServiceView {
            service: manager.as_str().to_string(),
            state: "unknown".to_string(),
            logs: fallback_logs,
            stderr: None,
        };
    };
    let spec = service.spec();
    let stderr = match stderr_sink_for(spec) {
        StderrSink::File(path) => Some(path.display().to_string()),
        StderrSink::Journal(command) => Some(command.to_string()),
    };
    let state = match service.status() {
        Ok(status) if !status.installed => "not-installed",
        Ok(status) if status.running => "running",
        Ok(_) => "stopped",
        Err(_) => "unknown",
    };
    ServiceView {
        service: manager.as_str().to_string(),
        state: state.to_string(),
        logs: spec.logs_dir().display().to_string(),
        stderr,
    }
}

fn spec_for(root: &Path, path: String) -> Result<ServiceSpec, ServiceError> {
    let manager = ServiceManager::detect().ok_or(ServiceError::Unsupported)?;
    let root = std::path::absolute(root).map_err(|error| ServiceError::Io {
        path: root.to_path_buf(),
        message: error.to_string(),
    })?;
    Ok(ServiceSpec {
        manager,
        binary: current_binary()?,
        root,
        path,
    })
}

fn current_binary() -> Result<PathBuf, ServiceError> {
    let path = std::env::current_exe().map_err(|error| ServiceError::Io {
        path: PathBuf::from("rsia"),
        message: error.to_string(),
    })?;
    Ok(std::fs::canonicalize(&path).unwrap_or(path))
}

async fn run_command(command: ServiceCommand, connection: &GlobalArgs) -> Result<u8, CliError> {
    let root = connection.data_root().map_err(CliError::from_client)?;
    if let ServiceCommand::Install { system, .. } = &command
        && *system > 0
    {
        let service = service_to_install(&root).map_err(|error| cli_error(&error))?;
        let spec = service.spec();
        let owner = rsia_provider::secret::foreign_root_owner(&spec.root);
        print_system_steps(spec, owner);
        return Ok(2);
    }
    let service = match command {
        ServiceCommand::Install { .. } => service_to_install(&root),
        ServiceCommand::Uninstall | ServiceCommand::Start | ServiceCommand::Stop => {
            service_for(&root)
        }
    }
    .map_err(|error| cli_error(&error))?;
    match command {
        ServiceCommand::Install { force, .. } => {
            if force == 0 {
                let conflict = service.unit_conflict().map_err(|error| cli_error(&error))?;
                if conflict == UnitConflict::Differs {
                    let path = service.unit_path();
                    if !std::io::stdin().is_terminal() {
                        return Err(cli_error(&ServiceError::UnitConflict { path }));
                    }
                    let mut prompter = TerminalPrompter;
                    let question = format!(
                        "unit file {} already exists; overwrite it? [y/N] ",
                        path.display()
                    );
                    if !prompter.ask_yes_no(&question)? {
                        return Err(cli_error(&ServiceError::UnitConflict { path }));
                    }
                }
            }
            let report = service.install().await.map_err(|error| cli_error(&error))?;
            render_install(&report, connection);
            Ok(0)
        }
        ServiceCommand::Uninstall => {
            service
                .uninstall()
                .await
                .map_err(|error| cli_error(&error))?;
            render_state(&service, StateRender::Uninstalled, connection);
            Ok(0)
        }
        ServiceCommand::Start => {
            service.start().await.map_err(|error| cli_error(&error))?;
            render_state(&service, StateRender::Started, connection);
            Ok(0)
        }
        ServiceCommand::Stop => {
            service
                .stop(false)
                .await
                .map_err(|error| cli_error(&error))?;
            render_state(&service, StateRender::Stopped, connection);
            Ok(0)
        }
    }
}

fn render_install(report: &InstallReport, connection: &GlobalArgs) {
    let stderr = match &report.stderr_sink {
        StderrSink::File(path) => json!(path.display().to_string()),
        StderrSink::Journal(command) => json!(command),
    };
    if connection.output.mode == OutputMode::Json {
        write_json(&success_envelope(json!({
            "manager": report.manager.as_str(),
            "unit": report.unit_path.display().to_string(),
            "root": report.root.display().to_string(),
            "logs": report.logs_dir.display().to_string(),
            "stderr": stderr,
            "hint": report.linger_hint,
        })));
        return;
    }
    println!(
        "installed {} service {}",
        report.manager.as_str(),
        report.manager.label()
    );
    println!("unit {}", report.unit_path.display());
    println!("logs {}", report.logs_dir.display());
    match &report.stderr_sink {
        StderrSink::File(path) => println!("stderr {}", path.display()),
        StderrSink::Journal(command) => println!("stderr {command}"),
    }
    if let Some(hint) = &report.linger_hint {
        println!("hint {hint}");
    }
}

/// What one state-changing verb reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StateRender {
    Started,
    Stopped,
    Uninstalled,
}

impl StateRender {
    /// The word the text line uses.
    fn verb(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Stopped => "stopped",
            Self::Uninstalled => "uninstalled",
        }
    }

    /// The state the JSON envelope reports.
    fn state(self) -> &'static str {
        match self {
            Self::Started => "running",
            Self::Stopped => "stopped",
            Self::Uninstalled => "uninstalled",
        }
    }

    /// Whether the unit path belongs in the report.
    fn reports_unit(self) -> bool {
        matches!(self, Self::Uninstalled)
    }
}

fn render_state(service: &Service, render: StateRender, connection: &GlobalArgs) {
    let manager = service.spec().manager;
    let state = render.state();
    if connection.output.mode == OutputMode::Json {
        let data = if render.reports_unit() {
            json!({
                "manager": manager.as_str(),
                "unit": service.unit_path().display().to_string(),
                "state": state
            })
        } else {
            json!({"manager": manager.as_str(), "state": state})
        };
        write_json(&success_envelope(data));
        return;
    }
    println!(
        "{} {} service {}",
        render.verb(),
        manager.as_str(),
        manager.label()
    );
    if render.reports_unit() {
        println!("unit {} removed", service.unit_path().display());
    }
}

fn print_system_steps(spec: &ServiceSpec, owner: Option<u32>) {
    let path = system_unit_path(spec.manager);
    if let Some(note) = system_steps_note(owner) {
        println!("{note}");
    }
    println!("system services are not installed automatically; write this unit by hand:");
    println!("path {}", path.display());
    println!();
    match spec.manager {
        ServiceManager::Launchd => print!("{}", launchd_plist(spec)),
        ServiceManager::Systemd => print!("{}", systemd_unit(spec, UnitScope::System)),
    }
    println!();
    println!("then run:");
    match spec.manager {
        ServiceManager::Launchd => {
            println!("  sudo launchctl bootstrap system {}", path.display());
        }
        ServiceManager::Systemd => {
            println!("  sudo systemctl daemon-reload && sudo systemctl enable --now rsia");
        }
    }
}

/// The account note printed before the manual system-unit steps.
fn system_steps_note(owner: Option<u32>) -> Option<String> {
    owner.map(|uid| {
        format!(
            "note: the data root belongs to uid {uid}, not the invoking user; the service \
             account must own it, and its credentials belong in store:providers/<id>"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::system_steps_note;

    #[test]
    fn a_foreign_root_owner_is_named_in_the_system_steps() {
        let note = system_steps_note(Some(0)).expect("a note");
        assert!(note.contains("uid 0"), "{note}");
        assert!(note.contains("store:providers/<id>"), "{note}");
    }

    #[test]
    fn a_matching_owner_prints_no_note() {
        assert_eq!(system_steps_note(None), None);
    }
}
