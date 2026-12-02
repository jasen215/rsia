//! `rsia daemon run|start|stop|gc` (spec 42 §3 rule 4, §4; spec 185).
//!
//! `daemon run --foreground` enters the daemon run loop in this process, in the
//! tokio runtime `main.rs` already built, so the service manager supervises this
//! PID. `gc` mirrors the dev binary's offline sweep. `start` and `stop` only
//! delegate to the installed unit; there is no detached-process fallback.

use std::path::PathBuf;

use rsia_daemon::{CliArgs, run_config};
use serde_json::json;

use crate::cli::{DaemonCommand, GlobalArgs, OutputMode};
use crate::commands::service::{
    ServiceControl, ServiceError, ServiceManager, cli_error, service_for,
};
use crate::commands::{failure_envelope, success_envelope, write_json};

/// Run one `daemon` verb and return the process exit code.
pub async fn run(command: DaemonCommand, connection: GlobalArgs) -> u8 {
    match command {
        DaemonCommand::Run { .. } => run_foreground(&connection).await,
        DaemonCommand::Gc { dry_run } => run_gc(&connection, dry_run > 0),
        DaemonCommand::Start => control(&connection, Action::Start).await,
        DaemonCommand::Stop { force } => control(&connection, Action::Stop(force > 0)).await,
    }
}

#[cfg(unix)]
async fn run_foreground(connection: &GlobalArgs) -> u8 {
    let cli = CliArgs::with_overrides(connection.root.clone(), connection.socket.clone(), true);
    match run_config(cli) {
        Ok(config) => rsia_daemon::run(config).await,
        Err(error) => {
            eprintln!("error: {error}");
            error.exit_code()
        }
    }
}

#[cfg(not(unix))]
async fn run_foreground(_connection: &GlobalArgs) -> u8 {
    eprintln!("daemon run is not supported on this platform");
    1
}

fn run_gc(connection: &GlobalArgs, dry_run: bool) -> u8 {
    let cli = CliArgs::with_overrides(connection.root.clone(), connection.socket.clone(), false);
    let config = match run_config(cli) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("error: {error}");
            return error.exit_code();
        }
    };
    match rsia_daemon::gc::run(&config.paths, dry_run) {
        Ok(report) => {
            println!("{}", rsia_daemon::gc::render(&report));
            0
        }
        Err(error) => {
            eprintln!("error: {error}");
            error.exit_code()
        }
    }
}

/// Which lifecycle verb `start`/`stop` map to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Start,
    Stop(bool),
}

async fn control(connection: &GlobalArgs, action: Action) -> u8 {
    let manager = match control_once(connection, action).await {
        Ok(manager) => manager,
        Err(error) => return report(&error, connection),
    };
    let (verb, state) = match action {
        Action::Start => ("started", "running"),
        Action::Stop(_) => ("stopped", "stopped"),
    };
    if connection.output.mode == OutputMode::Json {
        write_json(&success_envelope(
            json!({"manager": manager.as_str(), "state": state}),
        ));
    } else {
        println!("daemon {verb} ({})", manager.as_str());
    }
    0
}

async fn control_once(
    connection: &GlobalArgs,
    action: Action,
) -> Result<ServiceManager, ServiceError> {
    let root = connection.data_root().map_err(|error| ServiceError::Io {
        path: PathBuf::from("data root"),
        message: error.to_string(),
    })?;
    let service = service_for(&root)?;
    match action {
        Action::Start => service.start().await?,
        Action::Stop(force) => service.stop(force).await?,
    }
    Ok(service.spec().manager)
}

fn report(error: &ServiceError, connection: &GlobalArgs) -> u8 {
    let error = cli_error(error);
    if connection.output.mode == OutputMode::Json {
        write_json(&failure_envelope(&error));
    }
    eprintln!("{error}");
    error.exit_code()
}
