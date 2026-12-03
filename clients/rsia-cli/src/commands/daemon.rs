//! `rsia daemon run|start|restart|stop|gc` (spec 42 §3 rule 4, §4; spec 194;
//! spec 185).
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
    Service, ServiceControl, ServiceError, ServiceManager, cli_error, service_for,
};
use crate::commands::{failure_envelope, success_envelope, write_json};

/// Run one `daemon` verb and return the process exit code.
pub async fn run(command: DaemonCommand, connection: GlobalArgs) -> u8 {
    match command {
        DaemonCommand::Run { .. } => run_foreground(&connection).await,
        DaemonCommand::Gc { dry_run } => run_gc(&connection, dry_run > 0),
        DaemonCommand::Start => control(&connection, Action::Start).await,
        DaemonCommand::Restart => control(&connection, Action::Restart).await,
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

/// Which lifecycle verb `start`/`restart`/`stop` map to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Start,
    Restart,
    Stop(bool),
}

async fn control(connection: &GlobalArgs, action: Action) -> u8 {
    let manager = match control_once(connection, action).await {
        Ok(manager) => manager,
        Err(error) => return report(&error, connection),
    };
    let (verb, state) = match action {
        Action::Start => ("started", "running"),
        Action::Restart => ("restarted", "running"),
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
        Action::Restart => restart_once(&service).await?,
        Action::Stop(force) => service.stop(force).await?,
    }
    Ok(service.spec().manager)
}

/// Stop the service if its socket is occupied, then start it idempotently.
///
/// The unit is validated before stopping so a foreign root is refused without
/// disturbing the service that points at it.
pub(crate) async fn restart_once(service: &Service) -> Result<(), ServiceError> {
    service.validate_installed_unit()?;
    if service.socket_state().await.is_occupied() {
        service.stop(false).await?;
    }
    service.start().await
}

fn report(error: &ServiceError, connection: &GlobalArgs) -> u8 {
    let error = cli_error(error);
    if connection.output.mode == OutputMode::Json {
        write_json(&failure_envelope(&error));
    }
    eprintln!("{error}");
    error.exit_code()
}

#[cfg(test)]
mod tests {
    use crate::commands::service::ServiceError;
    use crate::commands::service::ServiceManager;
    use crate::commands::service::test_seams::{
        FakeRunner, free, occupied, service as fake_service, write_unit,
    };

    use super::restart_once;

    #[tokio::test]
    async fn restart_stops_then_starts() {
        let home = tempfile::tempdir().unwrap();
        let runner = FakeRunner::default();
        let service = fake_service(
            ServiceManager::Systemd,
            home.path(),
            "/tmp/rsia-root",
            [occupied(), free(), free(), occupied()],
            runner.clone(),
        );
        write_unit(&service);
        restart_once(&service).await.unwrap();
        let calls = runner.calls.lock().unwrap().clone();
        let stop = calls
            .iter()
            .position(|call| call.iter().any(|arg| arg == "stop"))
            .expect("stop");
        let start = calls
            .iter()
            .position(|call| call.iter().any(|arg| arg == "start"))
            .expect("start");
        assert!(stop < start, "{calls:?}");
        assert!(
            calls.iter().all(|call| !call.iter().any(|arg| arg == "-k")),
            "{calls:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn restart_does_not_start_after_a_stop_timeout() {
        let home = tempfile::tempdir().unwrap();
        let runner = FakeRunner::default();
        let service = fake_service(
            ServiceManager::Systemd,
            home.path(),
            "/tmp/rsia-root",
            [occupied()],
            runner.clone(),
        );
        write_unit(&service);
        let error = restart_once(&service).await.unwrap_err();
        assert!(matches!(error, ServiceError::AlreadyRunning { .. }));
        assert!(
            !runner
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|call| call.iter().any(|arg| arg == "start")),
            "no start after a stop timeout"
        );
    }

    #[tokio::test]
    async fn restart_without_a_unit_is_not_installed() {
        let home = tempfile::tempdir().unwrap();
        let runner = FakeRunner::default();
        let service = fake_service(
            ServiceManager::Systemd,
            home.path(),
            "/tmp/rsia-root",
            [free()],
            runner.clone(),
        );
        let error = restart_once(&service).await.unwrap_err();
        assert!(matches!(error, ServiceError::NotInstalled));
        assert!(runner.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn restart_refuses_a_foreign_root_before_stopping() {
        let home = tempfile::tempdir().unwrap();
        let runner = FakeRunner::default();
        let service = fake_service(
            ServiceManager::Systemd,
            home.path(),
            "/tmp/rsia-root",
            [free()],
            runner.clone(),
        );
        let foreign = fake_service(
            ServiceManager::Systemd,
            home.path(),
            "/tmp/other-root",
            [free()],
            FakeRunner::default(),
        );
        write_unit(&foreign);
        let error = restart_once(&service).await.unwrap_err();
        assert!(matches!(error, ServiceError::UnitTargetsOtherRoot { .. }));
        assert!(runner.calls.lock().unwrap().is_empty());
    }
}
