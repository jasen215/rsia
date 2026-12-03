//! Starting an installed service from an interactive client (spec 194).

use std::path::Path;

use rsia_client::ClientError;

use crate::cli::GlobalArgs;
use crate::commands::CliError;

use super::control::{Service, ServiceControl};
use super::host::{SocketProbe, SocketState, SocketStateProbe};
use super::unit::ServiceManager;
use super::{activation_error, service_for};

/// Whether this invocation must not start a service: non-TTY, explicit
/// `--socket`, or `--no-start`.
fn should_skip(connection: &GlobalArgs, is_tty: bool) -> bool {
    !is_tty || connection.socket.is_some() || connection.no_start
}

/// Start the installed service when the caller is an interactive local entry.
///
/// # Errors
///
/// [`CliError`] for an incompatible daemon, a missing or foreign unit, a
/// manager failure, or a start timeout. The exit code follows spec 41.
pub async fn ensure_started(
    connection: &GlobalArgs,
    socket: &Path,
    root: &Path,
    is_tty: bool,
) -> Result<(), CliError> {
    if should_skip(connection, is_tty) {
        return Ok(());
    }
    let probe = SocketProbe {
        socket: socket.to_path_buf(),
    };
    match probe.state().await {
        SocketState::Reachable => return Ok(()),
        SocketState::Incompatible(error) => return Err(incompatible(error)),
        SocketState::Unreachable => {}
    }
    let service = service_for(root).map_err(activation_error)?;
    activate(connection, &service, SocketState::Unreachable).await
}

/// Start `service` after a probe already reported `state`.
///
/// The caller owns the probe so a reachable daemon never resolves a service
/// manager; `start()` probes again to catch a daemon that appeared meanwhile.
pub(crate) async fn activate(
    connection: &GlobalArgs,
    service: &Service,
    state: SocketState,
) -> Result<(), CliError> {
    match state {
        SocketState::Reachable => return Ok(()),
        SocketState::Incompatible(error) => return Err(incompatible(error)),
        SocketState::Unreachable => {}
    }
    service.start().await.map_err(activation_error)?;
    if let Some(line) = activation_line(service.spec().manager, connection.output.quiet) {
        eprintln!("{line}");
    }
    Ok(())
}

/// The one stderr line a successful activation writes.
fn activation_line(manager: ServiceManager, quiet: bool) -> Option<String> {
    if quiet {
        return None;
    }
    Some(format!(
        "rsia: started daemon via {} ({})",
        manager.as_str(),
        manager.label()
    ))
}

/// Project an already-running incompatible daemon.
fn incompatible(error: ClientError) -> CliError {
    let cli = CliError::from_client(error);
    match cli {
        CliError::Version(message) => CliError::Version(format!(
            "{}; run `rsia service install --force` to update the service unit, then retry",
            message
        )),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::cli::GlobalArgs;
    use crate::commands::service::ServiceManager;
    use crate::commands::service::host::SocketState;
    use crate::commands::service::test_seams::{
        FakeRunner, free, occupied, service as fake_service, version_mismatch, write_unit,
    };
    use crate::commands::service::{ServiceError, activation_error};

    use super::{activate, activation_line, ensure_started, should_skip};

    #[test]
    fn skip_matrix() {
        let args = GlobalArgs::default();
        assert!(!should_skip(&args, true));
        assert!(should_skip(&args, false));
        let args = GlobalArgs {
            socket: Some("/tmp/x.sock".into()),
            ..GlobalArgs::default()
        };
        assert!(should_skip(&args, true));
        let args = GlobalArgs {
            no_start: true,
            ..GlobalArgs::default()
        };
        assert!(should_skip(&args, true));
    }

    #[tokio::test]
    async fn ensure_started_returns_before_touching_the_service_when_skipped() {
        let args = GlobalArgs {
            no_start: true,
            ..GlobalArgs::default()
        };
        ensure_started(
            &args,
            Path::new("/tmp/rsia-missing.sock"),
            Path::new("/tmp/rsia-missing-root"),
            true,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn an_installed_unit_is_started_once() {
        let home = tempfile::tempdir().unwrap();
        let runner = FakeRunner::default();
        let service = fake_service(
            ServiceManager::Systemd,
            home.path(),
            "/tmp/rsia-root",
            [free(), occupied()],
            runner.clone(),
        );
        write_unit(&service);
        activate(&GlobalArgs::default(), &service, free())
            .await
            .unwrap();
        let calls = runner.calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec![vec![
                "systemctl".to_string(),
                "--user".to_string(),
                "start".to_string(),
                "rsia.service".to_string()
            ]]
        );
    }

    #[tokio::test]
    async fn an_already_running_daemon_is_not_started() {
        let home = tempfile::tempdir().unwrap();
        let runner = FakeRunner::default();
        let service = fake_service(
            ServiceManager::Systemd,
            home.path(),
            "/tmp/rsia-root",
            [occupied()],
            runner.clone(),
        );
        activate(&GlobalArgs::default(), &service, occupied())
            .await
            .unwrap();
        assert!(runner.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_incompatible_daemon_is_exit_seven_without_start() {
        let home = tempfile::tempdir().unwrap();
        let runner = FakeRunner::default();
        let service = fake_service(
            ServiceManager::Systemd,
            home.path(),
            "/tmp/rsia-root",
            [SocketState::Incompatible(version_mismatch())],
            runner.clone(),
        );
        let error = activate(
            &GlobalArgs::default(),
            &service,
            SocketState::Incompatible(version_mismatch()),
        )
        .await
        .unwrap_err();
        assert_eq!(error.exit_code(), 7);
        assert!(
            error.to_string().contains("service install --force"),
            "{error}"
        );
        assert!(runner.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_missing_unit_is_exit_three_with_the_install_hint() {
        let home = tempfile::tempdir().unwrap();
        let runner = FakeRunner::default();
        let service = fake_service(
            ServiceManager::Systemd,
            home.path(),
            "/tmp/rsia-root",
            [free()],
            runner.clone(),
        );
        let error = activate(&GlobalArgs::default(), &service, free())
            .await
            .unwrap_err();
        assert_eq!(error.exit_code(), 3);
        assert_eq!(
            error.to_string(),
            "rsia: daemon is not running; run rsia init to install the service, or rsia service install"
        );
        assert!(runner.calls.lock().unwrap().is_empty());
        assert!(!service.unit_path().exists());
    }

    #[tokio::test]
    async fn a_unit_for_another_root_is_exit_three_with_force_hint() {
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
        let error = activate(&GlobalArgs::default(), &service, free())
            .await
            .unwrap_err();
        assert_eq!(error.exit_code(), 3);
        assert!(
            error.to_string().contains("service install --force"),
            "{error}"
        );
        assert!(runner.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_manager_failure_is_exit_three_with_stderr_and_logs() {
        let home = tempfile::tempdir().unwrap();
        let runner = FakeRunner::default();
        *runner.fail_on.lock().unwrap() =
            Some(("start".to_string(), "manager says no".to_string()));
        let service = fake_service(
            ServiceManager::Systemd,
            home.path(),
            "/tmp/rsia-root",
            [free(), free()],
            runner,
        );
        write_unit(&service);
        let error = activate(&GlobalArgs::default(), &service, free())
            .await
            .unwrap_err();
        assert_eq!(error.exit_code(), 3);
        assert!(error.to_string().contains("manager says no"), "{error}");
        assert!(error.to_string().contains("/tmp/rsia-root/logs"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_timeout_is_exit_three_and_does_not_kill() {
        let home = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let root = data.path().join("root");
        let service = fake_service(
            ServiceManager::Systemd,
            home.path(),
            root.to_str().unwrap(),
            [free()],
            FakeRunner::default(),
        );
        write_unit(&service);
        let error = activate(&GlobalArgs::default(), &service, free())
            .await
            .unwrap_err();
        assert_eq!(error.exit_code(), 3);
        assert!(!root.join("run").join("rsia.sock").exists());
    }

    #[test]
    fn activation_line_names_the_manager_and_label() {
        assert_eq!(
            activation_line(ServiceManager::Launchd, false).as_deref(),
            Some("rsia: started daemon via launchd (com.rsia.daemon)")
        );
        assert_eq!(
            activation_line(ServiceManager::Systemd, false).as_deref(),
            Some("rsia: started daemon via systemd (rsia.service)")
        );
        assert_eq!(activation_line(ServiceManager::Systemd, true), None);
    }

    #[test]
    fn a_missing_unit_maps_to_the_install_hint() {
        let message = activation_error(ServiceError::NotInstalled).to_string();
        assert_eq!(
            message,
            "rsia: daemon is not running; run rsia init to install the service, or rsia service install"
        );
    }
}
