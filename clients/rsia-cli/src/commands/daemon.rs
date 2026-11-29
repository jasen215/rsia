//! `rsia daemon run|start|stop` (spec 42 §3 rule 4, §4).
//!
//! `daemon run --foreground` execs the sibling `rsia-daemon` binary, so the
//! service manager supervises the daemon process itself and the CLI never
//! links the daemon crate. `start` and `stop` only delegate to the installed
//! unit; there is no detached-process fallback.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::json;

use crate::cli::{DaemonCommand, GlobalArgs, OutputMode};
use crate::commands::service::{
    ServiceControl, ServiceError, ServiceManager, cli_error, service_for,
};
use crate::commands::{failure_envelope, success_envelope, write_json};

/// An explicit daemon binary, overriding the sibling-of-`rsia` lookup.
pub const DAEMON_BIN_ENV: &str = "RSIA_DAEMON_BIN";

/// The daemon executable name used for sibling lookup and `PATH`.
pub const DAEMON_BIN_NAME: &str = "rsia-daemon";

/// Run one `daemon` verb and return the process exit code.
pub async fn run(command: DaemonCommand, connection: GlobalArgs) -> u8 {
    match command {
        DaemonCommand::Run { .. } => run_foreground(&connection),
        DaemonCommand::Start => control(&connection, Action::Start).await,
        DaemonCommand::Stop { force } => control(&connection, Action::Stop(force > 0)).await,
    }
}

/// Which lifecycle verb `start`/`stop` map to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Start,
    Stop(bool),
}

/// Resolve the daemon executable: explicit env override, then a sibling of the
/// running `rsia` binary, then `PATH`.
#[must_use]
pub fn resolve_daemon_binary(
    override_path: Option<PathBuf>,
    current_exe: Option<&Path>,
) -> PathBuf {
    if let Some(path) = override_path.filter(|path| !path.as_os_str().is_empty()) {
        return path;
    }
    if let Some(directory) = current_exe.and_then(Path::parent) {
        let sibling = directory.join(DAEMON_BIN_NAME);
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from(DAEMON_BIN_NAME)
}

/// Replace this process with `rsia-daemon --foreground`.
fn run_foreground(connection: &GlobalArgs) -> u8 {
    let binary = resolve_daemon_binary(
        std::env::var_os(DAEMON_BIN_ENV).map(PathBuf::from),
        std::env::current_exe().ok().as_deref(),
    );
    let mut command = Command::new(&binary);
    if let Some(root) = &connection.root {
        command.arg("--root").arg(root);
    }
    if let Some(socket) = &connection.socket {
        command.arg("--socket").arg(socket);
    }
    command.arg("--foreground");
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let error = command.exec();
        eprintln!("cannot start {}: {error}", binary.display());
    }
    #[cfg(not(unix))]
    {
        eprintln!("daemon run is not supported on this platform");
    }
    1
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

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::resolve_daemon_binary;

    #[test]
    fn an_explicit_daemon_binary_wins() {
        let path = resolve_daemon_binary(
            Some("/opt/rsia-daemon".into()),
            Some(Path::new("/bin/rsia")),
        );
        assert_eq!(path, Path::new("/opt/rsia-daemon"));
    }

    #[test]
    fn an_empty_override_is_ignored() {
        let path = resolve_daemon_binary(Some(PathBuf::new()), Some(Path::new("/bin/rsia")));
        assert_eq!(path, Path::new("rsia-daemon"));
    }

    #[test]
    fn a_sibling_daemon_next_to_rsia_is_preferred_over_path() {
        let scratch = tempfile::tempdir().expect("scratch");
        let rsia = scratch.path().join("rsia");
        std::fs::write(&rsia, "").expect("rsia");
        let daemon = scratch.path().join("rsia-daemon");
        std::fs::write(&daemon, "").expect("daemon");
        assert_eq!(resolve_daemon_binary(None, Some(&rsia)), daemon);
    }

    #[test]
    fn without_a_sibling_the_name_is_resolved_on_path() {
        let scratch = tempfile::tempdir().expect("scratch");
        let rsia = scratch.path().join("rsia");
        std::fs::write(&rsia, "").expect("rsia");
        assert_eq!(
            resolve_daemon_binary(None, Some(&rsia)),
            Path::new("rsia-daemon")
        );
    }
}
