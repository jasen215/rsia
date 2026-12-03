//! Service orchestration: status, start, stop, and uninstall (spec 42 §4).
//!
//! [`Service`] holds the spec, the resolved user paths, and one implementation
//! of each effect seam, so tests drive every manager call and socket probe
//! without a real launchd or systemd.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;

use crate::commands::read_lock;

use super::error::ServiceError;
use super::host::{
    CommandRunner, RunOutput, Signaller, SocketProbe, SocketState, SocketStateProbe, SystemRunner,
    SystemSignaller,
};
use super::unit::{SYSTEMD_UNIT, ServiceManager, ServicePaths, ServiceSpec, system_unit_path};

/// How long a start waits for the socket to become reachable.
pub const START_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a stop waits for the socket to disappear.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// How often the wait loop probes the socket.
pub const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// What the manager reports about the unit and its process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStatus {
    pub unit_path: PathBuf,
    pub installed: bool,
    pub running: bool,
}

/// How the unit compares with the one that is already on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitConflict {
    /// No unit file exists.
    Absent,
    /// The file is byte-for-byte what this build would write.
    Identical,
    /// The file exists with other contents.
    Differs,
}

/// Where service-level stderr goes on this platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StderrSink {
    /// launchd writes the process stderr to this file.
    File(PathBuf),
    /// systemd collects the process stderr in the journal.
    Journal(&'static str),
}

/// What `service install` did, for the text and JSON renderers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallReport {
    pub manager: ServiceManager,
    pub unit_path: PathBuf,
    pub root: PathBuf,
    pub logs_dir: PathBuf,
    pub stderr_sink: StderrSink,
    pub linger_hint: Option<String>,
}

/// A boxed control future, so [`ServiceControl`] stays object safe.
pub type ControlFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, ServiceError>> + Send + 'a>>;

/// The manager-facing verbs (spec 42 §3 and §4).
pub trait ServiceControl {
    /// Write the unit, load it, and wait for the daemon socket.
    fn install(&self) -> ControlFuture<'_, InstallReport>;

    /// Start the unit if it is not already running, then wait for the socket.
    fn start(&self) -> ControlFuture<'_, ()>;

    /// Stop the unit; `force` sends SIGKILL first.
    fn stop(&self, force: bool) -> ControlFuture<'_, ()>;

    /// Remove the unit; data under the root is untouched.
    fn uninstall(&self) -> ControlFuture<'_, ()>;

    /// Read the unit and manager state.
    fn status(&self) -> Result<ServiceStatus, ServiceError>;
}

/// One service installation.
pub struct Service {
    spec: ServiceSpec,
    paths: ServicePaths,
    runner: Box<dyn CommandRunner>,
    probe: Box<dyn SocketStateProbe>,
    signaller: Box<dyn Signaller>,
}

impl Service {
    /// Build the production service with the real runner, probe, and signaller.
    #[must_use]
    pub fn system(spec: ServiceSpec, paths: ServicePaths) -> Self {
        let socket = spec.root.join("run").join("rsia.sock");
        Self::with_seams(
            spec,
            paths,
            Box::new(SystemRunner),
            Box::new(SocketProbe { socket }),
            Box::new(SystemSignaller),
        )
    }

    /// Build a service over injected seams.
    #[must_use]
    pub fn with_seams(
        spec: ServiceSpec,
        paths: ServicePaths,
        runner: Box<dyn CommandRunner>,
        probe: Box<dyn SocketStateProbe>,
        signaller: Box<dyn Signaller>,
    ) -> Self {
        Self {
            spec,
            paths,
            runner,
            probe,
            signaller,
        }
    }

    /// The spec this service was built from.
    #[must_use]
    pub fn spec(&self) -> &ServiceSpec {
        &self.spec
    }

    /// The user unit path.
    #[must_use]
    pub fn unit_path(&self) -> PathBuf {
        self.spec.unit_path(&self.paths)
    }

    /// Probe the socket once and classify the result.
    pub async fn socket_state(&self) -> SocketState {
        self.probe.state().await
    }

    /// The user-scope unit text.
    #[must_use]
    pub fn render_unit(&self) -> String {
        self.spec.render()
    }

    /// How the unit on disk compares with the one this build would write.
    ///
    /// # Errors
    ///
    /// [`ServiceError::Io`] or [`ServiceError::PermissionDenied`] when the
    /// unit file cannot be read.
    pub fn unit_conflict(&self) -> Result<UnitConflict, ServiceError> {
        let path = self.unit_path();
        match std::fs::read_to_string(&path) {
            Ok(text) if text == self.render_unit() => Ok(UnitConflict::Identical),
            Ok(_) => Ok(UnitConflict::Differs),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(UnitConflict::Absent),
            Err(error) => Err(io_error(&path, error)),
        }
    }

    /// Whether the installed unit exists, is readable, declares this root, and
    /// has no same-label system unit.
    ///
    /// # Errors
    ///
    /// [`ServiceError::NotInstalled`], [`ServiceError::UnitUnreadable`],
    /// [`ServiceError::UnitTargetsOtherRoot`], or
    /// [`ServiceError::SystemUnitPresent`].
    pub fn validate_installed_unit(&self) -> Result<(), ServiceError> {
        let path = self.unit_path();
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(ServiceError::NotInstalled);
            }
            Err(error) => {
                return Err(ServiceError::UnitUnreadable {
                    path,
                    message: error.to_string(),
                });
            }
        };
        if !self.spec.declares_root(&text) {
            return Err(ServiceError::UnitTargetsOtherRoot {
                path,
                root: self.spec.root.clone(),
            });
        }
        let system = system_unit_path(self.spec.manager);
        if system.exists() {
            return Err(ServiceError::SystemUnitPresent { path: system });
        }
        Ok(())
    }

    async fn install_once(&self) -> Result<InstallReport, ServiceError> {
        if self.probe.state().await.is_occupied() {
            if self.status()?.installed {
                // `stop_once` already waits until the socket disappears.
                self.stop_once(false).await?;
            } else {
                let Some(pid) = read_lock(&self.spec.root).pid else {
                    return Err(ServiceError::AlreadyRunning { pid: None });
                };
                self.signaller.terminate(pid)?;
                if !self.wait_until(false, STOP_TIMEOUT).await {
                    return Err(ServiceError::AlreadyRunning { pid: Some(pid) });
                }
            }
        }
        self.ensure_layout()?;
        self.write_unit()?;
        let report = self.report();
        let stderr = self.load_and_start()?;
        if !self.wait_until(true, START_TIMEOUT).await {
            return Err(ServiceError::StartFailed {
                stderr,
                logs: self.spec.logs_dir(),
            });
        }
        Ok(report)
    }

    async fn start_once(&self) -> Result<(), ServiceError> {
        if self.probe.state().await.is_occupied() {
            return Ok(());
        }
        self.validate_installed_unit()?;
        let stderr = match self.spec.manager {
            ServiceManager::Launchd => {
                let domain = self.launchd_domain();
                let loaded = self
                    .run("launchctl", &["print".to_string(), domain.clone()])?
                    .success;
                if loaded {
                    self.checked("launchctl", &["kickstart".to_string(), domain])?
                } else {
                    let target = format!("gui/{}", self.paths.uid);
                    let bootstrap = [
                        "bootstrap".to_string(),
                        target,
                        self.unit_path().to_string_lossy().into_owned(),
                    ];
                    match self.checked("launchctl", &bootstrap) {
                        Ok(output) => output,
                        Err(error) => {
                            // Another client may have loaded the unit between
                            // our `print` and `bootstrap`; recheck before
                            // reporting the original failure.
                            let loaded_now = self
                                .run("launchctl", &["print".to_string(), domain.clone()])?
                                .success;
                            if loaded_now {
                                self.checked("launchctl", &["kickstart".to_string(), domain])?
                            } else {
                                return Err(error);
                            }
                        }
                    }
                }
                .stderr
            }
            ServiceManager::Systemd => {
                self.checked(
                    "systemctl",
                    &[
                        "--user".to_string(),
                        "start".to_string(),
                        SYSTEMD_UNIT.to_string(),
                    ],
                )?
                .stderr
            }
        };
        if !self.wait_until(true, START_TIMEOUT).await {
            return Err(ServiceError::StartFailed {
                stderr,
                logs: self.spec.logs_dir(),
            });
        }
        Ok(())
    }

    async fn stop_once(&self, force: bool) -> Result<(), ServiceError> {
        if !self.status()?.installed {
            return Err(ServiceError::NotInstalled);
        }
        match self.spec.manager {
            ServiceManager::Launchd => {
                let domain = self.launchd_domain();
                if force {
                    let _ = self.run(
                        "launchctl",
                        &["kill".to_string(), "SIGKILL".to_string(), domain.clone()],
                    )?;
                }
                self.checked("launchctl", &["bootout".to_string(), domain])?;
            }
            ServiceManager::Systemd => {
                if force {
                    let _ = self.run(
                        "systemctl",
                        &[
                            "--user".to_string(),
                            "kill".to_string(),
                            "-s".to_string(),
                            "SIGKILL".to_string(),
                            SYSTEMD_UNIT.to_string(),
                        ],
                    )?;
                }
                self.checked(
                    "systemctl",
                    &[
                        "--user".to_string(),
                        "stop".to_string(),
                        SYSTEMD_UNIT.to_string(),
                    ],
                )?;
            }
        }
        if !self.wait_until(false, STOP_TIMEOUT).await {
            return Err(ServiceError::AlreadyRunning {
                pid: read_lock(&self.spec.root).pid,
            });
        }
        Ok(())
    }

    async fn uninstall_once(&self) -> Result<(), ServiceError> {
        let status = self.status()?;
        if !status.installed {
            return Ok(());
        }
        if status.running {
            self.stop_once(false).await?;
        }
        match self.spec.manager {
            ServiceManager::Launchd => {
                let domain = self.launchd_domain();
                let _ = self.run("launchctl", &["bootout".to_string(), domain])?;
            }
            ServiceManager::Systemd => {
                let _ = self.run(
                    "systemctl",
                    &[
                        "--user".to_string(),
                        "disable".to_string(),
                        SYSTEMD_UNIT.to_string(),
                    ],
                )?;
            }
        }
        match std::fs::remove_file(&status.unit_path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(ServiceError::Io {
                    path: status.unit_path,
                    message: error.to_string(),
                });
            }
        }
        if self.spec.manager == ServiceManager::Systemd {
            let _ = self.run(
                "systemctl",
                &["--user".to_string(), "daemon-reload".to_string()],
            )?;
        }
        Ok(())
    }

    fn read_status(&self) -> Result<ServiceStatus, ServiceError> {
        let unit_path = self.unit_path();
        let installed = unit_path.exists();
        let running = if installed {
            match self.spec.manager {
                ServiceManager::Launchd => {
                    let domain = self.launchd_domain();
                    self.run("launchctl", &["print".to_string(), domain])?
                        .success
                }
                ServiceManager::Systemd => {
                    self.run(
                        "systemctl",
                        &[
                            "--user".to_string(),
                            "is-active".to_string(),
                            SYSTEMD_UNIT.to_string(),
                        ],
                    )?
                    .success
                }
            }
        } else {
            false
        };
        Ok(ServiceStatus {
            unit_path,
            installed,
            running,
        })
    }

    /// Poll until the socket matches `want` or `budget` expires.
    async fn wait_until(&self, want: bool, budget: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            if self.probe.state().await.is_occupied() == want {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    fn launchd_domain(&self) -> String {
        format!("gui/{}/{}", self.paths.uid, self.spec.manager.label())
    }

    fn ensure_layout(&self) -> Result<(), ServiceError> {
        ensure_dir(&self.spec.root, 0o700)?;
        ensure_dir(&self.spec.logs_dir(), 0o700)
    }

    fn write_unit(&self) -> Result<(), ServiceError> {
        let path = self.unit_path();
        if let Some(parent) = path.parent() {
            ensure_dir(parent, 0o755)?;
        }
        std::fs::write(&path, self.render_unit()).map_err(|error| io_error(&path, error))?;
        set_mode(&path, 0o600)
    }

    fn load_and_start(&self) -> Result<String, ServiceError> {
        match self.spec.manager {
            ServiceManager::Launchd => {
                let domain = self.launchd_domain();
                let _ = self.run("launchctl", &["bootout".to_string(), domain])?;
                self.checked(
                    "launchctl",
                    &[
                        "bootstrap".to_string(),
                        format!("gui/{}", self.paths.uid),
                        self.unit_path().to_string_lossy().into_owned(),
                    ],
                )
                .map(|output| output.stderr)
            }
            ServiceManager::Systemd => {
                self.checked(
                    "systemctl",
                    &["--user".to_string(), "daemon-reload".to_string()],
                )?;
                self.checked(
                    "systemctl",
                    &[
                        "--user".to_string(),
                        "enable".to_string(),
                        "--now".to_string(),
                        SYSTEMD_UNIT.to_string(),
                    ],
                )
                .map(|output| output.stderr)
            }
        }
    }

    fn report(&self) -> InstallReport {
        InstallReport {
            manager: self.spec.manager,
            unit_path: self.unit_path(),
            root: self.spec.root.clone(),
            logs_dir: self.spec.logs_dir(),
            stderr_sink: stderr_sink_for(&self.spec),
            linger_hint: self.linger_hint(),
        }
    }

    fn linger_hint(&self) -> Option<String> {
        if self.spec.manager != ServiceManager::Systemd {
            return None;
        }
        let uid = self.paths.uid.to_string();
        let args = vec![
            "show-user".to_string(),
            uid.clone(),
            "--property=Linger".to_string(),
        ];
        match self.runner.run("loginctl", &args) {
            Ok(output) if output.success && output.stdout.contains("Linger=yes") => None,
            _ => Some(format!(
                "run `loginctl enable-linger {uid}` to keep the daemon running after logout"
            )),
        }
    }

    fn run(&self, program: &str, args: &[String]) -> Result<RunOutput, ServiceError> {
        self.runner.run(program, args)
    }

    fn checked(&self, program: &str, args: &[String]) -> Result<RunOutput, ServiceError> {
        let output = self.run(program, args)?;
        if output.success {
            return Ok(output);
        }
        Err(ServiceError::ManagerFailed {
            command: format!("{program} {}", args.join(" ")),
            stderr: output.stderr,
            logs: self.spec.logs_dir(),
        })
    }
}

impl ServiceControl for Service {
    fn install(&self) -> ControlFuture<'_, InstallReport> {
        Box::pin(self.install_once())
    }

    fn start(&self) -> ControlFuture<'_, ()> {
        Box::pin(self.start_once())
    }

    fn stop(&self, force: bool) -> ControlFuture<'_, ()> {
        Box::pin(self.stop_once(force))
    }

    fn uninstall(&self) -> ControlFuture<'_, ()> {
        Box::pin(self.uninstall_once())
    }

    fn status(&self) -> Result<ServiceStatus, ServiceError> {
        self.read_status()
    }
}

/// The stderr sink for one spec.
#[must_use]
pub fn stderr_sink_for(spec: &ServiceSpec) -> StderrSink {
    match spec.manager {
        ServiceManager::Launchd => StderrSink::File(spec.stderr_path()),
        ServiceManager::Systemd => StderrSink::Journal("journalctl --user -u rsia"),
    }
}

fn io_error(path: &Path, error: std::io::Error) -> ServiceError {
    let message = error.to_string();
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        ServiceError::PermissionDenied {
            path: path.to_path_buf(),
            message,
        }
    } else {
        ServiceError::Io {
            path: path.to_path_buf(),
            message,
        }
    }
}

fn ensure_dir(path: &Path, mode: u32) -> Result<(), ServiceError> {
    let existed = path.exists();
    std::fs::create_dir_all(path).map_err(|error| io_error(path, error))?;
    if existed {
        Ok(())
    } else {
        set_mode(path, mode)
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), ServiceError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|error| io_error(path, error))
}

/// A platform without Unix modes has nothing to narrow.
#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), ServiceError> {
    Ok(())
}
