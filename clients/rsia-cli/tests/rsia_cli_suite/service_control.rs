#![allow(dead_code, unused_imports)]
//! Manager commands, status, stop, and uninstall under injected seams.

#![cfg(unix)]

use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_cli::commands::service::{
    CommandRunner, RunOutput, START_TIMEOUT, STOP_TIMEOUT, Service, ServiceControl, ServiceError,
    ServiceManager, ServicePaths, ServiceSpec, Signaller, SocketState, SocketStateProbe,
    StateFuture, UnitConflict,
};

#[derive(Clone, Default)]
struct FakeRunner {
    calls: Arc<Mutex<Vec<Vec<String>>>>,
    active: Arc<Mutex<bool>>,
    fail_on: Arc<Mutex<Option<(String, String)>>>,
}

impl CommandRunner for FakeRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<RunOutput, ServiceError> {
        let mut call = vec![program.to_string()];
        call.extend(args.iter().cloned());
        self.calls.lock().unwrap().push(call);
        if args.iter().any(|arg| arg == "is-active" || arg == "print") {
            let active = *self.active.lock().unwrap();
            return Ok(RunOutput {
                success: active,
                stdout: String::new(),
                stderr: String::new(),
            });
        }
        if let Some((needle, stderr)) = self.fail_on.lock().unwrap().as_ref()
            && args.iter().any(|arg| arg == needle)
        {
            return Ok(RunOutput {
                success: false,
                stdout: String::new(),
                stderr: stderr.clone(),
            });
        }
        Ok(RunOutput {
            success: true,
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

/// A runner that returns queued replies matched by an argument needle.
#[derive(Clone, Default)]
struct ScriptedRunner {
    calls: Arc<Mutex<Vec<Vec<String>>>>,
    responses: Arc<Mutex<VecDeque<(String, bool, String)>>>,
    always: Arc<Mutex<Vec<(String, bool, String)>>>,
    reachable: Option<(String, Arc<AtomicBool>)>,
}

impl ScriptedRunner {
    fn queue(&self, needle: &str, success: bool, stderr: &str) {
        self.responses
            .lock()
            .unwrap()
            .push_back((needle.to_string(), success, stderr.to_string()));
    }

    fn always(&self, needle: &str, success: bool, stderr: &str) {
        self.always
            .lock()
            .unwrap()
            .push((needle.to_string(), success, stderr.to_string()));
    }

    fn reachable_after(&mut self, needle: &str, flag: Arc<AtomicBool>) {
        self.reachable = Some((needle.to_string(), flag));
    }
}

impl CommandRunner for ScriptedRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<RunOutput, ServiceError> {
        let mut call = vec![program.to_string()];
        call.extend(args.iter().cloned());
        self.calls.lock().unwrap().push(call);
        let output = {
            let mut responses = self.responses.lock().unwrap();
            let index = responses
                .iter()
                .position(|(needle, _, _)| args.iter().any(|arg| arg == needle));
            if let Some(index) = index {
                let (_, success, stderr) = responses.remove(index).unwrap();
                RunOutput {
                    success,
                    stdout: String::new(),
                    stderr,
                }
            } else {
                let fallback = self
                    .always
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(needle, _, _)| args.iter().any(|arg| arg == needle))
                    .map(|(_, success, stderr)| (*success, stderr.clone()));
                match fallback {
                    Some((success, stderr)) => RunOutput {
                        success,
                        stdout: String::new(),
                        stderr,
                    },
                    None => RunOutput {
                        success: true,
                        stdout: String::new(),
                        stderr: String::new(),
                    },
                }
            }
        };
        if output.success
            && let Some((needle, flag)) = &self.reachable
            && args.iter().any(|arg| arg == needle)
        {
            flag.store(true, Ordering::SeqCst);
        }
        Ok(output)
    }
}

#[derive(Clone)]
struct FakeProbe(Arc<Mutex<VecDeque<SocketState>>>);

impl SocketStateProbe for FakeProbe {
    fn state(&self) -> StateFuture<'_> {
        Box::pin(async move {
            let mut answers = self.0.lock().unwrap();
            // Take the next answer; once exhausted, repeat the last one so
            // "stopped" stays stopped and "started" stays started.
            if answers.len() > 1 {
                answers.pop_front().unwrap()
            } else {
                answers
                    .front()
                    .map_or(SocketState::Unreachable, |state| match state {
                        SocketState::Reachable => SocketState::Reachable,
                        SocketState::Incompatible(_) => {
                            panic!("FakeProbe cannot repeat an Incompatible error")
                        }
                        SocketState::Unreachable => SocketState::Unreachable,
                    })
            }
        })
    }
}

#[derive(Clone)]
struct FlagProbe(Arc<AtomicBool>);

impl SocketStateProbe for FlagProbe {
    fn state(&self) -> StateFuture<'_> {
        Box::pin(async move {
            if self.0.load(Ordering::SeqCst) {
                SocketState::Reachable
            } else {
                SocketState::Unreachable
            }
        })
    }
}

fn count(calls: &[Vec<String>], needle: &str) -> usize {
    calls
        .iter()
        .filter(|call| call.iter().any(|arg| arg == needle))
        .count()
}

fn assert_no_kill_flag(calls: &[Vec<String>]) {
    assert!(
        calls.iter().all(|call| !call.iter().any(|arg| arg == "-k")),
        "{calls:?}"
    );
}

fn occupied() -> SocketState {
    SocketState::Reachable
}

fn free() -> SocketState {
    SocketState::Unreachable
}

#[derive(Clone, Default)]
struct FakeSignaller(Arc<Mutex<Vec<u32>>>);

impl Signaller for FakeSignaller {
    fn terminate(&self, pid: u32) -> Result<(), ServiceError> {
        self.0.lock().unwrap().push(pid);
        Ok(())
    }
}

fn spec(manager: ServiceManager) -> ServiceSpec {
    ServiceSpec {
        manager,
        binary: "/opt/rsia/rsia".into(),
        root: "/tmp/rsia-svc/root".into(),
        path: "/usr/bin:/bin".into(),
    }
}

fn paths(home: &Path) -> ServicePaths {
    ServicePaths {
        home: home.to_path_buf(),
        xdg_config_home: None,
        uid: 501,
    }
}

fn service(
    manager: ServiceManager,
    home: &Path,
    answers: impl IntoIterator<Item = SocketState>,
    runner: FakeRunner,
    signaller: FakeSignaller,
) -> Service {
    Service::with_seams(
        spec(manager),
        paths(home),
        Box::new(runner),
        Box::new(FakeProbe(Arc::new(Mutex::new(
            answers.into_iter().collect(),
        )))),
        Box::new(signaller),
    )
}

fn write_unit(service: &Service) {
    let path = service.unit_path();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, service.render_unit()).unwrap();
}

#[tokio::test]
async fn status_reports_installed_and_running() {
    let home = tempfile::tempdir().unwrap();
    let runner = FakeRunner::default();
    *runner.active.lock().unwrap() = true;
    let service = service(
        ServiceManager::Systemd,
        home.path(),
        [occupied()],
        runner,
        FakeSignaller::default(),
    );
    write_unit(&service);
    let status = ServiceControl::status(&service).unwrap();
    assert!(status.installed && status.running);
    assert!(status.unit_path.ends_with("rsia.service"));
}

#[tokio::test]
async fn status_without_a_unit_does_not_call_the_manager() {
    let home = tempfile::tempdir().unwrap();
    let runner = FakeRunner::default();
    let service = service(
        ServiceManager::Launchd,
        home.path(),
        [occupied()],
        runner.clone(),
        FakeSignaller::default(),
    );
    let status = ServiceControl::status(&service).unwrap();
    assert!(!status.installed && !status.running);
    assert!(runner.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn start_without_a_unit_is_not_installed() {
    let home = tempfile::tempdir().unwrap();
    let service = service(
        ServiceManager::Systemd,
        home.path(),
        [free()],
        FakeRunner::default(),
        FakeSignaller::default(),
    );
    let error = ServiceControl::start(&service).await.unwrap_err();
    assert!(matches!(error, ServiceError::NotInstalled));
    assert_eq!(error.exit_code(), 3);
}

#[tokio::test]
async fn start_with_an_occupied_socket_does_not_call_the_manager() {
    let home = tempfile::tempdir().unwrap();
    let runner = FakeRunner::default();
    let service = service(
        ServiceManager::Systemd,
        home.path(),
        [occupied()],
        runner.clone(),
        FakeSignaller::default(),
    );
    write_unit(&service);
    ServiceControl::start(&service).await.unwrap();
    assert!(runner.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn start_with_an_occupied_socket_and_no_unit_succeeds() {
    let home = tempfile::tempdir().unwrap();
    let runner = FakeRunner::default();
    let service = service(
        ServiceManager::Systemd,
        home.path(),
        [occupied()],
        runner.clone(),
        FakeSignaller::default(),
    );
    ServiceControl::start(&service).await.unwrap();
    assert!(runner.calls.lock().unwrap().is_empty());
    assert!(!service.unit_path().exists());
}

#[tokio::test]
async fn systemd_start_never_runs_the_launchd_loop() {
    let home = tempfile::tempdir().unwrap();
    let runner = FakeRunner::default();
    let service = service(
        ServiceManager::Systemd,
        home.path(),
        [free(), occupied()],
        runner.clone(),
        FakeSignaller::default(),
    );
    write_unit(&service);
    ServiceControl::start(&service).await.unwrap();
    let calls = runner.calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![vec![
            "systemctl".to_string(),
            "--user".to_string(),
            "start".to_string(),
            "rsia.service".to_string()
        ]],
        "{calls:?}"
    );
}

#[test]
fn the_budgets_match_the_contract() {
    assert_eq!(START_TIMEOUT, Duration::from_secs(30));
    assert_eq!(STOP_TIMEOUT, Duration::from_secs(10));
}

fn launchd_service_with(
    home: &Path,
    probe: Box<dyn SocketStateProbe>,
    runner: ScriptedRunner,
) -> Service {
    Service::with_seams(
        spec(ServiceManager::Launchd),
        paths(home),
        Box::new(runner),
        probe,
        Box::new(FakeSignaller::default()),
    )
}

fn launchd_service(home: &Path, probe: FakeProbe, runner: ScriptedRunner) -> Service {
    launchd_service_with(home, Box::new(probe), runner)
}

fn scripted_probe(answers: impl IntoIterator<Item = SocketState>) -> FakeProbe {
    FakeProbe(Arc::new(Mutex::new(answers.into_iter().collect())))
}

#[tokio::test(start_paused = true)]
async fn start_reloads_after_the_bootout_window() {
    let home = tempfile::tempdir().unwrap();
    let reachable = Arc::new(AtomicBool::new(false));
    let mut runner = ScriptedRunner::default();
    runner.reachable_after("bootstrap", Arc::clone(&reachable));
    runner.queue("print", true, "");
    runner.queue("kickstart", true, "");
    runner.queue("print", false, "");
    runner.queue("bootstrap", true, "");
    let service = launchd_service_with(
        home.path(),
        Box::new(FlagProbe(Arc::clone(&reachable))),
        runner.clone(),
    );
    write_unit(&service);
    ServiceControl::start(&service).await.unwrap();
    let calls = runner.calls.lock().unwrap().clone();
    assert_eq!(count(&calls, "kickstart"), 1, "{calls:?}");
    assert_eq!(count(&calls, "bootstrap"), 1, "{calls:?}");
    assert_no_kill_flag(&calls);
}

#[tokio::test(start_paused = true)]
async fn start_bootstraps_a_missing_job_and_waits_for_the_socket() {
    let home = tempfile::tempdir().unwrap();
    let reachable = Arc::new(AtomicBool::new(false));
    let mut runner = ScriptedRunner::default();
    runner.reachable_after("bootstrap", Arc::clone(&reachable));
    runner.queue("print", false, "");
    runner.queue("bootstrap", true, "");
    let service = launchd_service_with(
        home.path(),
        Box::new(FlagProbe(Arc::clone(&reachable))),
        runner.clone(),
    );
    write_unit(&service);
    ServiceControl::start(&service).await.unwrap();
    let calls = runner.calls.lock().unwrap().clone();
    assert_eq!(count(&calls, "bootstrap"), 1, "{calls:?}");
    assert_eq!(count(&calls, "kickstart"), 0, "{calls:?}");
}

#[tokio::test(start_paused = true)]
async fn start_retries_a_job_that_never_appears_within_the_budget() {
    let home = tempfile::tempdir().unwrap();
    let reachable = Arc::new(AtomicBool::new(false));
    let runner = ScriptedRunner::default();
    runner.always("print", false, "");
    let service = launchd_service_with(home.path(), Box::new(FlagProbe(reachable)), runner.clone());
    write_unit(&service);
    let started = tokio::time::Instant::now();
    let error = ServiceControl::start(&service).await.unwrap_err();
    assert!(matches!(error, ServiceError::StartFailed { .. }), "{error}");
    assert_eq!(started.elapsed(), START_TIMEOUT);
    let calls = runner.calls.lock().unwrap().clone();
    let bootstraps = count(&calls, "bootstrap");
    // One initial attempt plus at most one reload per retry interval.
    assert!((2..=31).contains(&bootstraps), "{bootstraps}: {calls:?}");
    assert_eq!(count(&calls, "kickstart"), 0, "{calls:?}");
}

#[tokio::test]
async fn start_kickstarts_a_loaded_job_without_the_kill_flag() {
    let home = tempfile::tempdir().unwrap();
    let runner = ScriptedRunner::default();
    runner.queue("print", true, "");
    let service = launchd_service(
        home.path(),
        scripted_probe([free(), free(), occupied()]),
        runner.clone(),
    );
    write_unit(&service);
    ServiceControl::start(&service).await.unwrap();
    let calls = runner.calls.lock().unwrap().clone();
    assert!(
        calls.contains(&vec![
            "launchctl".into(),
            "kickstart".into(),
            "gui/501/com.rsia.daemon".into()
        ]),
        "{calls:?}"
    );
    assert_no_kill_flag(&calls);
    assert_eq!(count(&calls, "kickstart"), 1, "{calls:?}");
    assert_eq!(count(&calls, "bootstrap"), 0, "{calls:?}");
}

#[tokio::test]
async fn a_bootstrap_race_rechecks_and_kickstarts() {
    let home = tempfile::tempdir().unwrap();
    let reachable = Arc::new(AtomicBool::new(false));
    let mut runner = ScriptedRunner::default();
    runner.reachable_after("kickstart", Arc::clone(&reachable));
    runner.queue("print", false, "");
    runner.queue("bootstrap", false, "already bootstrapped");
    runner.queue("print", true, "");
    let service = launchd_service_with(home.path(), Box::new(FlagProbe(reachable)), runner.clone());
    write_unit(&service);
    ServiceControl::start(&service).await.unwrap();
    let calls = runner.calls.lock().unwrap().clone();
    assert_eq!(count(&calls, "bootstrap"), 1, "{calls:?}");
    assert_eq!(count(&calls, "kickstart"), 1, "{calls:?}");
    assert_no_kill_flag(&calls);
}

#[tokio::test]
async fn a_failed_bootstrap_without_a_loaded_job_is_reported() {
    let home = tempfile::tempdir().unwrap();
    let runner = ScriptedRunner::default();
    runner.queue("print", false, "");
    runner.queue("bootstrap", false, "load failed");
    runner.queue("print", false, "");
    let service = launchd_service(home.path(), scripted_probe([free()]), runner.clone());
    write_unit(&service);
    let error = ServiceControl::start(&service).await.unwrap_err();
    assert!(matches!(error, ServiceError::ManagerFailed { .. }));
    assert!(error.to_string().contains("load failed"), "{error}");
    let calls = runner.calls.lock().unwrap().clone();
    assert_eq!(count(&calls, "bootstrap"), 1, "{calls:?}");
    assert_eq!(count(&calls, "print"), 2, "{calls:?}");
}

#[tokio::test(start_paused = true)]
async fn start_waits_for_the_socket_within_the_start_budget() {
    let home = tempfile::tempdir().unwrap();
    let runner = ScriptedRunner::default();
    runner.always("print", true, "");
    let service = launchd_service(home.path(), scripted_probe([free()]), runner.clone());
    write_unit(&service);
    let started = tokio::time::Instant::now();
    let error = ServiceControl::start(&service).await.unwrap_err();
    assert!(matches!(error, ServiceError::StartFailed { .. }));
    assert_eq!(started.elapsed(), START_TIMEOUT);
    let calls = runner.calls.lock().unwrap().clone();
    assert_eq!(count(&calls, "kickstart"), 1, "{calls:?}");
    assert_eq!(count(&calls, "bootstrap"), 0, "{calls:?}");
    // One initial print plus one per retry interval before the deadline.
    assert_eq!(count(&calls, "print"), 30, "{calls:?}");
}

#[tokio::test(start_paused = true)]
async fn stop_uses_the_stop_budget() {
    let home = tempfile::tempdir().unwrap();
    let runner = FakeRunner::default();
    let service = service(
        ServiceManager::Systemd,
        home.path(),
        [occupied()],
        runner,
        FakeSignaller::default(),
    );
    write_unit(&service);
    let stopped = tokio::time::Instant::now();
    let error = ServiceControl::stop(&service, false).await.unwrap_err();
    assert!(matches!(error, ServiceError::AlreadyRunning { .. }));
    assert_eq!(stopped.elapsed(), STOP_TIMEOUT);
}

#[tokio::test]
async fn systemd_stop_calls_stop_and_waits_for_the_socket() {
    let home = tempfile::tempdir().unwrap();
    let runner = FakeRunner::default();
    *runner.active.lock().unwrap() = true;
    let service = service(
        ServiceManager::Systemd,
        home.path(),
        [free()],
        runner.clone(),
        FakeSignaller::default(),
    );
    write_unit(&service);
    ServiceControl::stop(&service, false).await.unwrap();
    let calls = runner.calls.lock().unwrap().clone();
    assert!(
        calls.contains(&vec![
            "systemctl".into(),
            "--user".into(),
            "stop".into(),
            "rsia.service".into()
        ]),
        "{calls:?}"
    );
}

#[tokio::test]
async fn stop_force_sends_sigkill_before_stop() {
    let home = tempfile::tempdir().unwrap();
    let runner = FakeRunner::default();
    *runner.active.lock().unwrap() = true;
    let service = service(
        ServiceManager::Systemd,
        home.path(),
        [free()],
        runner.clone(),
        FakeSignaller::default(),
    );
    write_unit(&service);
    ServiceControl::stop(&service, true).await.unwrap();
    let calls = runner.calls.lock().unwrap().clone();
    let kill = calls
        .iter()
        .position(|call| call.iter().any(|arg| arg == "SIGKILL"))
        .expect("sigkill first");
    let stop = calls
        .iter()
        .position(|call| call.iter().any(|arg| arg == "stop"))
        .expect("stop after");
    assert!(kill < stop, "{calls:?}");
}

#[tokio::test]
async fn uninstall_is_idempotent_and_keeps_the_root() {
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("root");
    std::fs::create_dir_all(root.join("logs")).unwrap();
    std::fs::write(root.join("config.toml"), "x").unwrap();
    let runner = FakeRunner::default();
    *runner.active.lock().unwrap() = true;
    let service = Service::with_seams(
        ServiceSpec {
            manager: ServiceManager::Launchd,
            binary: "/opt/rsia/rsia".into(),
            root: root.clone(),
            path: "/usr/bin:/bin".into(),
        },
        paths(home.path()),
        Box::new(runner.clone()),
        Box::new(FakeProbe(Arc::new(Mutex::new(VecDeque::from([free()]))))),
        Box::new(FakeSignaller::default()),
    );
    write_unit(&service);
    ServiceControl::uninstall(&service).await.unwrap();
    assert!(!service.unit_path().exists());
    assert!(root.join("config.toml").exists());
    let calls_after_first = runner.calls.lock().unwrap().len();
    ServiceControl::uninstall(&service).await.unwrap();
    assert_eq!(
        runner.calls.lock().unwrap().len(),
        calls_after_first,
        "second uninstall is a no-op"
    );
}

#[tokio::test]
async fn a_manager_failure_reports_raw_stderr() {
    let home = tempfile::tempdir().unwrap();
    let runner = FakeRunner::default();
    *runner.fail_on.lock().unwrap() = Some(("stop".into(), "systemctl: failed to stop".into()));
    let service = service(
        ServiceManager::Systemd,
        home.path(),
        [occupied()],
        runner,
        FakeSignaller::default(),
    );
    write_unit(&service);
    let error = ServiceControl::stop(&service, false).await.unwrap_err();
    let text = error.to_string();
    assert!(text.contains("systemctl: failed to stop"), "{text}");
    assert_eq!(error.exit_code(), 1);
}

#[tokio::test]
async fn install_writes_the_unit_and_the_logs_dir() {
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("root");
    let runner = FakeRunner::default();
    let service = Service::with_seams(
        ServiceSpec {
            manager: ServiceManager::Systemd,
            binary: "/opt/rsia/rsia".into(),
            root: root.clone(),
            path: "/usr/bin:/bin".into(),
        },
        paths(home.path()),
        Box::new(runner.clone()),
        Box::new(FakeProbe(Arc::new(Mutex::new(VecDeque::from([
            free(),
            occupied(),
        ]))))),
        Box::new(FakeSignaller::default()),
    );
    let report = ServiceControl::install(&service).await.unwrap();
    assert_eq!(report.unit_path, service.unit_path());
    assert_eq!(
        std::fs::read_to_string(report.unit_path).unwrap(),
        service.render_unit()
    );
    assert!(root.join("logs").is_dir());
    use std::os::unix::fs::PermissionsExt;
    let unit_mode = std::fs::metadata(service.unit_path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let logs_mode = std::fs::metadata(root.join("logs"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(unit_mode, 0o600);
    assert_eq!(logs_mode, 0o700);
}

#[tokio::test]
async fn install_stops_a_running_service_first() {
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("root");
    let runner = FakeRunner::default();
    *runner.active.lock().unwrap() = true;
    let service = Service::with_seams(
        ServiceSpec {
            manager: ServiceManager::Systemd,
            binary: "/opt/rsia/rsia".into(),
            root: root.clone(),
            path: "/usr/bin:/bin".into(),
        },
        paths(home.path()),
        Box::new(runner.clone()),
        Box::new(FakeProbe(Arc::new(Mutex::new(VecDeque::from([
            occupied(),
            free(),
            occupied(),
        ]))))),
        Box::new(FakeSignaller::default()),
    );
    write_unit(&service);
    ServiceControl::install(&service).await.unwrap();
    let calls = runner.calls.lock().unwrap().clone();
    let stop = calls
        .iter()
        .position(|call| call.iter().any(|arg| arg == "stop"))
        .expect("stop");
    let enable = calls
        .iter()
        .position(|call| call.iter().any(|arg| arg == "enable"))
        .expect("enable");
    assert!(stop < enable, "{calls:?}");
}

#[tokio::test]
async fn install_terminates_an_unmanaged_daemon_by_lock_pid() {
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    std::fs::write(data.path().join("daemon.lock"), r#"{"pid": 4242}"#).unwrap();
    let signaller = FakeSignaller::default();
    let service = Service::with_seams(
        ServiceSpec {
            manager: ServiceManager::Launchd,
            binary: "/opt/rsia/rsia".into(),
            root: data.path().to_path_buf(),
            path: "/usr/bin:/bin".into(),
        },
        paths(home.path()),
        Box::new(FakeRunner::default()),
        Box::new(FakeProbe(Arc::new(Mutex::new(VecDeque::from([
            occupied(),
            free(),
            occupied(),
        ]))))),
        Box::new(signaller.clone()),
    );
    ServiceControl::install(&service).await.unwrap();
    assert_eq!(*signaller.0.lock().unwrap(), vec![4242]);
}

#[tokio::test(start_paused = true)]
async fn install_reports_a_daemon_it_cannot_stop() {
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let service = Service::with_seams(
        ServiceSpec {
            manager: ServiceManager::Launchd,
            binary: "/opt/rsia/rsia".into(),
            root: data.path().to_path_buf(),
            path: "/usr/bin:/bin".into(),
        },
        paths(home.path()),
        Box::new(FakeRunner::default()),
        Box::new(FakeProbe(Arc::new(Mutex::new(VecDeque::from(
            [occupied()],
        ))))),
        Box::new(FakeSignaller::default()),
    );
    let error = ServiceControl::install(&service).await.unwrap_err();
    assert!(
        matches!(error, ServiceError::AlreadyRunning { .. }),
        "{error}"
    );
    assert!(!service.unit_path().exists());
}

#[tokio::test(start_paused = true)]
async fn install_keeps_the_unit_when_the_daemon_never_answers() {
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let service = Service::with_seams(
        ServiceSpec {
            manager: ServiceManager::Systemd,
            binary: "/opt/rsia/rsia".into(),
            root: data.path().join("root"),
            path: "/usr/bin:/bin".into(),
        },
        paths(home.path()),
        Box::new(FakeRunner::default()),
        Box::new(FakeProbe(Arc::new(Mutex::new(VecDeque::from([free()]))))),
        Box::new(FakeSignaller::default()),
    );
    let error = ServiceControl::install(&service).await.unwrap_err();
    assert!(matches!(error, ServiceError::StartFailed { .. }), "{error}");
    assert!(
        service.unit_path().exists(),
        "the unit is kept for diagnosis"
    );
}

#[tokio::test]
async fn a_different_unit_is_a_conflict_and_an_identical_one_is_not() {
    let home = tempfile::tempdir().unwrap();
    let runner = FakeRunner::default();
    let service = service(
        ServiceManager::Launchd,
        home.path(),
        [free()],
        runner,
        FakeSignaller::default(),
    );
    assert!(matches!(
        service.unit_conflict().unwrap(),
        UnitConflict::Absent
    ));
    write_unit(&service);
    assert!(matches!(
        service.unit_conflict().unwrap(),
        UnitConflict::Identical
    ));
    std::fs::write(service.unit_path(), "other").unwrap();
    assert!(matches!(
        service.unit_conflict().unwrap(),
        UnitConflict::Differs
    ));
}

#[test]
fn a_missing_unit_is_not_installed() {
    let home = tempfile::tempdir().unwrap();
    let service = service(
        ServiceManager::Systemd,
        home.path(),
        [free()],
        FakeRunner::default(),
        FakeSignaller::default(),
    );
    assert!(matches!(
        service.validate_installed_unit(),
        Err(ServiceError::NotInstalled)
    ));
}

#[test]
fn a_unit_declaring_another_root_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let service = service(
        ServiceManager::Systemd,
        home.path(),
        [free()],
        FakeRunner::default(),
        FakeSignaller::default(),
    );
    let foreign = ServiceSpec {
        root: "/tmp/other-root".into(),
        ..service.spec().clone()
    };
    let path = service.unit_path();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, foreign.render()).unwrap();
    let error = service.validate_installed_unit().unwrap_err();
    assert!(matches!(error, ServiceError::UnitTargetsOtherRoot { .. }));
    assert!(error.to_string().contains("service install --force"));
}

#[test]
fn an_unreadable_unit_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let service = service(
        ServiceManager::Systemd,
        home.path(),
        [free()],
        FakeRunner::default(),
        FakeSignaller::default(),
    );
    std::fs::create_dir_all(service.unit_path()).unwrap();
    let error = service.validate_installed_unit().unwrap_err();
    assert!(matches!(error, ServiceError::UnitUnreadable { .. }));
    assert!(error.to_string().contains("service install --force"));
}

#[tokio::test]
async fn start_refuses_a_unit_for_another_root() {
    let home = tempfile::tempdir().unwrap();
    let runner = FakeRunner::default();
    let service = service(
        ServiceManager::Systemd,
        home.path(),
        [free()],
        runner.clone(),
        FakeSignaller::default(),
    );
    let foreign = ServiceSpec {
        root: "/tmp/other-root".into(),
        ..service.spec().clone()
    };
    write_unit(&service);
    std::fs::write(service.unit_path(), foreign.render()).unwrap();
    let error = ServiceControl::start(&service).await.unwrap_err();
    assert!(matches!(error, ServiceError::UnitTargetsOtherRoot { .. }));
    assert!(runner.calls.lock().unwrap().is_empty());
}
