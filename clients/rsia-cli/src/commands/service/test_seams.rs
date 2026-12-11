//! Test seams for the service and activation unit tests.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rsia_client::ClientError;
use rsia_protocol::{ProtocolVersion, V1};

use super::control::Service;
use super::error::ServiceError;
use super::host::{
    CommandRunner, RunOutput, Signaller, SocketState, SocketStateProbe, StateFuture,
};
use super::unit::{ServiceManager, ServicePaths, ServiceSpec};

/// A probe result with nothing listening.
pub(crate) fn free() -> SocketState {
    SocketState::Unreachable
}

/// A probe result with a compatible daemon.
pub(crate) fn occupied() -> SocketState {
    SocketState::Reachable
}

/// A protocol error that must not trigger a start.
pub(crate) fn version_mismatch() -> ClientError {
    ClientError::VersionMismatch {
        client: ProtocolVersion { major: 2, minor: 0 },
        server: Some(ProtocolVersion { major: 1, minor: 0 }),
        supported: V1,
    }
}

/// Records every manager command and can fail one matched command.
#[derive(Clone, Default)]
pub(crate) struct FakeRunner {
    pub calls: Arc<Mutex<Vec<Vec<String>>>>,
    pub fail_on: Arc<Mutex<Option<(String, String)>>>,
}

impl CommandRunner for FakeRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<RunOutput, ServiceError> {
        let mut call = vec![program.to_string()];
        call.extend(args.iter().cloned());
        self.calls.lock().unwrap().push(call);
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

/// Repeats the last simple state once the queue is exhausted.
///
/// An `Incompatible` error is returned once and then degrades to
/// `Unreachable`, because `ClientError` is not cloneable and the activation
/// tests only need one incompatible probe.
#[derive(Clone)]
pub(crate) struct FakeProbe(pub Arc<Mutex<VecDeque<SocketState>>>);

impl SocketStateProbe for FakeProbe {
    fn state(&self) -> StateFuture<'_> {
        Box::pin(async move {
            let mut answers = self.0.lock().unwrap();
            if answers.len() > 1 {
                return answers.pop_front().unwrap();
            }
            if matches!(answers.front(), Some(SocketState::Incompatible(_))) {
                return answers.pop_front().unwrap();
            }
            match answers.front() {
                Some(SocketState::Reachable) => SocketState::Reachable,
                _ => SocketState::Unreachable,
            }
        })
    }
}

/// Records SIGTERM targets.
#[derive(Clone, Default)]
pub(crate) struct FakeSignaller(pub Arc<Mutex<Vec<u32>>>);

impl Signaller for FakeSignaller {
    fn terminate(&self, pid: u32) -> Result<(), ServiceError> {
        self.0.lock().unwrap().push(pid);
        Ok(())
    }
}

/// Build a service over the fakes, rooted at `root` with its unit under `home`.
pub(crate) fn service(
    manager: ServiceManager,
    home: &Path,
    root: &str,
    answers: impl IntoIterator<Item = SocketState>,
    runner: FakeRunner,
) -> Service {
    Service::with_seams(
        ServiceSpec {
            manager,
            binary: PathBuf::from("/opt/rsia/rsia"),
            root: PathBuf::from(root),
            path: "/usr/bin:/bin".into(),
        },
        ServicePaths {
            home: home.to_path_buf(),
            xdg_config_home: None,
            uid: 501,
        },
        Box::new(runner),
        Box::new(FakeProbe(Arc::new(Mutex::new(
            answers.into_iter().collect(),
        )))),
        Box::new(FakeSignaller::default()),
    )
}

/// Write the unit this service's spec renders.
pub(crate) fn write_unit(service: &Service) {
    let path = service.unit_path();
    std::fs::create_dir_all(path.parent().expect("unit has a parent")).unwrap();
    std::fs::write(path, service.render_unit()).unwrap();
}
