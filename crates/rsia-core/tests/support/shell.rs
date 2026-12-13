//! Builders shared by the `shell.exec` tests (spec 52).

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rsia_core::process::lifecycle::GroupKill;
use rsia_core::tools::shell::{
    CapturedStream, CommandCapture, CommandExecutor, CommandPolicy, DenialReason, ExecRequest,
    ExecutionBackend, SandboxCapabilities, ShellAuditEvent, ShellAuditSink, ShellError,
    ShellRequest, StreamCapture,
};

use rsia_core::tools::output::default_policy;
use rsia_extension::tool::output::{RedactionMode, RedactionPolicy, SourceKind};
use rsia_extension::{CancelToken, SeamFuture};
use tempfile::TempDir;

/// A minimal `shell.exec` request carrying only the argv under test.
#[must_use]
pub fn request(argv: &[&str]) -> ShellRequest {
    ShellRequest {
        argv: Some(argv.iter().map(|arg| (*arg).to_owned()).collect()),
        command: None,
        cwd: None,
        timeout_ms: None,
        escalate: None,
    }
}

/// A pure-rule policy whose roots do not exist; classification needs no
/// filesystem and elevation starts disabled.
#[must_use]
pub fn classify_policy() -> CommandPolicy {
    let mut policy = CommandPolicy::new(Vec::new(), Vec::new(), Vec::new());
    policy.capabilities = SandboxCapabilities::files_only_allow();
    policy
}

/// A temporary workspace with one `Rw` root and one `Ro` root.
pub struct Fixture {
    /// Keeps the roots alive for the test.
    pub temp: TempDir,
    /// The read-write root.
    pub rw: PathBuf,
    /// The read-only root.
    pub ro: PathBuf,
    /// A policy matching both roots.
    pub policy: CommandPolicy,
}

/// Creates the standard two-root fixture.
#[must_use]
pub fn fixture() -> Fixture {
    let temp = tempfile::tempdir().expect("temp workspace");
    let rw = temp.path().join("rw");
    let ro = temp.path().join("ro");
    std::fs::create_dir_all(&rw).expect("create rw root");
    std::fs::create_dir_all(&ro).expect("create ro root");
    let mut policy = CommandPolicy::new(
        vec![rw.clone(), ro.clone()],
        vec![rw.clone()],
        vec![ro.clone()],
    );
    policy.capabilities = SandboxCapabilities::files_only_allow();
    Fixture {
        temp,
        rw,
        ro,
        policy,
    }
}

/// A policy rooted at `rw` only.
#[must_use]
pub fn policy_at(rw: &Path) -> CommandPolicy {
    let mut policy = CommandPolicy::new(vec![rw.to_path_buf()], vec![rw.to_path_buf()], Vec::new());
    policy.capabilities = SandboxCapabilities::files_only_allow();
    policy
}

/// An executor that records calls and returns one fixed capture.
#[derive(Default)]
pub struct RecordingExecutor {
    /// Every request, in call order.
    pub calls: Mutex<Vec<ExecRequest>>,
    /// Status returned to the caller.
    pub status: i32,
    /// Stdout tail returned to the caller.
    pub stdout: Vec<u8>,
    /// Stderr tail returned to the caller.
    pub stderr: Vec<u8>,
    /// Whether the capture reports a sandbox denial.
    pub denied: bool,
    /// The denial channel the capture reports, if any.
    pub denial_reason: Option<DenialReason>,
}

impl RecordingExecutor {
    /// A successful executor with the given output.
    #[must_use]
    pub fn new(stdout: &[u8], stderr: &[u8]) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            status: 0,
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
            denied: false,
            denial_reason: None,
        }
    }

    /// The number of calls observed.
    #[must_use]
    pub fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl CommandExecutor for RecordingExecutor {
    fn execute(
        &self,
        request: ExecRequest,
        _cancel: CancelToken,
    ) -> SeamFuture<'_, Result<CommandCapture, ShellError>> {
        self.calls.lock().unwrap().push(request);
        let stdout = captured(&self.stdout, self.stdout.len() as u64);
        let stderr = captured(&self.stderr, self.stderr.len() as u64);
        let status = self.status;
        let denied = self.denied;
        let denial_reason = self.denial_reason;
        Box::pin(async move {
            Ok(CommandCapture {
                status,
                timed_out: false,
                duration_ms: 1,
                stdout,
                stderr,
                denied,
                denial_reason,
                denied_hosts: Vec::new(),
                backend: ExecutionBackend::Process,
                started: true,
                group_kill: GroupKill::Ok,
            })
        })
    }
}

/// An executor that always fails with one error.
pub struct FailingExecutor {
    /// Every request, in call order.
    pub calls: Mutex<Vec<ExecRequest>>,
    /// The failure to return.
    pub error: ShellError,
}

impl FailingExecutor {
    /// A failing executor with the given error.
    #[must_use]
    pub fn new(error: ShellError) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            error,
        }
    }

    /// The number of calls observed.
    #[must_use]
    pub fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl CommandExecutor for FailingExecutor {
    fn execute(
        &self,
        request: ExecRequest,
        _cancel: CancelToken,
    ) -> SeamFuture<'_, Result<CommandCapture, ShellError>> {
        self.calls.lock().unwrap().push(request);
        let error = self.error.clone();
        Box::pin(async move { Err(error) })
    }
}

/// An audit sink that records every event.
#[derive(Default)]
pub struct RecordingAudit {
    /// Events, in record order.
    pub events: Mutex<Vec<ShellAuditEvent>>,
}

impl RecordingAudit {
    /// The recorded events.
    #[must_use]
    pub fn take(&self) -> Vec<ShellAuditEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl ShellAuditSink for RecordingAudit {
    fn record(&self, event: ShellAuditEvent) {
        self.events.lock().unwrap().push(event);
    }
}

/// The redaction policy used by the tool tests.
#[must_use]
pub fn redaction() -> RedactionPolicy {
    default_policy(SourceKind::Terminal, RedactionMode::Mask)
}

fn captured(bytes: &[u8], total: u64) -> CapturedStream {
    let mut capture = StreamCapture::new(usize::MAX);
    capture.push(bytes);
    let mut stream = capture.finish();
    stream.total = total;
    stream
}
