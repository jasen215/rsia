// Included into the integration support module and the provider's unit tests.
// The caller supplies the shared shell types and capture imports.

/// An executor that records calls and returns one fixed capture.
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
    /// Whether the capture reports a deadline stop.
    pub timed_out: bool,
    /// The hosts the proxy refused.
    pub denied_hosts: Vec<String>,
    /// Whether each stream reports a capture-side truncation.
    pub capture_truncated: bool,
    /// What the termination attempt observed.
    pub group_kill: GroupKill,
}

impl Default for RecordingExecutor {
    fn default() -> Self {
        Self::new(b"", b"")
    }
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
            timed_out: false,
            denied_hosts: Vec::new(),
            capture_truncated: false,
            group_kill: GroupKill::Ok,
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
        let stdout = captured(
            &self.stdout,
            self.stdout.len() as u64,
            self.capture_truncated,
        );
        let stderr = captured(
            &self.stderr,
            self.stderr.len() as u64,
            self.capture_truncated,
        );
        let status = self.status;
        let denied = self.denied;
        let denial_reason = self.denial_reason;
        let group_kill = self.group_kill;
        Box::pin(async move {
            Ok(CommandCapture {
                status,
                timed_out: self.timed_out,
                duration_ms: 1,
                stdout,
                stderr,
                denied,
                denial_reason,
                denied_hosts: self.denied_hosts.clone(),
                backend: ExecutionBackend::Process,
                started: true,
                group_kill,
            })
        })
    }

    fn spawn_session(
        &self,
        _request: ExecRequest,
        _cancel: CancelToken,
    ) -> SeamFuture<'_, Result<Box<dyn rsia_extension::SandboxProcess>, ShellError>> {
        Box::pin(async {
            Err(ShellError::Internal {
                detail: "test executor cannot spawn sessions".to_owned(),
            })
        })
    }
}

fn captured(bytes: &[u8], total: u64, truncated: bool) -> CapturedStream {
    let mut capture = StreamCapture::new(usize::MAX);
    capture.push(bytes);
    let mut stream = capture.finish();
    stream.total = total + if truncated { 4096 } else { 0 };
    stream.truncated = truncated;
    stream
}
