#![allow(dead_code, unused_imports)]
//! Fixtures shared by the daemon integration tests.
//!
//! Every fixture builds a real data root under `/tmp` rather than the process
//! temporary directory: a Unix socket path is limited to 103 bytes, and the
//! per-user temporary directory on macOS is long enough to overflow that limit
//! before a test adds a single file name.

pub mod channel_fixture;
pub mod channel_ingress;
pub mod channel_service;
pub mod cron;
pub mod delegating;
pub mod http_mcp;
pub mod lease_fixture;
pub mod mcp_host;
pub mod method_fixture;
pub mod oauth_mcp;
pub mod projection_failure;
pub mod provider_fixture;
pub mod sequence;
pub mod session_harness;
pub mod session_seed;
pub mod turn_fixture;
pub mod turn_flow;

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rsia_core::config::McpServerConfig;
use rsia_daemon::{
    DEFAULT_CONNECTION_IDLE_TIMEOUT, DEFAULT_MAX_CONNECTIONS, DEFAULT_SHUTDOWN_GRACE, DaemonLog,
    DaemonRunConfig,
};
use rsia_protocol::{Outgoing, Request, RequestId, Response, encode_frame};
use rsia_storage::{DataPaths, Overrides, Platform, PlatformEnv, resolve_with};
use serde_json::{Value, json};
use tempfile::TempDir;

/// The fixed timestamp of [`FrozenPolicyClock`].
const FROZEN_CLOCK_MILLIS: i64 = 1_793_232_000_000;

/// A policy clock frozen at [`FROZEN_CLOCK_MILLIS`] whose sleep never resolves.
pub struct FrozenPolicyClock;

impl rsia_core::tools::policy::PolicyClock for FrozenPolicyClock {
    fn now(&self) -> rsia_protocol::Timestamp {
        rsia_protocol::Timestamp::from_millis(FROZEN_CLOCK_MILLIS)
    }

    fn sleep_until(
        &self,
        _deadline: rsia_protocol::Timestamp,
    ) -> rsia_extension::SeamFuture<'_, ()> {
        Box::pin(std::future::pending::<()>())
    }
}

/// The longest wait for any daemon output before the fixture fails.
///
/// One constant backs the ready line and every response read.
pub const DEADLINE: Duration = Duration::from_secs(10);

/// A temporary data root under `/tmp`, removed when the fixture is dropped.
pub fn temp_root() -> TempDir {
    tempfile::Builder::new()
        .prefix("rsia-daemon-")
        .tempdir_in("/tmp")
        .expect("temporary data root under /tmp")
}

/// The fake MCP server binary Cargo builds for these tests.
pub fn fake_mcp_server() -> &'static str {
    env!("CARGO_BIN_EXE_fake-mcp-server")
}

/// A direct-host configuration running the fake server in `mode`.
pub fn fake_server_config(name: &str, mode: &str) -> McpServerConfig {
    McpServerConfig {
        name: name.to_owned(),
        command: vec![fake_mcp_server().to_owned()],
        transport: None,
        url: None,
        bearer_token: None,
        client_id: None,
        env: vec![format!("FAKE_MCP_MODE={mode}")],
        cwd: None,
        enabled: true,
        enabled_tools: Vec::new(),
        disabled_tools: Vec::new(),
        timeout_ms: 30_000,
        max_output_bytes: 65_536,
    }
}

/// A `DaemonLog` under `root/logs`.
pub fn host_log(root: &Path) -> Arc<DaemonLog> {
    let logs = root.join("logs");
    std::fs::create_dir_all(&logs).expect("log directory");
    Arc::new(DaemonLog::open(&logs).expect("open the daemon log"))
}

/// The layout for `temp`, with the socket at the default `run/rsia.sock`.
pub fn paths(temp: &TempDir) -> DataPaths {
    layout(temp, None)
}

/// A run configuration with the spec's defaults and the given socket path.
pub fn config(temp: &TempDir, socket: PathBuf) -> DaemonRunConfig {
    config_with(
        temp,
        socket,
        DEFAULT_MAX_CONNECTIONS,
        DEFAULT_CONNECTION_IDLE_TIMEOUT,
        DEFAULT_SHUTDOWN_GRACE,
    )
}

/// A run configuration with every setting chosen by the caller.
pub fn config_with(
    temp: &TempDir,
    socket: PathBuf,
    max_connections: usize,
    idle: Duration,
    grace: Duration,
) -> DaemonRunConfig {
    DaemonRunConfig {
        paths: layout(temp, Some(socket)),
        max_connections,
        shutdown_grace: grace,
        connection_idle_timeout: idle,
        log_level: None,
        log_env: None,
        log_source_env: None,
        log_category_env: None,
        power_env: None,
        foreground: false,
    }
}

/// Resolve `temp` as the data root, optionally overriding the socket.
fn layout(temp: &TempDir, socket: Option<PathBuf>) -> DataPaths {
    let root = temp.path().to_path_buf();
    let env = PlatformEnv {
        platform: Platform::Unix,
        home: Some(root.clone()),
        local_app_data: None,
        rsia_home: None,
    };
    let overrides = Overrides {
        root: Some(root),
        socket,
    };
    resolve_with(&overrides, &env).expect("test layout")
}

/// A daemon binary running as a child process.
///
/// The ready line is captured from stdout while the child runs, so a test can
/// assert on the exact bytes a caller sees. Dropping the value kills the child
/// and reaps it, which keeps a failed assertion from leaving a daemon behind.
pub struct Daemon {
    child: Child,
    ready_line: String,
    stdout_reader: Option<thread::JoinHandle<()>>,
    stderr_reader: Option<thread::JoinHandle<()>>,
}

impl Daemon {
    /// The ready line the process printed, with its line ending removed.
    pub fn ready_line(&self) -> &str {
        &self.ready_line
    }

    /// The process id of the running daemon.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Send `SIGTERM` to the running daemon and leave reaping to the caller.
    ///
    /// A test that spawned MCP children stops the daemon this way rather than
    /// relying on `Drop`, so the daemon runs its own shutdown path (which
    /// signals every MCP process group) before [`Daemon::wait_exit`] returns.
    pub fn terminate(&self) {
        rustix::process::kill_process(
            rustix::process::Pid::from_raw(self.pid() as i32).expect("a live daemon pid"),
            rustix::process::Signal::TERM,
        )
        .expect("signal the daemon");
    }

    /// Wait for the process to exit, or fail if it outlives `timeout`.
    pub fn wait_exit(&mut self, timeout: Duration) -> ExitStatus {
        wait_exit(&mut self.child, timeout)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // A panicking test still goes through here. Try the daemon's own
        // shutdown first so it can terminate its MCP process groups, then
        // fall back to SIGKILL if it does not exit in time.
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = rustix::process::kill_process(
                rustix::process::Pid::from_raw(self.pid() as i32).expect("the child is live"),
                rustix::process::Signal::TERM,
            );
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if self.child.try_wait().ok().flatten().is_some() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.stdout_reader.take() {
            let _ = reader.join();
        }
        if let Some(reader) = self.stderr_reader.take() {
            let _ = reader.join();
        }
    }
}

/// Spawn the daemon binary in the foreground against `root` and `socket`.
///
/// The returned value carries the ready line, so a caller that holds it knows
/// the socket is bound and connectable.
pub fn spawn_ready(root: &Path, socket: &Path) -> Daemon {
    spawn_ready_with(daemon_command(root, socket))
}

/// Build the foreground daemon command for `root` and `socket`.
///
/// Callers that need extra arguments or environment variables add them before
/// passing the command to [`spawn_ready_with`].
pub fn daemon_command(root: &Path, socket: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rsia-daemon"));
    command
        .arg("--root")
        .arg(root)
        .arg("--socket")
        .arg(socket)
        .arg("--foreground");
    command
}

/// Spawn a caller-built command that prints the daemon's ready line on stdout.
///
/// The umask test needs a shell wrapper around the same binary; every other
/// caller uses [`spawn_ready`]. The child's stdout is read in a thread so the
/// deadline holds even if the process never prints anything.
pub fn spawn_ready_with(mut command: Command) -> Daemon {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the daemon binary");
    let stdout = child.stdout.take().expect("stdout is piped");
    let stderr = child.stderr.take().expect("stderr is piped");

    let (ready_sender, ready_receiver) = mpsc::channel();
    let stdout_reader = thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut announced = false;
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if !announced {
                        announced = true;
                        let text = line.trim_end_matches(['\r', '\n']).to_owned();
                        let _ = ready_sender.send(text);
                    }
                }
            }
        }
    });

    let stderr_buffer = Arc::new(Mutex::new(Vec::new()));
    let copy = Arc::clone(&stderr_buffer);
    let stderr_reader = thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => stderr_bytes(&copy).extend_from_slice(&line),
            }
        }
    });

    let ready_line = match ready_receiver.recv_timeout(DEADLINE) {
        Ok(line) => line,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            let stderr = String::from_utf8_lossy(&stderr_bytes(&stderr_buffer)).into_owned();
            panic!("no ready line within {DEADLINE:?}; stderr: {stderr}");
        }
    };

    Daemon {
        child,
        ready_line,
        stdout_reader: Some(stdout_reader),
        stderr_reader: Some(stderr_reader),
    }
}

/// Spawn the daemon binary without waiting for its ready line.
///
/// This is the fixture for a process that is expected to exit on its own: a
/// refused second instance, a stale-schema database, or a live socket. The
/// caller owns the child and must reap it; [`Daemon`] is the guarded fixture
/// for a process that keeps running. `extra_env` is applied on top of the
/// inherited environment, so a test can inject one variable without replacing
/// the rest.
pub fn spawn_raw(root: &Path, socket: &Path, extra_env: &[(&str, &str)]) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rsia-daemon"));
    command
        .arg("--root")
        .arg(root)
        .arg("--socket")
        .arg(socket)
        .arg("--foreground")
        .envs(extra_env.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.spawn().expect("spawn the daemon binary")
}

/// Wait for `child` to exit, or fail the test when it outlives `timeout`.
pub fn wait_exit(child: &mut Child, timeout: Duration) -> ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("poll the daemon process") {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "the daemon did not exit within {timeout:?}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

/// Poll `path` until it contains `needle`, or fail after ten seconds.
pub fn wait_for_log(path: &std::path::Path, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        if text.contains(needle) {
            return text;
        }
        assert!(
            Instant::now() < deadline,
            "log {path:?} never contained {needle:?}: {text}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

/// Send one negotiated request over `socket` and return its response.
pub fn call(socket: &Path, method: &str, params: Value) -> Response {
    use std::io::Write;

    let request = Outgoing::Request(Request::new(
        RequestId::String("process-test".to_owned()),
        method,
        negotiated(params),
    ));
    let bytes = encode_frame(&request).expect("encode the request");
    let mut stream = connect_with_deadline(socket);
    stream.write_all(&bytes).expect("write the request");
    stream.flush().expect("flush the request");
    let line = read_response_line(&stream, DEADLINE);
    Response::parse(&line).expect("a valid response frame")
}

/// Send one already-rendered JSON line over `socket` and return its response.
///
/// Unlike [`call`], the caller owns the exact bytes, so a test can prove that
/// the wire accepts the plain newline-delimited request a client writes. A
/// trailing newline is added when the text does not already carry one.
pub fn call_line(socket: &Path, raw: &str) -> Response {
    use std::io::Write;

    let mut stream = connect_with_deadline(socket);
    stream
        .write_all(raw.as_bytes())
        .expect("write the request line");
    if !raw.ends_with('\n') {
        stream.write_all(b"\n").expect("terminate the request line");
    }
    stream.flush().expect("flush the request");
    let line = read_response_line(&stream, DEADLINE);
    Response::parse(&line).expect("a valid response frame")
}

/// Connect to `socket` with the response deadline already installed.
///
/// Both request helpers connect through here, so a peer that accepts but never
/// answers or stops reading fails with the deadline instead of hanging.
pub fn connect_with_deadline(socket: &Path) -> std::os::unix::net::UnixStream {
    let stream =
        std::os::unix::net::UnixStream::connect(socket).expect("connect to the daemon socket");
    stream
        .set_read_timeout(Some(DEADLINE))
        .expect("set the response read deadline");
    stream
        .set_write_timeout(Some(DEADLINE))
        .expect("set the write deadline");
    stream
}

/// Read one newline-terminated response line, reporting why no line arrived.
///
/// The caller installs the read deadline; a closed peer and an elapsed deadline
/// are separate, named failures.
fn read_response_line(stream: &std::os::unix::net::UnixStream, timeout: Duration) -> String {
    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    match reader.read_line(&mut line) {
        Ok(0) => panic!("the daemon closed the connection without a response"),
        Ok(_) => line,
        Err(error) => panic!("no response within {timeout:?}: {error}"),
    }
}

/// Deliver a Unix signal to `pid` with the system `kill` command.
///
/// The test process has no portable signal API and no dependency is added for
/// one, so the same command a user would type is what the fixture runs. A
/// failed delivery fails the test instead of silently leaving the daemon alive.
pub fn send_signal(pid: u32, signal: &str) {
    let status = Command::new("kill")
        .arg(format!("-{signal}"))
        .arg(pid.to_string())
        .status()
        .expect("run kill");
    assert!(status.success(), "kill -{signal} {pid} failed: {status}");
}

/// Read the holder record `<root>/daemon.lock` carries as JSON.
///
/// The lock file is never removed, so this is readable both while a daemon
/// runs and after it exits; only a held daemon rewrites it.
pub fn lock_record(root: &Path) -> Value {
    let bytes = std::fs::read(root.join("daemon.lock")).expect("read the daemon lock file");
    serde_json::from_slice(&bytes).expect("the lock file holds a JSON record")
}

/// Add the negotiated protocol version to an object of request parameters.
fn negotiated(mut params: Value) -> Value {
    if let Value::Object(map) = &mut params {
        map.insert("protocol_version".to_owned(), json!("1.0"));
    }
    params
}

/// Lock the shared stderr buffer, recovering a poisoned lock.
fn stderr_bytes(buffer: &Mutex<Vec<u8>>) -> std::sync::MutexGuard<'_, Vec<u8>> {
    buffer
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use super::read_response_line;

    /// A peer that never writes must trip the deadline, not block forever.
    #[test]
    fn a_stalled_peer_fails_the_read_instead_of_hanging() {
        let (client, _server) = UnixStream::pair().expect("socketpair without a listener");
        client
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("set a short deadline");
        let payload =
            std::panic::catch_unwind(|| read_response_line(&client, Duration::from_millis(50)))
                .expect_err("a stalled peer is a test failure");
        assert!(panic_message(&payload).contains("no response within"));
    }

    /// A closed peer is named as a close, never mistaken for an empty response.
    #[test]
    fn a_closed_peer_is_not_an_empty_response() {
        let (client, server) = UnixStream::pair().expect("socketpair without a listener");
        client
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("set a short deadline");
        drop(server);
        let payload =
            std::panic::catch_unwind(|| read_response_line(&client, Duration::from_millis(50)))
                .expect_err("end of stream is a test failure");
        assert!(panic_message(&payload).contains("closed the connection without a response"));
    }

    /// The text of a caught panic, for asserting the failure a fixture names.
    fn panic_message(payload: &Box<dyn std::any::Any + Send>) -> String {
        if let Some(text) = payload.downcast_ref::<&str>() {
            (*text).to_owned()
        } else if let Some(text) = payload.downcast_ref::<String>() {
            text.clone()
        } else {
            "<non-string panic>".to_owned()
        }
    }
}
