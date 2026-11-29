//! The JSON-RPC over stdio transport for one MCP server.
//!
//! One message is one newline-terminated JSON value, never longer than
//! `MAX_MCP_MESSAGE_BYTES`. A response is accepted only when its numeric id
//! matches a request this transport still has in flight; anything else is
//! logged and dropped. Dropping a request future cancels the request, and a
//! torn transport fails every waiter instead of leaving it hanging.
//!
//! The handshake, `tools/list`, and `tools/call` conversation lives in
//! [`crate::mcp::protocol`]; this module owns the reader and writer loops, the
//! pending table, the process group, and the stderr ring.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rsia_core::config::{
    MAX_MCP_MESSAGE_BYTES, MAX_MCP_PENDING_REQUESTS, MCP_SHUTDOWN_GRACE_MS, McpServerConfig,
};
use rsia_extension::SeamFuture;
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::log::DaemonLog;
use crate::mcp::env::ResolvedEnv;
use crate::mcp::protocol::{CallFailure, McpMessageTransport, TransportReason};
use crate::sync::lock;

/// The most stderr bytes kept for a later failure summary.
const STDERR_RING_BYTES: usize = 2_048;

/// The most bytes of the first stderr line kept for the summary.
const STDERR_SUMMARY_BYTES: usize = 256;

/// Lifecycle notifications the MCP host may care about.
pub(crate) trait McpObserver: Send + Sync {
    /// The child process is running.
    fn spawned(&self, server: &str, pid: i32);
    /// The transport stopped being usable.
    fn transport_lost(&self, server: &str, reason: TransportReason);
}

type PendingMap = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, CallFailure>>>>>;

/// One MCP server connection: bounded framing, a pending table, cancellation.
pub(crate) struct StdioTransport {
    server: String,
    log: Arc<DaemonLog>,
    writer: mpsc::Sender<Vec<u8>>,
    pending: PendingMap,
    next_id: AtomicU64,
    writer_task: Mutex<Option<JoinHandle<()>>>,
    reader_task: Mutex<Option<JoinHandle<()>>>,
    /// The child pid, which is also its process-group id; `0` for an
    /// already-open transport.
    pid: AtomicI32,
    /// Set once the child has been waited for, so no signal can hit a reused
    /// pid.
    reaped: Arc<AtomicBool>,
    /// Set by the first `shutdown`, making a second call a no-op and
    /// suppressing the `Exit` notification.
    shutting_down: Arc<AtomicBool>,
    /// The bounded tail of the child's stderr, for failure summaries.
    stderr: Arc<Mutex<VecDeque<u8>>>,
    /// The shared logging and observation sink.
    channel: Channel,
    /// Set once by the first transport failure; later requests fail fast.
    lost: Arc<AtomicBool>,
}

/// Wires a client to an already-open byte stream pair.
///
/// This is the single wiring point for the reader and writer tasks; the
/// process-spawning constructor lands with the supervisor in a later task.
pub(crate) fn from_io<R, W>(
    server: &str,
    reader: R,
    writer: W,
    log: Arc<DaemonLog>,
    observer: Option<Arc<dyn McpObserver>>,
) -> Arc<StdioTransport>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (writer_tx, writer_rx) = mpsc::channel(MAX_MCP_PENDING_REQUESTS);
    let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
    let lost = Arc::new(AtomicBool::new(false));
    let channel = Channel {
        server: server.to_string(),
        log: Arc::clone(&log),
        observer: observer.clone(),
        lost: Arc::clone(&lost),
    };
    let client = Arc::new(StdioTransport {
        server: server.to_string(),
        log: Arc::clone(&log),
        writer: writer_tx.clone(),
        pending: Arc::clone(&pending),
        next_id: AtomicU64::new(0),
        writer_task: Mutex::new(None),
        reader_task: Mutex::new(None),
        pid: AtomicI32::new(0),
        reaped: Arc::new(AtomicBool::new(false)),
        shutting_down: Arc::new(AtomicBool::new(false)),
        stderr: Arc::new(Mutex::new(VecDeque::new())),
        channel: channel.clone(),
        lost: Arc::clone(&lost),
    });

    let writer_handle = tokio::spawn(write_loop(
        writer,
        writer_rx,
        Arc::clone(&pending),
        channel.clone(),
    ));
    let reader_handle = tokio::spawn(read_loop(
        BufReader::new(reader),
        pending,
        writer_tx,
        channel,
    ));
    *lock(&client.writer_task) = Some(writer_handle);
    *lock(&client.reader_task) = Some(reader_handle);
    client
}

/// Why a configured stdio server could not be started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SpawnFailure {
    /// The executable name only, never the rest of argv.
    pub argv0: String,
    /// The operating-system error, without the command line.
    pub error: String,
    /// True when this platform cannot start child processes at all.
    pub unsupported: bool,
}

/// Starts one configured server in its own process group.
///
/// The child inherits nothing: the environment is cleared and rebuilt from
/// `env.vars`, stdin and stdout become the JSON-RPC transport, and stderr is
/// drained into a bounded ring. The child is reported to the observer before
/// this returns, so a handshake that never finishes is still reachable by a
/// later shutdown.
///
/// # Errors
///
/// Returns [`SpawnFailure`] when the executable cannot be started or the
/// platform has no process support.
#[cfg(unix)]
pub(crate) fn spawn(
    server: &McpServerConfig,
    root: &std::path::Path,
    env: ResolvedEnv,
    log: Arc<DaemonLog>,
    observer: Option<Arc<dyn McpObserver>>,
) -> Result<Arc<StdioTransport>, SpawnFailure> {
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;

    let Some(argv0) = server.command.first().cloned() else {
        return Err(SpawnFailure {
            argv0: String::new(),
            error: "empty command".to_owned(),
            unsupported: false,
        });
    };

    let mut command = tokio::process::Command::new(&argv0);
    command.args(&server.command[1..]);
    command.env_clear();
    for (name, value) in &env.vars {
        command.env(name, value);
    }
    command.current_dir(server.cwd.clone().unwrap_or_else(|| root.to_path_buf()));
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // The new group holds the server and every descendant it starts.
    command.as_std_mut().process_group(0);
    command.kill_on_drop(true);

    let mut child = command.spawn().map_err(|error| SpawnFailure {
        argv0: argv0.clone(),
        error: error.to_string(),
        unsupported: false,
    })?;
    let pid = i32::try_from(child.id().unwrap_or(0)).unwrap_or(0);
    let (Some(stdin), Some(stdout), Some(stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        let _ = child.start_kill();
        return Err(SpawnFailure {
            argv0,
            error: "stdio pipes are unavailable".to_owned(),
            unsupported: false,
        });
    };

    let client = from_io(
        &server.name,
        stdout,
        stdin,
        Arc::clone(&log),
        observer.clone(),
    );
    client.pid.store(pid, Ordering::SeqCst);
    if let Some(observer) = &observer {
        observer.spawned(&server.name, pid);
    }

    let ring = Arc::clone(&client.stderr);
    let stderr_log = Arc::clone(&log);
    let stderr_server = server.name.clone();
    tokio::spawn(async move {
        if drain_stderr(stderr, &ring).await.is_err() {
            stderr_log.debug(&format!("mcp.stderr_read_failed server={stderr_server}"));
        }
    });

    let weak = Arc::downgrade(&client);
    let reaped = Arc::clone(&client.reaped);
    let shutting_down = Arc::clone(&client.shutting_down);
    tokio::spawn(async move {
        let _status = child.wait().await;
        reaped.store(true, Ordering::SeqCst);
        if shutting_down.load(Ordering::SeqCst) {
            return;
        }
        if let Some(client) = weak.upgrade() {
            client.channel.lost(&client.pending, TransportReason::Exit);
        }
    });

    Ok(client)
}

/// Starts one configured server; no process exists on this platform.
///
/// # Errors
///
/// Always returns a [`SpawnFailure`] with `unsupported` set.
#[cfg(not(unix))]
pub(crate) fn spawn(
    server: &McpServerConfig,
    _root: &std::path::Path,
    _env: ResolvedEnv,
    _log: Arc<DaemonLog>,
    _observer: Option<Arc<dyn McpObserver>>,
) -> Result<Arc<StdioTransport>, SpawnFailure> {
    Err(SpawnFailure {
        argv0: server.command.first().cloned().unwrap_or_default(),
        error: "unsupported".to_owned(),
        unsupported: true,
    })
}

/// Copies stderr chunks into a ring capped at [`STDERR_RING_BYTES`], so one
/// verbose line never grows the buffer.
async fn drain_stderr<R>(mut stderr: R, ring: &Mutex<VecDeque<u8>>) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut buffer = [0u8; 512];
    loop {
        let read = stderr.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        let mut ring = lock(ring);
        let overflow = ring
            .len()
            .saturating_add(read)
            .saturating_sub(STDERR_RING_BYTES);
        for _ in 0..overflow {
            ring.pop_front();
        }
        ring.extend(&buffer[..read]);
    }
}

/// The first line of the retained stderr tail, cut to
/// [`STDERR_SUMMARY_BYTES`] on a char boundary.
///
/// The ring keeps only the tail, so it can begin in the middle of a UTF-8
/// character; at most three leading continuation bytes are skipped. A blank
/// first line stays visible as `Some("")`, and a trailing `\r` from a wrapper
/// is stripped.
fn first_line_summary(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let mut start = 0;
    while start < bytes.len() && start < 3 {
        match std::str::from_utf8(&bytes[start..]) {
            Ok(_) => break,
            Err(error) if error.valid_up_to() == 0 => start += 1,
            Err(_) => break,
        }
    }
    let bytes = &bytes[start..];
    let line_end = bytes
        .iter()
        .position(|byte| *byte == b'\n')
        .unwrap_or(bytes.len());
    let head = &bytes[..line_end.min(STDERR_SUMMARY_BYTES)];

    // Cut at the last complete character when the 256-byte cap splits one.
    let mut cut = head.len();
    while cut > 0 {
        match std::str::from_utf8(&head[..cut]) {
            Ok(_) => break,
            Err(error) if error.valid_up_to() > 0 => cut = error.valid_up_to(),
            Err(_) => return None,
        }
    }
    let text = std::str::from_utf8(&head[..cut]).ok()?;
    Some(text.strip_suffix('\r').unwrap_or(text).to_owned())
}

impl StdioTransport {
    /// Whether the transport has stopped being usable.
    ///
    /// The flag is set once by the first transport failure, so a caller that
    /// observed a successful response can still learn that the connection died
    /// immediately afterwards.
    pub(crate) fn is_lost(&self) -> bool {
        self.lost.load(Ordering::SeqCst)
    }

    /// Sends one request and waits for the response with its id.
    ///
    /// Dropping the returned future cancels the request: the pending entry is
    /// removed and, when it was still present, a `notifications/cancelled`
    /// message is queued.
    ///
    /// # Errors
    ///
    /// Returns [`CallFailure::Busy`] when [`MAX_MCP_PENDING_REQUESTS`] are
    /// already in flight, [`CallFailure::Transport`] when the connection is
    /// gone, and [`CallFailure::Rpc`] when the server answered with an error.
    pub(crate) async fn request(&self, method: &str, params: Value) -> Result<Value, CallFailure> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (sender, receiver) = oneshot::channel();
        {
            // The lost flag and the table share this lock, so a failure that
            // has already drained the table cannot be entered afterwards.
            let mut pending = lock(&self.pending);
            if self.lost.load(Ordering::SeqCst) {
                return Err(CallFailure::Transport);
            }
            if pending.len() >= MAX_MCP_PENDING_REQUESTS {
                return Err(CallFailure::Busy);
            }
            pending.insert(id, sender);
        }

        let mut guard = PendingGuard {
            id,
            server: self.server.clone(),
            log: Arc::clone(&self.log),
            pending: Arc::clone(&self.pending),
            writer: self.writer.clone(),
            armed: true,
        };
        let message = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let Some(bytes) = encode_message(&message) else {
            guard.cancel_silently();
            return Err(CallFailure::Transport);
        };
        if self.writer.send(bytes).await.is_err() {
            guard.cancel_silently();
            return Err(CallFailure::Transport);
        }

        let outcome = match receiver.await {
            Ok(result) => result,
            Err(_) => Err(CallFailure::Transport),
        };
        drop(guard);
        outcome
    }

    /// Sends one notification; delivery failures are logged, never returned.
    ///
    /// Stdio notifications stay best-effort in 54.1's sense: a lost transport,
    /// an encode failure, or a closed writer is logged here and still reports
    /// success to the protocol layer.
    pub(crate) async fn notify(&self, method: &str, params: Value) -> Result<(), CallFailure> {
        if self.lost.load(Ordering::SeqCst) {
            self.log.debug(&format!(
                "mcp.notify_dropped server={} reason=lost",
                self.server
            ));
            return Ok(());
        }
        let message = json!({"jsonrpc": "2.0", "method": method, "params": params});
        let Some(bytes) = encode_message(&message) else {
            self.log.debug(&format!(
                "mcp.notify_dropped server={} reason=encode",
                self.server
            ));
            return Ok(());
        };
        if self.writer.send(bytes).await.is_err() {
            self.log.debug(&format!(
                "mcp.notify_dropped server={} reason=transport",
                self.server
            ));
        }
        Ok(())
    }

    /// The first line of the retained stderr tail, if any.
    ///
    /// The ring is bounded and this never keeps a whole line, so a server that
    /// writes megabytes to stderr costs a fixed amount of memory.
    pub(crate) fn stderr_summary(&self) -> Option<String> {
        let ring = lock(&self.stderr);
        if ring.is_empty() {
            return None;
        }
        let bytes: Vec<u8> = ring.iter().copied().collect();
        first_line_summary(&bytes)
    }

    /// Stops the process group and the transport, giving the child a bounded
    /// grace period to exit.
    ///
    /// Closing stdin is the writer task dropping its pipe. `SIGTERM` then goes
    /// to the whole group, followed by `SIGKILL` after
    /// [`MCP_SHUTDOWN_GRACE_MS`] and up to one more second to reap. Every
    /// failure is logged, never returned. A second call is a no-op, and no
    /// signal is sent to a pid that has already been reaped.
    pub(crate) async fn shutdown(&self) {
        if self.shutting_down.swap(true, Ordering::SeqCst) {
            return;
        }
        self.lost.store(true, Ordering::SeqCst);
        fail_all_pending(&self.pending);

        // Dropping the writer task drops stdin, closing the pipe. Aborting is
        // asynchronous, so give the task a bounded moment to actually finish
        // before signalling: stdin must be closed first, but a writer stuck in
        // `write_all` must not block shutdown.
        let writer_task = lock(&self.writer_task).take();
        if let Some(handle) = writer_task {
            handle.abort();
            let _ = tokio::time::timeout(Duration::from_millis(100), handle).await;
        }

        if self.pid.load(Ordering::SeqCst) <= 0 {
            if let Some(handle) = lock(&self.reader_task).take() {
                handle.abort();
            }
            return;
        }

        #[cfg(unix)]
        self.signal_group(rustix::process::Signal::TERM);
        if self
            .wait_reaped(Duration::from_millis(MCP_SHUTDOWN_GRACE_MS))
            .await
        {
            if let Some(handle) = lock(&self.reader_task).take() {
                handle.abort();
            }
            return;
        }

        #[cfg(unix)]
        self.signal_group(rustix::process::Signal::KILL);
        let reaped = self.wait_reaped(Duration::from_secs(1)).await;
        if !reaped {
            self.log.debug(&format!(
                "mcp.shutdown_unreaped server={} pid={}",
                self.server,
                self.pid.load(Ordering::SeqCst)
            ));
        }
        if let Some(handle) = lock(&self.reader_task).take() {
            handle.abort();
        }
    }

    /// Stops the transport and the process group immediately.
    ///
    /// Any waiter fails with [`CallFailure::Transport`] rather than hanging on
    /// a reader task that will never answer. Repeated calls are safe, and no
    /// signal is sent to a pid that has already been reaped.
    pub(crate) fn kill_now(&self) {
        #[cfg(unix)]
        self.signal_group(rustix::process::Signal::KILL);
        self.lost.store(true, Ordering::SeqCst);
        if let Some(handle) = lock(&self.reader_task).take() {
            handle.abort();
        }
        if let Some(handle) = lock(&self.writer_task).take() {
            handle.abort();
        }
        fail_all_pending(&self.pending);
    }

    /// Asks the process group to take `signal`, unless it was already reaped.
    #[cfg(unix)]
    fn signal_group(&self, signal: rustix::process::Signal) {
        let pid = self.pid.load(Ordering::SeqCst);
        if pid <= 0 || self.reaped.load(Ordering::SeqCst) {
            return;
        }
        let Some(group) = rustix::process::Pid::from_raw(pid) else {
            return;
        };
        if let Err(error) = rustix::process::kill_process_group(group, signal) {
            self.log.debug(&format!(
                "mcp.signal_failed server={} pid={pid} signal={signal:?} error={error}",
                self.server
            ));
        }
    }

    /// Polls the reaped flag for up to `limit`.
    async fn wait_reaped(&self, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            if self.reaped.load(Ordering::SeqCst) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for StdioTransport {
    /// A dropped client never leaves a process group running.
    fn drop(&mut self) {
        self.kill_now();
    }
}

impl McpMessageTransport for StdioTransport {
    fn request<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> SeamFuture<'a, Result<Value, CallFailure>> {
        Box::pin(StdioTransport::request(self, method, params))
    }

    fn notify<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> SeamFuture<'a, Result<(), CallFailure>> {
        Box::pin(StdioTransport::notify(self, method, params))
    }

    fn close<'a>(&'a self) -> SeamFuture<'a, ()> {
        Box::pin(StdioTransport::shutdown(self))
    }

    fn is_lost(&self) -> bool {
        StdioTransport::is_lost(self)
    }

    fn stderr_summary(&self) -> Option<String> {
        StdioTransport::stderr_summary(self)
    }

    fn kill_now(&self) {
        StdioTransport::kill_now(self);
    }
}

/// The per-connection logging and observation sink shared by both tasks.
#[derive(Clone)]
struct Channel {
    server: String,
    log: Arc<DaemonLog>,
    observer: Option<Arc<dyn McpObserver>>,
    lost: Arc<AtomicBool>,
}

impl Channel {
    /// Fails every waiter, logs, and reports the first loss to the observer.
    ///
    /// The flag makes the report idempotent: one connection emits one
    /// `transport_lost` with the first reason, however many tasks notice.
    fn lost(&self, pending: &PendingMap, reason: TransportReason) {
        let first = self
            .lost
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok();
        let failed = fail_all_pending(pending);
        if !first {
            self.log.debug(&format!(
                "mcp.transport_already_lost server={} reason={} pending={failed}",
                self.server,
                reason.as_str()
            ));
            return;
        }
        self.log.debug(&format!(
            "mcp.transport_lost server={} reason={} pending={failed}",
            self.server,
            reason.as_str()
        ));
        if let Some(observer) = &self.observer {
            observer.transport_lost(&self.server, reason);
        }
    }
}

/// Removes one pending id on drop and cancels it when it was still in flight.
struct PendingGuard {
    id: u64,
    server: String,
    log: Arc<DaemonLog>,
    pending: PendingMap,
    writer: mpsc::Sender<Vec<u8>>,
    armed: bool,
}

impl PendingGuard {
    /// Removes the entry without telling the server: it never saw the request.
    fn cancel_silently(&mut self) {
        lock(&self.pending).remove(&self.id);
        self.armed = false;
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let removed = lock(&self.pending).remove(&self.id).is_some();
        if !removed {
            // A response already delivered and removed it: never cancel.
            return;
        }
        let message = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": self.id, "reason": "cancelled"},
        });
        let Some(bytes) = encode_message(&message) else {
            return;
        };
        if self.writer.try_send(bytes).is_err() {
            self.log.debug(&format!(
                "mcp.cancel_dropped server={} id={} reason=writer_full",
                self.server, self.id
            ));
        }
    }
}

/// Serializes one compact message and terminates it with a newline.
fn encode_message(value: &Value) -> Option<Vec<u8>> {
    let mut bytes = serde_json::to_vec(value).ok()?;
    bytes.push(b'\n');
    Some(bytes)
}

/// Drains the pending table, failing every waiter with `Transport`.
fn fail_all_pending(pending: &PendingMap) -> usize {
    let drained: Vec<_> = lock(pending).drain().map(|(_, sender)| sender).collect();
    let count = drained.len();
    for sender in drained {
        let _ = sender.send(Err(CallFailure::Transport));
    }
    count
}

/// Why one line could not be read.
enum LineFailure {
    /// End of file before a complete line.
    Eof,
    /// The stream failed.
    Io(std::io::Error),
    /// The line exceeded the message ceiling.
    TooLarge,
    /// The line was not valid UTF-8.
    Protocol,
}

/// Reads one newline-terminated line without ever buffering more than
/// [`MAX_MCP_MESSAGE_BYTES`].
///
/// An overlong line is discarded up to its newline, so the bounded reader can
/// stop instead of growing the buffer.
async fn read_bounded_line<R>(reader: &mut R) -> Result<String, LineFailure>
where
    R: AsyncBufRead + Unpin,
{
    let mut line: Vec<u8> = Vec::new();
    loop {
        let chunk_len;
        let has_newline;
        let mut overflow = false;
        {
            let available = reader.fill_buf().await.map_err(LineFailure::Io)?;
            if available.is_empty() {
                return Err(LineFailure::Eof);
            }
            let newline = available.iter().position(|byte| *byte == b'\n');
            chunk_len = newline.unwrap_or(available.len());
            has_newline = newline.is_some();
            if line.len().saturating_add(chunk_len) > MAX_MCP_MESSAGE_BYTES {
                overflow = true;
            } else {
                line.extend_from_slice(&available[..chunk_len]);
            }
        }
        reader.consume(chunk_len + usize::from(has_newline));
        if overflow {
            if !has_newline {
                discard_to_newline(reader).await;
            }
            return Err(LineFailure::TooLarge);
        }
        if has_newline {
            return String::from_utf8(line).map_err(|_| LineFailure::Protocol);
        }
    }
}

/// Consumes bytes until the next newline, inclusive, or end of stream.
async fn discard_to_newline<R>(reader: &mut R)
where
    R: AsyncBufRead + Unpin,
{
    loop {
        let (chunk_len, has_newline) = {
            let Ok(available) = reader.fill_buf().await else {
                return;
            };
            if available.is_empty() {
                return;
            }
            match available.iter().position(|byte| *byte == b'\n') {
                Some(position) => (position, true),
                None => (available.len(), false),
            }
        };
        reader.consume(chunk_len + usize::from(has_newline));
        if has_newline {
            return;
        }
    }
}

/// Writes queued messages and reports a broken pipe once.
async fn write_loop<W>(
    mut writer: W,
    mut receiver: mpsc::Receiver<Vec<u8>>,
    pending: PendingMap,
    channel: Channel,
) where
    W: AsyncWrite + Unpin,
{
    while let Some(bytes) = receiver.recv().await {
        if writer.write_all(&bytes).await.is_err() || writer.flush().await.is_err() {
            channel.lost(&pending, TransportReason::Write);
            return;
        }
    }
}

/// Reads, dispatches, and answers messages until the transport breaks.
async fn read_loop<R>(
    mut reader: BufReader<R>,
    pending: PendingMap,
    writer: mpsc::Sender<Vec<u8>>,
    channel: Channel,
) where
    R: AsyncRead + Unpin,
{
    loop {
        let line = match read_bounded_line(&mut reader).await {
            Ok(line) => line,
            Err(LineFailure::TooLarge) => {
                channel.lost(&pending, TransportReason::TooLarge);
                return;
            }
            Err(LineFailure::Protocol) => {
                channel.lost(&pending, TransportReason::Protocol);
                return;
            }
            Err(LineFailure::Eof) => {
                channel.lost(&pending, TransportReason::Eof);
                return;
            }
            Err(LineFailure::Io(error)) => {
                channel.log.debug(&format!(
                    "mcp.read_error server={} error={error}",
                    channel.server
                ));
                channel.lost(&pending, TransportReason::Eof);
                return;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let value: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(_) => {
                channel
                    .log
                    .debug(&format!("mcp.invalid_json server={}", channel.server));
                channel.lost(&pending, TransportReason::Protocol);
                return;
            }
        };
        if let Err(reason) = dispatch(value, &pending, &writer, &channel) {
            channel.lost(&pending, reason);
            return;
        }
    }
}

/// Routes one decoded message. Only a framing violation stops the transport.
fn dispatch(
    value: Value,
    pending: &PendingMap,
    writer: &mpsc::Sender<Vec<u8>>,
    channel: &Channel,
) -> Result<(), TransportReason> {
    let Value::Object(object) = value else {
        // A JSON array is a batch, which this transport does not speak.
        return Err(TransportReason::Protocol);
    };

    if let Some(method) = object.get("method").and_then(Value::as_str) {
        if let Some(id) = object.get("id") {
            let reply = if method == "ping" {
                json!({"jsonrpc": "2.0", "id": id.clone(), "result": {}})
            } else {
                json!({
                    "jsonrpc": "2.0",
                    "id": id.clone(),
                    "error": {"code": -32601, "message": "method not found"},
                })
            };
            send_reply(writer, &reply, channel);
        } else {
            match method {
                "notifications/tools/list_changed" => channel.log.debug(&format!(
                    "mcp.tools_changed server={} transport=stdio ignored=true",
                    channel.server
                )),
                "notifications/message" => channel.log.debug(&format!(
                    "mcp.notification server={} ignored=true",
                    channel.server
                )),
                other => channel.log.debug(&format!(
                    "mcp.notification_ignored server={} method={other}",
                    channel.server
                )),
            }
        }
        return Ok(());
    }

    let Some(id) = object.get("id").and_then(Value::as_u64) else {
        channel.log.debug(&format!(
            "mcp.response_ignored server={} reason=non_numeric_id",
            channel.server
        ));
        return Ok(());
    };
    let Some(sender) = lock(pending).remove(&id) else {
        channel.log.debug(&format!(
            "mcp.response_ignored server={} id={id} reason=unknown_id",
            channel.server
        ));
        return Ok(());
    };
    let outcome = match object.get("error").and_then(Value::as_object) {
        Some(error) => {
            let code = error.get("code").and_then(Value::as_i64).unwrap_or(-32603);
            let message = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error")
                .to_string();
            Err(CallFailure::Rpc { code, message })
        }
        None => Ok(object.get("result").cloned().unwrap_or(Value::Null)),
    };
    let _ = sender.send(outcome);
    Ok(())
}

/// Queues a reply to a server-initiated request; a full channel only logs.
fn send_reply(writer: &mpsc::Sender<Vec<u8>>, value: &Value, channel: &Channel) {
    let Some(bytes) = encode_message(value) else {
        channel.log.debug(&format!(
            "mcp.reply_dropped server={} reason=encode",
            channel.server
        ));
        return;
    };
    if writer.try_send(bytes).is_err() {
        channel.log.debug(&format!(
            "mcp.reply_dropped server={} reason=writer_full",
            channel.server
        ));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, duplex};

    use super::*;
    use crate::log::{DaemonLog, LogLevel};
    use crate::mcp::protocol::{Discovery, DiscoveryFailure, McpProtocol, discover};

    #[derive(Default)]
    struct Recorder {
        lost: Mutex<Vec<(String, TransportReason)>>,
        spawned: Mutex<Vec<(String, i32)>>,
    }

    impl Recorder {
        fn reasons(&self) -> Vec<TransportReason> {
            self.lost
                .lock()
                .unwrap()
                .iter()
                .map(|(_, reason)| *reason)
                .collect()
        }
    }

    impl McpObserver for Recorder {
        fn spawned(&self, server: &str, pid: i32) {
            self.spawned.lock().unwrap().push((server.to_string(), pid));
        }

        fn transport_lost(&self, server: &str, reason: TransportReason) {
            self.lost.lock().unwrap().push((server.to_string(), reason));
        }
    }

    /// A client wired to an in-memory peer through `tokio::io::duplex`.
    struct Harness {
        client: Arc<StdioTransport>,
        peer_in: BufReader<DuplexStream>,
        peer_out: DuplexStream,
        observer: Arc<Recorder>,
        _logs: tempfile::TempDir,
    }

    impl Harness {
        fn new() -> Self {
            let (client_in, peer_out) = duplex(64 * 1024);
            let (peer_in, client_out) = duplex(64 * 1024);
            let logs = tempfile::TempDir::new().expect("log dir");
            let log =
                Arc::new(DaemonLog::open_with_level(logs.path(), LogLevel::Debug).expect("log"));
            let observer = Arc::new(Recorder::default());
            let client = from_io(
                "test",
                client_in,
                client_out,
                log,
                Some(observer.clone() as Arc<dyn McpObserver>),
            );
            Self {
                client,
                peer_in: BufReader::new(peer_in),
                peer_out,
                observer,
                _logs: logs,
            }
        }

        async fn read_message(&mut self) -> Value {
            let mut line = String::new();
            self.peer_in.read_line(&mut line).await.expect("read");
            serde_json::from_str(&line).expect("json line")
        }

        async fn write_raw(&mut self, bytes: &[u8]) {
            self.peer_out.write_all(bytes).await.expect("write");
            self.peer_out.flush().await.expect("flush");
        }

        async fn write_message(&mut self, value: &Value) {
            let mut line = serde_json::to_vec(value).expect("serialize");
            line.push(b'\n');
            self.write_raw(&line).await;
        }

        async fn wait_reason(&mut self, expected: TransportReason) {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if self.observer.reasons().contains(&expected) {
                        return;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("transport reason recorded");
        }

        fn pending_len(&self) -> usize {
            self.client.pending.lock().unwrap().len()
        }
    }

    fn spawn_request(
        client: &Arc<StdioTransport>,
        method: &'static str,
    ) -> tokio::task::JoinHandle<Result<Value, CallFailure>> {
        let client = client.clone();
        tokio::spawn(async move { client.request(method, json!({})).await })
    }

    #[tokio::test]
    async fn requests_are_matched_by_numeric_id_out_of_order() {
        let mut harness = Harness::new();
        let first = spawn_request(&harness.client, "a");
        let second = spawn_request(&harness.client, "b");

        let one = harness.read_message().await;
        let two = harness.read_message().await;
        let one_id = one["id"].as_u64().expect("numeric id");
        let two_id = two["id"].as_u64().expect("numeric id");
        assert_ne!(one_id, two_id);
        let (a_id, b_id) = if one["method"] == "a" {
            (one_id, two_id)
        } else {
            (two_id, one_id)
        };

        harness
            .write_message(&json!({"jsonrpc": "2.0", "id": b_id, "result": {"which": "b"}}))
            .await;
        harness
            .write_message(&json!({"jsonrpc": "2.0", "id": a_id, "result": {"which": "a"}}))
            .await;

        assert_eq!(first.await.unwrap(), Ok(json!({"which": "a"})));
        assert_eq!(second.await.unwrap(), Ok(json!({"which": "b"})));
    }

    #[tokio::test]
    async fn an_unknown_or_late_id_is_ignored() {
        let mut harness = Harness::new();
        let request = spawn_request(&harness.client, "wait");
        let message = harness.read_message().await;
        let id = message["id"].as_u64().expect("numeric id");

        harness
            .write_message(&json!({"jsonrpc": "2.0", "id": 999, "result": {"stale": true}}))
            .await;
        harness
            .write_message(&json!({"jsonrpc": "2.0", "id": id, "result": {"fresh": true}}))
            .await;

        assert_eq!(request.await.unwrap(), Ok(json!({"fresh": true})));
    }

    #[tokio::test]
    async fn a_dropped_request_sends_cancelled_and_removes_the_pending_entry() {
        let mut harness = Harness::new();
        let timed = tokio::time::timeout(
            Duration::from_millis(1),
            harness.client.request("slow", json!({})),
        )
        .await;
        assert!(timed.is_err(), "the request future must be dropped");

        let request = harness.read_message().await;
        let id = request["id"].as_u64().expect("numeric id");
        let cancelled = harness.read_message().await;
        assert_eq!(cancelled["method"], "notifications/cancelled");
        assert_eq!(cancelled["params"]["requestId"], json!(id));
        assert_eq!(cancelled["params"]["reason"], "cancelled");
        assert_eq!(harness.pending_len(), 0);

        let later = spawn_request(&harness.client, "later");
        let message = harness.read_message().await;
        assert_eq!(message["method"], "later");
        let later_id = message["id"].as_u64().expect("numeric id");
        harness
            .write_message(&json!({"jsonrpc": "2.0", "id": later_id, "result": {"ok": true}}))
            .await;
        assert_eq!(later.await.unwrap(), Ok(json!({"ok": true})));
    }

    #[tokio::test]
    async fn more_than_64_in_flight_requests_return_busy_without_writing() {
        let mut harness = Harness::new();
        let mut handles = Vec::new();
        for index in 0..MAX_MCP_PENDING_REQUESTS {
            let client = harness.client.clone();
            handles.push(tokio::spawn(async move {
                client.request("slow", json!({"index": index})).await
            }));
        }

        tokio::time::timeout(Duration::from_secs(2), async {
            while harness.pending_len() < MAX_MCP_PENDING_REQUESTS {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all 64 requests in flight");

        let extra = harness.client.request("extra", json!({})).await;
        assert_eq!(extra, Err(CallFailure::Busy));

        for _ in 0..MAX_MCP_PENDING_REQUESTS {
            let message = harness.read_message().await;
            assert_eq!(message["method"], "slow");
        }
        let mut line = String::new();
        let none = tokio::time::timeout(
            Duration::from_millis(50),
            harness.peer_in.read_line(&mut line),
        )
        .await;
        assert!(none.is_err(), "the 65th request must not be written");

        for handle in handles {
            handle.abort();
        }
    }

    #[tokio::test]
    async fn an_oversized_line_terminates_the_transport_and_bounded_reading_stops() {
        let mut harness = Harness::new();
        let request = spawn_request(&harness.client, "big");
        let _request_line = harness.read_message().await;

        let chunk = vec![b'x'; MAX_MCP_MESSAGE_BYTES + 1];
        harness.write_raw(&chunk).await;
        harness.write_raw(b"\n").await;

        harness.wait_reason(TransportReason::TooLarge).await;
        assert_eq!(request.await.unwrap(), Err(CallFailure::Transport));
        assert_eq!(harness.observer.spawned.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn a_batch_array_terminates_the_transport() {
        let mut harness = Harness::new();
        let request = spawn_request(&harness.client, "wait");
        let _request_line = harness.read_message().await;

        harness.write_message(&json!([])).await;

        harness.wait_reason(TransportReason::Protocol).await;
        assert_eq!(request.await.unwrap(), Err(CallFailure::Transport));
    }

    #[tokio::test]
    async fn a_non_object_top_level_value_terminates_the_transport() {
        let mut harness = Harness::new();
        let request = spawn_request(&harness.client, "wait");
        let _request_line = harness.read_message().await;

        harness.write_raw(b"\"hello\"\n").await;

        harness.wait_reason(TransportReason::Protocol).await;
        assert_eq!(request.await.unwrap(), Err(CallFailure::Transport));
    }

    #[tokio::test]
    async fn a_request_after_the_reader_stops_returns_transport_without_hanging() {
        let mut harness = Harness::new();
        harness.write_message(&json!([])).await;
        harness.wait_reason(TransportReason::Protocol).await;

        let outcome = tokio::time::timeout(
            Duration::from_secs(1),
            harness.client.request("late", json!({})),
        )
        .await
        .expect("a request after the reader stopped must not hang");
        assert_eq!(outcome, Err(CallFailure::Transport));
        assert_eq!(harness.pending_len(), 0);

        let mut line = String::new();
        let written = tokio::time::timeout(
            Duration::from_millis(50),
            harness.peer_in.read_line(&mut line),
        )
        .await;
        assert!(
            written.is_err(),
            "a lost transport must not write the request"
        );

        // One failure notification, however many tasks notice it.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(harness.observer.reasons(), vec![TransportReason::Protocol]);
    }

    #[tokio::test]
    async fn a_normal_response_emits_no_cancellation() {
        let mut harness = Harness::new();
        let request = spawn_request(&harness.client, "ok");
        let message = harness.read_message().await;
        let id = message["id"].as_u64().expect("numeric id");
        harness
            .write_message(&json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}}))
            .await;

        assert_eq!(request.await.unwrap(), Ok(json!({"ok": true})));
        assert_eq!(harness.pending_len(), 0);

        let mut line = String::new();
        let extra = tokio::time::timeout(
            Duration::from_millis(50),
            harness.peer_in.read_line(&mut line),
        )
        .await;
        assert!(
            extra.is_err(),
            "a delivered response must not queue a cancellation"
        );
    }

    // ---- discovery ----

    use std::time::Instant;

    /// A peer that answers `initialize` with `version` and the given extras.
    async fn answer_initialize(harness: &mut Harness, result: Value) -> Value {
        let request = harness.read_message().await;
        assert_eq!(request["method"], "initialize");
        harness
            .write_message(&json!({
                "jsonrpc": "2.0",
                "id": request["id"].clone(),
                "result": result,
            }))
            .await;
        request
    }

    async fn answer_tools(harness: &mut Harness, result: Value) {
        let request = harness.read_message().await;
        assert_eq!(request["method"], "tools/list");
        harness
            .write_message(&json!({
                "jsonrpc": "2.0",
                "id": request["id"].clone(),
                "result": result,
            }))
            .await;
    }

    fn initialize_result(version: &str) -> Value {
        json!({
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "peer", "version": "1.2.3"},
        })
    }

    fn spawn_discovery(
        harness: &Harness,
    ) -> tokio::task::JoinHandle<Result<Discovery, DiscoveryFailure>> {
        let protocol = McpProtocol::new(harness.client.clone());
        tokio::spawn(
            async move { discover(&protocol, Instant::now() + Duration::from_secs(10)).await },
        )
    }

    async fn discovery_timed(
        handle: tokio::task::JoinHandle<Result<Discovery, DiscoveryFailure>>,
    ) -> Result<Discovery, DiscoveryFailure> {
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("discovery must not hang")
            .expect("discovery task")
    }

    #[tokio::test]
    async fn initialize_then_initialized_then_tools_list_in_order() {
        let mut harness = Harness::new();
        let handle = spawn_discovery(&harness);

        let initialize = harness.read_message().await;
        assert_eq!(initialize["method"], "initialize");
        assert_eq!(initialize["params"]["protocolVersion"], "2025-11-25");
        assert_eq!(initialize["params"]["capabilities"], json!({}));
        assert_eq!(initialize["params"]["clientInfo"]["name"], "rsia");
        assert_eq!(
            initialize["params"]["clientInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );
        harness
            .write_message(&json!({
                "jsonrpc": "2.0",
                "id": initialize["id"].clone(),
                "result": initialize_result("2025-11-25"),
            }))
            .await;

        let initialized = harness.read_message().await;
        assert_eq!(initialized["method"], "notifications/initialized");

        let list = harness.read_message().await;
        assert_eq!(list["method"], "tools/list");
        assert_eq!(list["params"], json!({}));
        harness
            .write_message(&json!({
                "jsonrpc": "2.0",
                "id": list["id"].clone(),
                "result": {"tools": []},
            }))
            .await;

        let discovery = discovery_timed(handle).await.expect("discovery");
        assert!(discovery.tools.is_empty());
    }

    #[tokio::test]
    async fn every_accepted_protocol_version_is_ready() {
        for version in ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"] {
            let mut harness = Harness::new();
            let handle = spawn_discovery(&harness);
            answer_initialize(&mut harness, initialize_result(version)).await;
            let _initialized = harness.read_message().await;
            answer_tools(&mut harness, json!({"tools": []})).await;

            let discovery = discovery_timed(handle)
                .await
                .unwrap_or_else(|failure| panic!("{version} must be accepted: {failure:?}"));
            assert!(discovery.tools.is_empty(), "{version}");
        }
    }

    #[tokio::test]
    async fn an_unknown_or_2026_version_is_a_version_failure() {
        for version in ["1999-01-01", "2026-07-28"] {
            let mut harness = Harness::new();
            let handle = spawn_discovery(&harness);
            answer_initialize(&mut harness, initialize_result(version)).await;

            let outcome = discovery_timed(handle).await;
            assert!(
                matches!(outcome, Err(DiscoveryFailure::Version(_))),
                "{version} -> {outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_missing_server_info_still_succeeds_with_unknown_version() {
        let mut harness = Harness::new();
        let handle = spawn_discovery(&harness);
        answer_initialize(
            &mut harness,
            json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}}),
        )
        .await;
        let _initialized = harness.read_message().await;
        answer_tools(&mut harness, json!({"tools": [{"name": "echo"}]})).await;

        let discovery = discovery_timed(handle).await.expect("discovery");
        assert_eq!(discovery.server_version, None);
        assert_eq!(discovery.tools.len(), 1);
        assert_eq!(discovery.tools[0].name.as_deref(), Some("echo"));
    }

    #[tokio::test]
    async fn missing_capabilities_tools_means_zero_tools() {
        let mut harness = Harness::new();
        let handle = spawn_discovery(&harness);
        answer_initialize(
            &mut harness,
            json!({"protocolVersion": "2025-11-25", "capabilities": {}}),
        )
        .await;
        let _initialized = harness.read_message().await;

        let discovery = discovery_timed(handle).await.expect("discovery");
        assert!(discovery.tools.is_empty());

        let mut line = String::new();
        let extra = tokio::time::timeout(
            Duration::from_millis(50),
            harness.peer_in.read_line(&mut line),
        )
        .await;
        assert!(extra.is_err(), "no tools/list without capabilities.tools");
    }

    #[tokio::test]
    async fn two_pages_are_joined_and_a_repeated_cursor_is_a_protocol_failure() {
        let mut harness = Harness::new();
        let handle = spawn_discovery(&harness);
        answer_initialize(&mut harness, initialize_result("2025-11-25")).await;
        let _initialized = harness.read_message().await;

        answer_tools(
            &mut harness,
            json!({"tools": [{"name": "a"}], "nextCursor": "p2"}),
        )
        .await;
        let second = harness.read_message().await;
        assert_eq!(second["params"], json!({"cursor": "p2"}));
        harness
            .write_message(&json!({
                "jsonrpc": "2.0",
                "id": second["id"].clone(),
                "result": {"tools": [{"name": "b"}]},
            }))
            .await;

        let discovery = discovery_timed(handle).await.expect("discovery");
        assert_eq!(discovery.tools.len(), 2);
        assert_eq!(discovery.tools[0].name.as_deref(), Some("a"));
        assert_eq!(discovery.tools[1].name.as_deref(), Some("b"));

        let mut harness = Harness::new();
        let handle = spawn_discovery(&harness);
        answer_initialize(&mut harness, initialize_result("2025-11-25")).await;
        let _initialized = harness.read_message().await;
        answer_tools(&mut harness, json!({"tools": [], "nextCursor": "p2"})).await;
        let second = harness.read_message().await;
        assert_eq!(second["params"], json!({"cursor": "p2"}));
        harness
            .write_message(&json!({
                "jsonrpc": "2.0",
                "id": second["id"].clone(),
                "result": {"tools": [], "nextCursor": "p2"},
            }))
            .await;

        let outcome = discovery_timed(handle).await;
        assert!(
            matches!(outcome, Err(DiscoveryFailure::Protocol(_))),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn a_missing_tools_array_is_a_protocol_failure() {
        let mut harness = Harness::new();
        let handle = spawn_discovery(&harness);
        answer_initialize(&mut harness, initialize_result("2025-11-25")).await;
        let _initialized = harness.read_message().await;
        answer_tools(&mut harness, json!({})).await;

        let outcome = discovery_timed(handle).await;
        assert!(
            matches!(outcome, Err(DiscoveryFailure::Protocol(_))),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn a_tool_without_a_name_is_returned_as_name_none() {
        let mut harness = Harness::new();
        let handle = spawn_discovery(&harness);
        answer_initialize(&mut harness, initialize_result("2025-11-25")).await;
        let _initialized = harness.read_message().await;
        answer_tools(
            &mut harness,
            json!({"tools": [{
                "description": "nameless",
                "title": "Title",
                "inputSchema": {"type": "object"},
            }]}),
        )
        .await;

        let discovery = discovery_timed(handle).await.expect("discovery");
        assert_eq!(discovery.tools.len(), 1);
        let tool = &discovery.tools[0];
        assert_eq!(tool.name, None);
        assert_eq!(tool.description.as_deref(), Some("nameless"));
        assert_eq!(tool.title.as_deref(), Some("Title"));
        assert_eq!(tool.input_schema, Some(json!({"type": "object"})));
    }

    #[tokio::test]
    async fn instructions_are_captured_when_string_and_ignored_otherwise() {
        let mut harness = Harness::new();
        let handle = spawn_discovery(&harness);
        let mut with_instructions = initialize_result("2025-11-25");
        with_instructions["instructions"] = json!("be nice");
        answer_initialize(&mut harness, with_instructions).await;
        let _initialized = harness.read_message().await;
        answer_tools(&mut harness, json!({"tools": []})).await;
        let discovery = discovery_timed(handle).await.expect("discovery");
        assert_eq!(discovery.instructions.as_deref(), Some("be nice"));

        let mut harness = Harness::new();
        let handle = spawn_discovery(&harness);
        let mut numeric = initialize_result("2025-11-25");
        numeric["instructions"] = json!(42);
        answer_initialize(&mut harness, numeric).await;
        let _initialized = harness.read_message().await;
        answer_tools(&mut harness, json!({"tools": []})).await;
        let discovery = discovery_timed(handle).await.expect("discovery");
        assert_eq!(discovery.instructions, None);
    }

    #[tokio::test]
    async fn an_expired_step_deadline_is_a_timeout() {
        let mut harness = Harness::new();
        let protocol = McpProtocol::new(harness.client.clone());
        let outcome =
            tokio::time::timeout(Duration::from_secs(2), discover(&protocol, Instant::now()))
                .await
                .expect("an expired deadline must not hang");
        assert_eq!(outcome, Err(DiscoveryFailure::Timeout));

        let mut line = String::new();
        let written = tokio::time::timeout(
            Duration::from_millis(50),
            harness.peer_in.read_line(&mut line),
        )
        .await;
        assert!(written.is_err(), "an expired step must not send initialize");
    }

    #[tokio::test]
    async fn a_server_ping_request_receives_an_empty_result() {
        let mut harness = Harness::new();
        harness
            .write_message(&json!({"jsonrpc": "2.0", "id": 7, "method": "ping"}))
            .await;

        let reply = harness.read_message().await;
        assert_eq!(reply, json!({"jsonrpc": "2.0", "id": 7, "result": {}}));
    }

    #[tokio::test]
    async fn an_unknown_server_request_gets_method_not_found() {
        let mut harness = Harness::new();
        harness
            .write_message(&json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "sampling/createMessage",
                "params": {}
            }))
            .await;

        let reply = harness.read_message().await;
        assert_eq!(reply["jsonrpc"], "2.0");
        assert_eq!(reply["id"], 11);
        assert_eq!(reply["error"]["code"], -32601);
    }

    // ---- process spawn, process group, shutdown ----

    #[cfg(unix)]
    fn process_log() -> (tempfile::TempDir, Arc<DaemonLog>) {
        let dir = tempfile::TempDir::new().expect("log dir");
        let log = Arc::new(DaemonLog::open_with_level(dir.path(), LogLevel::Debug).expect("log"));
        (dir, log)
    }

    #[cfg(unix)]
    fn configured(command: &[&str], env: &[&str]) -> rsia_core::config::McpServerConfig {
        rsia_core::config::McpServerConfig {
            name: "proc".to_owned(),
            command: command.iter().map(|part| (*part).to_owned()).collect(),
            transport: None,
            url: None,
            bearer_token: None,
            client_id: None,
            env: env.iter().map(|entry| (*entry).to_owned()).collect(),
            cwd: None,
            enabled: true,
            enabled_tools: Vec::new(),
            disabled_tools: Vec::new(),
            capabilities: Vec::new(),
            trust_read_only_hints: false,
            timeout_ms: rsia_core::config::DEFAULT_MCP_TIMEOUT_MS,
            max_output_bytes: rsia_core::config::DEFAULT_MCP_MAX_OUTPUT_BYTES,
        }
    }

    /// Resolves `config.env` against the real parent environment plus `extra`.
    #[cfg(unix)]
    fn resolved(
        config: &rsia_core::config::McpServerConfig,
        extra: &[(&str, &str)],
        log: &Arc<DaemonLog>,
    ) -> crate::mcp::env::ResolvedEnv {
        let mut parent: std::collections::BTreeMap<String, String> = std::env::vars().collect();
        for (name, value) in extra {
            parent.insert((*name).to_owned(), (*value).to_owned());
        }
        crate::mcp::env::resolve_env(&config.env, &parent, &config.name, log)
            .expect("the declared names resolve")
    }

    /// Spawns one recorded client, or panics with the failure.
    #[cfg(unix)]
    fn spawn_process(
        config: &rsia_core::config::McpServerConfig,
        root: &std::path::Path,
        log: &Arc<DaemonLog>,
        observer: &Arc<Recorder>,
    ) -> Arc<StdioTransport> {
        let env = resolved(config, &[], log);
        match spawn(
            config,
            root,
            env,
            Arc::clone(log),
            Some(Arc::clone(observer) as Arc<dyn McpObserver>),
        ) {
            Ok(client) => client,
            Err(failure) => panic!("spawn failed: {failure:?}"),
        }
    }

    #[cfg(unix)]
    async fn wait_for_stderr_line(client: &StdioTransport, limit: Duration) -> Option<String> {
        let deadline = Instant::now() + limit;
        loop {
            let has_newline = lock(&client.stderr).contains(&b'\n');
            if has_newline || Instant::now() >= deadline {
                return client.stderr_summary();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn spawn_records_the_pid_and_shutdown_reaps_the_child() {
        let (dir, log) = process_log();
        let config = configured(&["/bin/sh", "-c", "exit 0"], &[]);
        let observer = Arc::new(Recorder::default());
        let client = spawn_process(&config, dir.path(), &log, &observer);

        let spawned = observer.spawned.lock().unwrap().clone();
        assert_eq!(spawned.len(), 1);
        assert_eq!(spawned[0].0, "proc");
        assert!(spawned[0].1 > 0, "a real child has a nonzero pid");

        tokio::time::timeout(Duration::from_secs(3), client.shutdown())
            .await
            .expect("shutdown must not hang");
        tokio::time::timeout(Duration::from_secs(1), client.shutdown())
            .await
            .expect("a second shutdown is a no-op");
        assert!(client.reaped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn spawn_failure_names_only_argv0_and_the_os_error() {
        let (dir, log) = process_log();
        let config = configured(&["/definitely/missing", "--secret", "argument"], &[]);
        let env = resolved(&config, &[], &log);
        let failure = match spawn(&config, dir.path(), env, log, None) {
            Ok(_) => panic!("a missing binary must not spawn"),
            Err(failure) => failure,
        };
        assert_eq!(failure.argv0, "/definitely/missing");
        assert!(!failure.unsupported);
        assert!(
            !failure.error.contains("--secret") && !failure.error.contains("argument"),
            "the failure must not repeat argv: {}",
            failure.error
        );
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn spawn_clears_the_environment_and_injects_only_the_resolved_map() {
        let (dir, log) = process_log();
        let out = dir.path().join("env.dump");
        let declaration = format!("RSIA_OUT={}", out.display());
        let config = configured(
            &["/bin/sh", "-c", "env > \"$RSIA_OUT\"; sleep 5"],
            &[&declaration, "RSIA_DECLARED=yes"],
        );
        let env = resolved(&config, &[("RSIA_SHOULD_NOT_PASS", "1")], &log);
        assert!(env.vars.contains_key("RSIA_OUT"));
        let observer = Arc::new(Recorder::default());
        let client = spawn(
            &config,
            dir.path(),
            env,
            Arc::clone(&log),
            Some(Arc::clone(&observer) as Arc<dyn McpObserver>),
        )
        .expect("spawn");

        let deadline = Instant::now() + Duration::from_secs(5);
        while std::fs::metadata(&out).map(|meta| meta.len()).unwrap_or(0) == 0 {
            assert!(Instant::now() < deadline, "the env dump was never written");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let dump = std::fs::read_to_string(&out).expect("env dump");
        assert!(
            dump.lines().any(|line| line == "RSIA_DECLARED=yes"),
            "{dump}"
        );
        assert!(
            dump.lines().any(|line| line.starts_with("RSIA_OUT=")),
            "{dump}"
        );
        assert!(
            !dump
                .lines()
                .any(|line| line.starts_with("RSIA_SHOULD_NOT_PASS=")),
            "an undeclared parent variable must not leak: {dump}"
        );
        assert!(
            dump.lines().any(|line| line.starts_with("PATH=")),
            "PATH is baseline and present in the parent: {dump}"
        );

        client.shutdown().await;
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn shutdown_terminates_the_process_group() {
        let (dir, log) = process_log();
        let config = configured(&["/bin/sh", "-c", "sleep 300 & wait"], &[]);
        let observer = Arc::new(Recorder::default());
        let client = spawn_process(&config, dir.path(), &log, &observer);
        let pid = observer.spawned.lock().unwrap()[0].1;

        tokio::time::timeout(Duration::from_secs(5), client.shutdown())
            .await
            .expect("shutdown must not hang");

        let group = rustix::process::Pid::from_raw(pid).expect("a live pid is nonzero");
        let group = rustix::process::test_kill_process_group(group);
        assert!(
            group.is_err(),
            "the process group {pid} must be gone: {group:?}"
        );
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn stderr_summary_keeps_the_first_line_and_truncates_to_256_bytes() {
        let (dir, log) = process_log();
        let config = configured(
            &[
                "/bin/sh",
                "-c",
                "printf 'first line\\nsecond\\n' >&2; sleep 5",
            ],
            &[],
        );
        let observer = Arc::new(Recorder::default());
        let client = spawn_process(&config, dir.path(), &log, &observer);
        let summary = wait_for_stderr_line(&client, Duration::from_secs(5))
            .await
            .expect("a summary is captured");
        assert_eq!(summary, "first line");
        client.shutdown().await;

        let config = configured(&["/bin/sh", "-c", "printf '%0300d\\n' 0 >&2; sleep 5"], &[]);
        let observer = Arc::new(Recorder::default());
        let client = spawn_process(&config, dir.path(), &log, &observer);
        let summary = wait_for_stderr_line(&client, Duration::from_secs(5))
            .await
            .expect("a summary is captured");
        assert_eq!(summary.len(), 256, "{summary:?}");
        assert!(summary.chars().all(|character| character == '0'));
        client.shutdown().await;
    }

    #[test]
    fn stderr_summary_stops_at_a_char_boundary() {
        let mut line = vec![b'x'; 255];
        line.extend_from_slice("é".as_bytes());
        let summary = first_line_summary(&line).expect("a summary");
        assert_eq!(summary.len(), 255, "the split char is dropped whole");

        let prefixed: Vec<u8> = "é".repeat(200).into_bytes();
        let summary = first_line_summary(&prefixed).expect("a summary");
        assert!(summary.len() <= 256);
        assert!(summary.is_char_boundary(summary.len()));
    }

    #[test]
    fn stderr_summary_handles_a_tail_that_starts_mid_character() {
        // The ring begins on the continuation byte of a two-byte `é`.
        let mut bytes = vec![0xA9];
        bytes.extend_from_slice(b"after\nrest\n");
        assert_eq!(first_line_summary(&bytes).as_deref(), Some("after"));

        // Several leading continuation bytes are skipped, and a trailing `\r`
        // from a Windows-style wrapper is stripped.
        let mut bytes = vec![0x80, 0x80];
        bytes.extend_from_slice(b"line\r\nnext");
        assert_eq!(first_line_summary(&bytes).as_deref(), Some("line"));

        // A blank first line stays visible instead of becoming `None`.
        assert_eq!(first_line_summary(b"\nnext\n").as_deref(), Some(""));
        assert_eq!(first_line_summary(b""), None);
    }
}
