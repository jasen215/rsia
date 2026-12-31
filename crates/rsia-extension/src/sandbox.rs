//! The `Sandbox` trait and its execution payloads.
//!
//! A sandbox runs one command in an operating-system isolation boundary and
//! reports how much isolation it actually enforces. The trait has exactly those
//! two questions: `execute` and `enforcement`. Backend probing, backend
//! selection, execution mechanics, and output/time limits belong to feature 53
//! and the kernel, not to this module.
//!
//! `SandboxOutput` keeps `stdout` and `stderr` as bytes so
//! `Limits::max_output_bytes` is measured in bytes, not characters, and
//! non-UTF-8 output is preserved for the caller to decide how to render.

use std::fmt;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::ctx::CallCtx;
use crate::error::SandboxError;
use crate::future::SeamFuture;

/// How completely a sandbox can isolate a command.
///
/// A closed set: a wire value outside the set is a deserialization error,
/// never a fallback. `Partial` means some isolation is in place but not the
/// full file-and-network policy, so a caller requiring full isolation fails
/// closed rather than treating it as complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxEnforcement {
    /// File and network access are both restricted.
    Full,
    /// Some isolation is enforced, but not the full policy.
    Partial,
    /// No isolation could be established.
    Unavailable,
}

impl SandboxEnforcement {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 3] = [Self::Full, Self::Partial, Self::Unavailable];

    /// The `snake_case` wire name of this variant.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for SandboxEnforcement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The loopback endpoint of the per-execution sandbox proxy.
///
/// Non-exhaustive like the payloads around it: a later feature may add a
/// transport or credential field without breaking extension code. It is built
/// through [`ProxyEndpoint::new`] because a non-exhaustive struct cannot be
/// constructed with a struct literal outside this crate.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyEndpoint {
    /// The address the proxy listens on. Always loopback today.
    pub host: IpAddr,
    /// The kernel-assigned port.
    pub port: u16,
}

impl ProxyEndpoint {
    /// Builds an endpoint from its address and port.
    #[must_use]
    pub const fn new(host: IpAddr, port: u16) -> Self {
        Self { host, port }
    }
}

/// The longest accepted git identity value, in bytes.
pub const MAX_GIT_AUTHOR_VALUE_BYTES: usize = 256;

/// Whether one git identity value is usable: non-blank after trimming,
/// at most [`MAX_GIT_AUTHOR_VALUE_BYTES`], and free of control characters.
#[must_use]
pub fn git_author_value_is_valid(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_GIT_AUTHOR_VALUE_BYTES
        && !value.chars().any(char::is_control)
}

/// A complete git identity for one agent.
///
/// Both fields are required when the table appears; there is no partial agent
/// identity. The same type is the `[agents.<id>.git_author]` schema type and
/// the value carried by [`SandboxRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitAuthor {
    /// The author and committer name.
    pub name: String,
    /// The author and committer email.
    pub email: String,
}

/// Where a sandboxed execution came from.
///
/// The origin travels with the request so a backend, a proxy gate, or a log
/// can treat an unattended cron run differently from a session turn without
/// guessing from the command line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxOrigin {
    /// A session turn or a tool call made during one.
    #[default]
    Turn,
    /// A cron shell job running without a session.
    Cron,
}

impl SandboxOrigin {
    /// The frozen wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Turn => "turn",
            Self::Cron => "cron",
        }
    }
}

/// The client environment a session turn runs with.
///
/// This is the seam form: the daemon maps the session's client environment
/// snapshot onto it, so a backend can reproduce the client's `PATH` and SSH
/// agent socket without knowing the wire type.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientEnv {
    /// The client `PATH`, when the client reported one.
    pub path: Option<String>,
    /// The client SSH agent socket, when the client reported one.
    pub ssh_auth_sock: Option<PathBuf>,
}

/// One frozen protected-write call context (spec 278 §4.1).
///
/// Internal seam type, not a wire type: it travels from the shell gate to
/// the sandbox handle inside one process and is never filled by a model.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedWritePlan {
    /// The workspace generation the snapshot was frozen against.
    pub workspace_generation: u64,
    /// The writable-roots snapshot fingerprint (p274).
    pub roots_fingerprint: String,
    /// The protected-set fingerprint (digest over policy roots and the
    /// project protected constants).
    pub protected_fingerprint: String,
    /// The tool call this plan belongs to.
    pub call_id: String,
    /// Protected entries still in force after target-level approvals.
    pub entries: Vec<ProtectedEntry>,
    /// The exact paths an approval reopened; re-bound writable after masks.
    pub approved: Vec<ApprovedPath>,
}

impl ProtectedWritePlan {
    /// Builds a frozen protected-write plan (required because the struct is
    /// `#[non_exhaustive]`).
    #[must_use]
    pub fn new(
        workspace_generation: u64,
        roots_fingerprint: impl Into<String>,
        protected_fingerprint: impl Into<String>,
        call_id: impl Into<String>,
        entries: Vec<ProtectedEntry>,
        approved: Vec<ApprovedPath>,
    ) -> Self {
        Self {
            workspace_generation,
            roots_fingerprint: roots_fingerprint.into(),
            protected_fingerprint: protected_fingerprint.into(),
            call_id: call_id.into(),
            entries,
            approved,
        }
    }
}

/// One protected path entry of the frozen view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedEntry {
    /// Absolute lexical path (canonical where it exists).
    pub path: String,
    /// How the mount plan treats the entry.
    pub kind: ProtectedKind,
}

/// The masking shape of one protected entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedKind {
    /// A protected file path.
    File,
    /// A protected directory path.
    Dir,
    /// A protected directory whose entire subtree is masked.
    Subtree,
    /// A path node whose entry is pinned but whose children stay writable:
    /// the directory entry cannot be renamed, removed or created; an existing
    /// file is masked read-only (spec 337 C3).
    Node,
}

/// One target-level approval (spec 278 §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedPath {
    /// The exact canonical target the approval named.
    pub path: String,
    /// True when the approval declared a subtree, false for a file.
    pub subtree: bool,
}

/// One command to run in a sandbox.
///
/// Non-exhaustive: the kernel may add fields such as stdin or a resource
/// policy without breaking extension code, which builds this type through
/// [`SandboxRequest::new`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxRequest {
    /// The program and its arguments; `argv[0]` is the program.
    pub argv: Vec<String>,
    /// The working directory the command runs in.
    pub cwd: String,
    /// The environment the command sees, in addition to the backend's baseline.
    pub env: Vec<(String, String)>,
    /// The proxy endpoint this execution is confined to, when the egress
    /// policy is `proxy`. Absent for every other policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyEndpoint>,
    /// Who started this execution.
    #[serde(default)]
    pub origin: SandboxOrigin,
    /// The agent identity that must override repository and host identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_author: Option<GitAuthor>,
    /// The client environment of the session this execution belongs to.
    /// Absent for cron runs and for clients that reported no environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_env: Option<ClientEnv>,
    /// The frozen protected-write plan for one call under workspace-bounded
    /// Bubblewrap enforcement.
    ///
    /// Internal seam carrier, not a wire type: it travels from the shell gate
    /// to the sandbox handle inside one process and is never exposed over RPC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_write: Option<ProtectedWritePlan>,
}

impl SandboxRequest {
    /// Builds a request with an empty environment.
    #[must_use]
    pub fn new(argv: Vec<String>, cwd: impl Into<String>) -> Self {
        Self {
            argv,
            cwd: cwd.into(),
            env: Vec::new(),
            proxy: None,
            origin: SandboxOrigin::Turn,
            git_author: None,
            client_env: None,
            protected_write: None,
        }
    }

    /// Attaches the frozen protected-write plan for this execution.
    #[must_use]
    pub fn with_protected_write(mut self, plan: ProtectedWritePlan) -> Self {
        self.protected_write = Some(plan);
        self
    }

    /// Attaches the agent identity this execution must use.
    #[must_use]
    pub fn with_git_author(mut self, git_author: GitAuthor) -> Self {
        self.git_author = Some(git_author);
        self
    }

    /// Attaches the proxy endpoint this execution must use.
    #[must_use]
    pub fn with_proxy(mut self, proxy: ProxyEndpoint) -> Self {
        self.proxy = Some(proxy);
        self
    }

    /// Marks who started this execution.
    #[must_use]
    pub fn with_origin(mut self, origin: SandboxOrigin) -> Self {
        self.origin = origin;
        self
    }

    /// Attaches the session client environment this execution must use.
    #[must_use]
    pub fn with_client_env(mut self, client_env: ClientEnv) -> Self {
        self.client_env = Some(client_env);
        self
    }
}

/// The whole-stream byte counts for both streams, including bytes dropped
/// outside the retained window.
///
/// The backend is the producer: it fills these from its own capture, never by
/// inferring them from the returned window. Truncation and exactness are not
/// part of this struct; they are derived by comparing a count with its window
/// length.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxCaptureTotals {
    /// The whole-stream stdout byte count.
    pub stdout_bytes: u64,
    /// The whole-stream stderr byte count.
    pub stderr_bytes: u64,
}

impl SandboxCaptureTotals {
    /// Builds the totals from the whole-stream counts of both streams.
    #[must_use]
    pub const fn new(stdout_bytes: u64, stderr_bytes: u64) -> Self {
        Self {
            stdout_bytes,
            stderr_bytes,
        }
    }
}

/// The outcome of one sandboxed command.
///
/// Non-exhaustive: the kernel may add fields without breaking extension code,
/// which builds this type through [`SandboxOutput::new`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxOutput {
    /// The process exit status.
    pub status: i32,
    /// The captured standard output, byte for byte.
    pub stdout: Vec<u8>,
    /// The captured standard error, byte for byte.
    pub stderr: Vec<u8>,
    /// The exact whole-stream counts for both streams. `None` means the
    /// implementation cannot vouch for the counts on this call, so consumers
    /// fall back to the approximate path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<SandboxCaptureTotals>,
}

impl SandboxOutput {
    /// Builds an output from its status and captured streams.
    #[must_use]
    pub fn new(status: i32, stdout: Vec<u8>, stderr: Vec<u8>) -> Self {
        Self {
            status,
            stdout,
            stderr,
            capture: None,
        }
    }

    /// Attaches the exact whole-stream counts the backend guarantees.
    #[must_use]
    pub fn with_capture(mut self, capture: SandboxCaptureTotals) -> Self {
        self.capture = Some(capture);
        self
    }
}

/// One started process whose standard streams and exit status a session owns
/// (spec 52.1 §3 rule 5).
///
/// The trait is deliberately blocking and IO-typed: a session reads its output
/// on a blocking reader thread and reaps the child on a blocking wait thread,
/// so the seam needs no async runtime and no tokio dependency. The streams are
/// handed over exactly once, which makes a second reader impossible.
pub trait SandboxProcess: Send {
    /// The process id, when the platform reported one.
    fn pid(&self) -> Option<u32>;
    /// Takes the standard input stream, when the child has one.
    fn take_stdin(&mut self) -> Option<Box<dyn Write + Send>>;
    /// Takes the standard output stream, when the child has one.
    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>>;
    /// Takes the standard error stream, when the child has one.
    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>>;
    /// Returns the exit code if the process has exited, without blocking.
    ///
    /// # Errors
    ///
    /// Returns the OS error when the status cannot be observed.
    fn try_wait(&mut self) -> std::io::Result<Option<i32>>;
    /// Blocks until the process exits and returns its exit code.
    ///
    /// # Errors
    ///
    /// Returns the OS error when the status cannot be observed.
    fn wait(&mut self) -> std::io::Result<i32>;
}

/// An implementation that runs commands inside an OS isolation boundary.
///
/// The trait is exactly two methods: `execute` runs one command, `enforcement`
/// reports how much isolation this implementation actually provides. The
/// kernel owns backend selection, limits, and the decision to refuse a call
/// when the reported enforcement is insufficient.
pub trait Sandbox: Send + Sync {
    /// Runs one command and returns its captured output.
    ///
    /// # Errors
    ///
    /// Returns `SandboxError` when the command cannot produce an outcome, for
    /// example no backend is available, the call was cancelled, the call
    /// exceeded its deadline, or the implementation failed.
    fn execute(
        &self,
        req: SandboxRequest,
        ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<SandboxOutput, SandboxError>>;

    /// Starts one process that stays alive past the call (spec 52.1 §3 rule 5).
    ///
    /// The default implementation fails closed: a backend that has not
    /// implemented session processes reports itself unavailable rather than
    /// letting the caller fall back to an unsandboxed host process.
    ///
    /// # Errors
    ///
    /// Returns `SandboxError::SandboxUnavailable` for an implementation that
    /// does not support started processes, or the implementation's own failure.
    fn spawn(
        &self,
        req: SandboxRequest,
        ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<Box<dyn SandboxProcess>, SandboxError>> {
        let _ = (req, ctx);
        Box::pin(async { Err(SandboxError::SandboxUnavailable) })
    }

    /// Reports how completely this sandbox isolates a command.
    fn enforcement(&self) -> SandboxEnforcement;
}
