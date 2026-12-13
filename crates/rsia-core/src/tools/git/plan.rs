//! Git push plan resolution and commit freeze (spec 258 §3.3, §3.6).
//!
//! The plan is resolved once, when approval is requested: the checkout root is
//! validated against the effective writable roots, the git directory and object
//! store are read without hooks or network, and `HEAD` is frozen to a commit id.
//! The executor pushes that frozen id, never a re-resolved `HEAD`.

use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use rsia_protocol::{RootMode, ToolCallId};

use crate::git::checkout_root;
use crate::permissions::EffectiveRoots;
use crate::permissions::roots::canonical_root;

use super::remote::{GitDestination, GitDirection, HostGitRemote, RemoteSource, SshDestination};

/// The remote id or SSH profile is not configured.
pub const GIT_NOT_CONFIGURED: &str = "git_not_configured";
/// The remote URL is not a host SSH URL or the platform has no SSH client.
pub const GIT_UNSUPPORTED: &str = "unsupported";
/// The identity file or known-hosts file is unusable.
pub const GIT_CREDENTIAL_MISSING: &str = "git_credential_missing";
/// The repository path is outside every writable root.
pub const GIT_PATH_OUTSIDE_WORKSPACE: &str = "git_path_outside_workspace";
/// The path is not a git checkout root.
pub const GIT_NOT_A_REPOSITORY: &str = "git_not_a_repository";
/// `HEAD` does not name a commit.
pub const GIT_UNKNOWN_COMMIT: &str = "git_unknown_commit";
/// The branch is not a legal short name under `refs/heads/`.
pub const GIT_INVALID_BRANCH: &str = "git_invalid_branch";
/// The SSH server asked for an identity the host does not have.
pub const AUTHENTICATION_REQUIRED: &str = "authentication_required";
/// The host key is unknown or changed.
pub const HOST_KEY_REJECTED: &str = "host_key_rejected";
/// The push exceeded its deadline.
pub const GIT_PUSH_TIMEOUT: &str = "git_push_timeout";
/// The remote refused the push.
pub const GIT_PUSH_REJECTED: &str = "git_push_rejected";
/// The push failed for any other reason.
pub const GIT_PUSH_FAILED: &str = "git_push_failed";

/// The hard bound for one freeze-time git invocation.
const FREEZE_TIMEOUT_MS: u64 = 5_000;
/// The per-stream capture ceiling for one freeze-time git invocation.
const FREEZE_STREAM_LIMIT: usize = 64 * 1024;

/// A `git.push` refusal or execution failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitPushError {
    /// The stable error code.
    pub code: &'static str,
    /// The human-readable message.
    pub message: String,
    /// The argument that caused the refusal, when one does.
    pub field: Option<&'static str>,
    /// The captured stderr tail, when the failure came from git.
    pub stderr: Option<String>,
}

impl GitPushError {
    /// Build an error with a code and message.
    #[must_use]
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            field: None,
            stderr: None,
        }
    }

    /// Name the argument that caused the refusal.
    #[must_use]
    pub fn field(mut self, field: &'static str) -> Self {
        self.field = Some(field);
        self
    }

    /// Attach a captured stderr tail.
    #[must_use]
    pub fn with_stderr(mut self, stderr: impl Into<String>) -> Self {
        self.stderr = Some(stderr.into());
        self
    }

    /// Render the error as the tool's JSON output.
    #[must_use]
    pub fn to_tool_output(&self) -> String {
        let mut output = serde_json::Map::new();
        output.insert("code".into(), self.code.into());
        output.insert("message".into(), self.message.clone().into());
        if let Some(field) = self.field {
            output.insert("field".into(), field.into());
        }
        if let Some(stderr) = &self.stderr {
            output.insert("stderr".into(), stderr.clone().into());
        }
        serde_json::Value::Object(output).to_string()
    }
}

/// One frozen push: the checkout, its object store, the remote, and the commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitPushPlan {
    /// The canonical checkout root.
    pub repo: PathBuf,
    /// The absolute git directory (a linked worktree's own gitdir).
    pub git_dir: PathBuf,
    /// The absolute object store, shared by linked worktrees.
    pub objects: PathBuf,
    /// The remote id.
    pub remote_id: String,
    /// Where the remote came from.
    pub source: RemoteSource,
    /// The push endpoint.
    pub endpoint: super::remote::GitEndpoint,
    /// The short branch name under `refs/heads/`.
    pub branch: String,
    /// The frozen 40- or 64-hex commit id.
    pub commit: String,
}

impl GitPushPlan {
    /// Resolve a repository, its object store, and the commit `HEAD` names.
    ///
    /// `repo` is resolved relative to the session `cwd`; the canonical result
    /// must sit inside one effective writable root and be a checkout root.
    ///
    /// # Errors
    ///
    /// Returns [`GIT_NOT_A_REPOSITORY`] for an empty, missing, or non-root
    /// path, [`GIT_PATH_OUTSIDE_WORKSPACE`] when the canonical path escapes
    /// every writable root, [`GIT_UNKNOWN_COMMIT`] when `HEAD` has no commit,
    /// and [`GIT_INVALID_BRANCH`] for a branch that is not a short
    /// `refs/heads/` name.
    pub fn resolve(
        git: &Path,
        cwd: &Path,
        roots: &EffectiveRoots,
        remote: &HostGitRemote,
        branch: &str,
        repo: &str,
    ) -> Result<Self, GitPushError> {
        let endpoint = remote
            .endpoint(GitDirection::Push)
            .map_err(|refusal| {
                GitPushError::new(refusal.code, refusal.message.clone()).field("remote")
            })?
            .clone();
        let repo = resolve_repo(cwd, roots, repo)?;
        let (git_dir, objects) = freeze_paths(git, &repo)?;
        let commit = freeze_commit(git, &git_dir, &repo)?;
        validate_branch(git, &repo, branch)?;
        Ok(Self {
            repo,
            git_dir,
            objects,
            remote_id: remote.id.clone(),
            source: remote.source,
            endpoint,
            branch: branch.to_owned(),
            commit,
        })
    }

    /// The first twelve characters of the commit id.
    #[must_use]
    pub fn short_commit(&self) -> &str {
        self.commit.get(..12).unwrap_or(self.commit.as_str())
    }

    /// The one-line approval summary the operator sees.
    #[must_use]
    pub fn approval_summary(&self) -> String {
        if let Some(destination) = self.endpoint.discovery_facts() {
            return format!(
                "push remote {} url {} ssh {} -> {}:{} user {} source {} branch {} commit {}",
                self.remote_id,
                self.endpoint.url.text,
                destination.alias,
                destination.hostname,
                destination.port,
                destination.user,
                RemoteSource::Discovered.as_str(),
                self.branch,
                self.short_commit()
            );
        }
        if let GitDestination::Profile(profile) = &self.endpoint.destination {
            return format!(
                "push {} {} to refs/heads/{} ({}, ssh_host={})",
                self.endpoint.url.text,
                self.short_commit(),
                self.branch,
                self.repo.display(),
                profile.id
            );
        }
        format!(
            "push {} {} to refs/heads/{}",
            self.endpoint.url.text,
            self.short_commit(),
            self.branch
        )
    }
}

/// What one `git.push` call froze at approval time.
///
/// Exactly one decision lives in the freeze slot per turn, so the size gap
/// between a full plan and a refusal has no cost worth an indirection.
#[allow(
    clippy::large_enum_variant,
    reason = "one decision lives in the freeze slot per turn"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitPushDecision {
    /// The plan the executor may run.
    Planned(GitPushPlan),
    /// The refusal the executor reports.
    Refused(GitPushError),
}

/// The single approval-time slot that carries a decision to the executor.
///
/// One slot is enough because `git.push` calls are serial within a turn; only
/// `task.delegate` runs concurrently, and it does not pass through this tool.
/// A new call id replaces the previous slot so a stale decision can never be
/// executed.
#[derive(Debug, Default)]
pub struct GitPushFreeze {
    slot: Mutex<Option<(ToolCallId, GitPushDecision)>>,
}

impl GitPushFreeze {
    /// Replace the slot with this call's decision.
    pub fn store(&self, call_id: ToolCallId, decision: GitPushDecision) {
        let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        *slot = Some((call_id, decision));
    }

    /// Take the decision only when it belongs to `call_id`.
    #[must_use]
    pub fn take(&self, call_id: ToolCallId) -> Option<GitPushDecision> {
        let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        match slot.as_ref() {
            Some((stored, _)) if *stored == call_id => {}
            _ => return None,
        }
        slot.take().map(|(_, decision)| decision)
    }
}

/// One audit row for a push attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitPushAuditRecord {
    /// The remote id.
    pub remote: String,
    /// The SSH profile id, or the alias for a discovered remote.
    pub ssh_host: String,
    /// `configured` or `git-remote+ssh-g`.
    pub source: &'static str,
    /// The effective URL, present for a discovered remote.
    pub url: Option<String>,
    /// The discovered destination facts, present for a discovered remote.
    pub discovery: Option<SshDestination>,
    /// The pushed branch.
    pub branch: String,
    /// The frozen commit id.
    pub commit: String,
    /// `pushed`, `up_to_date`, `rejected`, or `failed`.
    pub status: &'static str,
    /// The error code for a rejected or failed push.
    pub code: Option<&'static str>,
}

impl GitPushAuditRecord {
    /// The first twelve characters of the frozen commit id.
    #[must_use]
    pub fn short_commit(&self) -> &str {
        self.commit.get(..12).unwrap_or(self.commit.as_str())
    }

    /// Render the attempt as one secret-free line.
    #[must_use]
    pub fn line(&self) -> String {
        let mut line = format!(
            "git.push remote={} source={} ssh_host={}",
            sanitize(&self.remote),
            self.source,
            sanitize(&self.ssh_host)
        );
        if let Some(url) = &self.url {
            line.push_str(" url=");
            line.push_str(&sanitize(url));
        }
        if let Some(destination) = &self.discovery {
            line.push_str(&format!(
                " ssh_alias={} hostname={} user={} port={} ssh_config_hash={}",
                sanitize(&destination.alias),
                sanitize(&destination.hostname),
                sanitize(&destination.user),
                destination.port,
                sanitize(&destination.config_hash)
            ));
        }
        line.push_str(&format!(
            " branch={} commit={} status={}",
            sanitize(&self.branch),
            self.short_commit(),
            self.status
        ));
        if let Some(code) = self.code {
            line.push_str(" code=");
            line.push_str(code);
        }
        line
    }
}

/// Keep one value on one line and out of the log's field grammar.
fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_control() || ch.is_whitespace() || ch == '=' {
                '_'
            } else {
                ch
            }
        })
        .collect()
}

/// The sink that records push attempts.
pub trait GitPushAuditSink: Send + Sync {
    /// Record one attempt.
    fn record(&self, record: &GitPushAuditRecord);
}

/// The sink used when no audit log is wired.
pub struct NoopGitPushAudit;

impl GitPushAuditSink for NoopGitPushAudit {
    fn record(&self, _record: &GitPushAuditRecord) {}
}

/// The canonical paths of every effective root that grants write access.
///
/// A root that cannot be canonicalized keeps its stored path; the stored path
/// is already canonical for rule-derived roots.
#[must_use]
pub(crate) fn writable_roots(roots: &EffectiveRoots) -> Vec<PathBuf> {
    roots
        .workspace
        .iter()
        .map(|root| (root.mode, root.path.clone()))
        .chain(
            roots
                .external
                .iter()
                .map(|root| (root.mode, root.path.clone())),
        )
        .chain(
            roots
                .one_shot
                .iter()
                .map(|root| (root.mode, root.path.clone())),
        )
        .filter(|(mode, _path)| *mode == RootMode::Rw)
        .map(|(_mode, path)| canonical_root(&path))
        .collect()
}

/// Re-check the checkout invariant on a path that was already canonicalized.
///
/// # Errors
///
/// Returns [`GIT_PATH_OUTSIDE_WORKSPACE`] when the path escapes every writable
/// root and [`GIT_NOT_A_REPOSITORY`] when it is not a checkout root.
pub(crate) fn verify_repo(canonical: &Path, roots: &EffectiveRoots) -> Result<(), GitPushError> {
    if !writable_roots(roots)
        .iter()
        .any(|root| canonical.starts_with(root))
    {
        return Err(GitPushError::new(
            GIT_PATH_OUTSIDE_WORKSPACE,
            "repository is outside every writable root",
        )
        .field("repo"));
    }
    match checkout_root(canonical) {
        Some(root) if root == canonical => Ok(()),
        _ => Err(
            GitPushError::new(GIT_NOT_A_REPOSITORY, "repository is not a checkout root")
                .field("repo"),
        ),
    }
}

/// Canonicalize `raw` relative to `cwd` and require a checkout root inside a
/// writable root.
///
/// # Errors
///
/// Returns [`GIT_NOT_A_REPOSITORY`] for an empty path, a path that does not
/// exist, or a path that is not the checkout root itself; returns
/// [`GIT_PATH_OUTSIDE_WORKSPACE`] when the canonical path is outside every
/// writable root.
pub(crate) fn resolve_repo(
    cwd: &Path,
    roots: &EffectiveRoots,
    raw: &str,
) -> Result<PathBuf, GitPushError> {
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return Err(GitPushError::new(
            GIT_NOT_A_REPOSITORY,
            "repository path is empty or contains control characters",
        )
        .field("repo"));
    }
    let candidate = Path::new(raw);
    let candidate = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        cwd.join(candidate)
    };
    let canonical = fs::canonicalize(&candidate).map_err(|error| {
        GitPushError::new(
            GIT_NOT_A_REPOSITORY,
            format!("repository path cannot be resolved: {error}"),
        )
        .field("repo")
    })?;
    verify_repo(&canonical, roots)?;
    Ok(canonical)
}

/// Reject a branch name that is not a short, simple `refs/heads/` name.
///
/// # Errors
///
/// Returns [`GIT_INVALID_BRANCH`] with `field: Some("branch")`.
pub(crate) fn validate_branch(git: &Path, root: &Path, branch: &str) -> Result<(), GitPushError> {
    let invalid = || {
        GitPushError::new(
            GIT_INVALID_BRANCH,
            format!("invalid branch name: {branch:?}"),
        )
        .field("branch")
    };
    if branch.is_empty()
        || branch.starts_with('-')
        || branch.starts_with("refs/")
        || branch
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        || branch.contains("..")
        || branch.contains("@{")
        || branch.ends_with('.')
        || branch.ends_with(".lock")
        || branch
            .chars()
            .any(|ch| matches!(ch, '~' | '^' | ':' | '?' | '*' | '[' | '\\'))
    {
        return Err(invalid());
    }
    let args = [
        OsString::from("check-ref-format"),
        OsString::from(format!("refs/heads/{branch}")),
    ];
    let output = run_sync_git(git, &args, root, FREEZE_TIMEOUT_MS)?;
    if !output.success {
        return Err(invalid());
    }
    Ok(())
}

/// Resolve the absolute git directory and object store of `root`.
fn freeze_paths(git: &Path, root: &Path) -> Result<(PathBuf, PathBuf), GitPushError> {
    let args = [
        OsString::from("-C"),
        root.as_os_str().to_os_string(),
        OsString::from("-c"),
        safe_directory(root),
        OsString::from("rev-parse"),
        OsString::from("--path-format=absolute"),
        OsString::from("--absolute-git-dir"),
        OsString::from("--git-path"),
        OsString::from("objects"),
    ];
    let output = run_sync_git(git, &args, root, FREEZE_TIMEOUT_MS)?;
    let reject = || {
        with_stderr_if_any(
            GitPushError::new(
                GIT_NOT_A_REPOSITORY,
                "repository paths could not be resolved",
            )
            .field("repo"),
            &output.stderr,
        )
    };
    if !output.success {
        return Err(reject());
    }
    let lines = stdout_lines(&output.stdout);
    if lines.len() != 2 {
        return Err(reject());
    }
    let git_dir = PathBuf::from(os_string(lines[0]));
    let objects = PathBuf::from(os_string(lines[1]));
    if !git_dir.is_absolute() || !git_dir.is_dir() || !objects.is_absolute() || !objects.is_dir() {
        return Err(reject());
    }
    Ok((git_dir, objects))
}

/// Freeze `HEAD` to a commit id through the resolved git directory.
fn freeze_commit(git: &Path, git_dir: &Path, root: &Path) -> Result<String, GitPushError> {
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(git_dir.as_os_str());
    let args = [
        git_dir_arg,
        OsString::from("-c"),
        safe_directory(root),
        OsString::from("rev-parse"),
        OsString::from("--verify"),
        OsString::from("HEAD^{commit}"),
    ];
    let output = run_sync_git(git, &args, root, FREEZE_TIMEOUT_MS)?;
    let commit = output.stdout.trim_ascii();
    if !output.success || !is_commit_id(commit) {
        return Err(with_stderr_if_any(
            GitPushError::new(GIT_UNKNOWN_COMMIT, "HEAD does not name a commit"),
            &output.stderr,
        ));
    }
    Ok(String::from_utf8_lossy(commit).into_owned())
}

/// The `-c safe.directory=` value for `root`.
fn safe_directory(root: &Path) -> OsString {
    let mut value = OsString::from("safe.directory=");
    value.push(root.as_os_str());
    value
}

/// The environment and output of one bounded, synchronous git invocation.
struct SyncGitOutput {
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Run one git invocation with a minimal environment and a hard deadline.
///
/// The child inherits nothing: no SSH agent, no SSH command, no user or system
/// git config. A child that outlives `timeout_ms` is killed and
/// reported as [`GIT_PUSH_TIMEOUT`].
fn run_sync_git(
    git: &Path,
    args: &[OsString],
    cwd: &Path,
    timeout_ms: u64,
) -> Result<SyncGitOutput, GitPushError> {
    let home = tempfile::Builder::new()
        .prefix("rsia-git-freeze-")
        .tempdir()
        .map_err(|error| {
            GitPushError::new(
                GIT_PUSH_FAILED,
                format!("the freeze home could not be created: {error}"),
            )
        })?;
    let mut command = Command::new(git);
    command
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("HOME", home.path())
        .env("TMPDIR", home.path())
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_device())
        .env("GIT_CONFIG_SYSTEM", null_device())
        .env("GIT_TERMINAL_PROMPT", "0");
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    let mut child = command.spawn().map_err(|error| {
        GitPushError::new(GIT_PUSH_FAILED, format!("git could not start: {error}"))
    })?;
    let stdout = child
        .stdout
        .take()
        .map(|stream| std::thread::spawn(move || read_bounded(stream)));
    let stderr = child
        .stderr
        .take()
        .map(|stream| std::thread::spawn(move || read_bounded(stream)));
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Ok(SyncGitOutput {
                    success: status.success(),
                    stdout: join_reader(stdout),
                    stderr: join_reader(stderr),
                });
            }
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = join_reader(stdout);
                let _ = join_reader(stderr);
                return Err(GitPushError::new(
                    GIT_PUSH_FAILED,
                    format!("git could not be observed: {error}"),
                ));
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = join_reader(stdout);
            let _ = join_reader(stderr);
            return Err(GitPushError::new(
                GIT_PUSH_TIMEOUT,
                format!("git did not finish within {timeout_ms} ms"),
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Read a stream to end, keeping at most the last [`FREEZE_STREAM_LIMIT`] bytes.
///
/// Reading continues past the limit so the child never blocks on a full pipe.
fn read_bounded(mut stream: impl Read) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                kept.extend_from_slice(&chunk[..read]);
                if kept.len() > FREEZE_STREAM_LIMIT {
                    let excess = kept.len() - FREEZE_STREAM_LIMIT;
                    kept.drain(..excess);
                }
            }
            Err(_) => break,
        }
    }
    kept
}

/// Join a reader thread, treating a panicked reader as empty output.
fn join_reader(handle: Option<std::thread::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    handle
        .map(|handle| handle.join().unwrap_or_default())
        .unwrap_or_default()
}

/// Split absolute-path output into lines without trimming spaces inside a path.
fn stdout_lines(stdout: &[u8]) -> Vec<&[u8]> {
    let mut lines: Vec<&[u8]> = stdout
        .split(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect();
    if lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    lines
}

/// Convert path bytes to an [`OsString`].
#[cfg(unix)]
fn os_string(bytes: &[u8]) -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec(bytes.to_vec())
}

/// Convert path bytes to an [`OsString`].
#[cfg(not(unix))]
fn os_string(bytes: &[u8]) -> OsString {
    OsString::from(String::from_utf8_lossy(bytes).into_owned())
}

/// Whether `bytes` is a 40- or 64-character lowercase hexadecimal commit id.
fn is_commit_id(bytes: &[u8]) -> bool {
    matches!(bytes.len(), 40 | 64)
        && bytes
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Attach the captured stderr tail when it is not empty.
pub(crate) fn with_stderr_if_any(error: GitPushError, stderr: &[u8]) -> GitPushError {
    let stderr = String::from_utf8_lossy(stderr);
    if stderr.trim().is_empty() {
        error
    } else {
        error.with_stderr(stderr.trim().to_owned())
    }
}

/// The null device path for `GIT_CONFIG_GLOBAL` and `GIT_CONFIG_SYSTEM`.
#[cfg(unix)]
const fn null_device() -> &'static str {
    "/dev/null"
}

/// The null device path for `GIT_CONFIG_GLOBAL` and `GIT_CONFIG_SYSTEM`.
#[cfg(not(unix))]
const fn null_device() -> &'static str {
    "NUL"
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::fs;
    use std::path::PathBuf;
    #[cfg(unix)]
    use std::time::Instant;

    use super::super::remote::{
        EndpointState, GitDestination, GitEndpoint, HostGitRemote, RemoteRefusal, RemoteSource,
        SshDestination,
    };
    use super::*;
    use crate::config::{GitUrl, ResolvedSshHost};

    const COMMIT: &str = "7b9954f4d90531de648538bb72a804e5f88174c1";

    fn remote() -> HostGitRemote {
        HostGitRemote::configured(crate::config::ResolvedGitRemote {
            id: "origin".into(),
            url: GitUrl {
                text: "git@github.com:owner/repo.git".into(),
                host: "github.com".into(),
                port: 22,
                user: "git".into(),
                path: "owner/repo.git".into(),
            },
            ssh_host: ResolvedSshHost {
                id: "github".into(),
                address: "github.com".into(),
                user: "git".into(),
                port: 22,
                identity_file: PathBuf::from("/keys/id_ed25519"),
                known_hosts: PathBuf::from("/keys/known_hosts"),
                timeout_ms: 30_000,
            },
        })
    }

    fn discovered_endpoint(url: &str) -> GitEndpoint {
        GitEndpoint {
            url: GitUrl {
                text: url.into(),
                host: "github.test".into(),
                port: 22,
                user: "git".into(),
                path: "owner/repo.git".into(),
            },
            destination: GitDestination::Effective(SshDestination {
                alias: "github.test".into(),
                hostname: "github.com".into(),
                user: "git".into(),
                port: 2222,
                config_hash: "03ada86a40fb6f5fa5257b397069bc3c11e049defa239c196389d5133550c064"
                    .into(),
                home: PathBuf::from("/home/operator"),
            }),
        }
    }

    fn plan(commit: &str) -> GitPushPlan {
        GitPushPlan {
            repo: PathBuf::from("/workspace/repo"),
            git_dir: PathBuf::from("/workspace/repo/.git"),
            objects: PathBuf::from("/workspace/repo/.git/objects"),
            remote_id: "origin".into(),
            source: RemoteSource::Configured,
            endpoint: remote().endpoint(GitDirection::Push).unwrap().clone(),
            branch: "agent/fix".into(),
            commit: commit.into(),
        }
    }

    fn discovered_plan() -> GitPushPlan {
        GitPushPlan {
            repo: PathBuf::from("/workspace/repo"),
            git_dir: PathBuf::from("/workspace/repo/.git"),
            objects: PathBuf::from("/workspace/repo/.git/objects"),
            remote_id: "origin".into(),
            source: RemoteSource::Discovered,
            endpoint: discovered_endpoint("git@github.test:owner/repo.git"),
            branch: "agent/fix".into(),
            commit: COMMIT.into(),
        }
    }

    #[test]
    fn the_short_commit_is_twelve_hex_digits() {
        assert_eq!(plan(COMMIT).short_commit(), "7b9954f4d905");
    }

    #[test]
    fn the_approval_summary_names_url_short_commit_and_branch() {
        assert_eq!(
            plan(COMMIT).approval_summary(),
            "push git@github.com:owner/repo.git 7b9954f4d905 to refs/heads/agent/fix (/workspace/repo, ssh_host=github)"
        );
    }

    #[test]
    fn a_discovered_push_summary_names_the_effective_destination() {
        let summary = discovered_plan().approval_summary();
        for expected in [
            "remote origin",
            "url git@github.test:owner/repo.git",
            "ssh github.test -> github.com:2222",
            "user git",
            "source git-remote+ssh-g",
            "branch agent/fix",
            "commit 7b9954f4d905",
        ] {
            assert!(summary.contains(expected), "missing {expected}: {summary}");
        }
    }

    #[test]
    fn a_refused_push_endpoint_is_returned_before_the_checkout_is_read() {
        let remote = HostGitRemote::discovered(
            "origin".into(),
            EndpointState::Ready(discovered_endpoint("git@github.test:owner/repo.git")),
            EndpointState::Refused(RemoteRefusal {
                code: GIT_UNSUPPORTED,
                message: "https is not a host SSH URL".into(),
            }),
        );
        let error = GitPushPlan::resolve(
            Path::new("/usr/bin/git"),
            Path::new("/workspace"),
            &EffectiveRoots::default(),
            &remote,
            "main",
            "repo",
        )
        .unwrap_err();
        assert_eq!(error.code, GIT_UNSUPPORTED);
        assert_eq!(error.field, Some("remote"));
    }

    #[test]
    fn a_refused_error_renders_code_message_and_field() {
        let error = GitPushError::new(GIT_INVALID_BRANCH, "bad branch").field("branch");
        let value: serde_json::Value =
            serde_json::from_str(&error.to_tool_output()).expect("the output is JSON");
        assert_eq!(value["code"], "git_invalid_branch");
        assert_eq!(value["message"], "bad branch");
        assert_eq!(value["field"], "branch");
        assert!(value.get("stderr").is_none());
    }

    #[test]
    fn an_error_with_stderr_keeps_the_stderr_tail() {
        let error =
            GitPushError::new(GIT_PUSH_FAILED, "push failed").with_stderr("fatal: no route");
        let value: serde_json::Value =
            serde_json::from_str(&error.to_tool_output()).expect("the output is JSON");
        assert_eq!(value["stderr"], "fatal: no route");
        assert!(value.get("field").is_none());
    }

    #[test]
    fn a_plan_for_another_call_is_not_reused() {
        let freeze = GitPushFreeze::default();
        let call_a = ToolCallId::new();
        let call_b = ToolCallId::new();
        freeze.store(call_a, GitPushDecision::Planned(plan(COMMIT)));
        assert_eq!(freeze.take(call_b), None);
        assert!(freeze.take(call_a).is_some());
    }

    #[test]
    fn a_refused_decision_is_returned_to_the_executor() {
        let freeze = GitPushFreeze::default();
        let call = ToolCallId::new();
        let error = GitPushError::new(GIT_INVALID_BRANCH, "bad branch").field("branch");
        freeze.store(call, GitPushDecision::Refused(error.clone()));
        assert_eq!(freeze.take(call), Some(GitPushDecision::Refused(error)));
    }

    #[test]
    fn a_new_call_replaces_the_frozen_slot() {
        let freeze = GitPushFreeze::default();
        let first = ToolCallId::new();
        let second = ToolCallId::new();
        freeze.store(
            first,
            GitPushDecision::Refused(GitPushError::new(GIT_NOT_CONFIGURED, "first")),
        );
        freeze.store(
            second,
            GitPushDecision::Refused(GitPushError::new(GIT_NOT_CONFIGURED, "second")),
        );
        assert!(freeze.take(first).is_none());
        assert!(matches!(
            freeze.take(second),
            Some(GitPushDecision::Refused(error)) if error.message == "second"
        ));
    }

    #[test]
    fn the_noop_audit_sink_accepts_a_record() {
        let record = GitPushAuditRecord {
            remote: "origin".into(),
            ssh_host: "github".into(),
            source: RemoteSource::Configured.as_str(),
            url: None,
            discovery: None,
            branch: "agent/fix".into(),
            commit: COMMIT.into(),
            status: "pushed",
            code: None,
        };
        NoopGitPushAudit.record(&record);
    }

    #[test]
    fn a_discovered_push_audit_line_carries_the_url_and_hash() {
        let endpoint = discovered_endpoint("git@github.test:owner/repo.git");
        let record = GitPushAuditRecord {
            remote: "origin".into(),
            ssh_host: "github.test".into(),
            source: RemoteSource::Discovered.as_str(),
            url: Some(endpoint.url.text.clone()),
            discovery: endpoint.discovery_facts().cloned(),
            branch: "agent/fix".into(),
            commit: COMMIT.into(),
            status: "pushed",
            code: None,
        };
        let line = record.line();
        for expected in [
            "remote=origin",
            "source=git-remote+ssh-g",
            "url=git@github.test:owner/repo.git",
            "ssh_alias=github.test",
            "hostname=github.com",
            "user=git",
            "port=2222",
            "ssh_config_hash=03ada86a40fb6f5fa5257b397069bc3c11e049defa239c196389d5133550c064",
            "status=pushed",
        ] {
            assert!(line.contains(expected), "missing {expected}: {line}");
        }
        for secret in ["PRIVATE KEY", "identity_file", "known_hosts"] {
            assert!(!line.contains(secret), "leaked {secret}: {line}");
        }
    }

    #[cfg(unix)]
    fn executable(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;

        fs::write(path, body).expect("the fake git script is written");
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .expect("the fake git script is executable");
    }

    #[cfg(unix)]
    #[test]
    fn a_sleeping_git_is_killed_at_the_deadline() {
        let tmp = tempfile::tempdir().expect("a temporary directory");
        let fake = tmp.path().join("fake-git");
        executable(&fake, "#!/bin/sh\nexec sleep 30\n");

        let started = Instant::now();
        let error = match run_sync_git(&fake, &[], tmp.path(), 60) {
            Ok(_) => panic!("a sleeping git must time out"),
            Err(error) => error,
        };

        assert_eq!(error.code, GIT_PUSH_TIMEOUT);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the child must be killed, not awaited"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_git_dir_that_is_not_a_directory_is_not_a_repository() {
        let tmp = tempfile::tempdir().expect("a temporary directory");
        let root = tmp.path().join("repo");
        fs::create_dir(&root).expect("the repository directory");
        let not_a_dir = root.join("not-a-dir");
        fs::write(&not_a_dir, b"").expect("the non-directory git dir");
        fs::create_dir(root.join("objects")).expect("the objects directory");
        let fake = root.join("fake-git");
        executable(
            &fake,
            "#!/bin/sh\nprintf '%s\\n%s\\n' \"$PWD/not-a-dir\" \"$PWD/objects\"\n",
        );

        let error = freeze_paths(&fake, &root).expect_err("a file is not a git directory");

        assert_eq!(error.code, GIT_NOT_A_REPOSITORY);
        assert_eq!(error.field, Some("repo"));
    }
}
