//! Launcher discovery for the sandbox probe (spec 53 §4.1 items 5, 17).
//!
//! A launcher is an external binary resolved once, at probe time. Resolution
//! never trusts the workspace: every candidate is canonicalized and any target
//! under the workspace cwd is rejected, so a repository cannot smuggle in a
//! same-named executable or a symlink to one. The resolved path is absolute and
//! executable, and its reported version is parsed from `--version`.

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::{ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::env::{EnvView, SystemEnv};
use super::{Platform, SandboxBackend};

/// The launcher was not found or not usable.
pub const LAUNCHER_MISSING: &str = "launcher_missing";
/// The backend and platform do not pair.
pub const UNSUPPORTED_PLATFORM: &str = "unsupported_platform";

/// The Bubblewrap search path, before `PATH`.
const BWRAP_FIXED_PATHS: &[&str] = &["/usr/bin/bwrap", "/bin/bwrap", "/usr/local/bin/bwrap"];

/// The Seatbelt launcher path.
const SEATBELT_PATH: &str = "/usr/bin/sandbox-exec";

/// The poll interval while waiting for `--version`.
const VERSION_POLL: Duration = Duration::from_millis(10);

/// The most `--version` output retained for parsing; a launcher cannot make
/// the probe hold unbounded memory, and the version is the last token.
const MAX_VERSION_BYTES: usize = 64 * 1024;

/// Which launcher a resolved path names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LauncherKind {
    /// Bubblewrap on Linux.
    Bubblewrap,
    /// Seatbelt on macOS.
    Seatbelt,
}

/// A resolved launcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launcher {
    /// The canonical, absolute path that will be executed.
    pub path: PathBuf,
    /// Which launcher this is.
    pub kind: LauncherKind,
    /// The parsed `major.minor.patch` version, when the launcher reports one.
    pub version: Option<String>,
}

/// Why a backend has no usable launcher.
///
/// `code` is the fixed short identifier a report carries; `detail` is the
/// readable reason. Neither is a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectReason {
    /// The fixed short identifier.
    pub code: &'static str,
    /// The readable reason.
    pub detail: String,
}

/// Resolve the launcher for a backend on a platform.
pub trait Locator: Send + Sync {
    /// Locate, validate, and version-check the launcher.
    ///
    /// # Errors
    ///
    /// Returns a [`RejectReason`] when the launcher is missing, not
    /// executable, inside the workspace, unparsable, or when the backend and
    /// platform do not pair.
    fn locate(
        &self,
        backend: SandboxBackend,
        platform: Platform,
        workspace_cwd: &Path,
        timeout_ms: u64,
    ) -> Result<Launcher, RejectReason>;
}

/// The production locator, which reads the host file system.
///
/// The search path is injectable so tests can build a deterministic tree
/// without mutating the process environment.
pub struct SystemLocator {
    env: Arc<dyn EnvView>,
    bwrap_paths: Vec<PathBuf>,
}

impl SystemLocator {
    /// A locator that reads its `PATH` from `env` and searches the fixed
    /// system locations first.
    #[must_use]
    pub fn with_env(env: Arc<dyn EnvView>) -> Self {
        Self::with_bwrap_paths(env, default_bwrap_paths())
    }

    /// A locator with an explicit Bubblewrap search list.
    ///
    /// Production uses [`SystemLocator::default`]; tests and unusual installs
    /// can pass the locations they know about.
    #[must_use]
    pub fn with_bwrap_paths(env: Arc<dyn EnvView>, bwrap_paths: Vec<PathBuf>) -> Self {
        Self { env, bwrap_paths }
    }
}

impl Default for SystemLocator {
    fn default() -> Self {
        Self::with_env(Arc::new(SystemEnv))
    }
}

impl Locator for SystemLocator {
    fn locate(
        &self,
        backend: SandboxBackend,
        platform: Platform,
        workspace_cwd: &Path,
        timeout_ms: u64,
    ) -> Result<Launcher, RejectReason> {
        match (backend, platform) {
            (SandboxBackend::Bubblewrap, Platform::Linux) => {
                locate_bwrap(self, workspace_cwd, timeout_ms)
            }
            (SandboxBackend::Seatbelt, Platform::MacOs) => locate_seatbelt(workspace_cwd),
            _ => Err(RejectReason {
                code: UNSUPPORTED_PLATFORM,
                detail: format!(
                    "{} has no launcher on {}",
                    backend.as_str(),
                    platform_name(platform)
                ),
            }),
        }
    }
}

/// Resolve Bubblewrap from the fixed paths, then from `PATH`.
fn locate_bwrap(
    locator: &SystemLocator,
    workspace_cwd: &Path,
    timeout_ms: u64,
) -> Result<Launcher, RejectReason> {
    let mut last_version_error = None;
    for candidate in locator.bwrap_candidates() {
        let Some(path) = valid_candidate(&candidate, workspace_cwd) else {
            continue;
        };
        match run_version_sync(&path, timeout_ms).and_then(|output| parse_version(&output)) {
            Ok(version) => {
                return Ok(Launcher {
                    path,
                    kind: LauncherKind::Bubblewrap,
                    version: Some(version),
                });
            }
            Err(reason) => last_version_error = Some(reason),
        }
    }
    Err(last_version_error.unwrap_or_else(|| RejectReason {
        code: LAUNCHER_MISSING,
        detail: "bwrap was not found in the system paths or PATH".to_owned(),
    }))
}

/// Resolve the fixed Seatbelt binary; it has no version to check.
fn locate_seatbelt(workspace_cwd: &Path) -> Result<Launcher, RejectReason> {
    let path =
        valid_candidate(Path::new(SEATBELT_PATH), workspace_cwd).ok_or_else(|| RejectReason {
            code: LAUNCHER_MISSING,
            detail: format!("{SEATBELT_PATH} is missing or not executable"),
        })?;
    Ok(Launcher {
        path,
        kind: LauncherKind::Seatbelt,
        version: None,
    })
}

impl SystemLocator {
    /// Every candidate path, fixed locations first, then each `PATH` entry.
    fn bwrap_candidates(&self) -> Vec<PathBuf> {
        let mut candidates = self.bwrap_paths.clone();
        for directory in self.env.path_entries() {
            candidates.push(directory.join("bwrap"));
        }
        candidates
    }
}

/// The fixed production search list.
fn default_bwrap_paths() -> Vec<PathBuf> {
    BWRAP_FIXED_PATHS.iter().map(PathBuf::from).collect()
}

/// Canonicalize a candidate and reject anything that is not an executable
/// file outside the workspace.
fn valid_candidate(candidate: &Path, workspace_cwd: &Path) -> Option<PathBuf> {
    let canonical = std::fs::canonicalize(candidate).ok()?;
    if is_within(&canonical, workspace_cwd) {
        return None;
    }
    let metadata = std::fs::metadata(&canonical).ok()?;
    if !metadata.is_file() || !is_executable(&metadata) {
        return None;
    }
    Some(canonical)
}

/// Whether `path` is the workspace cwd or below it.
fn is_within(path: &Path, workspace_cwd: &Path) -> bool {
    let cwd = std::fs::canonicalize(workspace_cwd).unwrap_or_else(|_| workspace_cwd.to_path_buf());
    path.starts_with(&cwd)
}

/// Whether the file has any execute bit.
#[cfg(unix)]
fn is_executable(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o111 != 0
}

/// Whether the file is executable; other platforms have no mode bits.
#[cfg(not(unix))]
fn is_executable(_metadata: &std::fs::Metadata) -> bool {
    true
}

/// Run `path --version` with a deadline and return its stdout.
///
/// A reader thread drains stdout while the probe polls the child, so a
/// launcher that writes more than a pipe buffer cannot block and be mistaken
/// for a timeout. At the deadline the child is killed, reaped, and its reader
/// joined before the timeout is reported.
fn run_version_sync(path: &Path, timeout_ms: u64) -> Result<String, RejectReason> {
    let mut child = Command::new(path)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| RejectReason {
            code: "launcher_spawn_failed",
            detail: format!("{}: {error}", path.display()),
        })?;
    let reader = child.stdout.take().map(spawn_version_reader);
    let Some(deadline) = Instant::now().checked_add(Duration::from_millis(timeout_ms.max(1)))
    else {
        let _ = child.kill();
        let _ = child.wait();
        join_reader(reader);
        return Err(RejectReason {
            code: "launcher_timeout",
            detail: format!("{} --version deadline overflowed", path.display()),
        });
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output = join_reader(reader);
                if !status.success() {
                    return Err(RejectReason {
                        code: "launcher_version_failed",
                        detail: format!("{} --version exited with {status}", path.display()),
                    });
                }
                return Ok(output);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(RejectReason {
                        code: "launcher_timeout",
                        detail: format!("{} --version exceeded {timeout_ms} ms", path.display()),
                    });
                }
                std::thread::sleep(VERSION_POLL);
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                join_reader(reader);
                return Err(RejectReason {
                    code: "launcher_wait_failed",
                    detail: format!("{}: {error}", path.display()),
                });
            }
        }
    }
}

/// Drain the child's stdout on a separate thread, retaining a bounded tail.
fn spawn_version_reader(stdout: ChildStdout) -> JoinHandle<String> {
    std::thread::spawn(move || {
        let mut reader = stdout;
        let mut retained: Vec<u8> = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => {
                    retained.extend_from_slice(&chunk[..read]);
                    if retained.len() > MAX_VERSION_BYTES {
                        let excess = retained.len() - MAX_VERSION_BYTES;
                        retained.drain(..excess);
                    }
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&retained).into_owned()
    })
}

/// Join the reader, yielding an empty string if it panicked or was absent.
fn join_reader(reader: Option<JoinHandle<String>>) -> String {
    match reader {
        Some(handle) => handle.join().unwrap_or_default(),
        None => String::new(),
    }
}

/// Parse the last whitespace-separated token as `major.minor.patch`.
fn parse_version(output: &str) -> Result<String, RejectReason> {
    let token = output.split_whitespace().next_back().unwrap_or_default();
    let components: Vec<&str> = token.split('.').collect();
    let valid = components.len() == 3
        && components.iter().all(|component| {
            !component.is_empty() && component.bytes().all(|b| b.is_ascii_digit())
        });
    if valid {
        Ok(token.to_owned())
    } else {
        Err(RejectReason {
            code: "launcher_version_unparsable",
            detail: format!("could not parse a major.minor.patch version from {token:?}"),
        })
    }
}

/// The readable platform name used in rejection details.
const fn platform_name(platform: Platform) -> &'static str {
    match platform {
        Platform::Linux => "linux",
        Platform::MacOs => "macos",
        Platform::Windows => "windows",
        Platform::Container => "container",
        Platform::ContainerUnresolved => "container_unresolved",
    }
}

#[cfg(test)]
mod tests {
    use super::{RejectReason, parse_version};

    #[test]
    fn the_last_token_is_the_version() {
        assert_eq!(
            parse_version("bubblewrap 0.9.0\n").unwrap(),
            "0.9.0".to_owned()
        );
    }

    #[test]
    fn a_two_component_version_is_unparsable() {
        let error: RejectReason = parse_version("bwrap 0.9\n").unwrap_err();
        assert_eq!(error.code, "launcher_version_unparsable");
    }

    #[test]
    fn an_empty_output_is_unparsable() {
        assert_eq!(
            parse_version("").unwrap_err().code,
            "launcher_version_unparsable"
        );
    }

    #[test]
    fn a_non_numeric_component_is_unparsable() {
        assert_eq!(
            parse_version("bwrap 0.9.x\n").unwrap_err().code,
            "launcher_version_unparsable"
        );
    }
}
