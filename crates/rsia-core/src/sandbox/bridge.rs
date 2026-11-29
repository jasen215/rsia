//! The sandbox-side proxy bridge facts and fixed endpoint (spec 139.2).
//!
//! The bridge is the only route out of a `proxy` sandbox on Linux: a hidden
//! subcommand of the `rsia` executable listens on a fixed loopback endpoint
//! inside the sandbox's own network namespace and forwards every connection to
//! the host proxy's unix socket. The endpoint is a constant, not a
//! configuration value, so the daemon knows the child's proxy URL before the
//! execution starts.

use std::path::{Path, PathBuf};

use rsia_extension::{CancelToken, SeamFuture};
use serde::{Deserialize, Serialize};

use crate::process::exec;

/// The fixed loopback port the sandbox-side bridge listens on.
pub const BRIDGE_PORT: u16 = 3128;

/// The fixed sandbox-side endpoint, as reported in [`BridgeFacts`].
pub const BRIDGE_LISTEN: &str = "127.0.0.1:3128";

/// The environment variable carrying the host proxy's unix socket path.
///
/// It is read by the supervisor only. The `RSIA_` prefix is part of the
/// frozen sanitized set, so the payload never sees it (spec 53 rule 14).
pub const BRIDGE_SOCKET_ENV: &str = "RSIA_BRIDGE_SOCKET";

/// The hidden `rsia` subcommand that runs the supervisor.
///
/// The CLI crate cannot depend on this crate, so the literal is repeated
/// there as [`clients/rsia-cli`]'s `SUBCOMMAND`; the Linux acceptance test
/// runs the real binary and fails if the two drift.
pub const BRIDGE_SUBCOMMAND: &str = "__sandbox-bridge";

/// The supervisor's fixed failure exit code.
pub const BRIDGE_FAILURE_EXIT: i32 = 125;

/// The supervisor's fixed stderr prefix.
pub const BRIDGE_STDERR_PREFIX: &str = "rsia-bridge:";

/// The preflight's socket path. The supervisor connects lazily, so the
/// payload `/bin/true` exits before anything reads it.
const PREFLIGHT_SOCKET: &str = "/nonexistent/rsia-preflight.sock";

/// One execution's bridge facts, without identity or host paths.
///
/// The type is non-exhaustive because a later feature may add a transport
/// fact without breaking extension code. It is built through
/// [`BridgeFacts::ready`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeFacts {
    /// The sandbox-side endpoint the payload's proxy variables name.
    pub listen: String,
    /// Whether the supervisor bound its listener and executed the payload.
    pub ready: bool,
}

impl BridgeFacts {
    /// The facts of a bridge the probe proved and selected.
    #[must_use]
    pub fn ready() -> Self {
        Self {
            listen: BRIDGE_LISTEN.to_owned(),
            ready: true,
        }
    }
}

/// The step a failed preflight stopped at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeProbeFailure {
    /// A fixed step name: `userns`, `lo`, `bind`, `socket`, `platform`,
    /// `payload`, `usage`, `relay`, or `supervisor`.
    pub step: String,
}

/// Runs the supervisor's namespace and bind legs without a payload.
///
/// The full probe consults this before it offers bubblewrap under `proxy`, so
/// a host without unprivileged user namespaces is recorded as
/// `Skipped(proxy_bridge_unavailable: <step>)` rather than a self-test
/// failure.
pub trait BridgeProbe: Send + Sync {
    /// Run the preflight under `timeout_ms`.
    fn probe<'a>(&'a self, timeout_ms: u64) -> SeamFuture<'a, Result<(), BridgeProbeFailure>>;
}

/// A probe that always passes, for tests and for configurations that cannot
/// reach a bridge on this platform.
pub struct AlwaysReadyBridge;

impl BridgeProbe for AlwaysReadyBridge {
    fn probe<'a>(&'a self, _timeout_ms: u64) -> SeamFuture<'a, Result<(), BridgeProbeFailure>> {
        Box::pin(async { Ok(()) })
    }
}

/// The production preflight: one supervisor run with `/bin/true`.
#[derive(Debug, Clone)]
pub struct SystemBridgeProbe {
    /// The resolved `rsia` executable.
    pub supervisor: PathBuf,
}

impl SystemBridgeProbe {
    /// Resolve the supervisor next to this executable or on `PATH`.
    #[must_use]
    pub fn locate() -> Option<Self> {
        locate_supervisor().map(|supervisor| Self { supervisor })
    }
}

impl BridgeProbe for SystemBridgeProbe {
    fn probe<'a>(&'a self, timeout_ms: u64) -> SeamFuture<'a, Result<(), BridgeProbeFailure>> {
        Box::pin(async move {
            let mut command = tokio::process::Command::new(&self.supervisor);
            command
                .arg(BRIDGE_SUBCOMMAND)
                .args(["--port", "3128", "--", "/bin/true"])
                .env_clear()
                .env(BRIDGE_SOCKET_ENV, PREFLIGHT_SOCKET)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let capture = exec::run(&mut command, timeout_ms, CancelToken::new(), 4096, 2_000)
                .await
                .map_err(|_| supervisor_step())?;
            if capture.status == 0 {
                return Ok(());
            }
            Err(BridgeProbeFailure {
                step: failed_step(capture.status, &capture.stderr.tail),
            })
        })
    }
}

/// The names the CLI executable carrying the supervisor is installed under.
///
/// `rsia` is the installed name and the name cargo gives a development build.
/// `rsia-cli` is the older development name, kept so a build made before the
/// rename is still found beside a test executable.
const SUPERVISOR_NAMES: [&str; 2] = ["rsia", "rsia-cli"];

/// Find the executable that hosts the bridge subcommand, beside this one or on
/// `PATH`.
#[must_use]
pub fn locate_supervisor() -> Option<PathBuf> {
    let beside = std::env::current_exe().ok().and_then(|exe| {
        let dir = exe.parent()?.to_path_buf();
        [Some(dir.clone()), dir.parent().map(Path::to_path_buf)]
            .into_iter()
            .flatten()
            .find_map(|candidate| existing(&candidate))
    });
    beside.or_else(|| {
        let paths = std::env::var_os("PATH")?;
        std::env::split_paths(&paths).find_map(|dir| existing(&dir))
    })
}

/// The first supervisor name present in `dir`.
fn existing(dir: &Path) -> Option<PathBuf> {
    SUPERVISOR_NAMES
        .iter()
        .map(|name| dir.join(name))
        .find(|path| path.is_file())
}

/// The failure a preflight reports when it cannot even observe the supervisor.
fn supervisor_step() -> BridgeProbeFailure {
    BridgeProbeFailure {
        step: "supervisor".to_owned(),
    }
}

/// Map one non-zero supervisor exit onto a fixed step.
///
/// spec 139.2 §3.2 与 §4.4 fixes the prefix and the exit code, not the line the prefix
/// sits on: a process-level wrapper can write ahead of the supervisor's own
/// output, so every line is scanned and the first prefixed one names the step.
fn failed_step(status: i32, stderr: &[u8]) -> String {
    if status != BRIDGE_FAILURE_EXIT {
        return "supervisor".to_owned();
    }
    let text = String::from_utf8_lossy(stderr);
    text.lines()
        .find_map(|line| line.strip_prefix(BRIDGE_STDERR_PREFIX))
        .and_then(|rest| rest.trim_start().split(':').next())
        .map(str::trim)
        .filter(|step| !step.is_empty())
        .unwrap_or("supervisor")
        .to_owned()
}

/// Whether any line of `stderr` opens with the supervisor's fixed prefix.
///
/// This answers "was this a bridge fault", which is what the backend needs
/// before it can call an exit `125` a [`SandboxError::SandboxUnavailable`]. It
/// is deliberately weaker than `failed_step`: a marker match is not proof of
/// authorship, because stderr is one stream and a payload that prints the
/// prefix on its own line looks the same. spec 139.2 §3.2 fixes the prefix and
/// the exit code, not the line, so both readers scan by line.
pub(super) fn stderr_has_bridge_prefix(stderr: &[u8]) -> bool {
    String::from_utf8_lossy(stderr)
        .lines()
        .any(|line| line.starts_with(BRIDGE_STDERR_PREFIX))
}

/// The preflight socket path, exposed for tests of the supervisor contract.
#[must_use]
pub fn preflight_socket() -> &'static Path {
    Path::new(PREFLIGHT_SOCKET)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{
        BRIDGE_FAILURE_EXIT, BRIDGE_LISTEN, BRIDGE_SOCKET_ENV, BRIDGE_STDERR_PREFIX,
        BRIDGE_SUBCOMMAND, BridgeFacts, BridgeProbe as _, SystemBridgeProbe, failed_step,
        stderr_has_bridge_prefix,
    };

    #[test]
    fn the_bridge_endpoint_is_fixed() {
        let facts = BridgeFacts::ready();
        assert_eq!(facts.listen, BRIDGE_LISTEN);
        assert!(facts.ready);
    }

    /// The identifiers the CLI repeats, pinned as literals.
    ///
    /// `clients/rsia-cli` cannot depend on this crate, so it carries its own
    /// copies of the subcommand and the environment name. Both sides pin the
    /// same literals, which is what turns a drift into a failing test on the
    /// side that moved.
    #[test]
    fn the_cli_visible_identifiers_are_frozen() {
        assert_eq!(BRIDGE_SUBCOMMAND, "__sandbox-bridge");
        assert_eq!(BRIDGE_SOCKET_ENV, "RSIA_BRIDGE_SOCKET");
        assert_eq!(BRIDGE_LISTEN, "127.0.0.1:3128");
        assert_eq!(BRIDGE_FAILURE_EXIT, 125);
        assert_eq!(BRIDGE_STDERR_PREFIX, "rsia-bridge:");
    }

    #[test]
    fn a_prefixed_exit_names_its_step() {
        assert_eq!(
            failed_step(125, b"rsia-bridge: userns: Operation not permitted\n"),
            "userns"
        );
        assert_eq!(failed_step(125, b"something else\n"), "supervisor");
        assert_eq!(failed_step(7, b"rsia-bridge: bind: in use\n"), "supervisor");
    }

    /// The prefix is found anywhere in the captured stderr, not just the first
    /// line.
    ///
    /// spec 139.2 §3.2 与 §4.4 fixes the prefix and the exit code, not the line. A
    /// process-level wrapper — a sandbox notice, a dynamic loader or locale
    /// warning — writes ahead of the supervisor's own output, and reading only
    /// the first line silently downgrades the real step to `supervisor`. That
    /// is a diagnostic loss, not a behaviour change, so the reader moves.
    #[test]
    fn the_prefix_is_found_past_a_noise_line() {
        assert_eq!(
            failed_step(
                125,
                b"Error opening /private/var/select/sh: Operation not permitted\n\
                  rsia-bridge: userns: Operation not permitted\n"
            ),
            "userns"
        );
        assert_eq!(
            failed_step(
                125,
                b"noise\nmore noise\nrsia-bridge: bind: Address already in use\n"
            ),
            "bind"
        );
    }

    /// The first prefixed line wins.
    ///
    /// The supervisor writes its own failure before it ever runs the payload,
    /// so when two prefixed lines are present the earlier one is the real
    /// step. A payload that echoes the prefix later must not override it.
    #[test]
    fn the_first_prefixed_line_wins() {
        assert_eq!(
            failed_step(
                125,
                b"rsia-bridge: lo: cannot raise\nrsia-bridge: bind: fake from the payload\n"
            ),
            "lo"
        );
    }

    /// The presence check moves with `failed_step`: a wrapper line ahead of
    /// the prefix must not hide a bridge fault.
    #[test]
    fn the_bridge_prefix_is_detected_past_a_noise_line() {
        assert!(stderr_has_bridge_prefix(b"rsia-bridge: bind: in use\n"));
        assert!(stderr_has_bridge_prefix(
            b"Error opening /private/var/select/sh: nope\nrsia-bridge: bind: in use\n"
        ));
        assert!(!stderr_has_bridge_prefix(b"notice only\n"));
        assert!(!stderr_has_bridge_prefix(b""));
        // A prefix that is not at a line start is not the supervisor's.
        assert!(!stderr_has_bridge_prefix(
            b"payload said: rsia-bridge: bind: x\n"
        ));
    }

    /// No prefixed line anywhere still means the supervisor itself failed.
    #[test]
    fn a_body_without_any_prefix_is_a_supervisor_step() {
        assert_eq!(
            failed_step(
                125,
                b"Error opening /private/var/select/sh: nope\nand more\n"
            ),
            "supervisor"
        );
    }

    /// Write an executable shell script and return its path. The directory
    /// must outlive the probe call.
    fn script(dir: &std::path::Path, body: &str) -> PathBuf {
        let path = dir.join("supervisor");
        std::fs::write(&path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    #[tokio::test]
    async fn a_supervisor_that_reports_userns_is_mapped_to_that_step() {
        let dir = tempfile::tempdir().unwrap();
        let probe = SystemBridgeProbe {
            supervisor: script(
                dir.path(),
                "#!/bin/sh\necho 'rsia-bridge: userns: Operation not permitted' >&2\nexit 125\n",
            ),
        };
        let failure = probe.probe(2_000).await.unwrap_err();
        assert_eq!(failure.step, "userns");
    }

    #[tokio::test]
    async fn a_supervisor_that_cannot_run_is_a_supervisor_step() {
        let probe = SystemBridgeProbe {
            supervisor: PathBuf::from("/nonexistent/rsia"),
        };
        let failure = probe.probe(2_000).await.unwrap_err();
        assert_eq!(failure.step, "supervisor");
    }

    #[tokio::test]
    async fn a_zero_exit_preflight_passes() {
        let dir = tempfile::tempdir().unwrap();
        let probe = SystemBridgeProbe {
            supervisor: script(dir.path(), "#!/bin/sh\nexit 0\n"),
        };
        probe.probe(2_000).await.unwrap();
    }
}
