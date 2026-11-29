//! The hidden sandbox bridge supervisor (spec 139.2 §3.1).
//!
//! `rsia __sandbox-bridge --port <n> -- <payload…>` runs one bubblewrap
//! execution inside its own user and network namespace, listens on the fixed
//! loopback endpoint there, and forwards every connection to the host proxy's
//! unix socket named by `RSIA_BRIDGE_SOCKET`.
//!
//! It is a supervisor, not a proxy: the host proxy still decides every target,
//! so the sandbox gains no capability it did not already have. The subcommand is
//! absent from `--help`; only `rsia` itself spawns it.
//!
//! Order is the contract. The namespace legs run before any tokio thread
//! exists, because a thread created before `unshare` would stay in the old
//! namespace and the payload could reach it.

#[cfg(target_os = "linux")]
mod namespace;
#[cfg(target_os = "linux")]
mod relay;

use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::time::Duration;

/// The subcommand the executor spawns.
pub const SUBCOMMAND: &str = "__sandbox-bridge";

/// The environment variable carrying the host proxy's unix socket path.
///
/// Only the supervisor reads it, and the payload never sees it: the fixed
/// `RSIA_` prefix is part of the sanitized set (spec 53 rule 14).
pub const SOCKET_ENV: &str = "RSIA_BRIDGE_SOCKET";

/// The fixed failure exit code.
///
/// A payload can exit `125` too, so only a stderr line starting with
/// [`STDERR_PREFIX`] makes it a supervisor failure. The executor scans every
/// line: a wrapper can write ahead of this one (spec 139.2 §3.2 fixes the
/// prefix and the exit code, not the line).
pub const FAILURE_EXIT: u8 = 125;

/// The fixed stderr prefix that marks a supervisor failure.
pub const STDERR_PREFIX: &str = "rsia-bridge:";

/// How long the payload gets after a forwarded signal before it is killed.
#[cfg(target_os = "linux")]
const GRACE: Duration = Duration::from_secs(2);

/// The step a supervisor failure stopped at.
///
/// The names are fixed: the probe maps them onto
/// `proxy_bridge_unavailable: <step>`, so a failure names the leg that failed
/// rather than an errno.
#[derive(Debug)]
pub(crate) struct Failure {
    step: &'static str,
    detail: String,
}

impl Failure {
    pub(crate) fn new(step: &'static str, detail: impl std::fmt::Display) -> Self {
        Self {
            step,
            detail: detail.to_string(),
        }
    }
}

/// Run the supervisor and return the process exit code.
///
/// A failure prints `rsia-bridge: <step>: <detail>` on stderr and returns
/// [`FAILURE_EXIT`], which is the only signal the executor treats as a bridge
/// fault.
#[must_use]
pub fn run_blocking(args: &[String]) -> u8 {
    match supervise(args) {
        Ok(code) => code,
        Err(failure) => {
            eprintln!("{STDERR_PREFIX} {}: {}", failure.step, failure.detail);
            FAILURE_EXIT
        }
    }
}

/// Parse the argv, resolve the socket, and hand off to the platform path.
fn supervise(args: &[String]) -> Result<u8, Failure> {
    let (port, payload) = parse(args)?;
    let socket = socket()?;
    #[cfg(target_os = "linux")]
    {
        linux(port, socket, payload)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (port, socket, payload);
        Err(Failure::new(
            "platform",
            "the bridge supervisor needs Linux network namespaces",
        ))
    }
}

/// Parse `--port <n> -- <payload…>`.
///
/// The separator is required rather than inferred: a payload argument may look
/// like a flag, and the bridge must never reinterpret one.
fn parse(args: &[String]) -> Result<(u16, Vec<String>), Failure> {
    let usage = || Failure::new("usage", "expected --port <n> -- <payload>");
    let mut rest = args.iter();
    if rest.next().map(String::as_str) != Some("--port") {
        return Err(usage());
    }
    let port = rest
        .next()
        .ok_or_else(usage)?
        .parse::<u16>()
        .map_err(|_| Failure::new("usage", "the port is not a u16"))?;
    if rest.next().map(String::as_str) != Some("--") {
        return Err(usage());
    }
    let payload: Vec<String> = rest.cloned().collect();
    if payload.is_empty() {
        return Err(usage());
    }
    Ok((port, payload))
}

/// The host proxy's unix socket, which the supervisor must not invent.
fn socket() -> Result<PathBuf, Failure> {
    match std::env::var_os(SOCKET_ENV) {
        Some(value) if !value.is_empty() => Ok(PathBuf::from(value)),
        _ => Err(Failure::new("socket", format!("{SOCKET_ENV} is not set"))),
    }
}

/// The Linux path: namespaces, loopback, then the relay runtime.
///
/// The runtime is current-thread and is built after the namespace legs, so no
/// worker thread is left behind in the host namespaces.
#[cfg(target_os = "linux")]
fn linux(port: u16, socket: PathBuf, payload: Vec<String>) -> Result<u8, Failure> {
    namespace::enter().map_err(|error| Failure::new("userns", error))?;
    namespace::loopback_up().map_err(|error| Failure::new("lo", error))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| Failure::new("runtime", error))?;
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|error| Failure::new("bind", error))?;
        relay::supervise(listener, socket, payload).await
    })
}

#[cfg(test)]
mod tests {
    use super::{FAILURE_EXIT, Failure, SOCKET_ENV, STDERR_PREFIX, SUBCOMMAND, parse};

    /// The identifiers `rsia-core` repeats, pinned as literals.
    ///
    /// The crates cannot share a constant, so each side pins the same literal:
    /// a change on one side fails that side's test instead of breaking the
    /// bridge contract silently.
    #[test]
    fn the_core_visible_identifiers_are_frozen() {
        assert_eq!(SUBCOMMAND, "__sandbox-bridge");
        assert_eq!(SOCKET_ENV, "RSIA_BRIDGE_SOCKET");
        assert_eq!(FAILURE_EXIT, 125);
        assert_eq!(STDERR_PREFIX, "rsia-bridge:");
    }

    fn args(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| (*part).to_owned()).collect()
    }

    fn step(failure: Failure) -> &'static str {
        failure.step
    }

    #[test]
    fn the_argv_is_port_then_separator_then_payload() {
        let (port, payload) = parse(&args(&[
            "--port",
            "3128",
            "--",
            "/usr/bin/bwrap",
            "--ro-bind",
        ]))
        .unwrap();
        assert_eq!(port, 3128);
        assert_eq!(payload, vec!["/usr/bin/bwrap", "--ro-bind"]);
    }

    #[test]
    fn a_payload_flag_is_never_read_as_the_bridge_flags() {
        // The separator is what keeps `--port` inside the payload opaque.
        let (_, payload) = parse(&args(&["--port", "3128", "--", "--port", "1"])).unwrap();
        assert_eq!(payload, vec!["--port", "1"]);
    }

    #[test]
    fn a_malformed_argv_is_a_usage_failure() {
        for argv in [
            args(&[]),
            args(&["--port"]),
            args(&["--port", "3128"]),
            args(&["--port", "3128", "--"]),
            args(&["--port", "abc", "--", "/bin/true"]),
            args(&["--port", "70000", "--", "/bin/true"]),
            args(&["3128", "--", "/bin/true"]),
        ] {
            let failure = parse(&argv).expect_err("a malformed argv is refused");
            assert_eq!(step(failure), "usage", "{argv:?}");
        }
    }
}
