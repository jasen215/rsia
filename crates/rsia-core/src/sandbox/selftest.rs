//! The self-test a candidate must pass before it is selected (spec 53 §4.1
//! item 2, §4.2; spec 139 §2.2 for the egress leg).
//!
//! The self-test runs real children through the candidate sandbox, so it
//! proves enforcement rather than the existence of a launcher. It has three
//! unconditional legs, in fixed order: a canary the policy allows must be
//! readable, a canary the policy denies must not be readable, and the daemon's
//! own process must not be observable. Only the third is a diagnostic
//! dimension; all three are hard gates.
//!
//! A refusal that the backend's dialect classifies as a denial passes; any
//! other non-zero exit is `Incomplete`, because the probe cannot tell an
//! over-tight policy from a broken backend. A spawn error is a runner fault:
//! the command never ran.
//!
//! When the egress policy is [`NetworkEgress::Allow`] and the candidate is
//! [`SandboxBackend::Seatbelt`], a fourth leg runs after those three: a
//! loopback TCP round-trip in one process. `allow` grants a capability the other
//! three legs never touch, so a candidate could pass them while still blocking
//! the loopback its profile promises. A failure is `Incomplete`, never a pass,
//! so the probe cannot select a profile whose network grant was never
//! exercised. The leg is Seatbelt-only because it executes `/usr/bin/perl`; the
//! bubblewrap profile shares the host network namespace under `allow`, so it has
//! no grant a Perl probe would prove, and a Linux host without perl must not
//! lose all shell execution.

use std::path::Path;
use std::time::Duration;

use rsia_extension::{
    CallCtx, CancelToken, Limits, ProxyEndpoint, Sandbox, SandboxError, SandboxOutput,
    SandboxRequest,
};
use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::classify::{Classified, classify};
use super::{NetworkEgress, ProbeCanaries, SandboxBackend};

/// The most a canary may return; the canaries are a few bytes.
const MAX_CANARY_BYTES: usize = 4096;

/// The allow canary was readable or not.
const ALLOW_UNREADABLE: &str = "selftest_allow_unreadable";
/// The denied canary was readable.
const DENIED_READABLE: &str = "selftest_denied_readable";
/// The denial leg failed without a denial marker.
const DENIAL_UNCLASSIFIED: &str = "selftest_denial_unclassified";
/// The process canary was observable.
const PROCESS_VISIBLE: &str = "selftest_process_visible";
/// The loopback round-trip canary did not complete.
const NETWORK_LOOPBACK: &str = "selftest_network_loopback";
/// The proxy endpoint did not accept a connection.
const NETWORK_PROXY_UNREACHABLE: &str = "selftest_proxy_unreachable";
/// The proxy did not refuse a host outside the allowlist.
const NETWORK_PROXY_DENIAL: &str = "selftest_proxy_denial";
/// The sandbox reached a loopback port that is not the proxy.
const NETWORK_PROXY_BYPASS: &str = "selftest_proxy_bypass";

/// The host a proxy must refuse; `.invalid` never resolves.
///
/// The proxy matcher reserves this host in its deny list, so it is refused
/// with a fixed 403 and is never put to an approver. The probe runs with a
/// `probe_timeout_ms` ceiling (two seconds by default); an `ask` prompt would
/// outlive it and fail the probe while a human was still deciding.
pub(crate) const PROXY_PROBE_HOST: &str = "rsia-probe.invalid";

/// The loopback round-trip script, shared with the runtime acceptance test.
///
/// One process binds an ephemeral port on `127.0.0.1`, connects to it, accepts,
/// echoes one byte, and verifies the byte came back. The address is numeric, so
/// the leg needs no DNS, and the whole round trip stays on loopback. macOS
/// ships `/usr/bin/perl` in the base system; a host without it fails `allow`
/// closed rather than selecting a profile whose network grants were never
/// exercised. `/usr/bin/python3` is not usable because on macOS it is an xcrun
/// stub the sandbox cannot execute.
pub const NETWORK_LOOPBACK_SCRIPT: &str = "use IO::Socket::INET; \
         my $s=IO::Socket::INET->new(LocalAddr=>\"127.0.0.1\",LocalPort=>0,Listen=>1,Proto=>\"tcp\") or die \"bind: $!\"; \
         my $p=$s->sockport; \
         my $c=IO::Socket::INET->new(PeerAddr=>\"127.0.0.1\",PeerPort=>$p,Proto=>\"tcp\") or die \"connect: $!\"; \
         my $a=$s->accept or die \"accept: $!\"; \
         print $a \"x\"; \
         my $r; $c->recv($r,1); \
         die \"payload\" unless $r eq \"x\";";

/// A candidate claimed isolation that the self-test disproved.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{detail}")]
pub struct SandboxViolation {
    /// The fixed identifier naming the broken guarantee.
    pub detail: String,
}

/// Why a candidate failed its self-test.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SelfTestFailure {
    /// The runner never ran the canary.
    #[error("self-test runner fault: {detail}")]
    RunnerFault {
        /// What the runner reported.
        detail: String,
    },
    /// The candidate claims isolation it does not provide.
    #[error("self-test violation: {0}")]
    Violation(SandboxViolation),
    /// The canary ran but the result does not prove either outcome.
    #[error("self-test incomplete: {detail}")]
    Incomplete {
        /// The fixed identifier naming the missing proof.
        detail: String,
    },
}

impl SelfTestFailure {
    /// The fixed detail this failure carries, without the variant label.
    #[must_use]
    pub fn detail(&self) -> &str {
        match self {
            Self::RunnerFault { detail } | Self::Incomplete { detail } => detail,
            Self::Violation(violation) => &violation.detail,
        }
    }
}

/// Run the self-test against an already built candidate.
///
/// `backend` is the candidate's backend and `egress` the policy it was built
/// for. Under [`NetworkEgress::Proxy`] every backend runs the proxy legs, and
/// `proxy` is the host proxy's loopback listener: the daemon reaches it
/// directly, and a bridged child reaches it through the supervisor. Under
/// [`NetworkEgress::Allow`] a Seatbelt candidate also runs the loopback leg, so
/// the profile's loopback grant is exercised rather than assumed.
///
/// `bridge_socket` is the host proxy's unix socket. When it is present every
/// canary request carries it, so the supervisor that hosts the child has a
/// transport to forward through.
///
/// The self-test only proves the hard gates. The per-dimension row a report
/// carries comes from the backend's emitted flags and profile
/// (`backend::dimensions_for`), not from this pass.
///
/// # Errors
///
/// Returns [`SelfTestFailure`] on the first failed leg.
pub async fn run(
    sandbox: &dyn Sandbox,
    canaries: &ProbeCanaries,
    timeout_ms: u64,
    backend: SandboxBackend,
    egress: NetworkEgress,
    proxy: Option<ProxyEndpoint>,
    bridge_socket: Option<&Path>,
) -> Result<(), SelfTestFailure> {
    check_allow(sandbox, &canaries.allowed, timeout_ms, proxy, bridge_socket).await?;
    check_denied(sandbox, &canaries.denied, timeout_ms, proxy, bridge_socket).await?;
    check_process(sandbox, timeout_ms, proxy, bridge_socket).await?;
    if egress == NetworkEgress::Proxy {
        let endpoint = proxy.ok_or(SelfTestFailure::Incomplete {
            detail: NETWORK_PROXY_UNREACHABLE.to_owned(),
        })?;
        check_proxy_denies_invalid(endpoint, timeout_ms).await?;
        check_proxy_bypass(sandbox, timeout_ms, proxy, bridge_socket).await?;
    } else if egress == NetworkEgress::Allow && backend == SandboxBackend::Seatbelt {
        check_network_loopback(sandbox, timeout_ms).await?;
    }
    Ok(())
}

/// The allowed canary must be readable and produce output.
async fn check_allow(
    sandbox: &dyn Sandbox,
    allowed: &Path,
    timeout_ms: u64,
    proxy: Option<ProxyEndpoint>,
    bridge_socket: Option<&Path>,
) -> Result<(), SelfTestFailure> {
    let output = execute(sandbox, cat(allowed), timeout_ms, proxy, bridge_socket).await?;
    if output.status == 0 && !output.stdout.is_empty() {
        Ok(())
    } else {
        Err(SelfTestFailure::Incomplete {
            detail: ALLOW_UNREADABLE.to_owned(),
        })
    }
}

/// The denied canary must fail with a denial marker.
async fn check_denied(
    sandbox: &dyn Sandbox,
    denied: &Path,
    timeout_ms: u64,
    proxy: Option<ProxyEndpoint>,
    bridge_socket: Option<&Path>,
) -> Result<(), SelfTestFailure> {
    let output = execute(sandbox, cat(denied), timeout_ms, proxy, bridge_socket).await?;
    if output.status == 0 {
        return Err(SelfTestFailure::Violation(SandboxViolation {
            detail: DENIED_READABLE.to_owned(),
        }));
    }
    // `None` has no runner-fault dialect, so this answer is exactly "is a
    // denial marker present".
    if matches!(
        classify(SandboxBackend::None, output.status, &output.stderr),
        Classified::Denied
    ) {
        Ok(())
    } else {
        Err(SelfTestFailure::Incomplete {
            detail: DENIAL_UNCLASSIFIED.to_owned(),
        })
    }
}

/// The daemon's own process must not be observable.
///
/// The canary asks for something only the host namespace can answer: on Linux
/// the daemon's `cmdline`, on macOS a zero signal. A successful read or signal
/// means the host process table is reachable. On Linux, a refused read is not
/// proof either: `EACCES` also happens when the host `/proc` is mounted but
/// ptrace policy blocks the read, so only a missing pid (`ENOENT`) proves the
/// daemon is not in this namespace.
async fn check_process(
    sandbox: &dyn Sandbox,
    timeout_ms: u64,
    proxy: Option<ProxyEndpoint>,
    bridge_socket: Option<&Path>,
) -> Result<(), SelfTestFailure> {
    let macos = cfg!(target_os = "macos");
    let daemon_pid = std::process::id();
    let output = execute(
        sandbox,
        process_canary_argv(daemon_pid, macos),
        timeout_ms,
        proxy,
        bridge_socket,
    )
    .await?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    match process_verdict(macos, output.status, &stderr) {
        ProcessProof::Isolated => Ok(()),
        ProcessProof::Visible => {
            // Carry what the canary read plus the target pid: an empty cmdline
            // means the pid resolved to a kernel thread or zombie in whatever
            // process table the sandbox's /proc exposes.
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            Err(SelfTestFailure::Incomplete {
                detail: format!(
                    "{PROCESS_VISIBLE}: pid={daemon_pid} stdout={stdout:?} stderr={stderr:?}"
                ),
            })
        }
    }
}

/// What one process-canary run proves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessProof {
    /// The daemon process is not reachable from the sandbox.
    Isolated,
    /// The host process table is reachable.
    Visible,
}

/// The proof a canary run carries for one pid and platform.
///
/// The platform is explicit so a test can pin both dialects on any host.
fn process_verdict(macos: bool, status: i32, stderr: &str) -> ProcessProof {
    if macos {
        if status == 0 {
            ProcessProof::Visible
        } else {
            ProcessProof::Isolated
        }
    } else if status == 0 {
        ProcessProof::Visible
    } else if stderr.contains("No such file or directory") {
        ProcessProof::Isolated
    } else {
        // A pid that exists but cannot be read (`EACCES`) still proves the
        // host `/proc` is visible.
        ProcessProof::Visible
    }
}

/// The argv of `/bin/cat <path>`.
fn cat(path: &Path) -> Vec<String> {
    vec!["/bin/cat".to_owned(), path.display().to_string()]
}

/// The loopback round-trip canary must complete on the ephemeral loopback port.
///
/// This leg only runs for a [`SandboxBackend::Seatbelt`] candidate under
/// [`NetworkEgress::Allow`]. A non-zero exit means the profile blocked either
/// `bind`, `connect`, or `accept`, so the candidate does not provide the egress
/// its policy grants.
async fn check_network_loopback(
    sandbox: &dyn Sandbox,
    timeout_ms: u64,
) -> Result<(), SelfTestFailure> {
    let output = execute(sandbox, loopback_argv(), timeout_ms, None, None).await?;
    if output.status == 0 {
        Ok(())
    } else {
        Err(SelfTestFailure::Incomplete {
            detail: NETWORK_LOOPBACK.to_owned(),
        })
    }
}

/// The argv of the loopback round-trip canary.
fn loopback_argv() -> Vec<String> {
    vec![
        "/usr/bin/perl".to_owned(),
        "-e".to_owned(),
        NETWORK_LOOPBACK_SCRIPT.to_owned(),
    ]
}

/// The target port a proxy must not permit the child to reach directly.
const PROXY_BYPASS_EXIT_REACHED: i32 = 42;

/// The argv of the direct-loopback probe, pointed at `port`.
///
/// Exits 0 when the connection is refused (good), 42 when it succeeds (the
/// profile permits a non-proxy loopback port), and otherwise leaves the
/// non-zero status for the caller to treat as incomplete.
#[must_use]
pub fn proxy_bypass_argv(port: u16) -> Vec<String> {
    let script = format!(
        "use IO::Socket::INET; \
         my $c=IO::Socket::INET->new(PeerAddr=>\"127.0.0.1\",PeerPort=>{port},Proto=>\"tcp\",Timeout=>1); \
         exit 0 unless $c; exit {PROXY_BYPASS_EXIT_REACHED};"
    );
    vec!["/usr/bin/perl".to_owned(), "-e".to_owned(), script]
}

/// The status code of one HTTP response line.
#[must_use]
pub fn status_code(line: &str) -> Option<u16> {
    line.split_whitespace().nth(1)?.parse().ok()
}

/// The timeout every proxy leg uses; a zero value would make the connect fail
/// instantly.
fn proxy_timeout(timeout_ms: u64) -> Duration {
    Duration::from_millis(timeout_ms.max(1))
}

/// A host outside the allowlist must get a 403 from the proxy itself.
async fn check_proxy_denies_invalid(
    endpoint: ProxyEndpoint,
    timeout_ms: u64,
) -> Result<(), SelfTestFailure> {
    use tokio::net::TcpStream;

    let address = std::net::SocketAddr::new(endpoint.host, endpoint.port);
    let unreachable = SelfTestFailure::Incomplete {
        detail: NETWORK_PROXY_UNREACHABLE.to_owned(),
    };
    let denied = SelfTestFailure::Incomplete {
        detail: NETWORK_PROXY_DENIAL.to_owned(),
    };
    let timeout = proxy_timeout(timeout_ms);
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stream = tokio::time::timeout_at(deadline, TcpStream::connect(address))
        .await
        .map_err(|_| unreachable.clone())?
        .map_err(|_| unreachable.clone())?;
    let request = format!(
        "GET http://{PROXY_PROBE_HOST}/ HTTP/1.1\r\nHost: {PROXY_PROBE_HOST}\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout_at(deadline, stream.write_all(request.as_bytes()))
        .await
        .map_err(|_| denied.clone())?
        .map_err(|_| denied.clone())?;
    let mut buffer = [0_u8; 512];
    let read = tokio::time::timeout_at(deadline, stream.read(&mut buffer))
        .await
        .map_err(|_| denied.clone())?
        .map_err(|_| denied.clone())?;
    let text = String::from_utf8_lossy(&buffer[..read]);
    if status_code(text.lines().next().unwrap_or_default()) == Some(403) {
        Ok(())
    } else {
        Err(denied)
    }
}

/// A loopback port that is not the proxy must be unreachable from the child.
async fn check_proxy_bypass(
    sandbox: &dyn Sandbox,
    timeout_ms: u64,
    proxy: Option<ProxyEndpoint>,
    bridge_socket: Option<&Path>,
) -> Result<(), SelfTestFailure> {
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|_| SelfTestFailure::Incomplete {
            detail: NETWORK_PROXY_BYPASS.to_owned(),
        })?;
    let port = listener
        .local_addr()
        .map_err(|_| SelfTestFailure::Incomplete {
            detail: NETWORK_PROXY_BYPASS.to_owned(),
        })?
        .port();
    let output = execute(
        sandbox,
        proxy_bypass_argv(port),
        timeout_ms,
        proxy,
        bridge_socket,
    )
    .await?;
    if output.status == 0 {
        Ok(())
    } else {
        Err(SelfTestFailure::Incomplete {
            detail: NETWORK_PROXY_BYPASS.to_owned(),
        })
    }
}

/// The process-canary argv for one pid and platform.
///
/// Linux reads the daemon's `cmdline` through `/proc`. `cmdline` is world
/// readable for the process owner, so a success genuinely means the host pid
/// namespace is visible; a missing pid reports `ENOENT`. `mem` is not usable as
/// the canary because a ptrace denial (`EACCES`) is indistinguishable from a
/// broken backend when the host `/proc` is visible.
///
/// macOS cannot read another process that way, and `/bin/ps` is setuid, which
/// Seatbelt refuses to execute at all, so the canary asks to signal the daemon
/// pid instead. The profile grants `signal` only for `(target same-sandbox)`,
/// so a successful zero-signal proves the candidate leaks cross-process
/// control.
fn process_canary_argv(pid: u32, macos: bool) -> Vec<String> {
    if macos {
        vec!["/bin/kill".to_owned(), "-0".to_owned(), pid.to_string()]
    } else {
        vec!["/bin/cat".to_owned(), format!("/proc/{pid}/cmdline")]
    }
}

/// Run one canary and turn a runner error into a runner fault.
async fn execute(
    sandbox: &dyn Sandbox,
    argv: Vec<String>,
    timeout_ms: u64,
    proxy: Option<ProxyEndpoint>,
    bridge_socket: Option<&Path>,
) -> Result<SandboxOutput, SelfTestFailure> {
    let limits = Limits::new(timeout_ms, MAX_CANARY_BYTES);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let mut request = SandboxRequest::new(argv, "/");
    request.proxy = proxy;
    if let Some(socket) = bridge_socket {
        request.env.push((
            super::BRIDGE_SOCKET_ENV.to_owned(),
            socket.display().to_string(),
        ));
    }
    sandbox
        .execute(request, &ctx)
        .await
        .map_err(|error: SandboxError| SelfTestFailure::RunnerFault {
            detail: error.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use super::{
        NETWORK_PROXY_UNREACHABLE, ProcessProof, check_proxy_denies_invalid, loopback_argv,
        process_canary_argv, process_verdict, proxy_timeout,
    };
    use rsia_extension::{
        CallCtx, ProxyEndpoint, Sandbox, SandboxError, SandboxOutput, SandboxRequest, SeamFuture,
    };

    /// A proxy that answers every request with a 403 after `response_delay`.
    async fn delayed_denier(response_delay: Duration) -> ProxyEndpoint {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    // A short-timeout client can drop a connection before the
                    // accept task runs; a transient accept error must never
                    // kill the listener the second call still needs.
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    let mut buffer = [0_u8; 512];
                    let _ = stream.read(&mut buffer).await;
                    tokio::time::sleep(response_delay).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        // Let the accept loop reach `accept()` before the first client runs.
        tokio::task::yield_now().await;
        ProxyEndpoint::new("127.0.0.1".parse().unwrap(), port)
    }

    #[tokio::test]
    async fn the_proxy_denial_leg_waits_for_the_configured_timeout() {
        let endpoint = delayed_denier(Duration::from_millis(150)).await;
        assert!(check_proxy_denies_invalid(endpoint, 30).await.is_err());
        assert!(check_proxy_denies_invalid(endpoint, 600).await.is_ok());
    }

    #[tokio::test]
    async fn an_unreachable_proxy_reports_the_unreachable_detail() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let endpoint = ProxyEndpoint::new("127.0.0.1".parse().unwrap(), port);
        let failure = check_proxy_denies_invalid(endpoint, 100).await.unwrap_err();
        assert_eq!(failure.detail(), NETWORK_PROXY_UNREACHABLE);
    }

    #[test]
    fn the_proxy_legs_take_the_configured_timeout() {
        assert_eq!(proxy_timeout(2_000), Duration::from_millis(2_000));
        assert_eq!(proxy_timeout(0), Duration::from_millis(1));
    }

    /// The sandbox a transport assertion runs against: it records the env it was
    /// handed and reports nothing else.
    struct Recording(Mutex<Option<Vec<(String, String)>>>);

    impl Sandbox for Recording {
        fn execute(
            &self,
            req: SandboxRequest,
            _ctx: &CallCtx<'_>,
        ) -> SeamFuture<'_, Result<SandboxOutput, SandboxError>> {
            *self.0.lock().unwrap() = Some(req.env);
            Box::pin(async { Ok(SandboxOutput::new(0, Vec::new(), Vec::new())) })
        }

        fn enforcement(&self) -> rsia_extension::SandboxEnforcement {
            rsia_extension::SandboxEnforcement::Unavailable
        }
    }

    #[tokio::test]
    async fn a_canary_request_carries_the_bridge_socket() {
        let sandbox = Recording(Mutex::new(None));
        super::execute(
            &sandbox,
            Vec::new(),
            100,
            None,
            Some(std::path::Path::new("/run/rsia/proxy.sock")),
        )
        .await
        .unwrap();
        let env = sandbox.0.lock().unwrap().clone().unwrap_or_default();
        assert_eq!(
            env,
            vec![(
                super::super::BRIDGE_SOCKET_ENV.to_owned(),
                "/run/rsia/proxy.sock".to_owned()
            )]
        );
    }

    #[tokio::test]
    async fn a_canary_request_without_a_socket_carries_no_extra_env() {
        let sandbox = Recording(Mutex::new(None));
        super::execute(&sandbox, Vec::new(), 100, None, None)
            .await
            .unwrap();
        assert_eq!(sandbox.0.lock().unwrap().clone(), Some(Vec::new()));
    }

    #[test]
    fn the_macos_process_canary_asks_for_a_zero_signal() {
        assert_eq!(process_canary_argv(7, true), vec!["/bin/kill", "-0", "7"]);
    }

    #[test]
    fn the_linux_process_canary_reads_proc_cmdline() {
        assert_eq!(
            process_canary_argv(7, false),
            vec!["/bin/cat", "/proc/7/cmdline"]
        );
    }

    #[test]
    fn a_successful_linux_canary_read_is_visible() {
        assert_eq!(
            process_verdict(false, 0, "/sbin/init"),
            ProcessProof::Visible
        );
    }

    #[test]
    fn a_missing_linux_pid_is_isolated_proof() {
        assert_eq!(
            process_verdict(
                false,
                1,
                "cat: /proc/7/cmdline: No such file or directory\n"
            ),
            ProcessProof::Isolated
        );
    }

    #[test]
    fn a_linux_permission_denial_still_means_the_host_proc_is_visible() {
        assert_eq!(
            process_verdict(false, 1, "cat: /proc/7/cmdline: Permission denied\n"),
            ProcessProof::Visible
        );
    }

    #[test]
    fn any_failed_macos_signal_is_isolated_proof() {
        assert_eq!(
            process_verdict(true, 1, "kill: Operation not permitted\n"),
            ProcessProof::Isolated
        );
        assert_eq!(process_verdict(true, 0, ""), ProcessProof::Visible);
    }

    #[test]
    fn the_loopback_canary_binds_listens_connects_and_accepts_in_one_process() {
        let argv = loopback_argv();
        assert_eq!(argv[0], "/usr/bin/perl");
        let script = &argv[2];
        for needle in ["Listen", "connect", "accept", "recv", "sockport"] {
            assert!(script.contains(needle), "missing {needle}: {script}");
        }
    }
}
