//! Forward the sandbox-side listener to the host proxy (spec 139.2 §3.2).
//!
//! The relay owns no policy: it accepts a connection on the loopback endpoint
//! inside the namespace, opens the host proxy's unix socket lazily, and copies
//! bytes both ways. The payload's lifetime is the supervisor's lifetime, so the
//! supervisor exits with the payload's status and never outlives it.

use std::path::PathBuf;
use std::process::ExitStatus;

use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::process::Command;
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::{JoinHandle, JoinSet};

use super::{FAILURE_EXIT, Failure, GRACE, SOCKET_ENV};

/// Run the payload and relay its connections until it exits.
///
/// # Errors
///
/// Returns [`Failure`] when the payload cannot be spawned, a signal handler
/// cannot be installed, or the listener fails unrecoverably. The caller maps
/// that onto `rsia-bridge: <step>: <detail>` and exit `125`.
pub(super) async fn supervise(
    listener: TcpListener,
    socket: PathBuf,
    payload: Vec<String>,
) -> Result<u8, Failure> {
    let program = payload
        .first()
        .ok_or_else(|| Failure::new("usage", "expected a payload"))?;
    let mut child = Command::new(program)
        .args(&payload[1..])
        .env_remove(SOCKET_ENV)
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| Failure::new("payload", error))?;
    let pid = child.id();
    // The wait runs in its own task so the select below can borrow the signal
    // streams and the listener without holding the child.
    let mut wait = tokio::spawn(async move { child.wait().await });
    let mut terminate =
        signal(SignalKind::terminate()).map_err(|error| Failure::new("signals", error))?;
    let mut interrupt =
        signal(SignalKind::interrupt()).map_err(|error| Failure::new("signals", error))?;
    let mut connections: JoinSet<()> = JoinSet::new();

    let code = loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    connections.spawn(forward(stream, socket.clone()));
                }
                Err(error) => return Err(Failure::new("relay", error)),
            },
            _ = terminate.recv() => break stop(pid, libc::SIGTERM, &mut wait).await?,
            _ = interrupt.recv() => break stop(pid, libc::SIGINT, &mut wait).await?,
            status = &mut wait => break status_of(status)?,
        }
    };
    // In-flight copies would keep the namespace alive after the payload is gone.
    connections.shutdown().await;
    Ok(code)
}

/// Forward one accepted connection.
///
/// The upstream connection is opened per connection and never reused: the host
/// proxy decides each target, so a dead socket must not become a shared path.
async fn forward(mut stream: TcpStream, socket: PathBuf) {
    let Ok(mut upstream) = UnixStream::connect(&socket).await else {
        return;
    };
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
}

/// Forward `signal` to the payload, then let it finish or kill it.
///
/// The supervisor reports the payload's status, so a cancelled execution looks
/// like a payload the signal ended rather than a bridge fault.
async fn stop(
    pid: Option<u32>,
    signal: i32,
    wait: &mut JoinHandle<std::io::Result<ExitStatus>>,
) -> Result<u8, Failure> {
    send(pid, signal);
    match tokio::time::timeout(GRACE, &mut *wait).await {
        Ok(status) => status_of(status),
        Err(_) => {
            send(pid, libc::SIGKILL);
            match tokio::time::timeout(GRACE, &mut *wait).await {
                Ok(status) => status_of(status),
                Err(_) => Err(Failure::new(
                    "payload",
                    "the payload did not exit after SIGKILL",
                )),
            }
        }
    }
}

/// Send one signal to the payload, best effort.
///
/// A failure means the payload is already gone, and the wait task reports that;
/// nothing is printed, because stderr must stay empty for the exit-`125`
/// contract to mean "bridge fault".
fn send(pid: Option<u32>, signal: i32) {
    let Some(pid) = pid.and_then(|pid| i32::try_from(pid).ok()) else {
        return;
    };
    // SAFETY: `kill` with a pid this process spawned and a real signal number;
    // it touches no memory of ours.
    #[allow(unsafe_code)]
    unsafe {
        libc::kill(pid, signal);
    }
}

/// Unwrap the payload's wait result into an exit code.
fn status_of(
    joined: Result<std::io::Result<ExitStatus>, tokio::task::JoinError>,
) -> Result<u8, Failure> {
    let status = joined
        .map_err(|error| Failure::new("payload", error))?
        .map_err(|error| Failure::new("payload", error))?;
    Ok(exit_code(status))
}

/// The exit code the supervisor returns for one payload status.
///
/// A payload killed by a signal has no code, so the shell convention
/// (`128 + signal`) is used and the parent sees the same failure it would have
/// seen without a supervisor.
fn exit_code(status: ExitStatus) -> u8 {
    if let Some(code) = status.code() {
        return u8::try_from(code).unwrap_or(FAILURE_EXIT);
    }
    use std::os::unix::process::ExitStatusExt;

    status.signal().map_or(FAILURE_EXIT, |signal| {
        u8::try_from(128 + signal).unwrap_or(FAILURE_EXIT)
    })
}
