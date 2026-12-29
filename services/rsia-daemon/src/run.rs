//! The process run loop: prepare, announce readiness, serve, and drain.
//!
//! [`run`] returns the process exit code instead of calling `exit`, so the
//! binary's `main` is the only place that ends the process. The ready line is
//! written to the daemon log always, and is printed and flushed to stdout when
//! the caller asked for `--foreground`, before the accept supervisor starts.

use std::io::Write;
use std::sync::Arc;

use crate::config::DaemonRunConfig;
use crate::error::StartupError;
use crate::log::install;
use crate::router::Router;
use crate::server::serve;
use crate::signals;
use crate::startup::prepare;
use crate::turn::DaemonShellSessions;

/// Prepare the daemon, serve it, and drain it on the first signal.
///
/// A startup failure is reported to stderr and its exit code returned before
/// any connection is served. Once serving, the first SIGTERM, SIGINT, or
/// SIGHUP requests an ordered shutdown and waits for it; a second signal
/// during that wait aborts the drain, removes the socket if it is still ours,
/// and returns at once. Every signal-driven stop exits with `0`.
pub async fn run(config: DaemonRunConfig) -> u8 {
    let mut prepared = match prepare(&config).await {
        Ok(prepared) => prepared,
        Err(error) => return report(&error),
    };
    install(Arc::clone(&prepared.log));

    // The MCP servers start in the background: a slow handshake must never
    // delay the ready line or the first accepted connection.
    let mcp = Arc::clone(&prepared.shared.mcp);
    mcp.spawn_start();

    // The inhibitor follows the same shutdown watch as the accept supervisor,
    // so a graceful stop releases the platform lock before the process exits.
    let shutdown_rx = prepared.shared.shutdown.subscribe();
    let mut power = prepared
        .power
        .take()
        .map(|inhibitor| tokio::spawn(inhibitor.run(shutdown_rx)));

    let ready_line = prepared.ready_line();
    prepared.log.line(&ready_line);
    if config.foreground {
        let mut stdout = std::io::stdout();
        let _ = writeln!(stdout, "{ready_line}");
        let _ = stdout.flush();
    }

    let router = Router::from_catalog(Arc::clone(&prepared.shared));
    let log = Arc::clone(&prepared.log);
    let shell_sessions = prepared
        .shared
        .turn
        .as_ref()
        .map(|turn| Arc::clone(&turn.shell_sessions));
    let mut sweeper = shell_sessions.as_ref().map(|sessions| {
        tokio::spawn(crate::turn::session_sweep::run(
            Arc::clone(sessions.registry()),
            Arc::clone(&log),
            prepared.shared.shutdown.subscribe(),
        ))
    });
    let mut notice_delivery = shell_sessions
        .as_ref()
        .and_then(|sessions| sessions.notices().map(|notices| notices.run()));
    // The ready line is already written and `serve` has not been polled yet.
    // `start` logs every bot failure internally and returns `()`, so it cannot
    // abort the daemon.
    let channel = prepared.shared.channel.clone();
    let cron = prepared.shared.cron.clone();
    let mut running = serve(prepared, router);
    if let Some(cron) = cron.as_ref() {
        cron.start().await;
    }
    if let Some(channel) = channel.as_ref() {
        channel.start().await;
    }

    tokio::select! {
        _ = signals::recv() => {}
        // The supervisor only ends on its own when the listener fails, so a
        // dead listener is not a clean signal drain.
        _ = running.wait() => {
            log.error("supervisor ended before a shutdown was requested; exiting 1");
            if let Some(channel) = channel.as_ref() {
                channel.shutdown().await;
            }
            if let Some(cron) = cron.as_ref() {
                cron.shutdown().await;
            }
            mcp.shutdown().await;
            if let Some(handle) = power.take() {
                handle.abort();
                // Wait for the cancellation so the guard's drop releases the
                // platform lock before the log and the process go away.
                let _ = handle.await;
            }
            drain_shell_sessions(
                shell_sessions.as_ref(),
                sweeper.take(),
                notice_delivery.take(),
                &log,
            )
            .await;
            log.shutdown();
            return 1;
        }
    }

    running.request_shutdown();
    tokio::select! {
        _ = running.wait() => {}
        _ = signals::recv() => running.abort(),
    }
    if let Some(channel) = channel.as_ref() {
        channel.shutdown().await;
    }
    if let Some(cron) = cron.as_ref() {
        cron.shutdown().await;
    }
    mcp.shutdown().await;
    if let Some(handle) = power.take() {
        let _ = handle.await;
    }
    drain_shell_sessions(
        shell_sessions.as_ref(),
        sweeper.take(),
        notice_delivery.take(),
        &log,
    )
    .await;
    log.shutdown();
    0
}

/// Terminates every resident process session before an ordered daemon exit
/// and stops the residency sweep (spec 52.7 §3 rule 5).
async fn drain_shell_sessions(
    shell_sessions: Option<&Arc<DaemonShellSessions>>,
    sweeper: Option<tokio::task::JoinHandle<()>>,
    notice_delivery: Option<tokio::task::JoinHandle<()>>,
    log: &Arc<crate::log::DaemonLog>,
) {
    if let Some(sessions) = shell_sessions {
        sessions
            .shutdown_resident(
                rsia_core::tools::shell::session::ResidentShutdown::DaemonExit,
                None,
                log,
            )
            .await;
    }
    if let Some(handle) = sweeper {
        handle.abort();
        let _ = handle.await;
    }
    if let Some(handle) = notice_delivery {
        handle.abort();
        let _ = handle.await;
    }
}

/// Print every line a startup failure reports, then return its exit code.
fn report(error: &StartupError) -> u8 {
    for line in error.report() {
        eprintln!("{line}");
    }
    error.exit_code()
}
