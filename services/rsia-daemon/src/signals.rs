//! Process signals as shutdown requests.
//!
//! The daemon treats SIGTERM, SIGINT, and SIGHUP as the same request. The
//! first one starts the ordered drain and a second one aborts it, so the
//! caller needs a future that resolves for each signal it observes.

/// Resolve on SIGTERM, SIGINT, or SIGHUP, whichever arrives first.
///
/// On a platform without Unix signals the future never resolves, because
/// there is no portable way to receive one; the Windows transports are a v2
/// feature and the daemon is not expected to run there yet. A platform that
/// refuses to install a handler behaves the same way: there is nothing to
/// report and no clean stop to deliver.
pub async fn recv() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let term = signal(SignalKind::terminate());
        let interrupt = signal(SignalKind::interrupt());
        let hangup = signal(SignalKind::hangup());
        match (term, interrupt, hangup) {
            (Ok(mut term), Ok(mut interrupt), Ok(mut hangup)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = interrupt.recv() => {}
                    _ = hangup.recv() => {}
                }
            }
            _ => std::future::pending().await,
        }
    }
    #[cfg(not(unix))]
    {
        std::future::pending().await
    }
}
