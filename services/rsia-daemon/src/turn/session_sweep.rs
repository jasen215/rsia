//! The daemon's periodic residency sweep (spec 52.7 §6).
//!
//! One tick terminates running resident sessions whose TTL expired and evicts
//! terminated resident records whose retention window expired. The sweep
//! borrows spec 120 §4.2's shape: a monotonic deadline, a contended table
//! skips the tick, and one tick handles a bounded batch.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rsia_core::tools::shell::session::SessionRegistry;
use tokio::sync::watch;

use crate::log::DaemonLog;

/// How often the residency sweep runs (spec 52.7 §6).
///
/// The minimum residency TTL is 60 s, so borrowing spec 120 §4.2's shape
/// (`min(30s, max(1s, threshold / 2))`) gives the 30 s cap for every allowed
/// TTL; a tick never lags more than half the shortest TTL.
pub(crate) const SESSION_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// Runs the residency sweep until the daemon shuts down.
pub(crate) async fn run(
    registry: Arc<SessionRegistry>,
    log: Arc<DaemonLog>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(SESSION_SWEEP_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // The first tick completes at once; the first pass waits a full interval.
    interval.tick().await;
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    break;
                }
            }
            _ = interval.tick() => {
                let report = registry.sweep(Instant::now()).await;
                if report.skipped {
                    continue;
                }
                if !report.terminated.is_empty() || !report.evicted.is_empty() {
                    log.line(&format!(
                        "shell.session.sweep terminated={} evicted={}",
                        report.terminated.len(),
                        report.evicted.len()
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_core::tools::output::default_policy;
    use rsia_core::tools::shell::session::SessionLimits;
    use rsia_extension::tool::output::{RedactionMode, SourceKind};

    #[tokio::test]
    async fn the_sweeper_task_stops_when_the_shutdown_signal_fires() {
        let temp = tempfile::tempdir().expect("tempdir");
        let registry = Arc::new(SessionRegistry::new(
            SessionLimits {
                max_active: 8,
                buffer_bytes: 1_048_576,
            },
            default_policy(SourceKind::Terminal, RedactionMode::Sentinel),
            None,
        ));
        let log = Arc::new(DaemonLog::open(&temp.path().join("logs")).expect("log"));
        let (shutdown, receiver) = watch::channel(false);
        let task = tokio::spawn(run(registry, log, receiver));
        tokio::time::sleep(Duration::from_millis(50)).await;
        shutdown.send(true).expect("signals shutdown");
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("the sweeper ends on shutdown")
            .expect("the sweeper joins");
    }
}
