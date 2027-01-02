//! The power signal combines live turns with in-flight cron shell runs (spec 168 §5.1).

#![allow(dead_code)]

use crate::support;

use std::sync::Arc;

use rsia_core::turn::AbortCell;
use rsia_daemon::power::{DaemonWork, WorkSignal};
use rsia_daemon::turn::ActiveTurnRegistry;
use rsia_protocol::{AgentId, SessionId, Timestamp, TurnId};
use support::cron::{CronHarness, FakeDelivery};

fn agent() -> AgentId {
    AgentId::parse("agent-a").expect("a valid agent slug")
}

#[test]
fn a_live_turn_is_work() {
    let registry = Arc::new(ActiveTurnRegistry::new());
    let work = DaemonWork::new(Arc::clone(&registry), None);
    assert_eq!(work.counts(), (0, 0));

    let _guard = registry.register(
        SessionId::new(),
        agent(),
        TurnId::new(),
        Arc::new(AbortCell::new()),
    );
    assert_eq!(work.counts(), (1, 0));
}

#[tokio::test]
async fn daemon_work_counts_turns_and_shells() {
    let harness = CronHarness::with_config(30_000, 4, FakeDelivery::immediate());
    harness.install_shell_sink();
    harness.shell_executor.block_next();
    let shell = harness
        .create_shell("echo ok", None)
        .await
        .expect("the shell job exists");
    let at = harness.next_run_at(shell.id).as_millis();
    harness.clock.set(at);
    harness.cron.tick(Timestamp::from_millis(at)).await;
    harness.wait_for_shell_start().await;

    let work = DaemonWork::new(
        Arc::new(ActiveTurnRegistry::new()),
        Some(Arc::clone(&harness.cron)),
    );
    assert_eq!(work.counts(), (0, 1));

    harness.shell_executor.release();
    harness.wait_until_shells_idle().await;
    assert_eq!(work.counts(), (0, 0));
}
