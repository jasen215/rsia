#![allow(dead_code, unused_imports)]
//! AC-168-5: the real caffeinate assertion appears and disappears.
//!
//! Requires a real macOS host and is ignored in CI. It spawns the production
//! backend and reads `pmset -g assertions`, matching the daemon pid so another
//! caffeinate on the machine cannot satisfy it.

#![cfg(target_os = "macos")]

use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rsia_daemon::DaemonLog;
use rsia_daemon::power::{SleepInhibitor, WorkSignal, platform_backend};

struct StaticSignal(AtomicUsize);

impl WorkSignal for StaticSignal {
    fn counts(&self) -> (usize, usize) {
        (self.0.load(Ordering::SeqCst), 0)
    }
}

/// The assertion blocks that name a caffeinate process on behalf of `pid`.
fn caffeinate_blocks_for(pid: u32) -> Vec<String> {
    let output = Command::new("pmset")
        .args(["-g", "assertions"])
        .output()
        .expect("pmset runs");
    let text = String::from_utf8_lossy(&output.stdout);
    let mut blocks = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("pid ") {
            if let Some(block) = current.take() {
                blocks.push(block);
            }
            current = Some(format!("{line}\n"));
        } else if let Some(block) = current.as_mut() {
            block.push_str(line);
            block.push('\n');
        }
    }
    if let Some(block) = current {
        blocks.push(block);
    }
    let needle = format!("PID {pid}");
    let spelled = format!("Process ID {pid}");
    blocks
        .into_iter()
        .filter(|block| {
            block.contains("(caffeinate)") && (block.contains(&needle) || block.contains(&spelled))
        })
        .collect()
}

#[tokio::test]
#[ignore = "reads the real pmset assertion table; run on a macOS host"]
async fn the_caffeinate_assertion_follows_the_work_signal() {
    let dir = tempfile::tempdir().expect("temp dir");
    let log = Arc::new(DaemonLog::open(dir.path()).expect("daemon log"));
    let signal = Arc::new(StaticSignal(AtomicUsize::new(1)));
    let backend = platform_backend().expect("macOS has a backend");
    let mut inhibitor = SleepInhibitor::new(Arc::clone(&signal), backend, log)
        .with_grace(Duration::from_millis(200));

    let pid = std::process::id();
    assert!(
        caffeinate_blocks_for(pid).is_empty(),
        "nothing holds the assertion before the first engage"
    );

    inhibitor.reconcile(Instant::now()).await;
    std::thread::sleep(Duration::from_millis(300));
    let held = caffeinate_blocks_for(pid);
    assert!(!held.is_empty(), "pmset -g assertions lists our caffeinate");
    assert!(
        held.iter()
            .any(|block| block.contains("PreventUserIdleSystemSleep")),
        "{held:#?}"
    );

    signal.0.store(0, Ordering::SeqCst);
    let lost = Instant::now();
    inhibitor.reconcile(lost).await;
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        !caffeinate_blocks_for(pid).is_empty(),
        "the release grace keeps the assertion while work is gone"
    );

    inhibitor.reconcile(lost + Duration::from_millis(250)).await;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = caffeinate_blocks_for(pid);
        if remaining.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the assertion is gone after the grace: {remaining:#?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}
