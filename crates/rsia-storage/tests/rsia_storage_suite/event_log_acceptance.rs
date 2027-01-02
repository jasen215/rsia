#![allow(dead_code, unused_imports)]
use crate::support;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rsia_core::EventStore;
use support::events::{reset, seed_segment, session, store};
use support::temp_dir;

fn sessions(root: &Path) -> PathBuf {
    root.join(session().to_string())
}

#[test]
fn ac1_ten_thousand_events_read_back_in_order() {
    let dir = temp_dir();
    let writer = store(dir.path());
    writer.append(reset(1)).unwrap();
    seed_segment(dir.path(), 1, 2..=8_192);
    seed_segment(dir.path(), 2, 8_193..=9_999);

    let store = store(dir.path());
    store.append(reset(10_000)).unwrap();

    let events = store.read_from(session(), 1, 10_000).unwrap();
    assert_eq!(events.len(), 10_000);
    assert!(
        events
            .iter()
            .enumerate()
            .all(|(index, event)| event.seq == index as u64 + 1)
    );
}

#[test]
fn ac4_the_real_event_threshold_starts_a_second_segment() {
    let dir = temp_dir();
    let writer = store(dir.path());
    writer.append(reset(1)).unwrap();
    seed_segment(dir.path(), 1, 2..=8_192);

    let store = store(dir.path());
    // 8192 seeded events put segment 1 exactly at the default threshold, so
    // this append proves the real policy switches by seq 8193. The exact value
    // is pinned by the_default_policy_pins_the_production_thresholds.
    store.append(reset(8_193)).unwrap();

    let first = fs::metadata(sessions(dir.path()).join("events-000001.jsonl"))
        .unwrap()
        .len();
    let second_path = sessions(dir.path()).join("events-000002.jsonl");
    assert!(first > 0);
    assert!(second_path.is_file());
    assert_eq!(store.read_from(session(), 1, 20_000).unwrap().len(), 8_193);
    assert_eq!(fs::read_to_string(second_path).unwrap().lines().count(), 1);
}

const CHILD_ENV: &str = "RSIA_EVENT_LOG_CRASH_CHILD_ROOT";

#[test]
fn ac2_child_appender() {
    let Ok(root) = std::env::var(CHILD_ENV) else {
        return;
    };
    let store = store(std::path::Path::new(&root));
    for seq in 1..=5 {
        store.append(reset(seq)).unwrap();
        println!("confirmed {seq}");
        std::io::stdout().flush().unwrap();
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

#[test]
#[cfg(unix)]
fn ac2_confirmed_events_survive_sigkill() {
    let dir = temp_dir();
    let root = dir.path().to_path_buf();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "event_log_acceptance::ac2_child_appender",
            "--nocapture",
        ])
        .env(CHILD_ENV, &root)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    for line in stdout.lines() {
        let line = line.unwrap();
        if line.contains("confirmed 5") {
            break;
        }
    }
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert!(!status.success());
    let store = store(&root);
    let events = store.read_from(session(), 1, 10).unwrap();
    assert_eq!(
        events.iter().map(|event| event.seq).collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5]
    );
}
