#![allow(dead_code, unused_imports)]
//! Acceptance suite for p60 (spec 60 §7, AC-1..AC-14).
//!
//! Every test names the AC it proves. Process-level behavior runs against the
//! real interactive loop and the in-process fake daemon; pure projection,
//! render, and queue invariants run directly against their modules. Time is
//! always `start_paused`, and every wait is conditional (`yield` + `advance`),
//! never a real sleep.

use crate::support;

use std::collections::{HashMap, HashSet, VecDeque};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crossterm::event::{KeyCode, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use rsia_client::{ReplayWindow, ResumeStatus};
use rsia_protocol::{
    EventId, MessageId, NotificationEnvelope, SessionId, Timestamp, TurnEndReason, TurnId,
};
use rsia_tui::stream::EventQueue;
use rsia_tui::{DrawMode, HeadlessDriver, Projection, RestoreGuard, Step, render_frame};
use rsia_ui_model::{UiNode, UiNodeKind};
use serde_json::{Value, json};

use support::approval_requested;
use support::fake_daemon::{
    fake_reconnecting_forever, fake_recovering, fake_replay_from_one, fake_resync_replay,
    fake_with_burst, fake_with_cancellable_turn, fake_with_page,
};
use support::harness::Harness;

// -- Fixtures --------------------------------------------------------------

/// One stream frame for a fixed turn/message pair.
fn delta_event(message_id: MessageId, offset: u64, text: &str) -> NotificationEnvelope {
    NotificationEnvelope::stream(
        "message.delta",
        "1.0",
        EventId::new(),
        SessionId::new(),
        TurnId::new(),
        message_id,
        1,
        Timestamp::from_millis(0),
        json!({
            "message_id": message_id.to_string(),
            "offset": offset,
            "text": text,
        }),
    )
}

/// One persisted completion for `message_id` at `seq`.
fn completed_event(seq: u64, message_id: MessageId) -> NotificationEnvelope {
    NotificationEnvelope::session(
        "message.completed",
        "1.0",
        EventId::new(),
        SessionId::new(),
        seq,
        Timestamp::from_millis(0),
        json!({ "message_id": message_id.to_string() }),
    )
}

/// One self-contained session event that renders as a notice node.
fn warning_event(seq: u64, event: EventId, text: &str) -> NotificationEnvelope {
    NotificationEnvelope::session(
        "session.warning",
        "1.0",
        event,
        SessionId::new(),
        seq,
        Timestamp::from_millis(0),
        json!({ "message": text }),
    )
}

/// One node-free session event for a backlog.
fn finished_event(seq: u64) -> NotificationEnvelope {
    NotificationEnvelope::session(
        "turn.finished",
        "1.0",
        EventId::new(),
        SessionId::new(),
        seq,
        Timestamp::from_millis(0),
        json!({ "reason": TurnEndReason::Completed.as_str() }),
    )
}

/// The display text of a notice or assistant node.
fn node_text(node: &UiNode) -> String {
    match &node.kind {
        UiNodeKind::Notice { text, .. } => text.clone(),
        UiNodeKind::AssistantMessage { blocks, .. } => blocks
            .iter()
            .map(|block| match block {
                rsia_ui_model::UiBlock::Text(text) => text.clone(),
                rsia_ui_model::UiBlock::Reasoning(_) => String::new(),
            })
            .collect(),
        other => format!("{other:?}"),
    }
}

fn buffer_text(buffer: &Buffer) -> String {
    let width = usize::from(buffer.area.width);
    if width == 0 {
        return String::new();
    }
    buffer
        .content()
        .chunks(width)
        .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

fn unique_ids(page: &rsia_ui_model::UiPage) -> Vec<String> {
    page.nodes.iter().map(|node| node.id.0.clone()).collect()
}

fn assert_unique(ids: &[String]) {
    let mut sorted = ids.to_vec();
    sorted.sort();
    sorted.dedup();
    assert_eq!(
        sorted.len(),
        ids.len(),
        "every node id appears once: {ids:?}"
    );
}

// -- AC-1 ------------------------------------------------------------------

#[test]
fn ac1_streaming_is_one_node() {
    let mut driver = HeadlessDriver::new(support::view().page);
    let message_id = MessageId::new();
    for (offset, text) in [(0, "a"), (1, "b"), (2, "c")] {
        assert_eq!(
            driver.apply(&delta_event(message_id, offset, text)),
            Step::Applied
        );
    }

    let assistant: Vec<_> = driver
        .state
        .page
        .nodes
        .iter()
        .filter(|node| matches!(node.kind, UiNodeKind::AssistantMessage { .. }))
        .collect();
    assert_eq!(assistant.len(), 1, "streaming must upsert one node");
    assert_eq!(assistant[0].revision, 3, "one revision per applied delta");
    assert_eq!(driver.state.page.nodes.len(), 1);
    assert!(
        driver.text(80, 24).contains("abc"),
        "the final frame must contain the concatenated text"
    );
}

// -- AC-2 ------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn ac2_reconnect_restores_attached() {
    let mut harness = Harness::new(fake_recovering(), 80, 24);
    harness
        .wait_until("the intermediate Reconnecting status", |frames, _| {
            frames
                .iter()
                .any(|frame| matches!(frame.connection, ResumeStatus::Reconnecting { .. }))
        })
        .await;
    harness
        .wait_until(
            "Attached with the post-reconnect message",
            |frames, daemon| {
                daemon.attach_requests() >= 2
                    && frames.last().is_some_and(|frame| {
                        frame.connection == ResumeStatus::Attached
                            && frame.assistant.contains("reconnected")
                    })
            },
        )
        .await;

    let last = harness.snapshot().pop().expect("a frame");
    assert_eq!(last.connection, ResumeStatus::Attached);
    assert!(last.assistant.contains("reconnected"));
    assert!(
        harness.snapshot().iter().any(|frame| {
            frame.text.contains("reconnecting in") && frame.text.contains("attempt")
        }),
        "the reconnect attempt and backoff must be visible while reconnecting"
    );
    assert!(
        !last.text.contains("reconnecting in"),
        "the connection note must clear once Attached"
    );
    assert!(
        harness
            .snapshot()
            .iter()
            .any(|frame| matches!(frame.connection, ResumeStatus::Reconnecting { .. })),
        "the reconnect must visibly pass through Reconnecting"
    );
    harness.close_input();
}

// -- AC-3 ------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn ac3_replay_has_no_duplicates() {
    let first = MessageId::new();
    let second = MessageId::new();

    // A replay from seq 1 rebuilds the page: the projection clears it first,
    // then upserts must keep one node per message id.
    let mut state = support::view();
    let mut probe = Projection::new();
    probe.apply(&mut state, &delta_event(first, 0, "alpha"));
    probe.apply(&mut state, &completed_event(2, first));
    assert_eq!(state.page.last_seq, 2);
    probe.begin_rebuild(&mut state);
    assert!(state.page.nodes.is_empty());
    assert_eq!(state.page.last_seq, 0);

    let replay = [
        delta_event(first, 0, "alpha"),
        completed_event(1, first),
        delta_event(second, 0, "beta"),
        completed_event(2, second),
    ];
    for envelope in &replay {
        probe.apply(&mut state, envelope);
    }
    let ids = unique_ids(&state.page);
    assert_eq!(ids.len(), 2);
    assert_unique(&ids);
    assert_eq!(
        state.page.nodes.iter().map(node_text).collect::<Vec<_>>(),
        ["alpha", "beta"]
    );

    // Loop-level: the daemon answers the second attach with ResyncRequired and
    // replays three persisted messages from seq 1 on the third attach.
    let mut harness = Harness::new(fake_resync_replay(3), 80, 24);
    harness
        .wait_until("a resync replay rebuilding the page", |frames, daemon| {
            daemon.attach_requests() >= 3
                && daemon.attach_from_seq() == 1
                && daemon.ui_page_requests() == 1
                && frames.last().is_some_and(|frame| {
                    frame.page.nodes.len() == 3 && !frame.text.contains("stale page node")
                })
        })
        .await;
    harness.run_until_quiet().await;
    let page = harness.last_page().expect("a frame");
    let ids = unique_ids(&page);
    assert_eq!(ids.len(), 3, "the replay must not add nodes");
    assert_unique(&ids);
    assert_eq!(
        page.nodes
            .iter()
            .filter(|node| matches!(node.kind, UiNodeKind::AssistantMessage { .. }))
            .count(),
        3
    );
    harness.close_input();
}

// -- AC-4 ------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn ac4_exit_leaves_daemon_running() {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    harness.run_until_draws(1).await;

    assert_eq!(harness.finish().await, 0);
    assert_eq!(harness.daemon.detach_requests(), 0, "exit must not detach");
    assert!(harness.daemon.ui_page_requests() >= 1);

    // A fresh handshake over a new transport proves the daemon outlived the UI.
    assert!(
        harness.daemon.still_serves().await,
        "the daemon must still answer daemon.capabilities and session.attach"
    );
    assert_eq!(
        harness.daemon.detach_requests(),
        0,
        "the probe must not detach either"
    );
}

// -- AC-5 ------------------------------------------------------------------

#[test]
fn ac5_boundaries() {
    let manifest_path = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let manifest = std::fs::read_to_string(manifest_path).expect("read rsia-tui Cargo.toml");
    assert!(
        !manifest.contains("rsia-core"),
        "rsia-tui must not depend on rsia-core"
    );
    assert!(
        !manifest.contains("rsia-storage"),
        "rsia-tui must not depend on rsia-storage"
    );

    let dependencies = manifest
        .split("[dependencies]")
        .nth(1)
        .expect("a [dependencies] table")
        .split("\n[")
        .next()
        .expect("the dependency body");
    let mut rsia_deps: Vec<&str> = dependencies
        .lines()
        .filter_map(|line| line.split('=').next())
        .map(str::trim)
        .filter(|name| name.starts_with("rsia-"))
        .collect();
    rsia_deps.sort_unstable();
    assert_eq!(
        rsia_deps,
        [
            "rsia-client",
            "rsia-command",
            "rsia-keymap",
            "rsia-protocol",
            "rsia-ui-model"
        ],
        "the TUI may depend on exactly client, command, keymap, protocol, and ui-model"
    );

    // Resolved graph, including dev and build edges. `cargo metadata` is the
    // same graph the boundary gate inspects; a reachability walk proves no
    // rsia-core/storage path exists from rsia-tui.
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    // Resolve for the host target only: metadata without --filter-platform
    // spans all targets (windows-only crates), whose .crate files the
    // linux/macos runners never download, and `--offline` would fail on them.
    let host = Command::new("rustc")
        .args(["-vV"])
        .output()
        .ok()
        .and_then(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .find_map(|line| line.strip_prefix("host: ").map(str::to_owned))
        })
        .expect("rustc -vV reports the host tuple");
    let output = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--manifest-path",
            manifest_path,
            "--filter-platform",
            &host,
            // Tests run network-denied (`scripts/with-net-denied`); the graph
            // must resolve from the local cache alone.
            "--offline",
        ])
        .output()
        .expect("run cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: Value = serde_json::from_slice(&output.stdout).expect("metadata json");
    let names: HashMap<&str, &str> = metadata["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .filter_map(|package| Some((package["id"].as_str()?, package["name"].as_str()?)))
        .collect();
    let tui_id = metadata["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .find(|package| package["name"] == "rsia-tui")
        .and_then(|package| package["id"].as_str())
        .expect("rsia-tui package");
    let resolved: HashMap<&str, Vec<&str>> = metadata["resolve"]["nodes"]
        .as_array()
        .expect("resolve nodes")
        .iter()
        .filter_map(|node| {
            let id = node["id"].as_str()?;
            let deps = node["deps"]
                .as_array()
                .map(|deps| deps.iter().filter_map(|dep| dep["pkg"].as_str()).collect())
                .unwrap_or_default();
            Some((id, deps))
        })
        .collect();
    let mut seen = HashSet::new();
    let mut queue = VecDeque::from([tui_id]);
    while let Some(id) = queue.pop_front() {
        if !seen.insert(id) {
            continue;
        }
        for dep in resolved.get(id).into_iter().flatten() {
            if let Some(name) = names.get(dep) {
                assert!(
                    *name != "rsia-core" && *name != "rsia-storage",
                    "rsia-tui reaches forbidden crate {name} through the resolved graph"
                );
            }
            queue.push_back(dep);
        }
    }

    // Supplement: the boundary row itself names the same three crates.
    let boundary = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../xtask/src/boundary.rs"
    ))
    .expect("read xtask boundary");
    let start = boundary
        .find("name: \"rsia-tui\"")
        .expect("an rsia-tui boundary row");
    let end = start
        + boundary[start..]
            .find("},\n    ]")
            .expect("the end of the rsia-tui row");
    let row = &boundary[start..end];
    let mut allowed: Vec<&str> = row
        .split('"')
        .skip(1)
        .step_by(2)
        .filter(|word| *word != "rsia-tui")
        .collect();
    allowed.sort_unstable();
    assert_eq!(
        allowed,
        [
            "rsia-client",
            "rsia-command",
            "rsia-keymap",
            "rsia-protocol",
            "rsia-ui-model"
        ],
        "the boundary row must allow exactly client, command, keymap, protocol, and ui-model"
    );
    assert!(row.contains("dev_only: false"), "the row is a normal dep");
}

// -- AC-6 ------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn ac6_cancel_finishes_the_turn() {
    let mut harness = Harness::new(fake_with_cancellable_turn(), 80, 24);
    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    harness
        .wait_until("the initial page to report an active turn", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.active_turn.is_some())
        })
        .await;

    harness.push_key(KeyCode::Char('c'), KeyModifiers::CONTROL);
    harness
        .wait_until("cancel to clear active_turn", |frames, daemon| {
            daemon.cancel_requests() >= 1
                && frames
                    .last()
                    .is_some_and(|frame| frame.page.facts.active_turn.is_none())
        })
        .await;

    assert!(harness.daemon.cancel_requests() >= 1);
    assert_eq!(
        harness.daemon.last_turn_end_reason().as_deref(),
        Some(TurnEndReason::Cancelled.as_str()),
        "the daemon and the protocol must agree on the reason spelling"
    );
    assert!(
        harness
            .last_page()
            .expect("a frame")
            .facts
            .active_turn
            .is_none(),
        "turn.finished must clear the active turn"
    );
    harness.close_input();
}

// -- AC-7 ------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn ac7_burst_draws_once() {
    // The top bar's attach-time count queries would add their own frames;
    // transient failures publish no notice, so this test measures the burst.
    let (factory, daemon) = fake_with_burst(100);
    let daemon = daemon.with_quiet_counts();
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    assert_eq!(
        harness.draws(),
        1,
        "a queued burst coalesces into one frame"
    );
    assert_eq!(
        harness.assistant_len(0),
        300,
        "all 100 deltas of three bytes must be applied before the one draw"
    );
    let frame = harness.snapshot().pop().expect("a frame");
    assert_eq!(frame.assistant, "all".repeat(100));
    assert!(frame.text.contains("all"));
    harness.close_input();
}

// -- AC-8 ------------------------------------------------------------------

#[test]
fn ac8_headless_matches_terminal() {
    let mut driver = HeadlessDriver::new(support::view().page);
    let message_id = MessageId::new();
    for (offset, text) in [(0, "head"), (4, "less"), (8, " parity")] {
        driver.apply(&delta_event(message_id, offset, text));
    }

    let headless = driver.buffer(80, 24);
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).expect("test backend");
    terminal
        .draw(|frame| render_frame(&driver.state, frame))
        .expect("draw");
    let terminal_buffer = terminal.backend().buffer();
    assert_eq!(
        headless.content, terminal_buffer.content,
        "every cell, not only the text, must match"
    );
    assert_eq!(buffer_text(&headless), buffer_text(terminal_buffer));
    assert!(buffer_text(&headless).contains("headless parity"));
}

// -- AC-9 ------------------------------------------------------------------

#[test]
fn ac9_projection_paths_are_equivalent() {
    let events: Vec<NotificationEnvelope> = (1..=5)
        .map(|seq| warning_event(seq, EventId::new(), &format!("notice {seq}")))
        .collect();

    // Path A: a page through seq 2, then attach from seq 3.
    let mut paged = HeadlessDriver::new(support::view().page);
    for envelope in &events[..2] {
        paged.apply(envelope);
    }
    let mut page_and_attach = HeadlessDriver::new(paged.state.page.clone());
    for envelope in &events[2..] {
        page_and_attach.apply(envelope);
    }

    // Path B: the fallback attach wiring, a full replay from seq 1.
    let mut state = support::view();
    let mut replay = Projection::new();
    replay.begin_full_replay();
    replay.set_replay_window(Some(ReplayWindow {
        from_seq: 1,
        replayed_through: 5,
        snapshot_tail: 5,
    }));
    for envelope in &events {
        replay.apply(&mut state, envelope);
    }

    let summarize = |page: &rsia_ui_model::UiPage| {
        page.nodes
            .iter()
            .map(|node| (node.id.0.clone(), node_text(node)))
            .collect::<Vec<_>>()
    };
    let from_page = summarize(&page_and_attach.state.page);
    let from_replay = summarize(&state.page);
    assert_eq!(from_page.len(), 5);
    assert_eq!(from_page, from_replay);
    assert_eq!(
        from_page
            .iter()
            .map(|(_, text)| text.as_str())
            .collect::<Vec<_>>(),
        ["notice 1", "notice 2", "notice 3", "notice 4", "notice 5"]
    );
}

// -- AC-10 -----------------------------------------------------------------

#[test]
fn ac10_restore_is_idempotent() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let mut guard = RestoreGuard::new(move || {
        counter.fetch_add(1, Ordering::SeqCst);
    });
    guard.restore();
    guard.restore();
    drop(guard);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "explicit restores and Drop must share one restore"
    );

    // An error/panic path reduces to dropping the guard, which the dedicated
    // panic test covers; `terminal_child` covers the process-exit path.
    let dropped = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&dropped);
    {
        let _guard = RestoreGuard::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        });
    }
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
}

// -- AC-11 -----------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn ac11_input_draws_before_gate() {
    let mut harness = Harness::new(fake_with_page(0), 80, 24);
    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    harness.yield_until_draws(1).await;
    let before = harness.draws();
    assert_eq!(harness.draw_mode(before - 1), DrawMode::Full);

    // The gate is still closed: no clock time has advanced since the draw.
    harness.push_key(KeyCode::Char('y'), KeyModifiers::NONE);
    harness.yield_until_draws(before + 1).await;
    assert_eq!(harness.draws(), before + 1);
    assert_eq!(
        harness.draw_mode(before),
        DrawMode::Full,
        "input must draw a full frame before the 16ms gate expires"
    );
    harness.close_input();
}

// -- AC-12 -----------------------------------------------------------------

fn backlog(count: usize) -> EventQueue {
    let (tx, rx) = tokio::sync::mpsc::channel(count + 1);
    for index in 0..count {
        tx.try_send(warning_event(
            u64::try_from(index).unwrap_or(u64::MAX) + 1,
            EventId::new(),
            "backlog",
        ))
        .expect("queue capacity");
    }
    EventQueue::from_receiver(rx)
}

#[tokio::test(start_paused = true)]
async fn ac12_backlog_is_bounded() {
    // Queue invariant: batches stay bounded and catching_up follows 512.
    let mut queue = backlog(10_000);
    assert!(
        queue.catching_up(),
        "10,000 queued is above the 512 threshold"
    );
    let mut batches = 0usize;
    let mut largest = 0usize;
    while let Some(batch) = queue.next_batch().await {
        assert!(!batch.is_empty());
        assert!(batch.len() <= 64, "a batch exceeded 64 events");
        largest = largest.max(batch.len());
        batches += 1;
    }
    assert!(batches > 100, "10,000 events need many bounded batches");
    assert_eq!(largest, 64, "a full batch is exactly the maximum");
    assert!(!queue.catching_up(), "a drained queue is not catching up");
    assert!(backlog(513).catching_up());
    assert!(!backlog(512).catching_up());

    // Loop invariant: the real loop over a genuinely deep local queue draws the
    // `catching up` note and handles input before the backlog drains. The
    // queue is caller-owned so it starts above the 512 threshold; the loop,
    // batching, note, and input priority are the production paths.
    const TOTAL: u64 = 10_000;
    let (events, rx) = tokio::sync::mpsc::channel(usize::try_from(TOTAL).unwrap_or(10_000) + 1);
    for seq in 1..=TOTAL {
        events
            .try_send(finished_event(seq))
            .expect("queue capacity");
    }
    let queue = EventQueue::from_receiver(rx);
    let (factory, daemon) = fake_with_page(0);
    let mut harness = Harness::with_queue(factory, daemon, 80, 24, queue);
    harness
        .wait_until("a catching-up status frame", |frames, _| {
            frames
                .iter()
                .any(|frame| frame.text.contains("catching up"))
        })
        .await;

    harness.push_key(KeyCode::Char('z'), KeyModifiers::NONE);
    harness
        .wait_until("input handled before the backlog drained", |frames, _| {
            frames.iter().any(|frame| {
                frame.draft == "z" && frame.page.last_seq > 0 && frame.page.last_seq < TOTAL
            })
        })
        .await;
    harness
        .wait_until("the backlog to drain", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.last_seq == TOTAL)
        })
        .await;
    harness.run_until_quiet().await;

    let last = harness.snapshot().pop().expect("a frame");
    assert_eq!(last.page.last_seq, TOTAL);
    assert_eq!(last.draft, "z", "the input survived catch-up");
    assert!(
        harness.snapshot().iter().any(|frame| frame.catching_up),
        "the mirror must have been set while the backlog existed"
    );
    assert!(
        !last.text.contains("catching up"),
        "the note clears once the queue drains"
    );
    assert!(!last.catching_up, "the mirror clears once the queue drains");
    harness.close_input();
}

// -- AC-13 -----------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn ac13_slow_reconnect_is_cheap() {
    let mut harness = Harness::new(fake_reconnecting_forever(), 80, 24);
    harness.wait_for_reconnect().await;
    let t0 = harness
        .snapshot()
        .iter()
        .find(|frame| matches!(frame.connection, ResumeStatus::Reconnecting { .. }))
        .expect("a reconnecting frame")
        .at;

    // Collect through t0 + 45s, so the 30s, 35s, and 40s heartbeats are all
    // in range and the 45s one proves the grid did not drift.
    harness.advance_seconds(45).await;

    let frames = harness.snapshot();
    let beats: Vec<_> = frames
        .iter()
        .filter(|frame| frame.is_slow_status())
        .collect();
    let first = beats
        .first()
        .expect("a slow reconnect drew no status frame");
    let baseline = frames
        .iter()
        .rev()
        .find(|frame| frame.at < first.at)
        .expect("a frame before the first heartbeat");

    for step in 0..3_u64 {
        let offset = 30 + 5 * step;
        assert!(
            beats.iter().any(|frame| {
                let age = frame.at.saturating_duration_since(t0);
                age >= Duration::from_secs(offset - 1) && age <= Duration::from_secs(offset + 1)
            }),
            "no status-only heartbeat near t0 + {offset}s; beats at {:?}",
            beats
                .iter()
                .map(|frame| frame.at.saturating_duration_since(t0))
                .collect::<Vec<_>>()
        );
    }
    for pair in beats.windows(2) {
        let gap = pair[1].at.saturating_duration_since(pair[0].at);
        assert!(
            gap >= Duration::from_millis(4_900),
            "two status-only frames {}ms apart within one 5s window",
            gap.as_millis()
        );
    }
    assert!(
        beats.len() >= 3,
        "expected at least three heartbeats: {}",
        beats.len()
    );
    for beat in &beats {
        assert_eq!(beat.page, baseline.page, "a heartbeat redrew the page");
        assert_eq!(beat.assistant, baseline.assistant);
        assert_eq!(beat.draft, baseline.draft);
    }
    harness.close_input();
}

// -- 140: slow-reconnect priority ------------------------------------------

#[tokio::test(start_paused = true)]
async fn p140_ac6_dirty_during_a_slow_reconnect_draws_a_full_frame() {
    let (factory, daemon) = fake_reconnecting_forever();
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    let mut harness = Harness::with_queue(factory, daemon, 80, 24, EventQueue::from_receiver(rx));
    harness.wait_for_reconnect().await;
    harness.advance_seconds(31).await;

    let injected_at = tokio::time::Instant::now();
    let approval_id = rsia_protocol::ApprovalId::new().to_string();
    tx.send(approval_requested(
        harness.daemon.session_id(),
        &approval_id,
    ))
    .await
    .expect("the queue is open");
    // 1ms steps keep the wait inside one 16ms gate. The heartbeat may land
    // after the full frame, so search every frame, not just the last one.
    let mut approval_frame = None;
    for _ in 0..40 {
        tokio::task::yield_now().await;
        approval_frame = harness.snapshot().into_iter().find(|frame| {
            frame.at >= injected_at && frame.mode == DrawMode::Full && frame.text.contains("run ls")
        });
        if approval_frame.is_some() {
            break;
        }
        tokio::time::advance(Duration::from_millis(1)).await;
    }
    let frame = approval_frame.expect("the approval never drew a full frame");
    assert_eq!(
        frame.mode,
        DrawMode::Full,
        "an approval must draw a full frame during a slow reconnect"
    );
    assert!(
        frame.text.contains("run ls"),
        "the approval modal is on screen"
    );
    assert!(
        frame.at.saturating_duration_since(injected_at) <= Duration::from_millis(16),
        "the approval waited {}ms instead of one gate",
        frame.at.saturating_duration_since(injected_at).as_millis()
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn p140_ac7_input_during_a_slow_reconnect_draws_a_full_frame() {
    let mut harness = Harness::new(fake_reconnecting_forever(), 80, 24);
    harness.wait_for_reconnect().await;
    harness.advance_seconds(31).await;

    let before = harness.draws();
    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    // No clock advance: input priority must beat both the gate and the heartbeat.
    harness.yield_until_draws(before + 1).await;
    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(frame.mode, DrawMode::Full);
    assert_eq!(frame.draft, "x");
    assert!(matches!(
        frame.connection,
        ResumeStatus::Reconnecting { .. }
    ));
    harness.close_input();
}

// -- AC-14 -----------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn ac14_replay_is_cancellable() {
    const TOTAL: u64 = 200;
    let mut harness = Harness::new(fake_replay_from_one(TOTAL as usize), 80, 24);

    // Cancel after the first replayed events, not after the replay finished.
    harness
        .wait_until("a partial replay", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.last_seq >= 1 && frame.page.last_seq < TOTAL)
        })
        .await;
    let applied = harness.last_page().expect("a frame").last_seq;
    assert!((1..TOTAL).contains(&applied), "replay is still partial");

    harness.push_key(KeyCode::Esc, KeyModifiers::NONE);
    harness
        .wait_until("a restart attach", |_, daemon| {
            daemon.attach_requests() >= 2
        })
        .await;
    harness.run_until_quiet().await;

    let after = harness.last_page().expect("a frame");
    assert!(
        after.last_seq < TOTAL,
        "the cancelled replay must not finish: {}",
        after.last_seq
    );
    assert!(after.last_seq >= applied);
    assert_eq!(
        after.nodes.len() as u64,
        after.last_seq,
        "every applied event keeps its node and no later event arrives"
    );
    assert_eq!(
        harness.daemon.attach_from_seq(),
        after.last_seq + 1,
        "the restart must attach from page.last_seq + 1"
    );

    // The cancelled connection must not deliver any later event.
    tokio::time::advance(Duration::from_secs(1)).await;
    harness.run_until_quiet().await;
    assert_eq!(
        harness.last_page().expect("a frame").last_seq,
        after.last_seq,
        "no event may arrive after the cancelled replay"
    );
    harness.close_input();
}
