#![allow(dead_code, unused_imports)]
//! Clipboard attachment paste end to end (spec 70.1).
//!
//! Every test injects a fake [`ClipboardReader`], so none of them touch the
//! real pasteboard. The fake reuses the real `prepare_path`/`prepare_bytes`
//! validation for file fixtures in a temp directory.

use crate::support;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crossterm::event::{KeyCode, KeyModifiers};
use rsia_client::attachment::{prepare_bytes, prepare_path};
use rsia_protocol::{EventId, NotificationEnvelope, SessionId, Timestamp};
use rsia_tui::input::InputEvent;
use rsia_tui::stream::EventQueue;
use rsia_tui::{ClipboardReader, PasteResult};
use support::fake_daemon::{self};
use support::harness::Harness;
use tokio::sync::mpsc;

/// What the fake pasteboard holds.
#[derive(Debug, Clone)]
enum FakeClip {
    /// Real paths; validation runs through `prepare_path` for real.
    Files(Vec<PathBuf>),
    /// Raw image bytes, staged through `prepare_bytes`.
    Image(Vec<u8>),
    Text(String),
    Empty,
}

/// One injectable pasteboard with a call counter.
struct FakeReader {
    clip: FakeClip,
    /// Whether the fake claims macOS flavor visibility (`reads_file_urls`).
    sees_files: bool,
    reads: AtomicUsize,
}

impl FakeReader {
    fn holding(clip: FakeClip) -> Arc<Self> {
        Arc::new(Self {
            clip,
            sees_files: true,
            reads: AtomicUsize::new(0),
        })
    }
}

impl ClipboardReader for FakeReader {
    fn read_paste(&self) -> PasteResult {
        self.reads.fetch_add(1, Ordering::SeqCst);
        match &self.clip {
            FakeClip::Files(paths) => PasteResult::Files {
                staged: paths
                    .iter()
                    .map(|path| prepare_path(path).map_err(|error| error.to_string()))
                    .collect(),
                ignored_more: 0,
            },
            FakeClip::Image(bytes) => PasteResult::Image(
                prepare_bytes("pasted-image-test.png", "image/png", bytes.clone())
                    .map_err(|error| error.to_string()),
            ),
            FakeClip::Text(text) => PasteResult::Text(text.clone()),
            FakeClip::Empty => PasteResult::Empty,
        }
    }

    fn reads_file_urls(&self) -> bool {
        self.sees_files
    }
}

/// Writes `name` with `body` into a fresh temp directory.
fn temp_file(tag: &str, name: &str, body: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rsia-paste-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, body).unwrap();
    path
}

fn png_bytes() -> Vec<u8> {
    vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]
}

/// One node-free live event for a queue that must stay continuously ready.
fn busy_event(seq: u64) -> NotificationEnvelope {
    NotificationEnvelope::session(
        "turn.finished",
        "1.0",
        EventId::new(),
        SessionId::new(),
        seq,
        Timestamp::from_millis(0),
        serde_json::json!({ "reason": "completed" }),
    )
}

#[tokio::test(start_paused = true)]
async fn a_notice_reaches_a_frame_while_the_queue_never_drains() {
    // p186 §1.2: the notices arm is last in the biased select and the catch-up
    // inner loop used to poll input only. The producer keeps the queue
    // continuously ready, so the select almost never reaches the notices arm;
    // before the fix this test failed with "the upload notice never reached a
    // frame". The assertion is the observable guarantee; the scheduling note
    // only motivates the fixture.
    let (events, rx) = mpsc::channel(1024);
    let good = temp_file("busy", "notes.txt", "attachment body");
    let reader = FakeReader::holding(FakeClip::Files(vec![good]));
    let (factory, daemon) = fake_daemon::fake_with_blob_put(false);
    let mut harness = Harness::with_queue_and_paste_reader(
        factory,
        daemon,
        80,
        24,
        EventQueue::from_receiver(rx),
        reader,
    );

    // Let startup finish before the queue is kept busy. The paste read and the
    // upload both run on the blocking pool, so the loop below also needs a
    // real-time budget: under a loaded runner a fixed number of yields plus
    // paused time can finish before that pool schedules the work.
    harness.run_until_quiet().await;
    let producer = tokio::spawn(async move {
        let mut seq = 1u64;
        loop {
            if events.send(busy_event(seq)).await.is_err() {
                return;
            }
            seq += 1;
            tokio::task::yield_now().await;
        }
    });

    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut attached = false;
    while std::time::Instant::now() < deadline {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        if harness.frames_contain("Attached notes.txt") {
            attached = true;
            break;
        }
        tokio::time::advance(Duration::from_millis(10)).await;
    }
    producer.abort();
    assert!(attached, "the upload notice never reached a frame");

    let frame = harness
        .snapshot()
        .into_iter()
        .find(|frame| frame.text.contains("Attached notes.txt"))
        .expect("the frame that carried the notice");
    assert!(
        frame.draft.contains("[file:1]"),
        "the marker must be drawn with the note"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ctrl_v_stages_clipboard_files_and_the_next_turn_carries_them() {
    let first = temp_file("staged", "notes.txt", "attachment body");
    let second = temp_file("staged", "spec.md", "# spec");
    let reader = FakeReader::holding(FakeClip::Files(vec![first, second]));
    let (factory, daemon) = fake_daemon::fake_with_blob_put(false);
    let mut harness = Harness::with_paste_reader((factory, daemon), 80, 24, reader.clone());
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    // The single note slot shows the newest upload step; both outcomes are
    // observable on the daemon side once the turn carries both attachments.
    harness.run_until_quiet().await;

    harness.type_text("hello").await;
    harness.enter().await;
    harness
        .wait_until("the turn", |_, daemon| !daemon.turn_params().is_empty())
        .await;
    let params = &harness.daemon.turn_params()[0];
    assert_eq!(params["attachments"].as_array().map(Vec::len), Some(2));
    let content = params["message"]["content"].as_array().expect("content");
    assert_eq!(content[0]["type"], "text");
    assert_eq!(content[1]["type"], "file");
    assert_eq!(content[1]["name"], "notes.txt");
    assert_eq!(content[2]["type"], "file");
    assert_eq!(content[2]["name"], "spec.md");
    let add_dirs = params["add_dirs"]
        .as_array()
        .expect("file paste sends read roots");
    assert_eq!(add_dirs.len(), 2);
    for dir in add_dirs {
        assert_eq!(dir["write"], serde_json::json!(false));
    }
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_rejected_file_reports_itself_and_the_rest_stage() {
    // p70.1 AC-2: one rejected file reports itself and the rest stage.
    let good = temp_file("mixed", "notes.txt", "attachment body");
    let bad = temp_file("mixed", "binary.exe", "not allowed");
    let reader = FakeReader::holding(FakeClip::Files(vec![good, bad]));
    let (factory, daemon) = fake_daemon::fake_with_blob_put(false);
    let mut harness = Harness::with_paste_reader((factory, daemon), 80, 24, reader);
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    harness
        .wait_until("both outcomes", |frames, _| {
            let any = |needle: &str| frames.iter().any(|frame| frame.text.contains(needle));
            any("Attached notes.txt") && any("unsupported type")
        })
        .await;

    harness.type_text("hello").await;
    harness.enter().await;
    harness
        .wait_until("the turn", |_, daemon| !daemon.turn_params().is_empty())
        .await;
    let params = &harness.daemon.turn_params()[0];
    // The rejected file never reaches the message.
    assert_eq!(params["attachments"].as_array().map(Vec::len), Some(1));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_clipboard_image_stages_as_a_png_attachment() {
    let reader = FakeReader::holding(FakeClip::Image(png_bytes()));
    let (factory, daemon) = fake_daemon::fake_with_blob_put(false);
    let daemon = daemon.with_models(gate_catalogue(true));
    let mut harness = Harness::with_paste_reader((factory, daemon), 80, 24, reader);
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    harness
        .wait_until("the upload note", |frames, _| {
            frames
                .iter()
                .any(|frame| frame.text.contains("Attached pasted-image-test.png"))
        })
        .await;
    // Spec 70.3 AC-1: the marker lands in the draft at the cursor.
    assert!(
        harness
            .snapshot()
            .last()
            .is_some_and(|frame| frame.draft.contains("[image:1]")),
        "the pasted image must leave its marker in the draft"
    );

    harness.type_text("hello").await;
    harness.enter().await;
    harness
        .wait_until("the turn", |_, daemon| !daemon.turn_params().is_empty())
        .await;
    let params = &harness.daemon.turn_params()[0];
    assert_eq!(params["attachments"].as_array().map(Vec::len), Some(1));
    assert!(
        params.get("add_dirs").is_none(),
        "a clipboard image has no local path"
    );
    let content = params["message"]["content"].as_array().expect("content");
    // Spec 70.3 AC-3: the marker text rides the message with the image.
    assert!(content[0]["text"].as_str().unwrap().contains("[image:1]"));
    assert_eq!(content[1]["type"], "image");
    assert_eq!(content[1]["mime"], "image/png");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_deleted_marker_drops_the_attachment() {
    // Spec 70.3 AC-2: deleting the marker cancels the attachment - the turn
    // carries no BlobRef and the text loses the marker.
    let (factory, daemon) = fake_daemon::fake_with_blob_put(false);
    let daemon = daemon.with_models(gate_catalogue(true));
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        80,
        24,
        FakeReader::holding(FakeClip::Image(png_bytes())),
    );
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    harness
        .wait_until("the upload note", |frames, _| {
            frames
                .iter()
                .any(|frame| frame.text.contains("Attached pasted-image-test.png"))
        })
        .await;
    for _ in 0.."[image:1]".len() {
        harness.press(KeyCode::Backspace, KeyModifiers::NONE).await;
    }
    assert!(
        harness
            .snapshot()
            .last()
            .is_some_and(|frame| frame.draft.is_empty()),
        "deleting the marker leaves an empty draft"
    );

    harness.type_text("hello").await;
    harness.enter().await;
    harness
        .wait_until("the turn", |_, daemon| !daemon.turn_params().is_empty())
        .await;
    let params = &harness.daemon.turn_params()[0];
    assert_eq!(params["attachments"].as_array().map(Vec::len), Some(0));
    assert!(
        params.get("add_dirs").is_none(),
        "a dropped attachment must not leave a read root"
    );
    let content = params["message"]["content"].as_array().expect("content");
    assert_eq!(content[0]["text"], "hello");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn text_falls_back_to_the_draft_without_submitting() {
    let reader = FakeReader::holding(FakeClip::Text("pasted text".into()));
    let (factory, daemon) = fake_daemon::fake_with_page(0);
    let mut harness = Harness::with_paste_reader((factory, daemon), 80, 24, reader);
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    harness
        .wait_until("the draft", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.draft == "pasted text")
        })
        .await;
    assert!(harness.daemon.turn_params().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn text_paste_sends_no_read_root() {
    let reader = FakeReader::holding(FakeClip::Text("pasted text".into()));
    let (factory, daemon) = fake_daemon::fake_with_page(0);
    let mut harness = Harness::with_paste_reader((factory, daemon), 80, 24, reader);
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    harness
        .wait_until("the draft", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.draft == "pasted text")
        })
        .await;

    harness.type_text(" hello").await;
    harness.enter().await;
    harness
        .wait_until("the turn", |_, daemon| !daemon.turn_params().is_empty())
        .await;
    let params = &harness.daemon.turn_params()[0];
    assert!(
        params.get("add_dirs").is_none(),
        "plain text paste sends no read root"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_empty_clipboard_notes_it_only_on_an_explicit_paste() {
    let (factory, daemon) = fake_daemon::fake_with_page(0);
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        80,
        24,
        FakeReader::holding(FakeClip::Empty),
    );
    harness.run_until_quiet().await;

    // An implicit empty paste (macOS sends one for an unusable clipboard)
    // stays silent: no note, no draw of one.
    harness.push(InputEvent::Paste(String::new()));
    harness.run_until_quiet().await;
    assert!(
        !harness
            .snapshot()
            .iter()
            .any(|frame| frame.text.contains("nothing to paste")),
        "an empty paste must stay silent"
    );

    // An explicit Ctrl+V over the same empty clipboard tells the user why.
    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    harness
        .wait_until("the empty note", |frames, _| {
            frames
                .iter()
                .any(|frame| frame.text.contains("nothing to paste on clipboard"))
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_empty_paste_probes_the_clipboard_when_files_come_from_finder() {
    let path = temp_file("empty-paste", "notes.txt", "attachment body");
    let reader = FakeReader::holding(FakeClip::Files(vec![path]));
    let (factory, daemon) = fake_daemon::fake_with_blob_put(false);
    let mut harness = Harness::with_paste_reader((factory, daemon), 80, 24, reader);
    harness.run_until_quiet().await;

    // The terminal's Cmd+V with a Finder-copied file arrives as an empty
    // bracketed paste (spec 70.1 §4 rule 2).
    harness.push(InputEvent::Paste(String::new()));
    harness
        .wait_until("the attachment note", |frames, _| {
            frames
                .iter()
                .any(|frame| frame.text.contains("Attached notes.txt"))
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_hint_row_names_ctrl_v_paste_on_wide_terminals() {
    let (factory, daemon) = fake_daemon::fake_with_page(0);
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        100,
        24,
        FakeReader::holding(FakeClip::Empty),
    );
    harness.prime_frame(100, 24);
    harness
        .wait_until("the hint row at width 100", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("ctrl-v paste"))
        })
        .await;
    let at_100 = harness
        .snapshot()
        .last()
        .map(|frame| frame.text.clone())
        .unwrap_or_default();
    assert!(
        at_100.contains("F1 help"),
        "width 100 keeps the help segment"
    );
    harness.close_input();

    // The 80-column tier keeps the paste hint and drops help first
    // (spec 70.1 §4 rule 3).
    let (factory, daemon) = fake_daemon::fake_with_page(0);
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        80,
        24,
        FakeReader::holding(FakeClip::Empty),
    );
    harness.prime_frame(80, 24);
    harness
        .wait_until("the hint row at width 80", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("ctrl-v paste"))
        })
        .await;
    let at_80 = harness
        .snapshot()
        .last()
        .map(|frame| frame.text.clone())
        .unwrap_or_default();
    assert!(!at_80.contains("F1 help"));
    harness.close_input();

    // The 60-column tier drops the paste hint before the input group.
    let (factory, daemon) = fake_daemon::fake_with_page(0);
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        70,
        24,
        FakeReader::holding(FakeClip::Empty),
    );
    harness.prime_frame(70, 24);
    harness
        .wait_until("the hint row at width 70", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("esc/ctrl-c cancel"))
        })
        .await;
    let at_70 = harness
        .snapshot()
        .last()
        .map(|frame| frame.text.clone())
        .unwrap_or_default();
    assert!(!at_70.contains("ctrl-v paste"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_ignored_tail_reports_its_count() {
    // p70.1 AC-12: the per-paste cap notes the ignored tail. The fixture
    // stages nothing so the tail note is the only note and cannot be
    // coalesced away by upload feedback.
    let (factory, daemon) = fake_daemon::fake_with_blob_put(false);
    let mut harness =
        Harness::with_paste_reader((factory, daemon), 80, 24, Arc::new(IgnoredTailReader));
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    harness
        .wait_until("the ignore note", |frames, _| {
            frames
                .iter()
                .any(|frame| frame.text.contains("2 more files ignored"))
        })
        .await;
    harness.close_input();
}

/// A reader that reports only an ignored tail, so the per-paste cap note is
/// covered without a real pasteboard (spec 70.1 §3 rule 5).
struct IgnoredTailReader;

impl ClipboardReader for IgnoredTailReader {
    fn read_paste(&self) -> PasteResult {
        PasteResult::Files {
            staged: Vec::new(),
            ignored_more: 2,
        }
    }
}

/// The catalogue one paste-gate test serves: `vision` declares the capability
/// on the deployment pair, otherwise the pair lists only `tools` (spec 70.2
/// §3 rule 4).
fn gate_catalogue(vision: bool) -> serde_json::Value {
    let capabilities: Vec<serde_json::Value> = if vision {
        vec![serde_json::json!("tools"), serde_json::json!("vision")]
    } else {
        vec![serde_json::json!("tools")]
    };
    let choice = serde_json::json!({
        "provider_id": "p", "model": "m1", "context_window": 1,
        "max_output_tokens": 1, "capabilities": capabilities
    });
    serde_json::json!({
        "source": "deployment_default",
        "current": choice,
        "choices": [choice]
    })
}

#[tokio::test(start_paused = true)]
async fn an_image_paste_is_refused_without_a_vision_declaration() {
    let (factory, daemon) = fake_daemon::fake_with_blob_put(false);
    let daemon = daemon.with_models(gate_catalogue(false));
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        80,
        24,
        FakeReader::holding(FakeClip::Image(png_bytes())),
    );
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    harness
        .wait_until("the refusal note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("model has no declared vision"))
        })
        .await;
    assert!(
        !harness
            .snapshot()
            .iter()
            .any(|frame| frame.text.contains("Attached")),
        "a refused paste must not upload"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_image_paste_without_a_catalogue_is_refused_recoverably() {
    // Spec 70.2 AC-11: no catalogue refuses and points at `/model`.
    let (factory, daemon) = fake_daemon::fake_with_page(0);
    let daemon = daemon.with_models_error(rsia_protocol::ErrorCode::InternalError);
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        80,
        24,
        FakeReader::holding(FakeClip::Image(png_bytes())),
    );
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    harness
        .wait_until("the unavailable note", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame
                    .text
                    .contains("model capabilities unavailable; open /model to retry")
            })
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn opening_the_model_picker_repairs_the_paste_gate() {
    // Spec 70.2 AC-11: the attach-time catalogue load fails once; opening
    // `/model` fetches the same catalogue and refreshes the gate.
    let (factory, daemon) = fake_daemon::fake_with_blob_put(false);
    let daemon = daemon
        .with_models(gate_catalogue(true))
        .with_models_error_once(rsia_protocol::ErrorCode::InternalError);
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        80,
        24,
        FakeReader::holding(FakeClip::Image(png_bytes())),
    );
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    harness
        .wait_until("the unavailable note", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame
                    .text
                    .contains("model capabilities unavailable; open /model to retry")
            })
        })
        .await;

    harness.type_text("/model").await;
    harness.enter().await;
    harness
        .wait_until("the model picker", |frames, _| {
            frames.last().is_some_and(|frame| frame.model_picker_open)
        })
        .await;
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;

    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    harness
        .wait_until("the upload note", |frames, _| {
            frames
                .iter()
                .any(|frame| frame.text.contains("Attached pasted-image-test.png"))
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_declared_vision_model_accepts_the_image_paste() {
    let (factory, daemon) = fake_daemon::fake_with_blob_put(false);
    let daemon = daemon.with_models(gate_catalogue(true));
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        80,
        24,
        FakeReader::holding(FakeClip::Image(png_bytes())),
    );
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    harness
        .wait_until("the upload note", |frames, _| {
            frames
                .iter()
                .any(|frame| frame.text.contains("Attached pasted-image-test.png"))
        })
        .await;

    harness.type_text("hello").await;
    harness.enter().await;
    harness
        .wait_until("the turn", |_, daemon| !daemon.turn_params().is_empty())
        .await;
    let params = &harness.daemon.turn_params()[0];
    assert_eq!(params["attachments"].as_array().map(Vec::len), Some(1));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_mixed_paste_is_refused_whole_without_vision() {
    let text = temp_file("mixed-gate", "notes.txt", "attachment body");
    let image = temp_file("mixed-gate", "shot.png", "not a real png");
    let reader = FakeReader::holding(FakeClip::Files(vec![text, image]));
    let (factory, daemon) = fake_daemon::fake_with_blob_put(false);
    let daemon = daemon.with_models(gate_catalogue(false));
    let mut harness = Harness::with_paste_reader((factory, daemon), 80, 24, reader);
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    harness
        .wait_until("the refusal note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("model has no declared vision"))
        })
        .await;
    assert!(
        !harness
            .snapshot()
            .iter()
            .any(|frame| frame.text.contains("Attached notes.txt")),
        "the whole paste is abandoned: no partial staging"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_text_paste_ignores_the_capability_gate() {
    let (factory, daemon) = fake_daemon::fake_with_page(0);
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        80,
        24,
        FakeReader::holding(FakeClip::Text("pasted text".into())),
    );
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Char('v'), KeyModifiers::CONTROL);
    harness
        .wait_until("the draft", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.draft == "pasted text")
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_mention_attaches_the_file() {
    // Spec 70.3 AC-5: an @-mention resolves at submit, uploads, and the turn
    // carries the BlobRef while the @path text stays in the message.
    let file = temp_file("mention", "notes.txt", "attachment body");
    let (factory, daemon) = fake_daemon::fake_with_page(0);
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        80,
        24,
        FakeReader::holding(FakeClip::Empty),
    );
    harness.run_until_quiet().await;

    harness
        .type_text(&format!("look @{file}", file = file.display()))
        .await;
    harness.enter().await;
    harness
        .wait_until("the turn", |_, daemon| !daemon.turn_params().is_empty())
        .await;
    let params = &harness.daemon.turn_params()[0];
    assert_eq!(params["attachments"].as_array().map(Vec::len), Some(1));
    let content = params["message"]["content"].as_array().expect("content");
    let text = content[0]["text"].as_str().unwrap();
    assert!(text.contains("@") && text.contains("notes.txt"), "{text}");
    let canonical = std::fs::canonicalize(&file).unwrap();
    let add_dirs = params["add_dirs"]
        .as_array()
        .expect("the mention sends a read root");
    assert_eq!(add_dirs.len(), 1);
    assert_eq!(
        add_dirs[0]["path"],
        serde_json::json!(canonical.to_string_lossy())
    );
    assert_eq!(add_dirs[0]["write"], serde_json::json!(false));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_repeated_mention_sends_one_read_root() {
    let file = temp_file("dedupe", "notes.txt", "attachment body");
    let (factory, daemon) = fake_daemon::fake_with_page(0);
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        80,
        24,
        FakeReader::holding(FakeClip::Empty),
    );
    harness.run_until_quiet().await;

    harness
        .type_text(&format!("look @{file} @{file}", file = file.display()))
        .await;
    harness.enter().await;
    harness
        .wait_until("the turn", |_, daemon| !daemon.turn_params().is_empty())
        .await;

    let params = &harness.daemon.turn_params()[0];
    assert_eq!(params["add_dirs"].as_array().map(Vec::len), Some(1));
    assert_eq!(params["attachments"].as_array().map(Vec::len), Some(2));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_failed_upload_sends_no_read_root() {
    let file = temp_file("failed-upload", "notes.txt", "attachment body");
    let (factory, daemon) = fake_daemon::fake_with_blob_put(true);
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        80,
        24,
        FakeReader::holding(FakeClip::Empty),
    );
    harness.run_until_quiet().await;

    harness
        .type_text(&format!("look @{file}", file = file.display()))
        .await;
    harness.enter().await;
    harness
        .wait_until("the turn", |_, daemon| !daemon.turn_params().is_empty())
        .await;

    let params = &harness.daemon.turn_params()[0];
    assert_eq!(params["attachments"].as_array().map(Vec::len), Some(0));
    assert!(params.get("add_dirs").is_none());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_rejected_read_root_is_retried_once_without_it() {
    let file = temp_file("retry", "notes.txt", "attachment body");
    let (factory, daemon) = fake_daemon::fake_with_blob_put(false);
    let daemon = daemon.with_reject_add_dirs_once();
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        80,
        24,
        FakeReader::holding(FakeClip::Empty),
    );
    harness.run_until_quiet().await;

    harness
        .type_text(&format!("look @{}", file.display()))
        .await;
    harness.enter().await;
    harness
        .wait_until("the retry", |_, daemon| daemon.turn_params().len() == 2)
        .await;

    let params = harness.daemon.turn_params();
    assert!(
        params[0]["add_dirs"]
            .as_array()
            .is_some_and(|dirs| !dirs.is_empty()),
        "the first attempt carries the read root"
    );
    assert!(
        params[1].get("add_dirs").is_none(),
        "the retry drops the read root"
    );
    assert_eq!(
        params[1]["attachments"].as_array().map(Vec::len),
        Some(1),
        "the retry still carries the attachment"
    );
    assert_eq!(
        params[0]["message"]["id"], params[1]["message"]["id"],
        "the retry keeps the same message"
    );
    harness
        .wait_until("the adjustment note", |frames, _| {
            frames
                .iter()
                .any(|frame| frame.text.contains("read grant refused"))
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_missing_mention_reports_and_submits_the_text() {
    // Spec 70.3 AC-6: an unreadable @path reports itself and the rest of the
    // message submits without it.
    let (factory, daemon) = fake_daemon::fake_with_page(0);
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        80,
        24,
        FakeReader::holding(FakeClip::Empty),
    );
    harness.run_until_quiet().await;

    harness.type_text("look @/nope/missing.txt").await;
    harness.enter().await;
    // The note truncates to the visible width, so the needle stays short.
    harness
        .wait_until("the failure note", |frames, _| {
            frames
                .iter()
                .any(|frame| frame.text.contains("attach failed"))
        })
        .await;
    harness
        .wait_until("the turn", |_, daemon| !daemon.turn_params().is_empty())
        .await;
    let params = &harness.daemon.turn_params()[0];
    assert_eq!(params["attachments"].as_array().map(Vec::len), Some(0));
    let content = params["message"]["content"].as_array().expect("content");
    assert!(
        content[0]["text"]
            .as_str()
            .unwrap()
            .contains("@/nope/missing.txt")
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_mention_image_drops_on_a_non_vision_model() {
    // Spec 70.3 AC-7: an @-image on a model without declared vision is
    // dropped with a note; the message still submits.
    let image = temp_file("mention-image", "shot.png", "not a real png");
    let (factory, daemon) = fake_daemon::fake_with_page(0);
    let daemon = daemon.with_models(gate_catalogue(false));
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        80,
        24,
        FakeReader::holding(FakeClip::Empty),
    );
    harness.run_until_quiet().await;

    harness
        .type_text(&format!("look @{image}", image = image.display()))
        .await;
    harness.enter().await;
    harness
        .wait_until("the drop note", |frames, _| {
            frames
                .iter()
                .any(|frame| frame.text.contains("model has no declared vision"))
        })
        .await;
    harness
        .wait_until("the turn", |_, daemon| !daemon.turn_params().is_empty())
        .await;
    let params = &harness.daemon.turn_params()[0];
    assert_eq!(params["attachments"].as_array().map(Vec::len), Some(0));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_mention_completion_accepts_a_file() {
    // Spec 70.3 AC-8: typing @ opens the file completion and Enter accepts
    // the selected path into the draft.
    let (factory, daemon) = fake_daemon::fake_with_page(0);
    let mut harness = Harness::with_paste_reader(
        (factory, daemon),
        80,
        24,
        FakeReader::holding(FakeClip::Empty),
    );
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;

    harness.type_text("@").await;
    harness
        .wait_until("the file completion", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("Cargo.toml"))
        })
        .await;
    harness.press(KeyCode::Enter, KeyModifiers::NONE).await;
    harness
        .wait_until("the accepted path", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.draft == "@Cargo.toml ")
        })
        .await;
    harness.close_input();
}
