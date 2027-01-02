#![allow(dead_code, unused_imports)]
//! Approval selection: focus, one-press decisions, the debounce and close
//! guards, and `approval.respond` (spec 60.16, 45.2 §3.6).

use crate::support;

use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use rsia_protocol::{ApprovalId, NotificationEnvelope};
use rsia_tui::InputEvent;
use rsia_tui::stream::EventQueue;
use support::fake_daemon::{
    FakeDaemon, fake_with_approval, fake_with_approval_failure, fake_with_approval_no_remember,
    fake_with_approval_project, fake_with_approval_session, fake_with_page,
};
use support::harness::Harness;
use support::{approval_decided, approval_requested, approval_rule_notice};
use tokio::sync::mpsc;

fn repeat(code: KeyCode) -> InputEvent {
    InputEvent::Key(KeyEvent::new_with_kind(
        code,
        KeyModifiers::NONE,
        KeyEventKind::Repeat,
    ))
}

fn injectable(
    daemon: (rsia_tui::SessionFactory, FakeDaemon),
) -> (Harness, mpsc::Sender<NotificationEnvelope>) {
    let (factory, daemon) = daemon;
    let (tx, rx) = mpsc::channel(8);
    let harness = Harness::with_queue(factory, daemon, 80, 24, EventQueue::from_receiver(rx));
    (harness, tx)
}

async fn open(harness: &mut Harness) {
    harness.push(InputEvent::Resize(80, 24));
    harness.run_until_draw().await;
}

/// The status note recorded on the newest frame.
fn status_note(harness: &Harness) -> Option<String> {
    harness
        .snapshot()
        .last()
        .and_then(|frame| frame.status_note.clone())
}

/// The composer draft recorded on the newest frame.
fn draft(harness: &Harness) -> String {
    harness
        .snapshot()
        .last()
        .map(|frame| frame.draft.clone())
        .unwrap_or_default()
}

/// Whether the newest frame still carries a pending approval.
fn approval_open(harness: &Harness) -> bool {
    harness
        .snapshot()
        .last()
        .is_some_and(|frame| frame.page.facts.pending_interaction.is_some())
}

fn decision(params: &serde_json::Value) -> (&str, bool, Option<&str>) {
    (
        params
            .get("decision")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(""),
        params
            .get("remember")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        params.get("grant").and_then(serde_json::Value::as_str),
    )
}

async fn wait_for_request(harness: &mut Harness) {
    harness
        .wait_until("the approval request", |_, daemon| {
            daemon.approval_requests() > 0
        })
        .await;
    tokio::time::advance(Duration::from_millis(20)).await;
    harness.run_until_quiet().await;
}

#[tokio::test(start_paused = true)]
async fn down_and_up_move_the_focus_and_clamp() {
    let mut harness = Harness::approval(80, 24);
    open(&mut harness).await;
    assert!(harness.last_frame().contains("› [o] allow once"));
    harness.push_key(KeyCode::Down, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("› [a] always allow"));
    harness.push_key(KeyCode::Down, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    harness.push_key(KeyCode::Down, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("› [d] deny"));
    for _ in 0..3 {
        harness.push_key(KeyCode::Up, KeyModifiers::NONE);
    }
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("› [o] allow once"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_repeated_down_keeps_moving() {
    let mut harness = Harness::approval(80, 24);
    open(&mut harness).await;
    harness.push(repeat(KeyCode::Down));
    harness.push(repeat(KeyCode::Down));
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("› [d] deny"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn enter_on_allow_once_sends_allow_once() {
    let mut harness = Harness::approval(80, 24);
    open(&mut harness).await;
    harness.push_key(KeyCode::Enter, KeyModifiers::NONE);
    wait_for_request(&mut harness).await;
    let params = harness.daemon.approval_params();
    assert_eq!(params.len(), 1);
    assert_eq!(decision(&params[0]), ("allow", false, None));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn enter_on_deny_sends_deny() {
    let mut harness = Harness::approval(80, 24);
    open(&mut harness).await;
    harness.push_key(KeyCode::Down, KeyModifiers::NONE);
    harness.push_key(KeyCode::Down, KeyModifiers::NONE);
    harness.push_key(KeyCode::Enter, KeyModifiers::NONE);
    wait_for_request(&mut harness).await;
    let params = harness.daemon.approval_params();
    assert_eq!(params.len(), 1);
    assert_eq!(decision(&params[0]), ("deny", false, None));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_sends_one_project_response_and_never_remembers() {
    let mut harness = Harness::approval(80, 24);
    open(&mut harness).await;
    harness.push_key(KeyCode::Char('a'), KeyModifiers::NONE);
    wait_for_request(&mut harness).await;
    let params = harness.daemon.approval_params();
    assert_eq!(params.len(), 1, "one press is one decision");
    assert_eq!(decision(&params[0]), ("allow", false, Some("project")));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn enter_on_allow_project_sends_the_same_project_scope() {
    let mut harness = Harness::approval(80, 24);
    open(&mut harness).await;
    harness.push_key(KeyCode::Down, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    harness.push_key(KeyCode::Enter, KeyModifiers::NONE);
    wait_for_request(&mut harness).await;
    let params = harness.daemon.approval_params();
    assert_eq!(params.len(), 1);
    assert_eq!(decision(&params[0]), ("allow", false, Some("project")));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn s_sends_one_session_grant_and_the_row_sits_between_o_and_a() {
    let id = ApprovalId::new().to_string();
    let (factory, daemon) = fake_with_approval_session(&id);
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    open(&mut harness).await;
    let frame = harness.last_frame();
    let once = frame.find("[o] allow once").expect("the once row");
    let session = frame
        .find("[s] allow this session")
        .expect("the session row");
    let project = frame.find("[a] always allow").expect("the project row");
    assert!(once < session && session < project, "frame: {frame}");

    harness.push_key(KeyCode::Down, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert!(
        harness.last_frame().contains("› [s] allow this session"),
        "the down arrow reaches the session row"
    );

    harness.push_key(KeyCode::Char('s'), KeyModifiers::NONE);
    wait_for_request(&mut harness).await;
    let params = harness.daemon.approval_params();
    assert_eq!(params.len(), 1, "one press is one decision");
    assert_eq!(decision(&params[0]), ("allow", false, Some("session")));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn o_sends_no_scope_and_d_sends_none() {
    let mut harness = Harness::approval(80, 24);
    open(&mut harness).await;
    harness.push_key(KeyCode::Char('o'), KeyModifiers::NONE);
    wait_for_request(&mut harness).await;
    assert_eq!(
        decision(&harness.daemon.approval_params()[0]),
        ("allow", false, None)
    );
    harness.close_input();

    let mut harness = Harness::approval(80, 24);
    open(&mut harness).await;
    harness.push_key(KeyCode::Char('d'), KeyModifiers::NONE);
    wait_for_request(&mut harness).await;
    assert_eq!(
        decision(&harness.daemon.approval_params()[0]),
        ("deny", false, None)
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_repeat_event_never_decides() {
    let mut harness = Harness::approval(80, 24);
    open(&mut harness).await;
    harness.push(repeat(KeyCode::Char('a')));
    harness.run_until_quiet().await;
    tokio::time::advance(Duration::from_millis(20)).await;
    harness.run_until_quiet().await;
    assert_eq!(harness.daemon.approval_requests(), 0);

    harness.push_key(KeyCode::Char('a'), KeyModifiers::NONE);
    wait_for_request(&mut harness).await;
    assert_eq!(harness.daemon.approval_requests(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn two_presses_within_the_debounce_window_send_once() {
    let mut harness = Harness::approval(80, 24);
    open(&mut harness).await;
    harness.push_key(KeyCode::Char('a'), KeyModifiers::NONE);
    harness.push_key(KeyCode::Char('a'), KeyModifiers::NONE);
    wait_for_request(&mut harness).await;
    assert_eq!(harness.daemon.approval_requests(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_always_allow_option_is_hidden_when_it_is_not_offered() {
    let id = ApprovalId::new().to_string();
    let (factory, daemon) = fake_with_approval_no_remember(&id);
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    open(&mut harness).await;
    assert!(!harness.last_frame().contains("[a]"));
    harness.push_key(KeyCode::Down, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert!(
        harness.last_frame().contains("› [d] deny"),
        "focus skips the absent project option"
    );
    harness.push_key(KeyCode::Char('a'), KeyModifiers::NONE);
    harness.run_until_quiet().await;
    tokio::time::advance(Duration::from_millis(20)).await;
    harness.run_until_quiet().await;
    assert_eq!(harness.daemon.approval_requests(), 0);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_modal_label_names_the_exact_matcher() {
    let id = ApprovalId::new().to_string();
    let (factory, daemon) =
        fake_with_approval_project(&id, "always allow cargo test (this project)");
    let mut harness = Harness::with_daemon(factory, daemon, 100, 24);
    open(&mut harness).await;
    assert!(
        harness
            .last_frame()
            .contains("[a] always allow cargo test (this project)"),
        "{}",
        harness.last_frame()
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_saved_rule_notice_names_the_revoke_command() {
    let (mut harness, events) = injectable(fake_with_page(0));
    open(&mut harness).await;
    let text = "allowed cargo test (this project); rsia permissions revoke last";
    events
        .send(approval_rule_notice(harness.daemon.session_id(), text))
        .await
        .expect("the queue is open");
    harness
        .wait_until("the rule note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.status_note.as_deref() == Some(text))
        })
        .await;
    tokio::time::advance(Duration::from_millis(3_000)).await;
    harness.run_until_quiet().await;
    assert_eq!(status_note(&harness), None, "the note expires after 3s");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_rejected_a_releases_the_in_flight_state() {
    let id = ApprovalId::new().to_string();
    let (factory, daemon) = fake_with_approval_failure(&id);
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    open(&mut harness).await;
    harness.push_key(KeyCode::Char('a'), KeyModifiers::NONE);
    harness
        .wait_until("the failed request", |_, daemon| {
            daemon.approval_requests() == 1
        })
        .await;
    harness
        .wait_until("the failure note", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame
                    .status_note
                    .as_deref()
                    .is_some_and(|note| note.starts_with("approval failed"))
            })
        })
        .await;
    assert!(approval_open(&harness), "the modal stays open");

    // Without the release the in-flight guard would swallow this press and the
    // user would have no way to answer the still-pending approval.
    harness.push_key(KeyCode::Char('d'), KeyModifiers::NONE);
    harness
        .wait_until("the second request", |_, daemon| {
            daemon.approval_requests() == 2
        })
        .await;
    assert_eq!(decision(&harness.daemon.approval_params()[1]).0, "deny");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_non_rule_notice_does_not_borrow_the_status_row() {
    let (mut harness, events) = injectable(fake_with_page(0));
    open(&mut harness).await;
    let notice = rsia_protocol::NotificationEnvelope::session(
        "notice.appended",
        "1.0",
        rsia_protocol::EventId::new(),
        harness.daemon.session_id(),
        3,
        rsia_protocol::Timestamp::from_millis(0),
        serde_json::json!({"kind": "compaction", "text": "compacted"}),
    );
    events.send(notice).await.expect("the queue is open");
    harness.run_until_quiet().await;
    assert_eq!(status_note(&harness), None);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_close_guard_swallows_the_same_chord_for_300ms() {
    let mut harness = Harness::approval(80, 24);
    open(&mut harness).await;
    harness.push_key(KeyCode::Char('o'), KeyModifiers::NONE);
    harness
        .wait_until("the modal to close", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.pending_interaction.is_none())
        })
        .await;
    harness.push_key(KeyCode::Char('o'), KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert_eq!(draft(&harness), "", "299ms after the close is swallowed");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_close_guard_releases_the_chord_after_300ms() {
    let mut harness = Harness::approval(80, 24);
    open(&mut harness).await;
    harness.push_key(KeyCode::Char('o'), KeyModifiers::NONE);
    harness
        .wait_until("the modal to close", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.pending_interaction.is_none())
        })
        .await;
    tokio::time::advance(Duration::from_millis(300)).await;
    harness.push_key(KeyCode::Char('o'), KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert_eq!(draft(&harness), "o", "the chord reaches the composer");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_changed_approval_id_resets_the_focus() {
    let first = ApprovalId::new().to_string();
    let (mut harness, events) = injectable(fake_with_approval(&first));
    open(&mut harness).await;
    let session = harness.daemon.session_id();
    harness.push_key(KeyCode::Down, KeyModifiers::NONE);
    harness.push_key(KeyCode::Down, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("› [d] deny"));
    events
        .send(approval_requested(session, &ApprovalId::new().to_string()))
        .await
        .expect("the queue is open");
    harness
        .wait_until("the replacement approval", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("› [o] allow once"))
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_new_approval_id_resets_the_press_debounce() {
    let first = ApprovalId::new().to_string();
    let (factory, daemon) = fake_with_approval(&first);
    let (tx, rx) = mpsc::channel(8);
    let mut harness =
        Harness::with_queue_release_events(factory, daemon, 80, 24, EventQueue::from_receiver(rx));
    open(&mut harness).await;
    let session = harness.daemon.session_id();

    harness.push_key(KeyCode::Char('a'), KeyModifiers::NONE);
    harness
        .wait_until("the first request", |_, daemon| {
            daemon.approval_requests() == 1
        })
        .await;
    harness.push(InputEvent::KeyRelease(KeyEvent::new_with_kind(
        KeyCode::Char('a'),
        KeyModifiers::NONE,
        KeyEventKind::Release,
    )));
    harness.run_until_quiet().await;

    let second = ApprovalId::new().to_string();
    tx.send(approval_requested(session, &second))
        .await
        .expect("the queue is open");
    harness
        .wait_until("the second approval", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame
                    .page
                    .facts
                    .pending_interaction
                    .as_ref()
                    .is_some_and(|interaction| interaction.id == second)
            })
        })
        .await;

    // Same chord, same paused instant: without the reset the debounce would
    // drop this press because the previous approval was decided 0 ms ago.
    harness.push_key(KeyCode::Char('a'), KeyModifiers::NONE);
    harness
        .wait_until("the second request", |_, daemon| {
            daemon.approval_requests() == 2
        })
        .await;
    assert_eq!(harness.daemon.approval_requests(), 2);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn enter_without_an_approval_still_submits() {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    open(&mut harness).await;
    harness.type_text("hi").await;
    harness.enter().await;
    harness.run_until_quiet().await;
    let requests = harness.daemon.turn_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].text, "hi");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_malformed_id_with_focus_keys_does_not_panic() {
    let mut harness = Harness::approval_with_id(80, 24, "not-a-ulid");
    open(&mut harness).await;
    harness.push_key(KeyCode::Down, KeyModifiers::NONE);
    harness.push_key(KeyCode::Enter, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert_eq!(harness.daemon.approval_requests(), 0);
    assert!(harness.is_running());
    assert!(approval_open(&harness), "the modal stays open");
    assert_eq!(
        status_note(&harness).as_deref(),
        Some("approval id invalid"),
        "the modal covers the status row, so the note lives in state"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_held_enter_after_sending_does_not_submit_the_draft() {
    let (mut harness, events) = injectable(fake_with_page(0));
    open(&mut harness).await;
    harness.type_text("hi").await;
    harness.run_until_quiet().await;
    let session = harness.daemon.session_id();
    let approval = ApprovalId::new().to_string();
    events
        .send(approval_requested(session, &approval))
        .await
        .expect("the queue is open");
    harness
        .wait_until("the approval", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.pending_interaction.is_some())
        })
        .await;
    harness.push_key(KeyCode::Enter, KeyModifiers::NONE);
    events
        .send(approval_decided(session, &approval))
        .await
        .expect("the queue is open");
    harness
        .wait_until("the approval decision", |frames, daemon| {
            daemon.approval_requests() == 1
                && frames
                    .last()
                    .is_some_and(|frame| frame.page.facts.pending_interaction.is_none())
        })
        .await;
    assert_eq!(harness.daemon.approval_requests(), 1);
    // The close guard armed by `send_approval` swallows the held Enter inside
    // its 300 ms window on an old terminal.
    harness.push_key(KeyCode::Enter, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert!(harness.daemon.turn_requests().is_empty());
    tokio::time::advance(Duration::from_millis(400)).await;
    harness.push_key(KeyCode::Enter, KeyModifiers::NONE);
    harness
        .wait_until("the draft to submit", |_, daemon| {
            !daemon.turn_requests().is_empty()
        })
        .await;
    assert_eq!(harness.daemon.turn_requests()[0].text, "hi");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn esc_denies_and_ctrl_c_is_swallowed() {
    let mut harness = Harness::approval(80, 24);
    open(&mut harness).await;
    harness.push_key(KeyCode::Char('c'), KeyModifiers::CONTROL);
    harness.run_until_quiet().await;
    assert!(harness.is_running());
    assert_eq!(harness.daemon.cancel_requests(), 0);
    assert_eq!(harness.daemon.approval_requests(), 0);
    harness.push_key(KeyCode::Esc, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert_eq!(harness.daemon.approval_requests(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_composer_status_returns_after_the_modal_closes() {
    let id = ApprovalId::new().to_string();
    // `with_queue` owns the event stream, so the fake daemon's own
    // `approval.decided` echo cannot arrive; deliver the same frame here.
    let (mut harness, events) = injectable(fake_with_approval(&id));
    open(&mut harness).await;
    assert!(approval_open(&harness));
    harness.push_key(KeyCode::Esc, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    harness
        .wait_until("the sent note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.status_note.as_deref() == Some("approval sent"))
        })
        .await;
    assert!(
        !harness.last_frame().contains("approval sent"),
        "the modal still covers the status row"
    );
    events
        .send(approval_decided(harness.daemon.session_id(), &id))
        .await
        .expect("the queue is open");
    harness
        .wait_until("the decision", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.pending_interaction.is_none())
        })
        .await;
    assert!(
        harness.last_frame().contains("approval sent"),
        "frame: {}",
        harness.last_frame()
    );
}

#[tokio::test(start_paused = true)]
async fn a_malformed_interaction_id_keeps_the_modal_open_without_panicking() {
    let mut harness = Harness::approval_with_id(80, 24, "not-a-ulid");
    open(&mut harness).await;
    harness.push_key(KeyCode::Char('o'), KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert_eq!(harness.daemon.approval_requests(), 0);
    assert!(harness.is_running());
    assert!(approval_open(&harness), "the modal stays open");
    assert_eq!(
        status_note(&harness).as_deref(),
        Some("approval id invalid"),
        "the modal covers the status row, so the note lives in state"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_paste_is_swallowed_while_the_modal_owns_input() {
    let mut harness = Harness::approval(80, 24);
    open(&mut harness).await;
    harness.push(InputEvent::Paste("secret".to_string()));
    harness.run_until_quiet().await;
    assert_eq!(harness.snapshot().last().unwrap().draft, "");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_approval_request_adds_no_transcript_row_or_note() {
    let (mut harness, events) = injectable(fake_with_page(0));
    open(&mut harness).await;
    let before = harness
        .snapshot()
        .last()
        .map(|frame| frame.page.nodes.len())
        .unwrap_or_default();
    let session = harness.daemon.session_id();
    events
        .send(approval_requested(session, &ApprovalId::new().to_string()))
        .await
        .expect("the queue is open");
    harness
        .wait_until("the approval modal", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.pending_interaction.is_some())
        })
        .await;
    assert!(approval_open(&harness));
    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(frame.page.nodes.len(), before);
    assert_eq!(frame.status_note, None);
    assert_eq!(harness.daemon.approval_requests(), 0);
    harness.close_input();
}
