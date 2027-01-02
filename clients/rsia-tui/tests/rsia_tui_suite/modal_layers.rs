#![allow(dead_code, unused_imports)]
//! One exclusive modal at a time: approval clears the layers below it
//! (spec 60.15 §3.6, AC-9/AC-10).

use crate::support;

use crossterm::event::{KeyCode, KeyModifiers};
use rsia_protocol::{ApprovalId, NotificationEnvelope};
use rsia_tui::CopyMode;
use rsia_tui::stream::EventQueue;
use serde_json::json;
use support::fake_daemon::{FakeDaemon, fake_with_page, fake_with_page_text};
use support::harness::Harness;
use support::{approval_decided, approval_requested};
use tokio::sync::mpsc;

/// A harness whose session events the test can inject after the layers open.
fn injectable(
    daemon: (rsia_tui::SessionFactory, FakeDaemon),
) -> (Harness, mpsc::Sender<NotificationEnvelope>) {
    let (factory, daemon) = daemon;
    let (tx, rx) = mpsc::channel(8);
    let harness = Harness::with_queue(factory, daemon, 80, 24, EventQueue::from_receiver(rx));
    (harness, tx)
}

fn pending(harness: &Harness) -> bool {
    harness
        .snapshot()
        .last()
        .is_some_and(|frame| frame.page.facts.pending_interaction.is_some())
}

#[tokio::test(start_paused = true)]
async fn an_arriving_approval_closes_the_picker() {
    let (mut harness, events) = injectable(fake_with_page(0));
    let session = harness.daemon.session_id();
    harness.type_text("/resume").await;
    harness.enter().await;
    harness
        .wait_until("the picker", |frames, _| {
            frames.last().is_some_and(|frame| frame.picker_open)
        })
        .await;
    events
        .send(approval_requested(session, &ApprovalId::new().to_string()))
        .await
        .expect("the queue is open");
    harness
        .wait_until("the approval", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.pending_interaction.is_some())
        })
        .await;
    let last = harness.snapshot().last().cloned().expect("a frame");
    assert!(!last.picker_open, "the picker is gone");
    assert!(
        !harness.last_frame().contains("sessions"),
        "one focus marker on screen"
    );
    assert!(pending(&harness));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_arriving_approval_closes_help() {
    let (mut harness, events) = injectable(fake_with_page(0));
    let session = harness.daemon.session_id();
    harness.prime_frame(80, 24);
    harness.press(KeyCode::F(1), KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    let help = harness.snapshot().last().cloned().expect("a frame");
    assert!(help.panel_open);
    assert_eq!(help.panel_kind, Some(rsia_tui::PanelKind::Help));
    events
        .send(approval_requested(session, &ApprovalId::new().to_string()))
        .await
        .expect("the queue is open");
    harness
        .wait_until("the approval", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.pending_interaction.is_some())
        })
        .await;
    assert!(!harness.snapshot().last().expect("a frame").panel_open);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_arriving_approval_closes_todo() {
    let (mut harness, events) = injectable(fake_with_page(0));
    let session = harness.daemon.session_id();
    harness.prime_frame(80, 24);
    harness
        .press(KeyCode::Char('t'), KeyModifiers::CONTROL)
        .await;
    harness.run_until_quiet().await;
    assert_eq!(
        harness.snapshot().last().expect("a frame").panel_kind,
        Some(rsia_tui::PanelKind::Todos)
    );
    events
        .send(approval_requested(session, &ApprovalId::new().to_string()))
        .await
        .expect("the queue is open");
    harness
        .wait_until("the approval", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.pending_interaction.is_some())
        })
        .await;
    assert!(!harness.snapshot().last().expect("a frame").panel_open);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_arriving_approval_dismisses_completion() {
    let (mut harness, events) = injectable(fake_with_page(0));
    let session = harness.daemon.session_id();
    harness.type_text("/re").await;
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("› /resume"));
    events
        .send(approval_requested(session, &ApprovalId::new().to_string()))
        .await
        .expect("the queue is open");
    harness
        .wait_until("the approval", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.pending_interaction.is_some())
        })
        .await;
    assert_eq!(
        harness
            .snapshot()
            .last()
            .expect("a frame")
            .completion
            .suppressed
            .as_deref(),
        Some("/re")
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_arriving_approval_leaves_copy_mode() {
    let (factory, daemon) = fake_with_page_text("hello world");
    let (tx, rx) = mpsc::channel(8);
    let mut harness = Harness::with_queue(factory, daemon, 80, 24, EventQueue::from_receiver(rx));
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;
    let session = harness.daemon.session_id();
    harness.press(KeyCode::Char('y'), KeyModifiers::ALT).await;
    harness.run_until_quiet().await;
    assert_eq!(
        harness.snapshot().last().expect("a frame").copy.mode,
        CopyMode::Keyboard
    );
    tx.send(approval_requested(session, &ApprovalId::new().to_string()))
        .await
        .expect("the queue is open");
    harness
        .wait_until("the approval", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.pending_interaction.is_some())
        })
        .await;
    let last = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(last.copy.mode, CopyMode::Off);
    assert!(last.copy.anchor.is_none());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_open_approval_swallows_f1_ctrl_t_and_alt_y() {
    let mut harness = Harness::approval(80, 24);
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;
    harness.press(KeyCode::F(1), KeyModifiers::NONE).await;
    harness
        .press(KeyCode::Char('t'), KeyModifiers::CONTROL)
        .await;
    harness.press(KeyCode::Char('y'), KeyModifiers::ALT).await;
    harness.run_until_quiet().await;
    let last = harness.snapshot().last().cloned().expect("a frame");
    assert!(!last.panel_open);
    assert_ne!(last.panel_kind, Some(rsia_tui::PanelKind::Todos));
    assert_eq!(last.copy.mode, CopyMode::Off);
    assert!(last.page.facts.pending_interaction.is_some());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_closed_approval_does_not_restore_the_picker() {
    let (mut harness, events) = injectable(fake_with_page(0));
    let session = harness.daemon.session_id();
    harness.type_text("/resume").await;
    harness.enter().await;
    harness
        .wait_until("the picker", |frames, _| {
            frames.last().is_some_and(|frame| frame.picker_open)
        })
        .await;
    let approval_id = ApprovalId::new().to_string();
    events
        .send(approval_requested(session, &approval_id))
        .await
        .expect("the queue is open");
    harness
        .wait_until("the approval", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.pending_interaction.is_some())
        })
        .await;
    harness.press(KeyCode::Char('o'), KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(harness.daemon.approval_requests(), 1);
    // `with_queue` owns the event stream, so the fake daemon's own
    // `approval.decided` echo has nowhere to go; deliver the decision here, the
    // same frame the daemon would send.
    events
        .send(approval_decided(session, &approval_id))
        .await
        .expect("the queue is open");
    harness
        .wait_until("the decision", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.pending_interaction.is_none())
        })
        .await;
    let last = harness.snapshot().last().cloned().expect("a frame");
    assert!(!last.picker_open, "a closed layer is not restored");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn completion_gives_esc_the_overlay_only() {
    let mut harness = Harness::first_page(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/he").await;
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("› /help"));
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(harness.snapshot().last().expect("a frame").draft, "/he");
    assert!(!harness.last_frame().contains("› /help"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn completion_takes_enter_and_does_not_submit() {
    let mut harness = Harness::first_page(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/he").await;
    harness.run_until_quiet().await;
    harness.press(KeyCode::Enter, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(
        harness.snapshot().last().expect("a frame").draft,
        "/help ",
        "Enter accepts the match"
    );
    assert!(
        harness.daemon.turn_requests().is_empty(),
        "nothing was sent"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_arriving_approval_closes_the_model_picker() {
    let (factory, daemon) = fake_with_page(0);
    let daemon = daemon.with_models(json!({
        "source": "deployment_default",
        "current": null,
        "choices": [{"provider_id": "a", "model": "a-1", "context_window": 1, "max_output_tokens": 1}]
    }));
    let (mut harness, events) = injectable((factory, daemon));
    let session = harness.daemon.session_id();
    harness.type_text("/model").await;
    harness.enter().await;
    harness
        .wait_until("the model picker", |frames, _| {
            frames.last().is_some_and(|frame| frame.model_picker_open)
        })
        .await;
    events
        .send(approval_requested(session, &ApprovalId::new().to_string()))
        .await
        .expect("open");
    harness
        .wait_until("the approval", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.pending_interaction.is_some())
        })
        .await;
    let last = harness.snapshot().last().cloned().expect("a frame");
    assert!(!last.model_picker_open);
    assert!(!harness.last_frame().contains("models ("));
    harness.close_input();
}
