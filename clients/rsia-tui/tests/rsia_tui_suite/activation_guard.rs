#![allow(dead_code, unused_imports)]
//! Held and repeated keys must not leak into the next layer (spec 60.15 §3.5).

use crate::support;

use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use rsia_protocol::{ApprovalId, SessionId, SessionSummary};
use rsia_tui::InputEvent;
use support::fake_daemon::{fake_with_approval, fake_with_page};
use support::harness::Harness;

fn key_with(kind: KeyEventKind, code: KeyCode) -> InputEvent {
    InputEvent::Key(KeyEvent::new_with_kind(code, KeyModifiers::NONE, kind))
}

fn release(code: KeyCode) -> InputEvent {
    InputEvent::KeyRelease(KeyEvent::new_with_kind(
        code,
        KeyModifiers::NONE,
        KeyEventKind::Release,
    ))
}

#[tokio::test(start_paused = true)]
async fn a_repeated_decision_is_swallowed_on_a_release_reporting_terminal() {
    let id = ApprovalId::new().to_string();
    let mut harness = Harness::with_release_events(fake_with_approval(&id), 80, 24);
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;
    harness.push_key(KeyCode::Char('o'), KeyModifiers::NONE);
    harness.push(key_with(KeyEventKind::Repeat, KeyCode::Char('o')));
    harness.push(release(KeyCode::Char('o')));
    harness.run_until_quiet().await;
    assert_eq!(harness.daemon.approval_requests(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn after_release_the_next_press_reaches_the_editor() {
    let id = ApprovalId::new().to_string();
    let mut harness = Harness::with_release_events(fake_with_approval(&id), 80, 24);
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;
    harness.push_key(KeyCode::Char('o'), KeyModifiers::NONE);
    harness.push(release(KeyCode::Char('o')));
    harness
        .wait_until("the approval decision", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.pending_interaction.is_none())
        })
        .await;
    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert_eq!(harness.snapshot().last().expect("a frame").draft, "x");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_old_terminal_swallows_a_press_inside_the_window_and_releases_after_it() {
    let id = ApprovalId::new().to_string();
    let mut harness = Harness::new(fake_with_approval(&id), 80, 24);
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;
    harness.push_key(KeyCode::Char('o'), KeyModifiers::NONE);
    harness.run_until_quiet().await;
    harness.push_key(KeyCode::Char('o'), KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert_eq!(harness.daemon.approval_requests(), 1, "inside one second");
    tokio::time::advance(Duration::from_millis(1_100)).await;
    harness.push_key(KeyCode::Char('o'), KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert_eq!(harness.snapshot().last().expect("a frame").draft, "o");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_held_esc_after_closing_help_does_not_cancel_the_turn() {
    let mut harness = Harness::active_turn_with_draft(80, 24, "draft");
    harness.run_until_quiet().await;
    harness.push_key(KeyCode::F(1), KeyModifiers::NONE);
    harness.run_until_quiet().await;
    harness.push_key(KeyCode::Esc, KeyModifiers::NONE);
    harness.push(key_with(KeyEventKind::Repeat, KeyCode::Esc));
    harness.push(key_with(KeyEventKind::Press, KeyCode::Esc));
    harness.run_until_quiet().await;
    assert_eq!(
        harness.daemon.cancel_requests(),
        0,
        "held Esc stops at the close"
    );
    assert!(
        harness
            .snapshot()
            .last()
            .expect("a frame")
            .draft
            .contains("draft")
    );
    tokio::time::advance(Duration::from_millis(1_100)).await;
    harness.push_key(KeyCode::Esc, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert_eq!(harness.daemon.cancel_requests(), 1, "the window ends");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_repeated_down_keeps_moving_the_picker() {
    let (factory, daemon) = fake_with_page(0);
    let first = daemon.current_summary();
    let second = SessionSummary {
        session_id: SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C").expect("a ulid"),
        turn_count: 1,
        ..first.clone()
    };
    let daemon = daemon.with_sessions(vec![first, second]);
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.type_text("/resume").await;
    harness.enter().await;
    harness
        .wait_until("the picker", |frames, _| {
            frames.last().is_some_and(|frame| frame.picker_open)
        })
        .await;
    assert_eq!(
        harness.snapshot().last().expect("a frame").picker_selected,
        0
    );
    harness.push(key_with(KeyEventKind::Repeat, KeyCode::Down));
    harness.run_until_quiet().await;
    assert_eq!(
        harness.snapshot().last().expect("a frame").picker_selected,
        1,
        "a repeat moves the selection"
    );
    harness.close_input();
}

#[test]
fn approval_repeats_keep_moving_but_never_confirm() {
    use rsia_keymap::{Action, ApprovalKey, KeyContext};

    let approval = KeyContext {
        approval_open: true,
        ..KeyContext::default()
    };
    assert!(rsia_tui::ends_a_layer(
        Action::Approval(ApprovalKey::AllowOnce),
        &approval
    ));
    assert!(rsia_tui::ends_a_layer(
        Action::Approval(ApprovalKey::AllowProject),
        &approval
    ));
    assert!(rsia_tui::ends_a_layer(
        Action::Approval(ApprovalKey::Deny),
        &approval
    ));
    assert!(rsia_tui::ends_a_layer(
        Action::Approval(ApprovalKey::Accept),
        &approval
    ));
    assert!(!rsia_tui::ends_a_layer(
        Action::Approval(ApprovalKey::FocusNext),
        &approval
    ));
    assert!(!rsia_tui::ends_a_layer(
        Action::Approval(ApprovalKey::FocusPrev),
        &approval
    ));
}

#[test]
fn repeats_stop_at_layer_ending_actions_but_keep_moving() {
    use rsia_keymap::{Action, EscapeStep, KeyContext};

    let picker = KeyContext {
        picker_open: true,
        ..KeyContext::default()
    };
    assert!(rsia_tui::ends_a_layer(Action::PickerAccept, &picker));
    assert!(rsia_tui::ends_a_layer(
        Action::Escape(EscapeStep::CloseOverlay),
        &picker
    ));
    assert!(!rsia_tui::ends_a_layer(Action::PickerNext, &picker));
    assert!(!rsia_tui::ends_a_layer(Action::PickerPrev, &picker));
    assert!(!rsia_tui::ends_a_layer(Action::HelpToggle, &picker));

    let help = KeyContext {
        help_open: true,
        ..KeyContext::default()
    };
    assert!(rsia_tui::ends_a_layer(Action::HelpToggle, &help));
}

#[test]
fn arming_follows_layer_exits_and_not_the_confirm_step() {
    use rsia_keymap::{Action, ApprovalKey, KeyContext};

    let picker = KeyContext {
        picker_open: true,
        ..KeyContext::default()
    };
    assert!(rsia_tui::leaves_a_layer(Action::PickerAccept, &picker));
    assert!(!rsia_tui::leaves_a_layer(
        Action::Approval(ApprovalKey::Deny),
        &picker
    ));
    assert!(!rsia_tui::leaves_a_layer(
        Action::Approval(ApprovalKey::FocusNext),
        &picker
    ));
    assert!(!rsia_tui::leaves_a_layer(
        Action::Approval(ApprovalKey::Accept),
        &picker
    ));
    assert!(!rsia_tui::leaves_a_layer(Action::Submit, &picker));
    assert!(!rsia_tui::leaves_a_layer(Action::PickerNext, &picker));
}
