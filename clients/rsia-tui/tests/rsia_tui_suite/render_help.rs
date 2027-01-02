#![allow(dead_code, unused_imports)]
//! `/help` is one scrolling unified panel: keys, then commands.

use crate::support;

use crossterm::event::{KeyCode, KeyModifiers};
use support::{frame_text, view};

#[test]
fn help_is_one_scrolling_list_with_keys_before_commands() {
    let mut view = view();
    assert!(view.show_help());
    let text = frame_text(&view, 80, 24);
    assert!(text.contains("--- help "), "{text}");
    assert!(text.contains("F1/Esc close"), "{text}");
    assert!(text.contains("[picker] down picker.next"), "{text}");
}

#[tokio::test(start_paused = true)]
async fn help_scrolls_to_the_command_section() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/help").await;
    harness.enter().await;
    let last = rsia_command::command_help_lines()
        .last()
        .expect("a last command row")
        .clone();
    for _ in 0..60 {
        harness.push_key(KeyCode::Down, KeyModifiers::NONE);
    }
    harness
        .wait_until("the last command row", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains(&last))
        })
        .await;
    harness.close_input();
}

#[test]
fn toggle_help_opens_and_closes_the_help_panel() {
    let mut view = view();
    assert!(view.toggle_help());
    assert!(view.panel.open);
    assert_eq!(view.panel.kind, rsia_tui::view::panel::PanelKind::Help);
    assert!(view.toggle_help());
    assert!(!view.panel.open);
}

#[test]
fn the_help_panel_documents_a_rebound_key_and_the_completion_keys() {
    let mut view = view();
    view.keybindings = rsia_keymap::overlay(
        rsia_keymap::DEFAULT_BINDINGS,
        &std::collections::BTreeMap::from([(
            rsia_keymap::ActionId::HelpOpen,
            vec![rsia_keymap::KeyChord::ctrl(rsia_keymap::KeyName::Char('h'))],
        )]),
    );
    assert!(view.show_help());
    // Tall enough for the whole key table: the rebound row sits in the global
    // scope, after the list-modal and composer rows.
    let text = frame_text(&view, 100, 100);
    assert!(text.contains("ctrl+h/Esc close"), "{text}");
    assert!(text.contains("ctrl+h help.open"), "{text}");
    assert!(!text.contains("F1/Esc close"), "{text}");
    assert!(
        text.contains("Enter submit · Tab complete · ↑/↓ select · Esc close"),
        "{text}"
    );
}

#[test]
fn help_closes_back_to_the_plain_view() {
    let mut view = view();
    assert!(view.show_help());
    let with_help = frame_text(&view, 100, 40);
    view.panel.close();
    let without = frame_text(&view, 100, 40);
    assert_ne!(with_help, without);
    assert!(!without.contains("F1/Esc close"));
}
