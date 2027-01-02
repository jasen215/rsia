#![allow(dead_code, unused_imports)]
//! The unified panel's key contract at the TUI boundary (spec 60.18).
//!
//! An info panel owns input through the picker layer, but it is read-only:
//! Enter is swallowed, Up/Down scroll, Esc closes, and F1/Ctrl+T stay live.

use crate::support;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rsia_keymap::{Action, KeyChord, KeyContext, KeyName, resolve};
use rsia_tui::view::panel::{PanelContent, PanelKind};
use rsia_tui::{
    TuiView, ViewEffect, apply_view_action, chord_for, context, ends_a_layer, leaves_a_layer,
};

fn open_info_panel() -> TuiView {
    let mut view = support::view();
    let lines = (0..40).map(|index| format!("row {index}")).collect();
    assert!(view.open_panel(PanelContent::info(PanelKind::Status, "status", lines)));
    view
}

fn action(view: &TuiView, code: KeyCode, modifiers: KeyModifiers) -> Option<Action> {
    let chord = chord_for(KeyEvent::new(code, modifiers))?;
    resolve(&chord, &context(view, false))
}

#[test]
fn an_info_panel_owns_input_without_pretending_to_be_the_picker() {
    let view = open_info_panel();

    let ctx = context(&view, false);
    assert!(ctx.picker_open, "the panel owns input");
    assert!(ctx.panel_info, "the panel is read-only");
    assert!(!ctx.help_open);
    assert!(!ctx.todo_open);
}

#[test]
fn info_enter_is_swallowed_and_the_toggles_stay_live() {
    let view = open_info_panel();
    assert_eq!(
        action(&view, KeyCode::Enter, KeyModifiers::NONE),
        Some(Action::Swallow)
    );
    assert_eq!(
        action(&view, KeyCode::Char('x'), KeyModifiers::NONE),
        Some(Action::Swallow)
    );
    assert_eq!(
        action(&view, KeyCode::Esc, KeyModifiers::NONE),
        Some(Action::PickerCancel)
    );
    assert_eq!(
        action(&view, KeyCode::Down, KeyModifiers::NONE),
        Some(Action::PickerNext)
    );
    assert_eq!(
        action(&view, KeyCode::Up, KeyModifiers::NONE),
        Some(Action::PickerPrev)
    );
    assert_eq!(
        action(&view, KeyCode::F(1), KeyModifiers::NONE),
        Some(Action::HelpToggle)
    );
    assert_eq!(
        action(&view, KeyCode::Char('t'), KeyModifiers::CONTROL),
        Some(Action::TodoToggle)
    );
}

#[test]
fn a_picker_wins_when_both_are_open() {
    let mut view = open_info_panel();
    view.picker.open = true;

    let ctx = context(&view, false);
    assert!(ctx.picker_open);
    assert!(!ctx.panel_info);
    assert_eq!(
        action(&view, KeyCode::Enter, KeyModifiers::NONE),
        Some(Action::PickerAccept)
    );
}

#[test]
fn picker_cancel_closes_the_picker_then_the_panel() {
    let mut view = open_info_panel();
    assert_eq!(
        apply_view_action(&mut view, Action::PickerCancel),
        ViewEffect::Redraw
    );
    assert!(!view.panel.open);
    assert!(!view.picker.open);

    let mut both = open_info_panel();
    both.picker.open = true;
    assert_eq!(
        apply_view_action(&mut both, Action::PickerCancel),
        ViewEffect::Redraw
    );
    assert!(!both.picker.open);
    assert!(both.panel.open, "the panel closes on the next Esc");
}

#[test]
fn info_toggles_leave_the_layer_but_accept_does_not() {
    let info = KeyContext {
        picker_open: true,
        panel_info: true,
        ..KeyContext::default()
    };
    assert!(!ends_a_layer(Action::PickerAccept, &info));
    assert!(!leaves_a_layer(Action::PickerAccept, &info));
    assert!(ends_a_layer(Action::HelpToggle, &info));
    assert!(leaves_a_layer(Action::HelpToggle, &info));
    assert!(ends_a_layer(Action::TodoToggle, &info));
    assert!(leaves_a_layer(Action::TodoToggle, &info));
    assert!(ends_a_layer(Action::PickerCancel, &info));
    assert!(leaves_a_layer(Action::PickerCancel, &info));

    let picker = KeyContext {
        picker_open: true,
        ..KeyContext::default()
    };
    assert!(ends_a_layer(Action::PickerAccept, &picker));
    assert!(leaves_a_layer(Action::PickerAccept, &picker));
    assert!(!ends_a_layer(Action::HelpToggle, &picker));
    assert!(!leaves_a_layer(Action::HelpToggle, &picker));
}

#[test]
fn the_default_table_validates_and_still_binds_picker_next() {
    assert!(rsia_keymap::validate(rsia_keymap::DEFAULT_BINDINGS).is_empty());
    assert_eq!(
        rsia_keymap::primary_chord(
            rsia_keymap::DEFAULT_BINDINGS,
            rsia_keymap::ActionId::PickerNext
        ),
        Some(KeyChord::plain(KeyName::Down))
    );
}
