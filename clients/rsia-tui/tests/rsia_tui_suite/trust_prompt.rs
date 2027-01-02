#![allow(dead_code, unused_imports)]
//! The workspace trust picker's panel contract (spec 249).

use crate::support;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rsia_keymap::{Action, resolve};
use rsia_protocol::WorkspaceTrust;
use rsia_tui::view::panel::{self, PanelKind};
use rsia_tui::{chord_for, context};

#[test]
fn a_trust_panel_is_a_two_choice_picker() {
    let mut view = support::view();
    assert!(view.show_trust_prompt("workspace-a", WorkspaceTrust::Untrusted));
    assert_eq!(view.panel.kind, PanelKind::Trust);
    assert_eq!(view.panel.trust, Some(WorkspaceTrust::Untrusted));
    assert_eq!(view.panel.trust_selection, 0);

    view.panel.trust_next();
    assert_eq!(view.panel.trust_selection, 1);
    view.panel.trust_next();
    assert_eq!(view.panel.trust_selection, 1);
    view.panel.trust_previous();
    assert_eq!(view.panel.trust_selection, 0);

    view.panel.close();
    assert_eq!(view.panel.trust, None);
}

#[test]
fn the_trust_panel_renders_workspace_state_and_choices() {
    let mut view = support::view();
    assert!(view.show_trust_prompt("workspace-a", WorkspaceTrust::Untrusted));
    let text = support::frame_text(&view, 80, 24);
    for needle in [
        "workspace trust",
        "workspace-a",
        "untrusted",
        "keep untrusted",
        "trust this workspace",
        "not file access",
    ] {
        assert!(text.contains(needle), "{needle:?} missing from:\n{text}");
    }
    assert!(text.contains("› keep untrusted"), "{text}");
}

#[test]
fn the_second_trust_choice_becomes_focused() {
    let mut view = support::view();
    assert!(view.show_trust_prompt("workspace-a", WorkspaceTrust::Untrusted));
    view.panel.trust_next();
    let text = support::frame_text(&view, 80, 24);
    assert!(text.contains("› trust this workspace"), "{text}");
    assert!(!text.contains("› keep untrusted"), "{text}");
}

#[test]
fn the_trust_hint_fits_an_eighty_column_frame() {
    let mut view = support::view();
    assert!(view.show_trust_prompt("workspace-a", WorkspaceTrust::Untrusted));
    let text = support::frame_text(&view, 80, 24);
    let hint = text
        .lines()
        .find(|row| row.contains("automatic context"))
        .unwrap_or_default();
    assert_eq!(
        hint.trim_end(),
        "automatic context · not file access · up/down move · Enter select · Esc close",
        "{text}"
    );
    assert!(!hint.contains('…'), "the hint is ellipsized: {hint}");
}

#[test]
fn a_trusted_workspace_offers_untrust_as_the_second_choice() {
    let mut view = support::view();
    assert!(view.show_trust_prompt("workspace-a", WorkspaceTrust::Trusted));
    assert_eq!(view.panel.trust, Some(WorkspaceTrust::Trusted));
    let text = support::frame_text(&view, 80, 24);
    assert!(text.contains("› keep trusted"), "{text}");
    assert!(text.contains("untrust this workspace"), "{text}");
}

#[test]
fn a_trust_panel_cannot_open_below_three_content_rows() {
    let mut view = support::view();
    panel::record_content_height(2);
    assert!(!view.show_trust_prompt("workspace-a", WorkspaceTrust::Untrusted));
    assert!(!view.panel.open);
    assert_eq!(view.panel.trust, None);
    view.panel.close();
    panel::record_content_height(u16::MAX);
}

#[test]
fn the_trust_panel_uses_the_picker_layer_not_the_info_layer() {
    let mut view = support::view();
    assert!(view.show_trust_prompt("workspace-a", WorkspaceTrust::Untrusted));
    let ctx = context(&view, false);
    assert!(ctx.picker_open, "the panel owns input");
    assert!(!ctx.panel_info, "the trust panel is a picker");
    let chord = chord_for(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)).unwrap();
    assert_eq!(resolve(&chord, &ctx), Some(Action::PickerAccept));
}
