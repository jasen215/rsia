#![allow(dead_code, unused_imports)]
//! Every painted surface resolves its colours from the active theme tokens
//! (spec 60.22 §3). The tests install a thread-local theme so parallel render
//! tests never observe each other's palettes.

use crate::support;

use rsia_protocol::Timestamp;
use rsia_tui::theme::{Theme, ThemeMode, ThemeSource, install_for_test, theme};
use rsia_tui::view;
use rsia_tui::{DetailLevel, node_lines};
use rsia_ui_model::{UiNode, UiNodeId, UiNodeKind};

fn user(text: &str) -> UiNode {
    UiNode {
        id: UiNodeId("user:fixture".to_string()),
        seq: 0,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind: UiNodeKind::UserMessage {
            text: text.to_string(),
            producer: "user".to_string(),
            attachments: Vec::new(),
        },
    }
}

#[test]
fn dark_tokens_paint_user_and_overlay_surfaces() {
    let _guard = install_for_test(Theme::dark(), Some(ThemeMode::Dark), ThemeSource::Session);
    assert_eq!(theme().mode, ThemeMode::Dark);
    let rows = node_lines(&user("hello"), DetailLevel::Details, 40, false, None);
    for span in rows.iter().flat_map(|line| &line.spans) {
        assert_eq!(
            span.style.bg,
            Some(theme().surface_bg),
            "span without the surface background: {span:?}"
        );
        assert_eq!(
            span.style.fg,
            Some(theme().surface_fg),
            "span without the surface foreground: {span:?}"
        );
    }
    let overlay = view::overlay_bg();
    assert_eq!(overlay.bg, Some(theme().overlay_bg));
    assert_eq!(overlay.fg, Some(theme().overlay_fg));
}

#[test]
fn light_tokens_paint_user_and_overlay_surfaces() {
    let _guard = install_for_test(Theme::light(), Some(ThemeMode::Light), ThemeSource::Session);
    assert_eq!(theme().mode, ThemeMode::Light);
    let rows = node_lines(&user("hello"), DetailLevel::Details, 40, false, None);
    for span in rows.iter().flat_map(|line| &line.spans) {
        assert_eq!(span.style.bg, Some(theme().surface_bg));
        assert_eq!(span.style.fg, Some(theme().surface_fg));
    }
    let overlay = view::overlay_bg();
    assert_eq!(overlay.bg, Some(theme().overlay_bg));
    assert_eq!(overlay.fg, Some(theme().overlay_fg));
}
