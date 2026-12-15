#![allow(dead_code, unused_imports)]
//! Shift+Enter degradation notes.

use rsia_tui::NewlineSupport;

#[test]
fn the_degradation_notice_appears_only_off_the_enhanced_path() {
    assert_eq!(NewlineSupport::from_probe(true), NewlineSupport::ShiftEnter);
    assert_eq!(NewlineSupport::from_probe(false), NewlineSupport::AltEnter);
    assert_eq!(NewlineSupport::ShiftEnter.notice(), None);
    assert_eq!(
        NewlineSupport::AltEnter.notice(),
        Some("Shift+Enter unavailable; using Alt+Enter")
    );
    assert_eq!(
        NewlineSupport::CtrlJ.notice(),
        Some("Shift+Enter unavailable; using Ctrl+J")
    );
}
