#![allow(dead_code, unused_imports)]
//! The TUI keymap boundary: crossterm events to chords to actions, and the
//! view-only actions they drive.

use crate::support;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rsia_keymap::{
    Action, ApprovalKey, CopyKey, DEFAULT_BINDINGS, EscapeStep, KeyChord, KeyContext, KeyName,
    resolve_in,
};
use rsia_tui::view::panel::PanelKind;
use rsia_tui::{DetailLevel, ViewEffect, apply_view_action, chord_for, context};
use rsia_ui_model::UiNodeId;

use support::{bash_node, child_call, view, view_with_nodes, view_with_three_calls};

fn action(code: KeyCode, modifiers: KeyModifiers, view: &rsia_tui::TuiView) -> Option<Action> {
    let chord = chord_for(KeyEvent::new(code, modifiers))?;
    resolve_in(&view.keybindings, &chord, &context(view, false))
}

fn press(view: &mut rsia_tui::TuiView, code: KeyCode, modifiers: KeyModifiers) {
    let action = action(code, modifiers, view).expect("key maps to an action");
    apply_view_action(view, action);
}

#[test]
fn ctrl_o_cycles_overview_details_all_overview() {
    let mut view = view();
    assert_eq!(view.detail, DetailLevel::Overview);
    for expected in [
        DetailLevel::Details,
        DetailLevel::All,
        DetailLevel::Overview,
    ] {
        press(&mut view, KeyCode::Char('o'), KeyModifiers::CONTROL);
        assert_eq!(view.detail, expected);
    }
}

#[test]
fn ctrl_t_toggles_the_panel_and_esc_closes_it() {
    let mut view = view();
    press(&mut view, KeyCode::Char('t'), KeyModifiers::CONTROL);
    assert!(view.panel.open);
    assert_eq!(view.panel.kind, PanelKind::Todos);
    // An info panel owns keys through the picker layer, so Esc is PickerCancel.
    assert_eq!(
        action(KeyCode::Esc, KeyModifiers::NONE, &view),
        Some(Action::PickerCancel)
    );
    let esc = action(KeyCode::Esc, KeyModifiers::NONE, &view).unwrap();
    apply_view_action(&mut view, esc);
    assert!(!view.panel.open);
}

#[test]
fn alt_e_marks_only_the_latest_tool_card_for_expansion() {
    let mut view = view_with_three_calls();
    press(&mut view, KeyCode::Char('e'), KeyModifiers::ALT);
    assert_eq!(view.expanded_tool, Some(UiNodeId("call:3".into())));
}

#[test]
fn alt_p_requests_older_and_alt_g_returns_to_the_bottom() {
    let view = view();
    assert_eq!(
        action(KeyCode::Char('p'), KeyModifiers::ALT, &view),
        Some(Action::PageOlder)
    );
    assert_eq!(
        action(KeyCode::Char('g'), KeyModifiers::ALT, &view),
        Some(Action::ScrollBottom)
    );
}

#[test]
fn alt_y_toggles_copy_mode_in_a_default_context() {
    assert_eq!(
        action(KeyCode::Char('y'), KeyModifiers::ALT, &view()),
        Some(Action::CopyToggle)
    );
}

#[test]
fn an_uppercase_character_without_shift_still_reports_shift() {
    assert_eq!(
        chord_for(KeyEvent::new(KeyCode::Char('G'), KeyModifiers::NONE)),
        Some(KeyChord::shift(KeyName::Char('g')))
    );
    let chord = chord_for(KeyEvent::new(KeyCode::Char('G'), KeyModifiers::NONE))
        .expect("G maps to a chord");
    assert_eq!(
        resolve_in(
            DEFAULT_BINDINGS,
            &chord,
            &KeyContext {
                copy_open: true,
                ..KeyContext::default()
            }
        ),
        Some(Action::Copy(CopyKey::Bottom))
    );
}

#[test]
fn bare_printable_keys_are_left_to_the_editor() {
    for ch in ['t', 'e', 'p', 'g', 'o', 'q', 'a', 'd'] {
        assert_eq!(action(KeyCode::Char(ch), KeyModifiers::NONE, &view()), None);
    }
}

#[test]
fn ctrl_c_interrupts_and_enter_submits() {
    let view = view();
    assert_eq!(
        action(KeyCode::Char('c'), KeyModifiers::CONTROL, &view),
        Some(Action::Interrupt)
    );
    assert_eq!(
        action(KeyCode::Enter, KeyModifiers::NONE, &view),
        Some(Action::Submit)
    );
    assert_eq!(
        action(KeyCode::Enter, KeyModifiers::SHIFT, &view),
        Some(Action::Newline)
    );
    assert_eq!(
        action(KeyCode::Char('j'), KeyModifiers::CONTROL, &view),
        Some(Action::Newline)
    );
}

#[test]
fn esc_with_nothing_open_is_the_nothing_step() {
    assert_eq!(
        action(KeyCode::Esc, KeyModifiers::NONE, &view()),
        Some(Action::Escape(EscapeStep::Nothing))
    );
}

#[test]
fn f1_opens_help_and_esc_closes_it() {
    let mut view = view();
    press(&mut view, KeyCode::F(1), KeyModifiers::NONE);
    assert!(view.panel.open);
    assert_eq!(view.panel.kind, PanelKind::Help);
    // An info panel owns keys through the picker layer, so Esc is PickerCancel.
    assert_eq!(
        action(KeyCode::Esc, KeyModifiers::NONE, &view),
        Some(Action::PickerCancel)
    );
    let esc = action(KeyCode::Esc, KeyModifiers::NONE, &view).unwrap();
    apply_view_action(&mut view, esc);
    assert!(!view.panel.open);
}

#[test]
fn f1_closes_help_again() {
    let mut view = view();
    assert!(view.show_help());
    press(&mut view, KeyCode::F(1), KeyModifiers::NONE);
    assert!(!view.panel.open);
}

#[test]
fn ctrl_t_replaces_help_and_f1_replaces_the_todo_panel() {
    let mut view = view();
    assert!(view.show_help());
    press(&mut view, KeyCode::Char('t'), KeyModifiers::CONTROL);
    assert_eq!(view.panel.kind, PanelKind::Todos);
    press(&mut view, KeyCode::F(1), KeyModifiers::NONE);
    assert_eq!(view.panel.kind, PanelKind::Help);
}

#[test]
fn alt_e_clears_the_card_when_the_same_one_is_toggled_twice() {
    let mut view = view_with_three_calls();
    for expected in [Some(UiNodeId("call:3".into())), None] {
        press(&mut view, KeyCode::Char('e'), KeyModifiers::ALT);
        assert_eq!(view.expanded_tool, expected);
    }
}

#[test]
fn load_older_only_sets_the_pending_flag() {
    let mut view = view();
    assert_eq!(
        apply_view_action(&mut view, Action::PageOlder),
        ViewEffect::Redraw
    );
    assert!(view.pending_load_older);
    assert_eq!(view.detail, DetailLevel::Overview);
}

#[test]
fn scroll_bottom_redraws_only_when_it_moves() {
    let mut view = view();
    assert_eq!(
        apply_view_action(&mut view, Action::ScrollBottom),
        ViewEffect::Unchanged
    );

    view.transcript_scroll = 4;
    assert_eq!(
        apply_view_action(&mut view, Action::ScrollBottom),
        ViewEffect::Redraw
    );
    assert_eq!(view.transcript_scroll, 0);
}

#[test]
fn detail_levels_cycle_through_all_three() {
    assert_eq!(DetailLevel::Overview.next(), DetailLevel::Details);
    assert_eq!(DetailLevel::Details.next(), DetailLevel::All);
    assert_eq!(DetailLevel::All.next(), DetailLevel::Overview);
}

#[test]
fn ctrl_t_toggles_the_panel_off_again() {
    let mut view = view();
    press(&mut view, KeyCode::Char('t'), KeyModifiers::CONTROL);
    press(&mut view, KeyCode::Char('t'), KeyModifiers::CONTROL);
    assert!(!view.panel.open);
}

#[test]
fn alt_e_with_no_cards_is_a_no_op() {
    let mut view = view();
    assert_eq!(
        apply_view_action(&mut view, Action::CardExpand),
        ViewEffect::Unchanged
    );
    assert_eq!(view.expanded_tool, None);
}

#[test]
fn alt_e_expands_a_newest_bash_card() {
    let mut view = view_with_nodes(vec![child_call(), bash_node("bash:1")]);
    press(&mut view, KeyCode::Char('e'), KeyModifiers::ALT);
    assert_eq!(view.expanded_tool, Some(UiNodeId("bash:1".into())));
}

#[test]
fn an_open_help_panel_suppresses_ctrl_o_and_alt_e() {
    let mut view = view_with_three_calls();
    assert!(view.show_help());
    assert_eq!(
        action(KeyCode::Char('o'), KeyModifiers::CONTROL, &view),
        Some(Action::Swallow)
    );
    assert_eq!(
        action(KeyCode::Char('e'), KeyModifiers::ALT, &view),
        Some(Action::Swallow)
    );
    assert_eq!(view.detail, DetailLevel::Overview);
    assert_eq!(view.expanded_tool, None);
}

#[test]
fn an_open_todo_panel_suppresses_ctrl_o_and_alt_e() {
    let mut view = view_with_three_calls();
    assert!(view.show_todos());
    assert_eq!(
        action(KeyCode::Char('o'), KeyModifiers::CONTROL, &view),
        Some(Action::Swallow)
    );
    assert_eq!(
        action(KeyCode::Char('e'), KeyModifiers::ALT, &view),
        Some(Action::Swallow)
    );
    assert_eq!(
        action(KeyCode::Char('p'), KeyModifiers::ALT, &view),
        Some(Action::Swallow)
    );
    assert_eq!(
        action(KeyCode::Char('g'), KeyModifiers::ALT, &view),
        Some(Action::Swallow)
    );
    assert_eq!(view.detail, DetailLevel::Overview);
}

#[test]
fn set_detail_clears_every_expanded_card() {
    let mut view = view_with_three_calls();
    press(&mut view, KeyCode::Char('e'), KeyModifiers::ALT);
    assert_eq!(view.expanded_tool, Some(UiNodeId("call:3".into())));
    press(&mut view, KeyCode::Char('o'), KeyModifiers::CONTROL);
    assert_eq!(view.detail, DetailLevel::Details);
    assert_eq!(view.expanded_tool, None);
}

#[test]
fn approval_swallows_every_key_but_o_s_a_d_the_list_keys_and_esc() {
    let mut view = view();
    view.page.facts.pending_interaction = Some(support::interaction());
    assert_eq!(
        action(KeyCode::Char('o'), KeyModifiers::NONE, &view),
        Some(Action::Approval(ApprovalKey::AllowOnce))
    );
    assert_eq!(
        action(KeyCode::Char('a'), KeyModifiers::NONE, &view),
        Some(Action::Approval(ApprovalKey::AllowProject))
    );
    assert_eq!(
        action(KeyCode::Char('s'), KeyModifiers::NONE, &view),
        Some(Action::Approval(ApprovalKey::AllowSession))
    );
    assert_eq!(
        action(KeyCode::Char('d'), KeyModifiers::NONE, &view),
        Some(Action::Approval(ApprovalKey::Deny))
    );
    assert_eq!(
        action(KeyCode::Esc, KeyModifiers::NONE, &view),
        Some(Action::Escape(EscapeStep::DenyApproval))
    );
    assert_eq!(
        action(KeyCode::Char('c'), KeyModifiers::CONTROL, &view),
        Some(Action::Swallow)
    );
    assert_eq!(
        action(KeyCode::Up, KeyModifiers::NONE, &view),
        Some(Action::Approval(ApprovalKey::FocusPrev))
    );
    assert_eq!(
        action(KeyCode::Down, KeyModifiers::NONE, &view),
        Some(Action::Approval(ApprovalKey::FocusNext))
    );
    assert_eq!(
        action(KeyCode::Enter, KeyModifiers::NONE, &view),
        Some(Action::Approval(ApprovalKey::Accept))
    );
    assert_eq!(
        action(KeyCode::Char('x'), KeyModifiers::NONE, &view),
        Some(Action::Swallow)
    );
}

#[test]
fn ctrl_l_is_a_clear_view_action() {
    assert_eq!(
        action(KeyCode::Char('l'), KeyModifiers::CONTROL, &view()),
        Some(Action::ClearView)
    );
}

#[test]
fn ctrl_t_stays_live_in_a_help_panel_and_is_swallowed_by_approval() {
    let mut help = view();
    assert!(help.show_help());
    assert_eq!(
        action(KeyCode::Char('t'), KeyModifiers::CONTROL, &help),
        Some(Action::TodoToggle)
    );

    let approval = support::view_with_interaction();
    assert_eq!(
        action(KeyCode::Char('t'), KeyModifiers::CONTROL, &approval),
        Some(Action::Swallow)
    );
}

#[test]
fn esc_requests_shell_cancel_before_a_turn() {
    let mut view = view();
    view.shell_run = Some(rsia_tui::ShellRun {
        run_id: "01JCE7Y8Z6QK4M2N8V3T5B9X40".into(),
        command: "sleep 30".into(),
        recall: "!sleep 30".into(),
        cancel_sent: false,
    });
    assert_eq!(
        action(KeyCode::Esc, KeyModifiers::NONE, &view),
        Some(Action::Escape(EscapeStep::CancelShell))
    );
}
