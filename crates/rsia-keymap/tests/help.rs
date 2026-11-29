use std::collections::BTreeMap;

use rsia_keymap::{ActionId, DEFAULT_BINDINGS, KeyChord, KeyName, help_lines, overlay};

#[test]
fn help_lists_every_action_with_its_key_and_scope() {
    let text = rsia_keymap::help_lines(rsia_keymap::DEFAULT_BINDINGS).join("\n");
    assert!(text.contains("F1/Esc close"));
    for id in rsia_keymap::ActionId::ALL {
        assert!(text.contains(id.as_str()), "missing {id:?}");
    }
    for scope in [
        "[global]",
        "[composer]",
        "[transcript]",
        "[model]",
        "[approval]",
    ] {
        assert!(text.contains(scope), "missing {scope}");
    }
    assert!(text.contains("shift+Enter"));
    assert!(text.contains("alt+Enter"));
    assert!(text.contains("ctrl+j"));
}

#[test]
fn help_states_the_degradation_ladder_and_unavailable_actions() {
    let text = rsia_keymap::help_lines(rsia_keymap::DEFAULT_BINDINGS).join("\n");
    assert!(text.contains("Shift+Enter unavailable; using Alt+Enter"));
    assert!(text.contains("Esc:"));
    assert!(text.contains("deny approval"));
    assert!(text.contains("clear draft"));
    assert!(text.contains("Ctrl+D"));
    assert!(text.contains("Ctrl+Z"));
    assert!(text.contains("Ctrl+G"));
}

#[test]
fn help_prints_one_row_per_primary_binding() {
    let text = rsia_keymap::help_lines(rsia_keymap::DEFAULT_BINDINGS).join("\n");
    assert!(text.contains("[picker] down picker.next  select the next item in the focused list"));
    assert!(text.contains("[picker] Enter picker.accept  activate the focused item"));
    assert!(text.contains("[composer] Enter input.submit  submit the draft"));
}

#[test]
fn help_prints_the_list_modals_before_the_other_scopes() {
    let lines = rsia_keymap::help_lines(rsia_keymap::DEFAULT_BINDINGS);
    let text = lines.join("\n");
    let position = |needle: &str| {
        lines
            .iter()
            .position(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle}"))
    };
    assert!(text.contains("[model] down picker.next"));
    assert!(text.contains("[model] s picker.set_default"));
    assert!(position("[picker]") < position("[model]"), "{lines:?}");
    assert!(position("[model]") < position("[approval]"), "{lines:?}");
    assert!(
        position("[approval]") < position("[transcript]"),
        "{lines:?}"
    );
}

#[test]
fn help_replaces_the_wrong_insert_hint() {
    let text = rsia_keymap::help_lines(rsia_keymap::DEFAULT_BINDINGS).join("\n");
    assert!(!text.contains("enter insert · tab insert"));
    assert!(text.contains("Enter submit · Tab complete · ↑/↓ select · Esc close"));
}

#[test]
fn help_explains_approval_selection_without_a_second_activation() {
    let text = rsia_keymap::help_lines(rsia_keymap::DEFAULT_BINDINGS).join("\n");
    assert!(text.contains("Approval: ↑/↓ select, Enter confirm, o/a/d direct"));
    assert!(!text.contains("2s"));
    assert!(!text.contains("press a twice"));
    assert!(!text.contains("press a again"));
}

#[test]
fn help_lists_the_approval_list_rows() {
    let text = rsia_keymap::help_lines(rsia_keymap::DEFAULT_BINDINGS).join("\n");
    assert!(text.contains("[approval] down picker.next  select the next item in the focused list"));
    assert!(
        text.contains("[approval] up picker.prev  select the previous item in the focused list")
    );
    assert!(text.contains("[approval] Enter picker.accept  activate the focused item"));
}

#[test]
fn the_default_table_produces_the_existing_help() {
    let lines = help_lines(DEFAULT_BINDINGS);
    assert_eq!(lines[0], "F1/Esc close");
    assert!(
        lines
            .iter()
            .any(|line| line.contains("ctrl+o transcript.detail_cycle"))
    );
}

#[test]
fn help_lines_uses_the_effective_help_chord() {
    let overrides =
        BTreeMap::from([(ActionId::HelpOpen, vec![KeyChord::ctrl(KeyName::Char('h'))])]);
    let rows = overlay(DEFAULT_BINDINGS, &overrides);
    let lines = help_lines(&rows);
    assert_eq!(lines[0], "ctrl+h/Esc close");
    assert!(lines.iter().any(|line| line.contains("ctrl+h help.open")));
}

#[test]
fn the_effort_picker_rows_are_listed() {
    let lines = help_lines(DEFAULT_BINDINGS);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("[effort] down picker.next"))
    );
}
