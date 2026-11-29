use std::collections::BTreeMap;

use rsia_keymap::{
    Action, ActionId, Binding, BindingScope, DEFAULT_BINDINGS, KeyChord, KeyContext, KeyName,
    Violation, overlay, resolve_in, validate,
};

fn overrides(entries: &[(ActionId, &[KeyChord])]) -> BTreeMap<ActionId, Vec<KeyChord>> {
    entries
        .iter()
        .map(|(action, chords)| (*action, chords.to_vec()))
        .collect()
}

#[test]
fn an_override_replaces_every_default_row_and_keeps_the_array_order() {
    let rows = overlay(
        DEFAULT_BINDINGS,
        &overrides(&[(
            ActionId::TranscriptCardExpand,
            &[
                KeyChord::ctrl(KeyName::Char('e')),
                KeyChord::alt(KeyName::Char('e')),
            ],
        )]),
    );
    let card: Vec<&Binding> = rows
        .iter()
        .filter(|row| row.action == ActionId::TranscriptCardExpand)
        .collect();
    assert_eq!(card.len(), 2);
    assert!(card[0].primary);
    assert!(!card[1].primary);
    assert_eq!(card[0].scope, BindingScope::Transcript);
    assert_eq!(card[1].scope, BindingScope::Transcript);
}

#[test]
fn an_overridden_chord_dispatches_under_resolve_in_and_the_old_chord_stops() {
    let rows = overlay(
        DEFAULT_BINDINGS,
        &overrides(&[(ActionId::ViewClear, &[KeyChord::ctrl(KeyName::Char('x'))])]),
    );
    let context = KeyContext::default();
    assert_eq!(
        resolve_in(&rows, &KeyChord::ctrl(KeyName::Char('x')), &context),
        Some(Action::ClearView)
    );
    assert_eq!(
        resolve_in(&rows, &KeyChord::ctrl(KeyName::Char('l')), &context),
        None
    );
}

#[test]
fn copy_toggle_conflicts_with_a_global_chord_in_the_same_layer() {
    let chord = KeyChord::ctrl(KeyName::Char('t'));
    let rows = overlay(
        DEFAULT_BINDINGS,
        &overrides(&[(ActionId::TranscriptCopyToggle, &[chord])]),
    );
    assert!(validate(&rows).iter().any(|violation| matches!(
        violation,
        Violation::DuplicateChord { chord: found, .. } if *found == chord
    )));
}
