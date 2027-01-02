use rsia_keymap::{
    ActionId, Binding, BindingKey, BindingScope, DEFAULT_BINDINGS, KeyChord, KeyName, Violation,
    validate,
};

/// Every `(action, scope)` the default table may bind.
///
/// `validate` can no longer catch a wrong scope, because one action may be
/// primary in more than one scope. This matrix is the remaining guard.
const EXPECTED_SCOPES: &[(ActionId, BindingScope)] = &[
    (ActionId::InputSubmit, BindingScope::Composer),
    (ActionId::InputNewline, BindingScope::Composer),
    (ActionId::InputPaste, BindingScope::Composer),
    (ActionId::InputPasteClipboard, BindingScope::Composer),
    (ActionId::InputComplete, BindingScope::Composer),
    (ActionId::ViewClear, BindingScope::Global),
    (ActionId::AppInterrupt, BindingScope::Global),
    (ActionId::AppEscape, BindingScope::Global),
    (ActionId::HelpOpen, BindingScope::Global),
    (ActionId::TodoPanelToggle, BindingScope::Global),
    (ActionId::TranscriptDetailCycle, BindingScope::Transcript),
    (ActionId::TranscriptCardExpand, BindingScope::Transcript),
    (ActionId::TranscriptPageOlder, BindingScope::Transcript),
    (ActionId::TranscriptScrollBottom, BindingScope::Transcript),
    (ActionId::TranscriptCopyToggle, BindingScope::CopyMode),
    (ActionId::ApprovalAllowOnce, BindingScope::ApprovalModal),
    (ActionId::ApprovalAllowSession, BindingScope::ApprovalModal),
    (ActionId::ApprovalAllowProject, BindingScope::ApprovalModal),
    (ActionId::ApprovalDeny, BindingScope::ApprovalModal),
    (ActionId::PickerNext, BindingScope::ApprovalModal),
    (ActionId::PickerPrev, BindingScope::ApprovalModal),
    (ActionId::PickerAccept, BindingScope::ApprovalModal),
    (ActionId::PickerNext, BindingScope::SessionPicker),
    (ActionId::PickerPrev, BindingScope::SessionPicker),
    (ActionId::PickerAccept, BindingScope::SessionPicker),
    (ActionId::PickerCancel, BindingScope::SessionPicker),
    (ActionId::PickerNext, BindingScope::ModelPicker),
    (ActionId::PickerPrev, BindingScope::ModelPicker),
    (ActionId::PickerAccept, BindingScope::ModelPicker),
    (ActionId::PickerSetDefault, BindingScope::ModelPicker),
    (ActionId::PickerCancel, BindingScope::ModelPicker),
    (ActionId::PickerNext, BindingScope::EffortPicker),
    (ActionId::PickerPrev, BindingScope::EffortPicker),
    (ActionId::PickerAccept, BindingScope::EffortPicker),
    (ActionId::PickerCancel, BindingScope::EffortPicker),
];

#[test]
fn one_action_may_be_primary_in_two_scopes() {
    let mut bindings = DEFAULT_BINDINGS.to_vec();
    // Composer, not ApprovalModal: 60.15 keeps the approval allow-list at
    // o/a/d; 60.16 widens it to the list keys.
    bindings.push(Binding {
        action: ActionId::PickerNext,
        key: BindingKey::Chord(KeyChord::plain(KeyName::Down)),
        scope: BindingScope::Composer,
        primary: true,
    });
    let violations = validate(&bindings);
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn two_primary_rows_in_one_scope_are_rejected() {
    let mut bindings = DEFAULT_BINDINGS.to_vec();
    bindings.push(Binding {
        action: ActionId::PickerNext,
        key: BindingKey::Chord(KeyChord::plain(KeyName::PageDown)),
        scope: BindingScope::SessionPicker,
        primary: true,
    });
    let violations = validate(&bindings);
    assert!(
        violations.contains(&Violation::DuplicatePrimary {
            action: ActionId::PickerNext,
            scope: BindingScope::SessionPicker,
        }),
        "{violations:?}"
    );
}

#[test]
fn the_default_table_binds_only_the_expected_action_scope_pairs() {
    let mut actual: Vec<(ActionId, BindingScope)> = DEFAULT_BINDINGS
        .iter()
        .map(|row| (row.action, row.scope))
        .collect();
    actual.sort_unstable();
    actual.dedup();
    let mut expected = EXPECTED_SCOPES.to_vec();
    expected.sort_unstable();
    assert_eq!(actual, expected);
}

#[test]
fn alt_y_binds_the_copy_toggle_in_the_copy_mode_scope() {
    let row = DEFAULT_BINDINGS
        .iter()
        .find(|row| row.action == ActionId::TranscriptCopyToggle)
        .expect("copy toggle row");
    assert_eq!(row.scope, BindingScope::CopyMode);
    assert_eq!(
        row.key,
        BindingKey::Chord(KeyChord::alt(KeyName::Char('y')))
    );
}

#[test]
fn the_default_table_covers_every_action_in_every_expected_scope() {
    assert!(validate(DEFAULT_BINDINGS).is_empty());
    for id in ActionId::ALL {
        assert!(
            DEFAULT_BINDINGS
                .iter()
                .any(|row| row.action == *id && row.primary),
            "{id:?} has no primary row"
        );
    }
    for (action, scope) in EXPECTED_SCOPES {
        let primaries = DEFAULT_BINDINGS
            .iter()
            .filter(|row| row.action == *action && row.scope == *scope && row.primary)
            .count();
        assert_eq!(primaries, 1, "{action:?} in {scope:?}");
    }
}

#[test]
fn the_default_table_matches_the_spec_rows() {
    let primary = |id: ActionId| {
        DEFAULT_BINDINGS
            .iter()
            .find(|b| b.action == id && b.primary)
            .map(|b| (b.key, b.scope))
            .unwrap()
    };
    assert_eq!(
        primary(ActionId::InputSubmit),
        (
            BindingKey::Chord(KeyChord::plain(KeyName::Enter)),
            BindingScope::Composer
        )
    );
    assert_eq!(
        primary(ActionId::InputNewline),
        (
            BindingKey::Chord(KeyChord::shift(KeyName::Enter)),
            BindingScope::Composer
        )
    );
    assert_eq!(
        primary(ActionId::InputPaste),
        (BindingKey::Paste, BindingScope::Composer)
    );
    // Spec 70.1 K20: the clipboard paste action is fixed at Ctrl+V.
    assert_eq!(
        primary(ActionId::InputPasteClipboard),
        (
            BindingKey::Chord(KeyChord::ctrl(KeyName::Char('v'))),
            BindingScope::Composer
        )
    );
    assert_eq!(
        primary(ActionId::ApprovalAllowProject),
        (
            BindingKey::Chord(KeyChord::plain(KeyName::Char('a'))),
            BindingScope::ApprovalModal
        )
    );
    assert_eq!(
        primary(ActionId::TranscriptCopyToggle),
        (
            BindingKey::Chord(KeyChord::alt(KeyName::Char('y'))),
            BindingScope::CopyMode
        )
    );
}

#[test]
fn copy_mode_allows_bare_printable_keys() {
    let bindings = vec![Binding {
        action: ActionId::TranscriptCopyToggle,
        key: BindingKey::Chord(KeyChord::plain(KeyName::Char('y'))),
        scope: BindingScope::CopyMode,
        primary: true,
    }];
    let violations = validate(&bindings);
    assert!(
        !violations
            .iter()
            .any(|violation| matches!(violation, Violation::BarePrintable { .. })),
        "copy mode owns its printable keys: {violations:?}"
    );
}

#[test]
fn newline_aliases_are_independent_bindings() {
    let keys: Vec<KeyChord> = DEFAULT_BINDINGS
        .iter()
        .filter(|b| b.action == ActionId::InputNewline)
        .map(|b| match b.key {
            BindingKey::Chord(chord) => chord,
            BindingKey::Paste => panic!("newline is never a paste"),
        })
        .collect();
    assert!(keys.contains(&KeyChord::shift(KeyName::Enter)));
    assert!(keys.contains(&KeyChord::alt(KeyName::Enter)));
    assert!(keys.contains(&KeyChord::ctrl(KeyName::Char('j'))));
}

#[test]
fn validation_reports_missing_actions_and_duplicate_chords() {
    let mut bindings: Vec<Binding> = DEFAULT_BINDINGS.to_vec();
    bindings.retain(|b| b.action != ActionId::ApprovalDeny);
    bindings.push(Binding {
        action: ActionId::TranscriptDetailCycle,
        key: BindingKey::Chord(KeyChord::ctrl(KeyName::Char('t'))),
        scope: BindingScope::Global,
        primary: false,
    });
    let violations = validate(&bindings);
    assert!(violations.contains(&Violation::MissingAction(ActionId::ApprovalDeny)));
    assert!(
        violations
            .iter()
            .any(|v| matches!(v, Violation::DuplicateChord { .. }))
    );
}

#[test]
fn validation_rejects_bare_printable_actions_outside_the_editor_and_approval() {
    let bindings = vec![Binding {
        action: ActionId::TodoPanelToggle,
        key: BindingKey::Chord(KeyChord::plain(KeyName::Char('t'))),
        scope: BindingScope::Global,
        primary: true,
    }];
    let violations = validate(&bindings);
    assert!(violations.contains(&Violation::BarePrintable {
        action: ActionId::TodoPanelToggle,
        scope: BindingScope::Global,
        chord: KeyChord::plain(KeyName::Char('t')),
    }));
    assert!(violations.contains(&Violation::MissingAction(ActionId::InputSubmit)));
}

#[test]
fn validation_rejects_unexpected_approval_keys() {
    let bindings = vec![Binding {
        action: ActionId::ApprovalAllowOnce,
        key: BindingKey::Chord(KeyChord::plain(KeyName::Char('y'))),
        scope: BindingScope::ApprovalModal,
        primary: true,
    }];
    assert!(
        validate(&bindings).contains(&Violation::UnsupportedApprovalKey {
            action: ActionId::ApprovalAllowOnce,
            chord: KeyChord::plain(KeyName::Char('y')),
        })
    );
}

#[test]
fn the_approval_scope_binds_the_three_list_keys() {
    for (action, key) in [
        (ActionId::PickerNext, KeyName::Down),
        (ActionId::PickerPrev, KeyName::Up),
        (ActionId::PickerAccept, KeyName::Enter),
    ] {
        assert!(
            DEFAULT_BINDINGS.iter().any(|row| {
                row.action == action
                    && row.scope == BindingScope::ApprovalModal
                    && row.primary
                    && row.key == BindingKey::Chord(KeyChord::plain(key))
            }),
            "{action:?} has no structural approval row"
        );
    }
}

#[test]
fn validation_accepts_the_structural_approval_keys() {
    let bindings = [
        (ActionId::PickerNext, KeyName::Down),
        (ActionId::PickerPrev, KeyName::Up),
        (ActionId::PickerAccept, KeyName::Enter),
    ]
    .into_iter()
    .map(|(action, key)| Binding {
        action,
        key: BindingKey::Chord(KeyChord::plain(key)),
        scope: BindingScope::ApprovalModal,
        primary: true,
    })
    .collect::<Vec<_>>();
    let violations = validate(&bindings);
    assert!(
        !violations
            .iter()
            .any(|violation| matches!(violation, Violation::UnsupportedApprovalKey { .. })),
        "{violations:?}"
    );
}

#[test]
fn copy_toggle_and_global_share_one_dispatch_layer() {
    let chord = KeyChord::ctrl(KeyName::Char('t'));
    let mut rows = DEFAULT_BINDINGS.to_vec();
    rows.push(Binding {
        action: ActionId::TranscriptCopyToggle,
        key: BindingKey::Chord(chord),
        scope: BindingScope::CopyMode,
        primary: false,
    });
    assert!(validate(&rows).iter().any(|violation| matches!(
        violation,
        Violation::DuplicateChord { chord: found, .. } if *found == chord
    )));
}
