use rsia_keymap::{
    Action, ApprovalKey, BindingKey, BindingScope, CopyKey, DEFAULT_BINDINGS, EscapeStep, KeyChord,
    KeyContext, KeyName, resolve,
};

fn press(character: char) -> KeyChord {
    KeyChord::plain(KeyName::Char(character))
}

#[test]
fn copy_mode_swallows_an_unbound_key() {
    let context = KeyContext {
        copy_open: true,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Char('x')), &context),
        Some(Action::Copy(CopyKey::Swallow))
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Esc), &context),
        Some(Action::Copy(CopyKey::Exit))
    );
}

#[test]
fn copy_mode_owns_its_movement_selection_and_copy_keys() {
    let context = KeyContext {
        copy_open: true,
        ..KeyContext::default()
    };
    for (chord, key) in [
        (KeyChord::plain(KeyName::Up), CopyKey::Up),
        (KeyChord::plain(KeyName::Down), CopyKey::Down),
        (KeyChord::plain(KeyName::PageUp), CopyKey::PageUp),
        (KeyChord::plain(KeyName::PageDown), CopyKey::PageDown),
        (KeyChord::plain(KeyName::Home), CopyKey::Home),
        (KeyChord::plain(KeyName::End), CopyKey::End),
        (KeyChord::shift(KeyName::Up), CopyKey::SelectUp),
        (KeyChord::shift(KeyName::Down), CopyKey::SelectDown),
        (KeyChord::shift(KeyName::PageUp), CopyKey::SelectPageUp),
        (KeyChord::shift(KeyName::PageDown), CopyKey::SelectPageDown),
        (KeyChord::shift(KeyName::Home), CopyKey::SelectHome),
        (KeyChord::shift(KeyName::End), CopyKey::SelectEnd),
        (press('a'), CopyKey::SelectAll),
        (press('y'), CopyKey::Copy),
        (KeyChord::plain(KeyName::Enter), CopyKey::Copy),
        (press('q'), CopyKey::Exit),
        (press('g'), CopyKey::Top),
        (KeyChord::shift(KeyName::Char('g')), CopyKey::Bottom),
    ] {
        assert_eq!(
            resolve(&chord, &context),
            Some(Action::Copy(key)),
            "{chord:?}"
        );
    }
    assert_eq!(
        resolve(&KeyChord::alt(KeyName::Char('y')), &context),
        Some(Action::CopyToggle)
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('c')), &context),
        Some(Action::Interrupt),
        "Ctrl+C keeps its global meaning so a live selection copies"
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('o')), &context),
        Some(Action::Copy(CopyKey::Swallow)),
        "transcript actions are swallowed in copy mode"
    );
}

#[test]
fn esc_keeps_the_upper_layers_priority_over_copy_mode() {
    let esc = KeyChord::plain(KeyName::Esc);
    for context in [
        KeyContext {
            replay_active: true,
            help_open: true,
            copy_open: true,
            ..KeyContext::default()
        },
        KeyContext {
            replay_active: true,
            todo_open: true,
            copy_open: true,
            ..KeyContext::default()
        },
        KeyContext {
            replay_active: true,
            copy_open: true,
            ..KeyContext::default()
        },
    ] {
        assert_eq!(
            resolve(&esc, &context),
            Some(Action::Escape(EscapeStep::CancelReplay)),
            "replay cancels before the copy layer consumes Esc"
        );
    }
    assert_eq!(
        resolve(
            &esc,
            &KeyContext {
                help_open: true,
                copy_open: true,
                ..KeyContext::default()
            }
        ),
        Some(Action::Escape(EscapeStep::CloseOverlay)),
        "help closes before the copy layer consumes Esc"
    );
}

#[test]
fn approval_is_exclusive_and_esc_denies() {
    let ctx = KeyContext {
        approval_open: true,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&press('o'), &ctx),
        Some(Action::Approval(ApprovalKey::AllowOnce))
    );
    assert_eq!(
        resolve(&press('a'), &ctx),
        Some(Action::Approval(ApprovalKey::AllowProject))
    );
    assert_eq!(
        resolve(&press('s'), &ctx),
        Some(Action::Approval(ApprovalKey::AllowSession))
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Down), &ctx),
        Some(Action::Approval(ApprovalKey::FocusNext))
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Up), &ctx),
        Some(Action::Approval(ApprovalKey::FocusPrev))
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Enter), &ctx),
        Some(Action::Approval(ApprovalKey::Accept))
    );
    assert_eq!(
        resolve(&press('d'), &ctx),
        Some(Action::Approval(ApprovalKey::Deny))
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Esc), &ctx),
        Some(Action::Escape(EscapeStep::DenyApproval))
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('c')), &ctx),
        Some(Action::Swallow)
    );
    assert_eq!(resolve(&press('x'), &ctx), Some(Action::Swallow));
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Enter), &ctx),
        Some(Action::Approval(ApprovalKey::Accept)),
        "Enter activates the focused choice"
    );
}

#[test]
fn esc_walks_the_six_steps_in_order() {
    let esc = KeyChord::plain(KeyName::Esc);
    let replay = KeyContext {
        replay_active: true,
        active_turn: true,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&esc, &replay),
        Some(Action::Escape(EscapeStep::CancelReplay))
    );
    let help = KeyContext {
        help_open: true,
        active_turn: true,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&esc, &help),
        Some(Action::Escape(EscapeStep::CloseOverlay))
    );
    let turn = KeyContext {
        active_turn: true,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&esc, &turn),
        Some(Action::Escape(EscapeStep::CancelTurn))
    );
    let draft = KeyContext {
        draft_empty: false,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&esc, &draft),
        Some(Action::Escape(EscapeStep::ClearDraft))
    );
    assert_eq!(
        resolve(&esc, &KeyContext::default()),
        Some(Action::Escape(EscapeStep::Nothing))
    );
}

#[test]
fn esc_cancels_a_shell_run_before_a_turn() {
    let esc = KeyChord::plain(KeyName::Esc);
    let shell = KeyContext {
        shell_run: true,
        active_turn: true,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&esc, &shell),
        Some(Action::Escape(EscapeStep::CancelShell))
    );
    let turn = KeyContext {
        shell_run: false,
        active_turn: true,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&esc, &turn),
        Some(Action::Escape(EscapeStep::CancelTurn))
    );
}

#[test]
fn help_and_todo_suppress_transcript_actions() {
    for ctx in [
        KeyContext {
            help_open: true,
            ..KeyContext::default()
        },
        KeyContext {
            todo_open: true,
            ..KeyContext::default()
        },
    ] {
        for chord in [
            KeyChord::ctrl(KeyName::Char('o')),
            KeyChord::alt(KeyName::Char('e')),
            KeyChord::alt(KeyName::Char('p')),
            KeyChord::alt(KeyName::Char('g')),
        ] {
            assert_eq!(resolve(&chord, &ctx), Some(Action::Swallow));
        }
    }
}

#[test]
fn overlays_suppress_actions_but_leave_typing_to_the_editor() {
    let help = KeyContext {
        help_open: true,
        ..KeyContext::default()
    };
    let todo = KeyContext {
        todo_open: true,
        ..KeyContext::default()
    };
    for ctx in [help, todo] {
        assert_eq!(resolve(&press('q'), &ctx), None);
        assert_eq!(resolve(&KeyChord::plain(KeyName::Backspace), &ctx), None);
    }
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('l')), &help),
        Some(Action::Swallow)
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('l')), &todo),
        Some(Action::ClearView)
    );
}

#[test]
fn replay_allows_editor_and_ctrl_c_but_not_f1_or_ctrl_t() {
    let ctx = KeyContext {
        replay_active: true,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Function(1)), &ctx),
        Some(Action::Swallow)
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('t')), &ctx),
        Some(Action::Swallow)
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('c')), &ctx),
        Some(Action::Interrupt)
    );
    assert_eq!(resolve(&press('x'), &ctx), None);
}

#[test]
fn editor_keys_fall_through_and_newline_variants_are_actions() {
    let ctx = KeyContext::default();
    assert_eq!(resolve(&press('q'), &ctx), None);
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Enter), &ctx),
        Some(Action::Submit)
    );
    assert_eq!(
        resolve(&KeyChord::shift(KeyName::Enter), &ctx),
        Some(Action::Newline)
    );
    assert_eq!(
        resolve(&KeyChord::alt(KeyName::Enter), &ctx),
        Some(Action::Newline)
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('j')), &ctx),
        Some(Action::Newline)
    );
}

#[test]
fn global_actions_map_to_their_ids() {
    let ctx = KeyContext::default();
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('l')), &ctx),
        Some(Action::ClearView)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Function(1)), &ctx),
        Some(Action::HelpToggle)
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('t')), &ctx),
        Some(Action::TodoToggle)
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('o')), &ctx),
        Some(Action::DetailCycle)
    );
    assert_eq!(
        resolve(&KeyChord::alt(KeyName::Char('e')), &ctx),
        Some(Action::CardExpand)
    );
    assert_eq!(
        resolve(&KeyChord::alt(KeyName::Char('p')), &ctx),
        Some(Action::PageOlder)
    );
    assert_eq!(
        resolve(&KeyChord::alt(KeyName::Char('g')), &ctx),
        Some(Action::ScrollBottom)
    );
}

#[test]
fn every_default_chord_dispatches_through_its_table_row() {
    for row in DEFAULT_BINDINGS {
        let BindingKey::Chord(chord) = row.key else {
            continue;
        };
        let context = match row.scope {
            BindingScope::ApprovalModal => KeyContext {
                approval_open: true,
                ..KeyContext::default()
            },
            BindingScope::SessionPicker => KeyContext {
                picker_open: true,
                ..KeyContext::default()
            },
            BindingScope::ModelPicker => KeyContext {
                model_picker_open: true,
                ..KeyContext::default()
            },
            BindingScope::EffortPicker => KeyContext {
                effort_picker_open: true,
                ..KeyContext::default()
            },
            BindingScope::CopyMode => KeyContext {
                copy_open: true,
                ..KeyContext::default()
            },
            BindingScope::Global | BindingScope::Composer | BindingScope::Transcript => {
                KeyContext::default()
            }
        };
        let resolved = resolve(&chord, &context);
        if matches!(
            row.scope,
            BindingScope::SessionPicker | BindingScope::ModelPicker | BindingScope::EffortPicker
        ) {
            assert!(
                matches!(
                    resolved,
                    Some(
                        Action::PickerNext
                            | Action::PickerPrev
                            | Action::PickerAccept
                            | Action::PickerSetDefault
                            | Action::PickerCancel
                    )
                ),
                "{:?} {chord} does not dispatch through the picker",
                row.action
            );
        } else {
            assert!(
                resolved.is_some(),
                "{:?} {chord} does not dispatch",
                row.action
            );
        }
    }
}

#[test]
fn the_layer_cancel_table_matches_the_spec() {
    let esc = KeyChord::plain(KeyName::Esc);
    let enter = KeyChord::plain(KeyName::Enter);
    let ctrl_c = KeyChord::ctrl(KeyName::Char('c'));

    let approval = KeyContext {
        approval_open: true,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&esc, &approval),
        Some(Action::Escape(EscapeStep::DenyApproval))
    );
    assert_eq!(
        resolve(&enter, &approval),
        Some(Action::Approval(ApprovalKey::Accept))
    );
    assert_eq!(resolve(&ctrl_c, &approval), Some(Action::Swallow));
    assert_eq!(resolve(&press('x'), &approval), Some(Action::Swallow));

    let picker = KeyContext {
        picker_open: true,
        ..KeyContext::default()
    };
    assert_eq!(resolve(&enter, &picker), Some(Action::PickerAccept));
    assert_eq!(resolve(&esc, &picker), Some(Action::PickerCancel));
    assert_eq!(resolve(&press('x'), &picker), Some(Action::Swallow));
    assert_eq!(resolve(&ctrl_c, &picker), Some(Action::Interrupt));
    // v0.1.2 has no paging and no multi-select: these keys are swallowed, not
    // forwarded to the editor (spec §3.3).
    for chord in [
        KeyChord::plain(KeyName::PageUp),
        KeyChord::plain(KeyName::PageDown),
        KeyChord::plain(KeyName::Home),
        KeyChord::plain(KeyName::End),
        KeyChord::plain(KeyName::Space),
    ] {
        assert_eq!(resolve(&chord, &picker), Some(Action::Swallow), "{chord:?}");
    }

    let replay = KeyContext {
        replay_active: true,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&esc, &replay),
        Some(Action::Escape(EscapeStep::CancelReplay))
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Function(1)), &replay),
        Some(Action::Swallow)
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('t')), &replay),
        Some(Action::Swallow)
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('l')), &replay),
        Some(Action::ClearView)
    );
    assert_eq!(resolve(&press('x'), &replay), None, "typing keeps working");

    let help = KeyContext {
        help_open: true,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&esc, &help),
        Some(Action::Escape(EscapeStep::CloseOverlay))
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Function(1)), &help),
        Some(Action::HelpToggle)
    );
    assert_eq!(resolve(&press('x'), &help), None);
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('l')), &help),
        Some(Action::Swallow)
    );

    let todo = KeyContext {
        todo_open: true,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&esc, &todo),
        Some(Action::Escape(EscapeStep::CloseOverlay))
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('t')), &todo),
        Some(Action::TodoToggle)
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('l')), &todo),
        Some(Action::ClearView)
    );
    assert_eq!(resolve(&press('x'), &todo), None);
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('o')), &todo),
        Some(Action::Swallow)
    );
    assert_eq!(
        resolve(&KeyChord::alt(KeyName::Char('e')), &todo),
        Some(Action::Swallow)
    );

    let copy = KeyContext {
        copy_open: true,
        ..KeyContext::default()
    };
    assert_eq!(resolve(&enter, &copy), Some(Action::Copy(CopyKey::Copy)));
    assert_eq!(
        resolve(&press('y'), &copy),
        Some(Action::Copy(CopyKey::Copy))
    );
    assert_eq!(resolve(&esc, &copy), Some(Action::Copy(CopyKey::Exit)));
    assert_eq!(
        resolve(&press('q'), &copy),
        Some(Action::Copy(CopyKey::Exit))
    );
    assert_eq!(
        resolve(&press('a'), &copy),
        Some(Action::Copy(CopyKey::SelectAll))
    );
    assert_eq!(
        resolve(&press('g'), &copy),
        Some(Action::Copy(CopyKey::Top))
    );
    assert_eq!(
        resolve(&KeyChord::shift(KeyName::Char('g')), &copy),
        Some(Action::Copy(CopyKey::Bottom))
    );
    assert_eq!(
        resolve(&KeyChord::shift(KeyName::Up), &copy),
        Some(Action::Copy(CopyKey::SelectUp))
    );
    assert_eq!(resolve(&ctrl_c, &copy), Some(Action::Interrupt));
    assert_eq!(
        resolve(&press('x'), &copy),
        Some(Action::Copy(CopyKey::Swallow))
    );

    let idle = KeyContext::default();
    assert_eq!(resolve(&enter, &idle), Some(Action::Submit));
    assert_eq!(
        resolve(&esc, &idle),
        Some(Action::Escape(EscapeStep::Nothing))
    );
    assert_eq!(resolve(&ctrl_c, &idle), Some(Action::Interrupt));
}

#[test]
fn the_model_picker_owns_its_list_keys() {
    let ctx = KeyContext {
        model_picker_open: true,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Down), &ctx),
        Some(Action::PickerNext)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Up), &ctx),
        Some(Action::PickerPrev)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Enter), &ctx),
        Some(Action::PickerAccept)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Char('s')), &ctx),
        Some(Action::PickerSetDefault)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Esc), &ctx),
        Some(Action::PickerCancel)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Char('x')), &ctx),
        Some(Action::Swallow)
    );
}

fn info_panel() -> KeyContext {
    KeyContext {
        picker_open: true,
        panel_info: true,
        ..KeyContext::default()
    }
}

#[test]
fn an_info_panel_swallows_enter_but_keeps_help_and_todo_toggles() {
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Enter), &info_panel()),
        Some(Action::Swallow)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Function(1)), &info_panel()),
        Some(Action::HelpToggle)
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('t')), &info_panel()),
        Some(Action::TodoToggle)
    );
}

#[test]
fn a_picker_panel_still_swallows_help_and_todo_toggles() {
    let picker = KeyContext {
        picker_open: true,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Function(1)), &picker),
        Some(Action::Swallow)
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('t')), &picker),
        Some(Action::Swallow)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Enter), &picker),
        Some(Action::PickerAccept)
    );
}

#[test]
fn the_effort_picker_uses_the_list_actions() {
    let ctx = KeyContext {
        effort_picker_open: true,
        ..KeyContext::default()
    };
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Down), &ctx),
        Some(Action::PickerNext)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Up), &ctx),
        Some(Action::PickerPrev)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Enter), &ctx),
        Some(Action::PickerAccept)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Esc), &ctx),
        Some(Action::PickerCancel)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Char('s')), &ctx),
        Some(Action::Swallow)
    );
}
