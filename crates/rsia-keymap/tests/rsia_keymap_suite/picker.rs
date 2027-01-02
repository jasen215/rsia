use rsia_keymap::{
    Action, ActionId, BindingScope, DEFAULT_BINDINGS, KeyChord, KeyContext, KeyName, resolve,
    validate,
};

fn context() -> KeyContext {
    KeyContext {
        picker_open: true,
        ..KeyContext::default()
    }
}

#[test]
fn the_five_new_action_ids_exist() {
    for id in [
        ActionId::InputComplete,
        ActionId::PickerNext,
        ActionId::PickerPrev,
        ActionId::PickerAccept,
        ActionId::PickerCancel,
    ] {
        assert!(ActionId::ALL.contains(&id));
        assert!(!id.as_str().is_empty());
        assert!(!id.behavior().is_empty());
    }
    assert!(
        DEFAULT_BINDINGS
            .iter()
            .any(|row| row.scope == BindingScope::SessionPicker)
    );
    assert!(validate(DEFAULT_BINDINGS).is_empty());
}

#[test]
fn the_picker_owns_the_four_keys_and_swallows_everything_else() {
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Down), &context()),
        Some(Action::PickerNext)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Up), &context()),
        Some(Action::PickerPrev)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Enter), &context()),
        Some(Action::PickerAccept)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Esc), &context()),
        Some(Action::PickerCancel)
    );
    assert_eq!(
        resolve(&KeyChord::ctrl(KeyName::Char('c')), &context()),
        Some(Action::Interrupt)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Char('x')), &context()),
        Some(Action::Swallow)
    );
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Tab), &context()),
        Some(Action::Swallow)
    );
}

#[test]
fn tab_completes_only_outside_the_picker() {
    assert_eq!(
        resolve(&KeyChord::plain(KeyName::Tab), &KeyContext::default()),
        Some(Action::Complete)
    );
    assert_eq!(ActionId::InputComplete.as_str(), "input.complete");
}
