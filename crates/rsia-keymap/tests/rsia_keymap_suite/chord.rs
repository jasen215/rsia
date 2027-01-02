use rsia_keymap::{KeyChord, KeyName, ParseKeyError};

#[test]
fn display_uses_ctrl_alt_shift_then_the_spec_key_name() {
    assert_eq!(KeyChord::ctrl(KeyName::Char('l')).canonical(), "ctrl+l");
    assert_eq!(KeyChord::alt(KeyName::Char('e')).canonical(), "alt+e");
    assert_eq!(KeyChord::shift(KeyName::Enter).canonical(), "shift+Enter");
    assert_eq!(KeyChord::plain(KeyName::Esc).canonical(), "Esc");
    assert_eq!(KeyChord::plain(KeyName::Function(1)).canonical(), "F1");
}

#[test]
fn parse_accepts_the_spec_synonyms_and_is_case_insensitive() {
    assert_eq!(
        KeyChord::parse("Control+J").unwrap(),
        KeyChord::ctrl(KeyName::Char('j'))
    );
    assert_eq!(
        KeyChord::parse("escape").unwrap(),
        KeyChord::plain(KeyName::Esc)
    );
    assert_eq!(
        KeyChord::parse("shift+enter").unwrap(),
        KeyChord::shift(KeyName::Enter)
    );
    assert_eq!(
        KeyChord::parse("f1").unwrap(),
        KeyChord::plain(KeyName::Function(1))
    );
}

#[test]
fn parse_rejects_empty_unknown_and_duplicate_tokens() {
    assert_eq!(KeyChord::parse(""), Err(ParseKeyError::Empty));
    assert!(matches!(
        KeyChord::parse("meta+x"),
        Err(ParseKeyError::UnknownToken(_))
    ));
    assert!(matches!(
        KeyChord::parse("ctrl+ctrl+x"),
        Err(ParseKeyError::DuplicateModifier(_))
    ));
    assert!(matches!(
        KeyChord::parse("ctrl+nope"),
        Err(ParseKeyError::UnknownToken(_))
    ));
}

#[test]
fn equality_is_structural_after_normalization() {
    assert_eq!(
        KeyChord::parse("ESC").unwrap(),
        KeyChord::parse("escape").unwrap()
    );
    assert_ne!(
        KeyChord::shift(KeyName::Enter),
        KeyChord::plain(KeyName::Enter)
    );
}

#[test]
fn option_is_an_alias_for_alt() {
    assert_eq!(
        KeyChord::parse("option+e").unwrap(),
        KeyChord::alt(KeyName::Char('e'))
    );
}

#[test]
fn page_down_accepts_the_hyphenated_spelling() {
    assert_eq!(
        KeyChord::parse("page-down").unwrap(),
        KeyChord::plain(KeyName::PageDown)
    );
}
