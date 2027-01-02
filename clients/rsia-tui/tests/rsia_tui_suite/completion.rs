#![allow(dead_code, unused_imports)]
//! The pure command-token completion helper.

use rsia_tui::{Editor, apply_editor_completion};

#[test]
fn tab_extends_the_command_token_and_keeps_the_cursor() {
    let mut editor = Editor::default();
    editor.insert_paste("/re");
    editor.set_cursor_chars(3);
    assert!(apply_editor_completion(&mut editor));
    assert_eq!(editor.text(), "/resume");
    assert_eq!(editor.cursor, 7);
}

#[test]
fn tab_adds_one_space_after_help() {
    let mut editor = Editor::default();
    editor.insert_paste("/help");
    editor.set_cursor_chars(5);
    assert!(apply_editor_completion(&mut editor));
    assert_eq!(editor.text(), "/help ");
    assert_eq!(editor.cursor, 6);
}

#[test]
fn tab_does_not_change_an_ambiguous_token_beyond_the_common_prefix() {
    let mut editor = Editor::default();
    editor.insert_paste("/");
    editor.set_cursor_chars(1);
    assert!(!apply_editor_completion(&mut editor));
    assert_eq!(editor.text(), "/");
}

#[test]
fn completion_never_edits_arguments() {
    let mut editor = Editor::default();
    editor.insert_paste("/help n");
    editor.set_cursor_chars(7);
    assert!(!apply_editor_completion(&mut editor));
    assert_eq!(editor.text(), "/help n");
}
