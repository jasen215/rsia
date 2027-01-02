#![allow(dead_code, unused_imports)]
//! Editor key handling: Enter submits, modified Enter breaks the line, and a
//! bracketed paste is inserted whole and never submits.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rsia_tui::{
    Editor, EditorOutcome, InputEvent, handle_editor_key, handle_editor_key_with_layout, translate,
};

fn key(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
    KeyEvent::new(code, modifiers)
}

#[test]
fn enter_submits_and_shift_enter_or_alt_enter_inserts_a_newline() {
    let mut editor = Editor::default();
    editor.insert_paste("one");
    assert_eq!(
        handle_editor_key(&mut editor, key(KeyCode::Enter, KeyModifiers::SHIFT)),
        EditorOutcome::Newline
    );
    assert_eq!(
        handle_editor_key(&mut editor, key(KeyCode::Enter, KeyModifiers::ALT)),
        EditorOutcome::Newline
    );
    assert_eq!(
        handle_editor_key(&mut editor, key(KeyCode::Enter, KeyModifiers::NONE)),
        EditorOutcome::Submit("one\n\n".into())
    );
    assert_eq!(editor.text(), "one\n\n");
}

#[test]
fn a_multiline_paste_is_inserted_whole() {
    let mut editor = Editor::default();
    editor.insert_paste("a\nb\nc");
    assert_eq!(editor.text(), "a\nb\nc");
    assert_eq!(editor.cursor, 5);
}

#[test]
fn bare_global_letters_insert_text() {
    let mut editor = Editor::default();
    for character in ['o', 'a', 'd', '?', 'q'] {
        assert_eq!(
            handle_editor_key(
                &mut editor,
                key(KeyCode::Char(character), KeyModifiers::NONE)
            ),
            EditorOutcome::Changed
        );
    }
    assert_eq!(editor.text(), "oad?q");
}

#[test]
fn cursor_chars_counts_characters_not_bytes() {
    let mut editor = Editor::default();
    editor.insert_paste("a宽b");
    assert_eq!(editor.cursor_chars(), 3);
    editor.left();
    assert_eq!(editor.cursor_chars(), 2, "the byte offset is not a column");
}

#[test]
fn a_mouse_wheel_step_becomes_a_transcript_scroll() {
    use crossterm::event::{Event, MouseEvent, MouseEventKind};
    let up = Event::Mouse(MouseEvent {
        kind: MouseEventKind::ScrollUp,
        column: 1,
        row: 1,
        modifiers: crossterm::event::KeyModifiers::NONE,
    });
    assert_eq!(translate(up), Some(InputEvent::Scroll(3)));
    let down = Event::Mouse(MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column: 1,
        row: 1,
        modifiers: crossterm::event::KeyModifiers::NONE,
    });
    assert_eq!(translate(down), Some(InputEvent::Scroll(-3)));
}

#[test]
fn set_cursor_chars_accepts_character_offsets_and_clamps() {
    let mut editor = Editor::default();
    editor.insert_paste("a宽b");
    editor.set_cursor_chars(2);
    assert_eq!(editor.cursor, "a宽".len());
    assert_eq!(editor.cursor_chars(), 2);
    editor.set_cursor_chars(99);
    assert_eq!(editor.cursor, editor.text().len());
}

#[test]
fn delete_char_range_removes_a_character_range_and_lands_at_its_start() {
    let mut editor = Editor::default();
    editor.insert_paste("a宽b");
    editor.delete_char_range(1..2);
    assert_eq!(editor.text(), "ab");
    assert_eq!(editor.cursor_chars(), 1);
}

#[test]
fn delete_char_range_ignores_empty_reversed_and_out_of_range_ranges() {
    let mut editor = Editor::default();
    editor.insert_paste("a宽b");
    editor.set_cursor_chars(1);
    editor.delete_char_range(2..2);
    editor.delete_char_range(std::ops::Range { start: 3, end: 1 });
    assert_eq!(editor.text(), "a宽b");
    assert_eq!(editor.cursor_chars(), 1);
    editor.delete_char_range(2..99);
    assert_eq!(editor.text(), "a宽");
    assert_eq!(editor.cursor_chars(), 2);
}

#[test]
fn selection_range_normalizes_and_reports_the_selected_text() {
    let mut editor = Editor::default();
    editor.insert_paste("a宽b");
    editor.set_cursor_chars(3);
    editor.set_selection_anchor(1);
    assert_eq!(editor.selection_range(), Some((1, 3)));
    assert_eq!(editor.selection_text().as_deref(), Some("宽b"));
    editor.set_cursor_chars(1);
    assert_eq!(editor.selection_range(), None);
    editor.clear_selection();
    assert_eq!(editor.selection_text(), None);
}

#[test]
fn handle_editor_key_ignores_every_super_chord() {
    let mut editor = Editor::default();
    editor.insert_paste("seed");
    assert_eq!(
        handle_editor_key(&mut editor, key(KeyCode::Char('c'), KeyModifiers::SUPER)),
        EditorOutcome::Ignored
    );
    assert_eq!(
        handle_editor_key(&mut editor, key(KeyCode::Left, KeyModifiers::SUPER)),
        EditorOutcome::Ignored
    );
    assert_eq!(editor.text(), "seed");
    assert_eq!(editor.cursor_chars(), 4);
}

#[test]
fn command_left_and_right_walk_visual_rows() {
    let mut editor = Editor::default();
    editor.insert_paste(&"a".repeat(40));
    assert_eq!(
        handle_editor_key_with_layout(&mut editor, key(KeyCode::Left, KeyModifiers::SUPER), 40),
        EditorOutcome::Changed
    );
    assert_eq!(editor.cursor_chars(), 34);
    assert_eq!(
        handle_editor_key_with_layout(&mut editor, key(KeyCode::Left, KeyModifiers::SUPER), 40),
        EditorOutcome::Changed
    );
    assert_eq!(editor.cursor_chars(), 0);
    assert_eq!(
        handle_editor_key_with_layout(&mut editor, key(KeyCode::Right, KeyModifiers::SUPER), 40),
        EditorOutcome::Changed
    );
    assert_eq!(editor.cursor_chars(), 34);
    assert_eq!(
        handle_editor_key_with_layout(&mut editor, key(KeyCode::Right, KeyModifiers::SUPER), 40),
        EditorOutcome::Changed
    );
    assert_eq!(editor.cursor_chars(), 40);
}

#[test]
fn command_backspace_deletes_to_the_visual_line_start() {
    let mut editor = Editor::default();
    editor.insert_paste("one\ntwo");
    assert_eq!(
        handle_editor_key_with_layout(
            &mut editor,
            key(KeyCode::Backspace, KeyModifiers::SUPER),
            40
        ),
        EditorOutcome::Changed
    );
    assert_eq!(editor.text(), "one\n");
    assert_eq!(editor.cursor_chars(), 4);
    assert_eq!(
        handle_editor_key_with_layout(
            &mut editor,
            key(KeyCode::Backspace, KeyModifiers::SUPER),
            40
        ),
        EditorOutcome::Ignored
    );
    assert_eq!(editor.text(), "one\n");
}

#[test]
fn command_delete_deletes_to_the_visual_line_end() {
    let mut editor = Editor::default();
    editor.insert_paste("one\ntwo");
    editor.set_cursor_chars(4);
    assert_eq!(
        handle_editor_key_with_layout(&mut editor, key(KeyCode::Delete, KeyModifiers::SUPER), 40),
        EditorOutcome::Changed
    );
    assert_eq!(editor.text(), "one\n");
    assert_eq!(editor.cursor_chars(), 4);
}

#[test]
fn other_super_chords_are_ignored() {
    let mut editor = Editor::default();
    editor.insert_paste("seed");
    assert_eq!(
        handle_editor_key_with_layout(
            &mut editor,
            key(KeyCode::Char('c'), KeyModifiers::SUPER),
            40
        ),
        EditorOutcome::Ignored
    );
    assert_eq!(
        handle_editor_key_with_layout(&mut editor, key(KeyCode::Enter, KeyModifiers::SUPER), 40),
        EditorOutcome::Ignored
    );
    assert_eq!(editor.text(), "seed");
}

#[test]
fn a_key_release_becomes_its_own_event() {
    use crossterm::event::Event;
    let release = Event::Key(KeyEvent::new_with_kind(
        KeyCode::Char('a'),
        KeyModifiers::NONE,
        crossterm::event::KeyEventKind::Release,
    ));
    assert!(matches!(
        translate(release),
        Some(InputEvent::KeyRelease(_))
    ));
}
