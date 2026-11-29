//! Terminal input translation and the draft editor.
//!
//! The interactive loop receives crossterm events, translates the ones this
//! client understands with [`translate`], and feeds keys to
//! [`handle_editor_key`]. A bracketed paste becomes [`Editor::insert_paste`]:
//! it is inserted whole and never submits, because a pasted newline is text,
//! not a key press (spec 60.0 rule 6).

use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEvent, MouseEventKind,
};

/// The subset of terminal events the TUI reacts to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputEvent {
    /// One key press or repeat.
    Key(KeyEvent),
    /// One key release. Only the activation guard reads it; it never reaches
    /// the editor or the global layer (spec 60.15 §3.5).
    KeyRelease(KeyEvent),
    /// One bracketed paste, delivered whole.
    Paste(String),
    /// A new terminal size.
    Resize(u16, u16),
    /// A mouse wheel step: positive scrolls up (older rows), negative down.
    Scroll(i32),
    /// One mouse click, drag, release, or move.
    ///
    /// Wheel events become [`InputEvent::Scroll`]; everything else is
    /// forwarded unchanged, including `Moved`, so the selection layer decides
    /// what to ignore (spec 60.13 §3.5).
    Mouse(MouseEvent),
}

/// One wheel step, in transcript rows.
pub const WHEEL_LINES: i32 = 3;

/// Translates a crossterm event. Unsupported events (focus and other input
/// kinds) return `None` so the caller can ignore them cheaply.
#[must_use]
pub fn translate(event: Event) -> Option<InputEvent> {
    match event {
        Event::Key(key) => Some(match key.kind {
            KeyEventKind::Release => InputEvent::KeyRelease(key),
            KeyEventKind::Press | KeyEventKind::Repeat => InputEvent::Key(key),
        }),
        Event::Paste(text) => Some(InputEvent::Paste(text)),
        Event::Resize(width, height) => Some(InputEvent::Resize(width, height)),
        Event::Mouse(mouse) => match mouse.kind {
            MouseEventKind::ScrollUp => Some(InputEvent::Scroll(WHEEL_LINES)),
            MouseEventKind::ScrollDown => Some(InputEvent::Scroll(-WHEEL_LINES)),
            _ => Some(InputEvent::Mouse(mouse)),
        },
        _ => None,
    }
}

/// Whether this key is Ctrl-C.
///
/// The editor, the interactive loop, and the terminal reader share one
/// classifier so a second press cannot mean different things on different
/// paths.
#[must_use]
pub fn is_ctrl_c(key: KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c' | 'C'))
}

/// What one editor key did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditorOutcome {
    /// The user submitted the draft; the text is handed to the caller.
    Submit(String),
    /// A newline was inserted (Shift/Alt+Enter).
    Newline,
    /// The draft or cursor changed.
    Changed,
    /// Ctrl-C: cancel the running turn or clear the draft.
    CtrlC,
    /// Esc: dismiss the current overlay.
    Esc,
    /// Nothing this editor handles.
    Ignored,
}

/// The prompt draft and a byte cursor into it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Editor {
    /// The draft text.
    pub draft: String,
    /// Cursor position in bytes; always on a `char` boundary.
    pub cursor: usize,
    /// The selection anchor as a character offset; the cursor is the focus.
    selection_anchor: Option<usize>,
}

impl Editor {
    /// Inserts one character at the cursor.
    pub fn insert_char(&mut self, c: char) {
        self.draft.insert(self.cursor, c);
        self.cursor += c.len_utf8();
    }

    /// Inserts text whole, never interpreting it as key presses.
    pub fn insert_paste(&mut self, text: &str) {
        self.draft.insert_str(self.cursor, text);
        self.cursor += text.len();
    }

    /// Inserts one newline at the cursor.
    pub fn newline(&mut self) {
        self.insert_char('\n');
    }

    /// Replaces a byte range with `text` and moves the cursor after it.
    ///
    /// The range must be on character boundaries; callers derive it from the
    /// draft itself, so it always is.
    pub fn replace_range(&mut self, range: std::ops::Range<usize>, text: &str) {
        self.draft.replace_range(range.clone(), text);
        self.cursor = range.start + text.len();
    }

    /// Deletes the character before the cursor.
    pub fn backspace(&mut self) {
        let Some(previous) = self.prev_boundary() else {
            return;
        };
        self.draft.replace_range(previous..self.cursor, "");
        self.cursor = previous;
    }

    /// Deletes the character at the cursor.
    pub fn delete(&mut self) {
        let Some(next) = self.next_boundary() else {
            return;
        };
        self.draft.replace_range(self.cursor..next, "");
    }

    /// Moves the cursor one character left.
    pub fn left(&mut self) {
        if let Some(previous) = self.prev_boundary() {
            self.cursor = previous;
        }
    }

    /// Moves the cursor one character right.
    pub fn right(&mut self) {
        if let Some(next) = self.next_boundary() {
            self.cursor = next;
        }
    }

    /// Moves the cursor to the start of the draft.
    pub fn home(&mut self) {
        self.cursor = 0;
    }

    /// Moves the cursor to the end of the draft.
    pub fn end(&mut self) {
        self.cursor = self.draft.len();
    }

    /// Discards the draft.
    pub fn clear(&mut self) {
        self.draft.clear();
        self.cursor = 0;
    }

    /// Replaces the draft and moves the cursor to its end.
    pub fn set_text(&mut self, text: String) {
        self.draft = text;
        self.cursor = self.draft.len();
    }

    /// The draft text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.draft
    }

    /// The cursor as a character offset into the draft.
    ///
    /// `cursor` is a byte offset, so the render path takes this character
    /// count instead and never slices UTF-8 by column (spec 60.3).
    #[must_use]
    pub fn cursor_chars(&self) -> usize {
        self.draft[..self.cursor].chars().count()
    }

    /// Anchors the selection at `chars`; the cursor is the focused end.
    pub fn set_selection_anchor(&mut self, chars: usize) {
        self.selection_anchor = Some(chars.min(self.draft.chars().count()));
    }

    /// Drops the selection, leaving the cursor where it is.
    pub fn clear_selection(&mut self) {
        self.selection_anchor = None;
    }

    /// The normalized `(start, end)` character range, or `None` when empty.
    #[must_use]
    pub fn selection_range(&self) -> Option<(usize, usize)> {
        let anchor = self.selection_anchor?;
        let count = self.draft.chars().count();
        let anchor = anchor.min(count);
        let cursor = self.cursor_chars().min(count);
        (anchor != cursor).then_some(if anchor < cursor {
            (anchor, cursor)
        } else {
            (cursor, anchor)
        })
    }

    /// The selected draft text, or `None` when the selection is empty.
    #[must_use]
    pub fn selection_text(&self) -> Option<String> {
        let (start, end) = self.selection_range()?;
        let start = self.byte_at_char(start);
        let end = self.byte_at_char(end);
        Some(self.draft[start..end].to_string())
    }

    /// Sets the cursor to the `chars`-th character, clamped to the draft end.
    pub fn set_cursor_chars(&mut self, chars: usize) {
        self.cursor = self.byte_at_char(chars);
    }

    /// Deletes a character range and leaves the cursor at its start.
    ///
    /// A reversed or empty range is a no-op. Both ends are clamped to the
    /// draft, so a stale range can never panic or split a UTF-8 character.
    pub fn delete_char_range(&mut self, range: std::ops::Range<usize>) {
        let start = self.byte_at_char(range.start);
        let end = self.byte_at_char(range.end);
        if start < end {
            self.draft.replace_range(start..end, "");
            self.cursor = start;
        }
    }

    /// The byte index of the `chars`-th character, or the draft length.
    fn byte_at_char(&self, chars: usize) -> usize {
        self.draft
            .char_indices()
            .nth(chars)
            .map(|(index, _)| index)
            .unwrap_or(self.draft.len())
    }

    /// The byte index of the character before the cursor.
    fn prev_boundary(&self) -> Option<usize> {
        self.draft[..self.cursor]
            .char_indices()
            .next_back()
            .map(|(index, _)| index)
    }

    /// The byte index after the character at the cursor.
    fn next_boundary(&self) -> Option<usize> {
        self.draft[self.cursor..]
            .chars()
            .next()
            .map(|c| self.cursor + c.len_utf8())
    }
}

/// Applies one key without width context.
///
/// Every SUPER chord is ignored here. The interactive loop uses
/// [`handle_editor_key_with_layout`] so Command line edits can use the
/// rendered visual rows.
pub fn handle_editor_key(editor: &mut Editor, key: KeyEvent) -> EditorOutcome {
    if key.modifiers.contains(KeyModifiers::SUPER) {
        return EditorOutcome::Ignored;
    }
    handle_plain_editor_key(editor, key)
}

/// Applies one key with the composer's current width in cells.
pub fn handle_editor_key_with_layout(
    editor: &mut Editor,
    key: KeyEvent,
    width: usize,
) -> EditorOutcome {
    if let Some(action) = line_action(key) {
        return handle_line_editor_key(editor, action, width);
    }
    if key.modifiers.contains(KeyModifiers::SUPER) {
        return EditorOutcome::Ignored;
    }
    handle_plain_editor_key(editor, key)
}

/// One width-dependent line operation.
#[derive(Clone, Copy)]
enum LineAction {
    Start,
    End,
    DeleteStart,
    DeleteEnd,
}

/// The line operation a key selects, if any.
///
/// Ghostty maps macOS Cmd+Left/Right/Backspace to the raw control bytes for
/// Ctrl+A/Ctrl+E/Ctrl+U, so the editor accepts both the Super chords and the
/// readline aliases and gives them the same visual-line semantics.
fn line_action(key: KeyEvent) -> Option<LineAction> {
    let super_key = key.modifiers.contains(KeyModifiers::SUPER);
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL)
        && !key
            .modifiers
            .intersects(KeyModifiers::ALT | KeyModifiers::SUPER);
    if super_key {
        return match key.code {
            KeyCode::Left => Some(LineAction::Start),
            KeyCode::Right => Some(LineAction::End),
            KeyCode::Backspace | KeyCode::Char('\u{7f}') => Some(LineAction::DeleteStart),
            KeyCode::Delete => Some(LineAction::DeleteEnd),
            _ => None,
        };
    }
    if !ctrl {
        return None;
    }
    match key.code {
        KeyCode::Char('a' | 'A') => Some(LineAction::Start),
        KeyCode::Char('e' | 'E') => Some(LineAction::End),
        KeyCode::Char('u' | 'U') => Some(LineAction::DeleteStart),
        KeyCode::Char('k' | 'K') => Some(LineAction::DeleteEnd),
        _ => None,
    }
}

/// Applies one line chord against the rendered visual line.
fn handle_line_editor_key(editor: &mut Editor, action: LineAction, width: usize) -> EditorOutcome {
    let cursor = editor.cursor_chars();
    let (start, end) = crate::view::editor_line_bounds(editor.text(), cursor, width);
    match action {
        LineAction::Start if cursor != start => {
            editor.set_cursor_chars(start);
            EditorOutcome::Changed
        }
        LineAction::End if cursor != end => {
            editor.set_cursor_chars(end);
            EditorOutcome::Changed
        }
        LineAction::DeleteStart if cursor > start => {
            editor.delete_char_range(start..cursor);
            EditorOutcome::Changed
        }
        LineAction::DeleteEnd if cursor < end => {
            editor.delete_char_range(cursor..end);
            EditorOutcome::Changed
        }
        _ => EditorOutcome::Ignored,
    }
}

/// Applies one key the editor owns without a width-dependent Command chord.
///
/// Plain `Enter` submits only when the trimmed draft is non-empty; an empty
/// draft leaves the editor untouched and reports [`EditorOutcome::Ignored`].
fn handle_plain_editor_key(editor: &mut Editor, key: KeyEvent) -> EditorOutcome {
    if is_ctrl_c(key) {
        return EditorOutcome::CtrlC;
    }

    match key.code {
        KeyCode::Enter
            if key
                .modifiers
                .intersects(KeyModifiers::SHIFT | KeyModifiers::ALT) =>
        {
            editor.newline();
            EditorOutcome::Newline
        }
        KeyCode::Enter => {
            if editor.draft.trim().is_empty() {
                EditorOutcome::Ignored
            } else {
                EditorOutcome::Submit(editor.draft.clone())
            }
        }
        KeyCode::Char(c)
            if !key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER) =>
        {
            editor.insert_char(c);
            EditorOutcome::Changed
        }
        KeyCode::Backspace => {
            editor.backspace();
            EditorOutcome::Changed
        }
        KeyCode::Delete => {
            editor.delete();
            EditorOutcome::Changed
        }
        KeyCode::Left => {
            editor.left();
            EditorOutcome::Changed
        }
        KeyCode::Right => {
            editor.right();
            EditorOutcome::Changed
        }
        KeyCode::Home => {
            editor.home();
            EditorOutcome::Changed
        }
        KeyCode::End => {
            editor.end();
            EditorOutcome::Changed
        }
        KeyCode::Esc => EditorOutcome::Esc,
        _ => EditorOutcome::Ignored,
    }
}

/// Applies one Tab completion to the command token.
///
/// Returns whether the draft changed. Only the command token at position 0 is
/// ever replaced; a draft with argument text, or one whose completion is the
/// token it already holds, is left untouched (spec 60.1 §3.8).
pub fn apply_editor_completion(editor: &mut Editor) -> bool {
    let completion = rsia_command::completions(editor.text(), editor.cursor);
    let Some(edit) = completion.edit else {
        return false;
    };
    if editor.text().get(edit.range.clone()) == Some(edit.text.as_str()) {
        return false;
    }
    editor.replace_range(edit.range, &edit.text);
    true
}
