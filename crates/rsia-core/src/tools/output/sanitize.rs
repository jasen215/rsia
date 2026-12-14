//! Control and format character removal for terminal output.
//!
//! Tool output can contain C0/C1 controls, ANSI escape sequences, and Unicode
//! format characters that reorder or hide text in a terminal or a model
//! prompt. They are removed before the text reaches either surface. Newlines,
//! tabs, and carriage returns are kept.

/// Remove controls and format characters from terminal output.
#[must_use]
pub fn sanitize_terminal_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\n' | '\t' | '\r' => out.push(ch),
            '\u{001b}' => skip_escape(&mut chars),
            ch if ch.is_control() => {}
            ch if is_format(ch) => {}
            ch => out.push(ch),
        }
    }
    out
}

fn skip_escape(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    match chars.peek().copied() {
        Some('[') => {
            chars.next();
            for next in chars.by_ref() {
                if ('\u{40}'..='\u{7e}').contains(&next) {
                    return;
                }
            }
        }
        Some(']') => {
            chars.next();
            let mut previous = '\0';
            for next in chars.by_ref() {
                if next == '\u{0007}' || (previous == '\u{001b}' && next == '\\') {
                    return;
                }
                previous = next;
            }
        }
        _ => {}
    }
}

fn is_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}
