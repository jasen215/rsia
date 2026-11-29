//! The control-stripped matching view.
//!
//! Secrets are routinely split by terminal control sequences or zero-width
//! characters, so rules run against a view with those dropped. The view keeps
//! an offset map back to the decoded text so a match can be replaced in the
//! original bytes without shifting anything else.

/// Build the matching view and its decoded-offset map.
///
/// Returns the view text and `map`, where `map[i]` is the decoded byte offset
/// of the character that view byte `i` belongs to, and the final entry
/// `map[view.len()]` is the decoded end of the last emitted character.
pub(crate) fn matching_view(text: &str) -> (String, Vec<usize>) {
    let mut view = String::with_capacity(text.len());
    let mut map = Vec::with_capacity(text.len() + 1);
    let mut last_end = 0;
    let mut i = 0;
    while i < text.len() {
        let ch = text[i..].chars().next().expect("char boundary");
        if let Some(end) = csi_end(text, i) {
            i = end;
            continue;
        }
        if is_dropped(ch) {
            i += ch.len_utf8();
            continue;
        }
        let start = i;
        let end = i + ch.len_utf8();
        for _ in 0..ch.len_utf8() {
            map.push(start);
        }
        view.push(ch);
        last_end = end;
        i = end;
    }
    map.push(last_end);
    (view, map)
}

/// End offset of a CSI sequence starting at `start`, if there is one.
///
/// A CSI sequence is `ESC`, `[`, parameter and intermediate bytes in
/// `0x20..=0x3f`, then one final byte in `0x40..=0x7e`.
fn csi_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.get(start) != Some(&0x1b) || bytes.get(start + 1) != Some(&b'[') {
        return None;
    }
    let mut i = start + 2;
    while i < bytes.len() && (0x20..=0x3f).contains(&bytes[i]) {
        i += 1;
    }
    if i < bytes.len() && (0x40..=0x7e).contains(&bytes[i]) {
        Some(i + 1)
    } else {
        None
    }
}

/// Whether a character is invisible to rules but kept in the output.
///
/// Control characters are dropped except newline and tab, which carry
/// structure. The zero-width set has no escape on a terminal but still splits
/// a token for a naive matcher.
fn is_dropped(ch: char) -> bool {
    const ZERO_WIDTH: [char; 5] = ['\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}'];
    if ZERO_WIDTH.contains(&ch) {
        return true;
    }
    ch.is_control() && ch != '\n' && ch != '\t'
}

#[cfg(test)]
mod tests {
    use super::matching_view;

    #[test]
    fn maps_view_offsets_back_through_a_dropped_csi() {
        let text = "\x1b[31msk-\u{200b}abcd\x1b[0m";
        let (view, map) = matching_view(text);
        assert_eq!(view, "sk-abcd");
        assert_eq!(map.len(), view.len() + 1);
        assert_eq!(map[0], 5);
        assert_eq!(map[view.len()], 5 + 3 + 3 + 4);
    }

    #[test]
    fn keeps_newline_and_tab() {
        let (view, map) = matching_view("a\nb\tc");
        assert_eq!(view, "a\nb\tc");
        assert_eq!(map, vec![0, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn multi_byte_chars_map_each_byte_to_their_start() {
        let (view, map) = matching_view("前a");
        assert_eq!(view, "前a");
        assert_eq!(map, vec![0, 0, 0, 3, 4]);
    }
}
