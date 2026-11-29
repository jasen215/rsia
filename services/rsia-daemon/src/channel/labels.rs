//! Sender labels for group turns (spec 110.2 §3.5 rule 12).
//!
//! One pass removes the characters that would break the single-line
//! `[<label>] <text>` prefix, folds whitespace, and bounds the result. The
//! fallback and the duplicate suffix reuse the existing peer hash, so a label
//! never carries more of a platform id than the log lines already do.

use std::collections::BTreeSet;

use rsia_protocol::PeerId;

use crate::channel::settings::peer_hash;

/// The longest label the prefix may carry.
const MAX_LABEL_CHARS: usize = 40;

/// The fallback prefix an unknown sender gets.
const FALLBACK_PREFIX: &str = "Member";

/// Sanitize one sender name for the message prefix.
///
/// Control characters, CR/LF, and `[`/`]` are dropped; every whitespace run
/// becomes one space; leading and trailing whitespace is trimmed; the result is
/// truncated to [`MAX_LABEL_CHARS`] characters on a character boundary. `None`
/// or an empty result becomes `Member<4 hex>` from the peer hash.
#[must_use]
pub fn sanitize_label(raw: Option<&str>, peer: &PeerId) -> String {
    let Some(raw) = raw else {
        return fallback_label(peer);
    };
    let mut label = String::with_capacity(raw.len().min(MAX_LABEL_CHARS * 4));
    let mut pending_space = false;
    let mut chars = 0;
    for character in raw.chars() {
        if character.is_whitespace() {
            pending_space = !label.is_empty();
            continue;
        }
        if character.is_control() || character == '[' || character == ']' {
            continue;
        }
        if pending_space {
            if chars == MAX_LABEL_CHARS {
                break;
            }
            label.push(' ');
            chars += 1;
            pending_space = false;
        }
        if chars == MAX_LABEL_CHARS {
            break;
        }
        label.push(character);
        chars += 1;
    }
    // The loop never leaves trailing whitespace, so this only guards the
    // invariant; when it does trim, `truncate` keeps the same allocation.
    let keep = label.trim_end().len();
    if keep == 0 {
        return fallback_label(peer);
    }
    label.truncate(keep);
    label
}

/// Resolve one sanitized base against the labels already taken in one group.
///
/// A free base is returned unchanged. A taken base gets `-<4 hex>` from the
/// peer hash, with the base shortened so the whole label still fits
/// [`MAX_LABEL_CHARS`]. If that candidate is also taken the hash suffix grows
/// one character at a time, then a counter disambiguates the remaining cases.
#[must_use]
pub fn unique_label(base: &str, peer: &PeerId, taken: &BTreeSet<String>) -> String {
    if !taken.contains(base) {
        return base.to_string();
    }
    let hash = peer_hash(peer);
    for width in 4..=hash.chars().count() {
        let candidate = bounded(
            base,
            &format!("-{}", hash.chars().take(width).collect::<String>()),
        );
        if !taken.contains(&candidate) {
            return candidate;
        }
    }
    let mut counter = 2_u32;
    loop {
        let candidate = bounded(base, &format!("-{counter}"));
        if !taken.contains(&candidate) {
            return candidate;
        }
        counter += 1;
    }
}

/// `base` plus `suffix`, shortened so the whole label fits the limit.
fn bounded(base: &str, suffix: &str) -> String {
    let keep = MAX_LABEL_CHARS.saturating_sub(suffix.chars().count());
    let mut label: String = base.chars().take(keep).collect();
    label.push_str(suffix);
    label
}

/// `Member<4 hex>` for a peer whose display name is unknown.
fn fallback_label(peer: &PeerId) -> String {
    format!("{FALLBACK_PREFIX}{}", short_hash(peer))
}

/// The first four hex characters of the peer hash.
fn short_hash(peer: &PeerId) -> String {
    let hash = peer_hash(peer);
    hash.chars().take(4).collect()
}

#[cfg(test)]
mod tests {
    use super::{sanitize_label, unique_label};
    use rsia_protocol::PeerId;
    use std::collections::BTreeSet;

    #[test]
    fn a_label_keeps_one_line_and_drops_brackets() {
        assert_eq!(
            sanitize_label(Some(" Ada\nLovelace [x] "), &PeerId::new("ou_1")),
            "Ada Lovelace x"
        );
    }

    #[test]
    fn a_missing_label_uses_the_peer_hash() {
        assert_eq!(sanitize_label(None, &PeerId::new("ou_abcd")), "Member2590");
        assert_eq!(
            sanitize_label(Some(" \n\t "), &PeerId::new("ou_abcd")),
            "Member2590"
        );
    }

    #[test]
    fn a_label_is_bounded_to_forty_characters() {
        let long: String = "x".repeat(60);
        let label = sanitize_label(Some(&long), &PeerId::new("ou_1"));
        assert_eq!(label.chars().count(), 40);
    }

    #[test]
    fn a_duplicate_gets_a_hash_suffix_within_the_limit() {
        let taken: BTreeSet<String> = ["Alice".to_string()].into();
        let unique = unique_label("Alice", &PeerId::new("ou_1"), &taken);
        assert_ne!(unique, "Alice");
        assert!(unique.starts_with("Alice-"), "{unique}");
        assert_eq!(unique.chars().count(), "Alice-".chars().count() + 4);

        let long: String = "x".repeat(40);
        let taken: BTreeSet<String> = [long.clone()].into();
        assert_eq!(
            unique_label(&long, &PeerId::new("ou_1"), &taken)
                .chars()
                .count(),
            40
        );
    }
}
