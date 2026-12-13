//! Lossy UTF-8 decoding with a raw-byte offset map.
//!
//! Truncation keeps a window of the *decoded* text. Accounting, however,
//! reports raw bytes (`bytes_kept_raw`). The offset map turns a decoded byte
//! range back into the raw bytes that produced it, including the invalid bytes
//! replaced by one `U+FFFD`.

use std::ops::Range;

/// Decoded text plus the raw-byte origin of every decoded byte.
pub(crate) struct Decoded {
    /// The lossily decoded text.
    pub(crate) text: String,
    /// Whether any invalid UTF-8 byte sequence was replaced.
    pub(crate) lossy: bool,
    /// `raw_offsets[i]` is the raw offset of decoded byte `i`;
    /// `raw_offsets[text.len()]` is `raw.len()`.
    pub(crate) raw_offsets: Vec<usize>,
}

impl Decoded {
    /// Raw byte length backing the decoded byte range `dec`.
    pub(crate) fn raw_len_for(&self, dec: Range<usize>) -> usize {
        self.raw_offsets[dec.end] - self.raw_offsets[dec.start]
    }
}

/// Remove a leading UTF-8 continuation prefix left by a bounded tail cut.
///
/// A tail window can start in the middle of a multi-byte character. Decoding
/// that byte would emit `U+FFFD` for content the caller intentionally dropped,
/// so the incomplete prefix is removed first.
#[must_use]
pub(crate) fn trim_partial_utf8_prefix(raw: &[u8]) -> &[u8] {
    let start = raw
        .iter()
        .position(|byte| byte & 0b1100_0000 != 0b1000_0000)
        .unwrap_or(raw.len());
    &raw[start..]
}

/// Decode `raw`, replacing each invalid sequence with `U+FFFD`.
pub(crate) fn decode(raw: &[u8]) -> Decoded {
    let mut text = String::with_capacity(raw.len());
    let mut raw_offsets = Vec::with_capacity(raw.len() + 1);
    let mut lossy = false;
    let mut pos = 0;

    for chunk in raw.utf8_chunks() {
        let valid = chunk.valid();
        if !valid.is_empty() {
            text.push_str(valid);
            raw_offsets.extend(pos..pos + valid.len());
            pos += valid.len();
        }

        let invalid = chunk.invalid();
        if !invalid.is_empty() {
            lossy = true;
            // One replacement character (3 bytes) stands in for the whole
            // invalid sequence; every replacement byte maps to its start.
            text.push('\u{fffd}');
            raw_offsets.extend([pos, pos, pos]);
            pos += invalid.len();
        }
    }

    raw_offsets.push(pos);
    debug_assert_eq!(pos, raw.len());

    Decoded {
        text,
        lossy,
        raw_offsets,
    }
}
