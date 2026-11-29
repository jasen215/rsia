//! Rule 19 token estimation (spec 35 §3, rule 19).
//!
//! The estimate is `ceil(ascii_chars / 4) + non_ascii_chars`: each ASCII
//! character counts toward the `/ 4` bucket, and every non-ASCII `char`
//! (code point `> 127`) counts as exactly one token. It never divides the
//! total character count by four alone, which under-counts CJK text by a
//! factor of several. Empty text is zero tokens.

/// Estimates the token count of `text` with the rule 19 ascii-aware formula.
#[must_use]
pub fn estimate_tokens(text: &str) -> usize {
    let (ascii, non_ascii) = char_counts(text);
    tokens_from_counts(ascii, non_ascii)
}

/// Counts `(ascii_chars, non_ascii_chars)` in one pass (spec 35 rule 19).
#[must_use]
pub(crate) fn char_counts(text: &str) -> (usize, usize) {
    text.chars()
        .fold((0usize, 0usize), |(ascii, non_ascii), c| {
            if c.is_ascii() {
                (ascii + 1, non_ascii)
            } else {
                (ascii, non_ascii + 1)
            }
        })
}

/// The rule-19 estimate from an already-counted `(ascii, non_ascii)` pair.
#[must_use]
pub(crate) fn tokens_from_counts(ascii: usize, non_ascii: usize) -> usize {
    ascii.div_ceil(4) + non_ascii
}

#[cfg(test)]
mod tests {
    use super::estimate_tokens;

    #[test]
    fn estimator_counts_ascii_and_non_ascii_separately() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("abcd"), 1);
        assert_eq!(estimate_tokens("abcde"), 2);
        assert_eq!(estimate_tokens("a中"), 2);
        assert_eq!(estimate_tokens("中文"), 2);
        assert_eq!(estimate_tokens("你好世界"), 4);
        for text in ["你好世界", "abc中文def", "漢字かな", "{}"] {
            assert!(estimate_tokens(text) >= text.chars().count().min(1));
        }
    }

    #[test]
    fn fixed_corpus_matches_the_rule_19_formula() {
        let cases = [
            ("plain ascii text", 4), // 16 ascii chars -> ceil(16/4)
            ("中文中文", 4),         // 4 non-ascii chars -> 4
            ("fn main() { 1 }", 4),  // 15 ascii -> ceil(15/4)
            (r#"{"a":1,"b":2}"#, 4), // 13 ascii -> 4
        ];
        for (text, want) in cases {
            assert_eq!(estimate_tokens(text), want, "{text}");
        }
    }
}
