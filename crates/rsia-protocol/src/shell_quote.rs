//! POSIX shell word quoting shared by the CLI, the TUI, and the core shell
//! display (spec 307 §2.1).
//!
//! A word made only of safe characters is printed verbatim; anything else is
//! wrapped in single quotes, with an embedded `'` written as `'\''`. The
//! result is safe to copy into a POSIX shell and parses back to the same
//! word.

/// Quote one shell word so a copied command parses back to the same word.
#[must_use]
pub fn quote_word(word: &str) -> String {
    let safe = !word.is_empty()
        && word.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '-' | '_' | '.' | '/' | ':' | '=' | '@' | '+' | ',')
        });
    if safe {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::quote_word;

    #[test]
    fn quote_word_keeps_safe_words_and_single_quotes_the_rest() {
        for safe in ["cargo", "/repo/a", "x=1", "a@b+c,d:e", "-_-"] {
            assert_eq!(quote_word(safe), safe);
        }
        assert_eq!(quote_word("my script"), "'my script'");
        assert_eq!(quote_word("it's"), "'it'\\''s'");
        assert_eq!(quote_word(""), "''");
        for unsafe_word in ["a;b", "$(touch x)", "a\"b", "*", "a b"] {
            let quoted = quote_word(unsafe_word);
            assert!(quoted.starts_with('\''), "{unsafe_word}");
            assert!(quoted.ends_with('\''), "{unsafe_word}");
        }
    }
}
