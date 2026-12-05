//! Line formatting shared by both log sinks.
//!
//! The daemon writes one physical line per record. Text that came from a
//! provider, a tool, or an error is untrusted, so line breaks and control
//! characters are escaped before the line is assembled. Escaped text longer
//! than `LOG_TEXT_MAX_BYTES` is cut at a character boundary and then marked
//! with ` ...truncated`, so the marker can extend past the cap.

use crate::log::{LOG_TEXT_MAX_BYTES, LogLevel, LogScope};
use rsia_storage::log_record::LogRecord;
use std::fmt::Write;

/// The suffix appended when a text field exceeds the byte cap.
const TRUNCATED: &str = " ...truncated";

/// Escape line breaks and control characters, then cap the byte length.
pub(crate) fn sanitize(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\r' => escaped.push_str("\\r"),
            '\n' => escaped.push_str("\\n"),
            '\t' => escaped.push_str("\\t"),
            other => {
                let code = other as u32;
                if code <= 0x1f || (0x7f..=0x9f).contains(&code) {
                    let _ = write!(escaped, "\\x{code:02x}");
                } else {
                    escaped.push(other);
                }
            }
        }
    }
    if escaped.len() > LOG_TEXT_MAX_BYTES {
        let mut end = LOG_TEXT_MAX_BYTES;
        while !escaped.is_char_boundary(end) {
            end -= 1;
        }
        escaped.truncate(end);
        escaped.push_str(TRUNCATED);
    }
    escaped
}

/// The scope token: `-`, or the known keys joined by commas.
pub(crate) fn scope_token(scope: LogScope) -> String {
    let mut parts = Vec::new();
    if let Some(conn) = scope.conn {
        parts.push(format!("conn={conn}"));
    }
    if let Some(session) = scope.session {
        parts.push(format!("session={session}"));
    }
    if let Some(turn) = scope.turn {
        parts.push(format!("turn={turn}"));
    }
    if parts.is_empty() {
        "-".to_owned()
    } else {
        parts.join(",")
    }
}

/// The text body of a bridged event: message, target, then sorted fields.
pub(crate) fn bridge_text(record: &LogRecord) -> String {
    let mut text = format!("{} target={}", record.message, record.category);
    let Some(fields) = record.fields.as_object() else {
        return text;
    };
    let mut entries: Vec<_> = fields.iter().collect();
    entries.sort_by(|left, right| left.0.cmp(right.0));
    for (key, value) in entries {
        text.push(' ');
        text.push_str(key);
        text.push('=');
        match value {
            serde_json::Value::String(value) => text.push_str(value),
            other => text.push_str(&other.to_string()),
        }
    }
    text
}

/// One complete line, including the trailing newline.
pub(crate) fn format_line(stamp: u128, level: LogLevel, scope: LogScope, text: &str) -> String {
    format!("{stamp} {} {} {text}\n", level.as_str(), scope_token(scope))
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{LogSource, SessionId, TurnId};
    use rsia_storage::log_record::LogRecord;

    use super::{bridge_text, format_line, sanitize, scope_token};
    use crate::log::{LOG_TEXT_MAX_BYTES, LogLevel, LogScope};

    #[test]
    fn a_newline_tab_and_escape_never_start_a_second_line() {
        let text = sanitize("a\nb\tc\u{1b}[31m");
        assert_eq!(text, "a\\nb\\tc\\x1b[31m");
        assert_eq!(text.lines().count(), 1);
    }

    #[test]
    fn c0_del_and_c1_are_escaped_with_two_lowercase_hex_digits() {
        assert_eq!(sanitize("a\u{0}b\u{7f}c\u{9b}d"), "a\\x00b\\x7fc\\x9bd");
    }

    #[test]
    fn long_text_is_truncated_on_a_utf8_boundary() {
        let text = sanitize(&"é".repeat(5000));
        assert!(text.ends_with(" ...truncated"), "{}", text.len());
        assert!(text.len() <= LOG_TEXT_MAX_BYTES + " ...truncated".len());
        let body = text.strip_suffix(" ...truncated").expect("marker");
        assert!(body.is_char_boundary(body.len()));
    }

    #[test]
    fn an_empty_scope_is_a_dash() {
        assert_eq!(scope_token(LogScope::default()), "-");
    }

    #[test]
    fn a_known_scope_uses_the_fixed_key_order() {
        let session = SessionId::new();
        let turn = TurnId::new();
        assert_eq!(
            scope_token(LogScope {
                conn: Some(4),
                session: Some(session),
                turn: Some(turn),
            }),
            format!("conn=4,session={session},turn={turn}")
        );
        assert_eq!(
            scope_token(LogScope {
                conn: None,
                session: Some(session),
                turn: Some(turn),
            }),
            format!("session={session},turn={turn}")
        );
    }

    #[test]
    fn a_formatted_line_has_exactly_one_scope_token_and_one_newline() {
        let line = format_line(
            1_793_784_327_356,
            LogLevel::Warn,
            LogScope {
                conn: Some(4),
                session: None,
                turn: None,
            },
            "turn notification dropped",
        );
        assert_eq!(
            line,
            "1793784327356 warn conn=4 turn notification dropped\n"
        );
        assert!(line.matches(' ').count() >= 3);
        assert!(line.ends_with('\n'));
    }

    #[test]
    fn bridge_text_sorts_fields_and_renders_strings_raw() {
        let record = LogRecord::new(LogLevel::Info, LogSource::Kernel, "a::b", "hello")
            .field("z", "raw")
            .field("n", 3)
            .field("arr", serde_json::json!([1, 2]))
            .field("flag", true);
        assert_eq!(
            bridge_text(&record),
            "hello target=a::b arr=[1,2] flag=true n=3 z=raw"
        );
    }

    #[test]
    fn bridge_text_without_fields_is_message_and_target_only() {
        let record = LogRecord::new(LogLevel::Info, LogSource::Kernel, "a::b", "hello");
        assert_eq!(bridge_text(&record), "hello target=a::b");
    }
}
