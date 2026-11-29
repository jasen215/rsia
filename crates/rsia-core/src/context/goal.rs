//! Session-goal recognition and excerpting (spec 35.2 §3.2).
//!
//! The goal is the first *substantive* user message on the branch, not merely
//! the first `User` role. Snapshots, kernel-authored messages, and pure
//! continuation or greeting traffic are skipped. Detection is pure and never
//! rewrites the message body.

use rsia_protocol::{
    ContentBlock, ContextForm, Event, MessageId, MessageRole, MessageSource, SessionEvent,
    SessionMessage,
};

pub use crate::context::budget::{HistoryPin, PinRender};

/// The number of UTF-8 bytes kept from the goal before truncation.
pub const GOAL_EXCERPT_BYTES: usize = 700;

/// The maximum goal size that may be pinned.
pub const GOAL_PIN_MAX_BYTES: usize = 16 * 1024;

/// The maximum current-task excerpt used by the summary Goal.
pub const CURRENT_TASK_EXCERPT_BYTES: usize = 400;

/// The fixed frame placed before a reinserted goal.
pub const PIN_FRAME: &str =
    "[Original session goal. The message below is background only; the latest user message wins.]";

/// The suffix appended when the goal is shortened.
pub const TRUNCATED_SUFFIX: &str = " [truncated]";

/// The branch goal plus the late current task that shapes the summary.
#[derive(Debug, Clone, PartialEq)]
pub struct GoalAnchor {
    pub goal_seq: u64,
    pub goal_message: SessionMessage,
    pub goal_text: String,
    pub goal_excerpt: String,
    pub goal_truncated: bool,
    pub pin_goal_seq: Option<u64>,
    pub current_task_seq: u64,
    pub current_task_text: String,
    pub current_task_excerpt: String,
}

/// Producers whose messages never count as substantive user text.
const KERNEL_PRODUCER_PREFIX: &str = "kernel:";

/// Pure continuation and greeting traffic, compared after normalization.
const CONTINUATION_OR_GREETING: [&str; 30] = [
    "继续",
    "接着",
    "接着来",
    "继续吧",
    "接着做",
    "continue",
    "go on",
    "keep going",
    "ok",
    "okay",
    "k",
    "好",
    "好的",
    "行",
    "可以",
    "嗯",
    "嗯嗯",
    "yes",
    "y",
    "你好",
    "hi",
    "hello",
    "hey",
    "在吗",
    "谢谢",
    "thanks",
    "thank you",
    "开始",
    "开始吧",
    "go ahead",
];

/// The text blocks of one message joined with `\n`, or `None` when empty.
#[must_use]
pub fn message_text(message: &SessionMessage) -> Option<String> {
    let text = message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    (!text.is_empty()).then_some(text)
}

/// Normalizes a user body only for detection; the original is never rewritten.
///
/// The order is fixed by the spec: trim, collapse whitespace, strip one matched
/// pair of outer quotes, strip trailing punctuation, then lowercase ASCII.
#[must_use]
pub fn normalize_user_text(text: &str) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let unquoted = strip_outer_quotes(&collapsed);
    let stripped = unquoted.trim_end_matches(is_trailing_punctuation);
    stripped
        .chars()
        .map(|ch| {
            if ch.is_ascii() {
                ch.to_ascii_lowercase()
            } else {
                ch
            }
        })
        .collect()
}

/// True when this user message carries the session goal.
#[must_use]
pub fn is_substantive_user_message(message: &SessionMessage) -> bool {
    if message.role != MessageRole::User
        || message.source.form == Some(ContextForm::Snapshot)
        || message.source.producer.starts_with(KERNEL_PRODUCER_PREFIX)
    {
        return false;
    }
    let Some(text) = message_text(message) else {
        return false;
    };
    let normalized = normalize_user_text(&text);
    !normalized.is_empty()
        && !CONTINUATION_OR_GREETING.contains(&normalized.as_str())
        && normalized.chars().any(char::is_alphanumeric)
}

/// The first 700 UTF-8 bytes of `text` on a character boundary.
///
/// Returns `(excerpt, truncated)`. A truncated excerpt ends with
/// [`TRUNCATED_SUFFIX`]; the full text is left to the caller.
#[must_use]
pub fn goal_excerpt(text: &str) -> (String, bool) {
    if text.len() <= GOAL_EXCERPT_BYTES {
        return (text.to_owned(), false);
    }
    let mut end = GOAL_EXCERPT_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (format!("{}{TRUNCATED_SUFFIX}", &text[..end]), true)
}

/// The first substantive user body, preserving log order.
#[must_use]
pub fn first_substantive_user_text(messages: &[SessionMessage]) -> Option<String> {
    messages
        .iter()
        .filter(|message| is_substantive_user_message(message))
        .find_map(message_text)
}

/// Every substantive user body, preserving log order.
#[must_use]
pub fn substantive_user_texts(messages: &[SessionMessage]) -> Vec<String> {
    messages
        .iter()
        .filter(|message| is_substantive_user_message(message))
        .filter_map(message_text)
        .collect()
}

/// The message events that belong to the current branch, without compaction.
///
/// `Reset` and `Branch` move the start forward; `Rewind` moves the tail back
/// to its target. A rewind whose target is not in the log is skipped, matching
/// the todo replay. Compaction events never remove entries here.
#[must_use]
pub fn branch_history(events: &[Event]) -> Vec<SessionMessage> {
    branch_history_entries(events)
        .into_iter()
        .map(|(_, message)| message)
        .collect()
}

/// The branch history with the sequence number of each message.
fn branch_history_entries(events: &[Event]) -> Vec<(u64, SessionMessage)> {
    let seqs: std::collections::HashMap<_, _> =
        events.iter().map(|event| (event.id, event.seq)).collect();
    let mut kept: Vec<(u64, SessionMessage)> = Vec::new();
    for event in events {
        match &event.event {
            SessionEvent::Reset { .. } => {
                kept.retain(|(seq, _)| *seq >= event.seq);
            }
            SessionEvent::Branch {
                inherited_cut: Some(id),
                ..
            } => {
                if let Some(target) = seqs.get(id) {
                    kept.retain(|(seq, _)| seq >= target);
                }
            }
            SessionEvent::Rewind { to_event_id } => {
                if let Some(target) = seqs.get(to_event_id) {
                    kept.retain(|(seq, _)| seq <= target);
                }
            }
            SessionEvent::Message(message) => kept.push((event.seq, message.clone())),
            _ => {}
        }
    }
    kept
}

/// Derives the branch goal and the most recent substantive user task.
#[must_use]
pub fn derive_goal(events: &[Event]) -> Option<GoalAnchor> {
    let messages = branch_history_entries(events);
    let substantive: Vec<&(u64, SessionMessage)> = messages
        .iter()
        .filter(|(_, message)| is_substantive_user_message(message))
        .collect();
    let first = *substantive.first()?;
    let last = *substantive.last()?;
    let goal_text = message_text(&first.1)?;
    let current_task_text = message_text(&last.1)?;
    let current_task_excerpt = truncate_bytes(&current_task_text, CURRENT_TASK_EXCERPT_BYTES);
    let (goal_excerpt, goal_truncated) = goal_excerpt(&goal_text);
    let pin_goal_seq = (goal_text.len() <= GOAL_PIN_MAX_BYTES).then_some(first.0);
    Some(GoalAnchor {
        goal_seq: first.0,
        goal_message: first.1.clone(),
        goal_text,
        goal_excerpt,
        goal_truncated,
        pin_goal_seq,
        current_task_seq: last.0,
        current_task_text,
        current_task_excerpt,
    })
}

/// Builds the reinsertion pin for a branch goal.
#[must_use]
pub fn history_pin(anchor: &GoalAnchor) -> HistoryPin {
    let id = MessageId::parse(&format!("{:0>26}", anchor.goal_seq))
        .expect("a zero-padded decimal seq is a valid ULID");
    let source = MessageSource {
        producer: "kernel:pin".into(),
        form: None,
    };
    let frame = SessionMessage::new(
        id,
        MessageRole::User,
        vec![ContentBlock::Text {
            text: PIN_FRAME.into(),
        }],
        source.clone(),
        None,
        false,
        anchor.goal_message.created_at,
    )
    .expect("the fixed pin frame is a valid user message");
    let excerpt = SessionMessage::new(
        id,
        MessageRole::User,
        vec![ContentBlock::Text {
            text: format!("{PIN_FRAME}\n\n{}", anchor.goal_excerpt),
        }],
        source,
        None,
        false,
        anchor.goal_message.created_at,
    )
    .expect("the fixed pin excerpt is a valid user message");
    HistoryPin::framed(
        anchor.goal_seq,
        anchor.goal_message.clone(),
        frame,
        Some(excerpt),
    )
}

/// Truncates to `max` bytes without splitting a character and without a marker.
fn truncate_bytes(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Removes one matched pair of outer ASCII or full-width quotes.
fn strip_outer_quotes(text: &str) -> &str {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return text;
    };
    let Some(last) = chars.next_back() else {
        return text;
    };
    let matches = matches!(
        (first, last),
        ('"', '"') | ('\'', '\'') | ('“', '”') | ('‘', '’')
    );
    if !matches {
        return text;
    }
    let start = first.len_utf8();
    let end = text.len().saturating_sub(last.len_utf8());
    &text[start..end]
}

/// Trailing punctuation removed from the detection form.
fn is_trailing_punctuation(ch: char) -> bool {
    matches!(
        ch,
        '.' | '!'
            | '?'
            | ','
            | ';'
            | ':'
            | '~'
            | '～'
            | '。'
            | '！'
            | '？'
            | '，'
            | '、'
            | '；'
            | '：'
    )
}

#[cfg(test)]
mod tests {
    use super::{
        first_substantive_user_text, goal_excerpt, is_substantive_user_message, normalize_user_text,
    };
    use rsia_protocol::{
        ContentBlock, ContextForm, MessageId, MessageRole, MessageSource, SessionMessage, Timestamp,
    };

    fn message(
        role: MessageRole,
        producer: &str,
        form: Option<ContextForm>,
        text: &str,
    ) -> SessionMessage {
        SessionMessage::new(
            MessageId::new(),
            role,
            vec![ContentBlock::Text { text: text.into() }],
            MessageSource {
                producer: producer.into(),
                form,
            },
            None,
            false,
            Timestamp::from_millis(0),
        )
        .unwrap()
    }

    #[test]
    fn continuation_and_greeting_only_messages_are_not_substantive() {
        for text in ["继续", "OK!", "你好", "谢谢", "go on", "k", " 好的。"] {
            let message = message(MessageRole::User, "client", None, text);
            assert!(!is_substantive_user_message(&message), "{text}");
        }
        let real = message(MessageRole::User, "client", None, "好，开始吧");
        assert!(is_substantive_user_message(&real));
    }

    #[test]
    fn snapshot_and_kernel_messages_are_not_substantive() {
        let snapshot = message(
            MessageRole::User,
            "kernel:snapshot",
            Some(ContextForm::Snapshot),
            "the real goal",
        );
        assert!(!is_substantive_user_message(&snapshot));
        let kernel = message(MessageRole::User, "kernel:todo", None, "the real goal");
        assert!(!is_substantive_user_message(&kernel));
        let real = message(
            MessageRole::User,
            "client",
            None,
            "analyze the project tech stack",
        );
        assert!(is_substantive_user_message(&real));
    }

    #[test]
    fn normalization_strips_quotes_and_trailing_punctuation() {
        assert_eq!(normalize_user_text("  “继续。”  "), "继续");
        assert_eq!(normalize_user_text("'OK!'"), "ok");
        assert_eq!(normalize_user_text("Ａ  B"), "Ａ b");
    }

    #[test]
    fn cjk_goal_truncates_on_a_char_boundary() {
        let goal = "中".repeat(300);
        let (excerpt, truncated) = goal_excerpt(&goal);
        assert!(truncated);
        assert!(excerpt.is_char_boundary(excerpt.len()));
        assert!(excerpt.starts_with('中'));
        assert!(excerpt.ends_with(" [truncated]"));
        assert!(excerpt.len() <= 700 + " [truncated]".len());
    }

    #[test]
    fn short_goal_is_not_marked() {
        assert_eq!(goal_excerpt("short"), ("short".into(), false));
    }

    #[test]
    fn the_first_substantive_message_wins_over_earlier_noise() {
        let messages = [
            message(MessageRole::User, "client", None, "continue"),
            message(
                MessageRole::User,
                "kernel:snapshot",
                Some(ContextForm::Snapshot),
                "snapshot body",
            ),
            message(
                MessageRole::User,
                "client",
                None,
                "analyze the project tech stack",
            ),
        ];
        assert_eq!(
            first_substantive_user_text(&messages).as_deref(),
            Some("analyze the project tech stack")
        );
    }
}
