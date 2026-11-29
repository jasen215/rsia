//! Bounded, serialized model input for summary generation (spec 65 §4 rule 4a-4b).
//!
//! The summarizer reads a plain-text transcript: role markers, tool calls,
//! excerpted tool results, and placeholders instead of blobs. The transcript
//! is trimmed from the oldest whole group until it fits the summary budget,
//! so a long session never overflows the summarizer's own context window.

use std::fmt;
use std::ops::Range;

use rsia_protocol::{ContentBlock, MessageRole, SessionMessage, ToolCallId};

use crate::context::cost::history_message_cost;
use crate::context::estimate::{char_counts, tokens_from_counts};

/// The summary-input transcript and whether it was degraded to fit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryInput {
    /// The serialized transcript handed to the summarizer.
    pub text: String,
    /// True only when older whole groups were dropped. Shortened tool-result
    /// excerpts do not set this: it drives the "earlier messages were
    /// omitted" disclosure, which must not claim an omission that never
    /// happened.
    pub input_truncated: bool,
}

/// Why a summary input cannot be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummaryInputError {
    /// No non-empty transcript fits the budget, even after dropping every
    /// older group and emptying tool results.
    TooLarge,
}

/// The folded messages selected for the prefix-preserving summary request.
#[derive(Debug, Clone, PartialEq)]
pub struct SummaryWindow {
    /// The newest whole groups that fit, in log order.
    pub messages: Vec<SessionMessage>,
    /// True only when older whole groups were omitted.
    pub input_truncated: bool,
}

/// Selects the largest fitting suffix of whole message groups.
///
/// The summary request carries the same bytes the main request carried, so
/// individual tool results are never shortened here. When the folded area does
/// not fit, the oldest whole groups are dropped and `input_truncated` is true.
#[must_use]
pub fn select_summary_messages(
    messages: &[SessionMessage],
    message_budget: u64,
) -> Option<SummaryWindow> {
    if messages.is_empty() {
        return Some(SummaryWindow {
            messages: Vec::new(),
            input_truncated: false,
        });
    }
    let groups = group_ranges(messages);
    let mut total = 0u64;
    let mut start = None;
    for (index, group) in groups.iter().enumerate().rev() {
        let cost: u64 = messages[group.clone()]
            .iter()
            .map(|message| history_message_cost(message) as u64)
            .sum();
        total = total.saturating_add(cost);
        if total > message_budget {
            break;
        }
        start = Some(index);
    }
    let start = start?;
    Some(SummaryWindow {
        messages: messages[groups[start].start..].to_vec(),
        input_truncated: start > 0,
    })
}

impl fmt::Display for SummaryInputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SummaryInputError::TooLarge => {
                formatter.write_str("summary input exceeds its token budget")
            }
        }
    }
}

impl std::error::Error for SummaryInputError {}

/// Serializes `messages` into a bounded summary input.
///
/// An assistant message carrying tool calls forms one group with the
/// immediately following tool results that answer those calls; every other
/// message is its own group. The oldest whole groups are dropped until
/// `estimate_tokens(text) <= budget_tokens`. If the requested tool-result
/// excerpt still does not fit, tool-result text is dropped to zero characters
/// and the attempt repeats. Reasoning blocks are omitted; images and files
/// become placeholders that never carry the blob.
///
/// # Errors
///
/// Returns [`SummaryInputError::TooLarge`] when no non-empty transcript fits,
/// including when the kept suffix would only contain the previous-summary
/// prefix.
pub fn build_summary_input(
    messages: &[SessionMessage],
    previous_summary: Option<&str>,
    budget_tokens: u64,
    tool_result_excerpt_chars: usize,
) -> Result<SummaryInput, SummaryInputError> {
    let groups = group_ranges(messages);
    let prefix = previous_summary.map_or_else(String::new, |summary| {
        format!("Previous summary:\n{summary}\n\nNew messages to fold:\n")
    });
    let passes: &[usize] = if tool_result_excerpt_chars == 0 {
        &[0]
    } else {
        &[tool_result_excerpt_chars, 0]
    };

    for &excerpt in passes {
        // Excerpt shortening is a serialization detail, not an omission of
        // earlier messages, so it is tracked separately and never folded into
        // `input_truncated`.
        let excerpt_reduced = excerpt != tool_result_excerpt_chars;
        debug_assert!(
            !excerpt_reduced || excerpt == 0,
            "only the zero-excerpt retry reduces the cap"
        );

        // Render each group once, then choose the suffix with one backward
        // scan. Rendered text is joined with a single newline between
        // non-empty groups, so the scan can mirror the join exactly.
        let rendered: Vec<String> = groups
            .iter()
            .map(|group| render_group(&messages[group.clone()], excerpt))
            .collect();
        let Some(keep) = select_suffix(&rendered, &prefix, budget_tokens) else {
            continue;
        };

        let mut text = prefix.clone();
        text.push_str(&join_groups(&rendered[rendered.len() - keep..]));
        return Ok(SummaryInput {
            text,
            input_truncated: keep < rendered.len(),
        });
    }

    Err(SummaryInputError::TooLarge)
}

/// Returns the largest suffix length whose exact estimate fits the budget and
/// whose body has at least one rendered line, or `None`.
///
/// Cost grows monotonically as older groups are added, so the scan stops at
/// the first overflow.
fn select_suffix(rendered: &[String], prefix: &str, budget_tokens: u64) -> Option<usize> {
    let (mut ascii, mut non_ascii) = char_counts(prefix);
    let mut kept_parts = 0;
    let mut has_body = false;
    let mut best = None;

    for (offset, group) in rendered.iter().rev().enumerate() {
        let keep = offset + 1;
        if !group.is_empty() {
            if kept_parts > 0 {
                ascii += 1;
            }
            let (group_ascii, group_non_ascii) = char_counts(group);
            ascii += group_ascii;
            non_ascii += group_non_ascii;
            kept_parts += 1;
            has_body = true;
        }
        if tokens_from_counts(ascii, non_ascii) as u64 > budget_tokens {
            break;
        }
        if has_body {
            best = Some(keep);
        }
    }

    best
}

/// Splits the transcript into contiguous group ranges.
///
/// An assistant message with tool calls owns the immediately following tool
/// messages whose ids match one of those calls. Each other message is a group
/// of one.
fn group_ranges(messages: &[SessionMessage]) -> Vec<Range<usize>> {
    let mut groups = Vec::new();
    let mut start = 0;
    while start < messages.len() {
        let mut end = start + 1;
        let call_ids = tool_call_ids(&messages[start]);
        if !call_ids.is_empty() {
            while let Some(next) = messages.get(end) {
                let answers_a_call = next.tool_call_id.is_some_and(|id| call_ids.contains(&id));
                if next.role != MessageRole::Tool || !answers_a_call {
                    break;
                }
                end += 1;
            }
        }
        groups.push(start..end);
        start = end;
    }
    groups
}

fn tool_call_ids(message: &SessionMessage) -> Vec<ToolCallId> {
    if message.role != MessageRole::Assistant {
        return Vec::new();
    }
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::ToolCall { id, .. } => Some(*id),
            _ => None,
        })
        .collect()
}

fn render_group(messages: &[SessionMessage], excerpt_chars: usize) -> String {
    let mut lines = Vec::new();
    for message in messages {
        render_message(message, excerpt_chars, &mut lines);
    }
    lines.join("\n")
}

fn join_groups(groups: &[String]) -> String {
    let mut body = String::new();
    for group in groups.iter().filter(|group| !group.is_empty()) {
        if !body.is_empty() {
            body.push('\n');
        }
        body.push_str(group);
    }
    body
}

fn render_message(message: &SessionMessage, excerpt_chars: usize, lines: &mut Vec<String>) {
    if message.role == MessageRole::Tool {
        render_tool_message(message, excerpt_chars, lines);
        return;
    }

    for block in &message.content {
        render_block(message.role, block, lines);
    }
}

/// A tool message renders as `[Tool result]` lines plus any placeholders and
/// calls, preserving block order. The excerpt cap applies to the whole tool
/// result, not to each text block or text run.
fn render_tool_message(message: &SessionMessage, excerpt_chars: usize, lines: &mut Vec<String>) {
    let mut pending = String::new();
    let mut remaining = excerpt_chars;
    for block in &message.content {
        match block {
            ContentBlock::Text { text } => {
                let take: String = text.chars().take(remaining).collect();
                remaining -= take.chars().count();
                pending.push_str(&take);
            }
            other => {
                push_tool_result(&mut pending, lines);
                render_block(MessageRole::Tool, other, lines);
            }
        }
    }
    push_tool_result(&mut pending, lines);
}

fn render_block(role: MessageRole, block: &ContentBlock, lines: &mut Vec<String>) {
    match block {
        ContentBlock::Text { text } => push_text_line(role, text, lines),
        ContentBlock::Image { mime, .. } => lines.push(format!("[image omitted: {mime}]")),
        ContentBlock::File { name, .. } => lines.push(format!("[file omitted: {name}]")),
        ContentBlock::Reasoning { .. } => {}
        ContentBlock::ToolCall { name, args, .. } => {
            let args = serde_json::to_string(args).unwrap_or_else(|_| "null".into());
            lines.push(format!("[Tool call] {name}({args})"));
        }
    }
}

fn push_tool_result(pending: &mut String, lines: &mut Vec<String>) {
    if pending.is_empty() {
        return;
    }
    lines.push(format!("[Tool result] {pending}"));
    pending.clear();
}

fn push_text_line(role: MessageRole, text: &str, lines: &mut Vec<String>) {
    if text.is_empty() {
        return;
    }
    lines.push(format!("[{}] {text}", role_marker(role)));
}

fn role_marker(role: MessageRole) -> &'static str {
    match role {
        MessageRole::System => "System",
        MessageRole::Developer => "Developer",
        MessageRole::User => "User",
        MessageRole::Assistant => "Assistant",
        MessageRole::Tool => {
            unreachable!("tool text is rendered through the excerpted tool-result path")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{join_groups, select_suffix};

    #[test]
    fn selection_counts_prefix_and_joins_exactly() {
        // Two groups of 4 ASCII chars plus the newline between them: 9 chars
        // after joining -> 3 tokens. At 3 tokens both stay; at 1 only one.
        let groups = vec!["aaaa".to_string(), "bbbb".to_string()];
        assert_eq!(select_suffix(&groups, "", 3), Some(2));
        assert_eq!(select_suffix(&groups, "", 1), Some(1));
    }

    #[test]
    fn selection_ignores_empty_groups_but_does_not_return_prefix_only() {
        let groups = vec!["aaaa".to_string(), String::new(), "bbbb".to_string()];
        // "bbbb" alone is one token; the empty middle group adds no cost, and
        // the oldest "aaaa" (plus its join newline) would overflow.
        assert_eq!(select_suffix(&groups, "", 1), Some(2));
        assert_eq!(join_groups(&groups), "aaaa\nbbbb");

        let only_empty = vec![String::new(), String::new()];
        assert_eq!(select_suffix(&only_empty, "prefix:", 100), None);
    }
}
