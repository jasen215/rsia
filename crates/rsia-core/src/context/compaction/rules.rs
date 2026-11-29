//! Deterministic rule summary fallback (spec 65 §4g).
//!
//! When the model summary is rejected, too long, or unavailable, compaction
//! still needs a bounded, self-contained record. This module assembles one from
//! already-processed messages, active todos, and the previous summary. It is
//! pure and deterministic: the same input always yields the same bytes, and it
//! never reads raw or unredacted content.

use rsia_protocol::{ContentBlock, SessionMessage};

use crate::context::estimate::{estimate_tokens, tokens_from_counts};
use crate::context::goal::substantive_user_texts;
use crate::todo::{TodoItem, TodoStatus};

use super::summary::{
    SUMMARY_HEADINGS, goal_body, has_heading, merge_user_messages, redact_summary,
};

/// The critical-context line used when redaction cannot be guaranteed.
const REDACTION_UNAVAILABLE: &str = "[redaction unavailable]";

/// The summary sections owned by the active todo projection.
const TODO_OWNED_HEADINGS: [&str; 2] = ["Progress", "Next Steps"];

/// The inputs to the rule summary.
#[derive(Debug, Clone, Copy)]
pub struct RuleSummaryInput<'a> {
    /// The already-processed messages being folded, oldest first.
    pub messages: &'a [SessionMessage],
    /// The active projection, in list order.
    pub active_todos: &'a [TodoItem],
    /// The original request excerpt, already truncated to its byte ceiling.
    pub goal_excerpt: &'a str,
    /// The most recent substantive task, when it differs from the goal.
    pub current_task: Option<&'a str>,
    /// An earlier compaction's summary, carried forward except for the
    /// todo-owned sections, which the active projection re-renders.
    pub previous_summary: Option<&'a str>,
    /// Maximum output length in UTF-8 bytes.
    pub max_bytes: usize,
    /// Maximum output length under the rule-19 estimator.
    pub max_tokens: u64,
}

/// Builds the deterministic fallback summary and truncates it to both limits.
///
/// Sections, in order: the goal excerpt, the substantive user messages, the
/// last three user messages verbatim as constraints, in-progress todos as
/// progress, pending todos as next steps, and tool names, file paths, and the
/// previous summary as critical context. A section with no source content is
/// still emitted, so the output keeps the fixed structure.
///
/// A kernel-produced todo follow-up is not user text, so it never becomes the
/// goal or a constraint. The previous summary's Progress and Next Steps
/// sections are dropped by [`strip_stale_todo_sections`] before it is carried,
/// because the fresh active projection re-renders them.
///
/// Every section body is passed through the fixed [`redact_summary`] policy
/// before it is measured and truncated, so the byte and token ceilings count
/// the redacted text. If that policy cannot be applied, the function returns a
/// heading-only summary carrying [`REDACTION_UNAVAILABLE`] in its critical
/// context rather than risk writing an unredacted body.
///
/// All seven heading lines always survive. Bodies are truncated in section order
/// on a sentence or `char` boundary, and the previous-summary tail is allocated
/// last, so it is the first content dropped when the ceiling is tight.
#[must_use]
pub fn rule_summary(input: &RuleSummaryInput<'_>) -> String {
    let user_texts = substantive_user_texts(input.messages);

    let excerpt = if input.goal_excerpt.is_empty() {
        user_texts.last().cloned().unwrap_or_default()
    } else {
        input.goal_excerpt.to_owned()
    };
    let goal = goal_body(&excerpt, input.current_task);
    let all_users = merge_user_messages(
        input.previous_summary,
        &substantive_user_texts(input.messages),
        input.max_bytes,
        input.max_tokens,
    );
    let constraints = user_texts
        .iter()
        .rev()
        .take(3)
        .rev()
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");

    let progress = render_todos(input.active_todos, TodoStatus::InProgress);
    let next_steps = render_todos(input.active_todos, TodoStatus::Pending);

    let (tools, paths) = tool_facts(input.messages);
    let mut critical = Vec::new();
    if !tools.is_empty() {
        critical.push(format!("Tools: {}", tools.join(", ")));
    }
    if !paths.is_empty() {
        critical.push(format!("Files: {}", paths.join(", ")));
    }
    let critical = critical.join("\n");

    let mut bodies = [
        goal,
        all_users,
        constraints,
        progress,
        String::new(),
        next_steps,
        critical,
    ];
    let mut previous = input
        .previous_summary
        .filter(|text| !text.is_empty())
        .map(strip_stale_todo_sections)
        .filter(|text| !text.is_empty())
        .map(|text| format!("Previous summary:\n{text}"));

    for body in bodies.iter_mut().filter(|body| !body.is_empty()) {
        match redact_summary(body) {
            Ok(redacted) => *body = redacted,
            Err(_) => return redaction_fallback(),
        }
    }
    if let Some(tail) = &previous {
        match redact_summary(tail) {
            Ok(redacted) => previous = Some(redacted),
            Err(_) => return redaction_fallback(),
        }
    }

    let mut budget = Budget::new(input.max_bytes, input.max_tokens);
    let sections: [String; 7] = std::array::from_fn(|index| {
        // The previous summary shares the critical-context section and is
        // allocated last, after every other body.
        if index == SUMMARY_HEADINGS.len() - 1 {
            let facts = budget.take(&bodies[index]);
            match &previous {
                Some(tail) => {
                    let candidate = if facts.is_empty() {
                        tail.clone()
                    } else {
                        format!("\n{tail}")
                    };
                    format!("{facts}{}", budget.take(&candidate))
                }
                None => facts,
            }
        } else {
            budget.take(&bodies[index])
        }
    });

    assemble(&sections)
}

/// Drop the two todo-owned sections from a previous summary. The fresh
/// `active_todos` re-renders them, so carrying the old bodies forward would
/// stack a second list after every compaction (spec 57 rule 5, AC-11).
#[must_use]
pub fn strip_stale_todo_sections(summary: &str) -> String {
    let mut kept = String::new();
    let mut skipping = false;
    for line in summary.lines() {
        if let Some(heading) = SUMMARY_HEADINGS
            .iter()
            .copied()
            .find(|heading| has_heading(line, heading))
        {
            skipping = TODO_OWNED_HEADINGS.contains(&heading);
        }
        if !skipping {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    kept.trim_end().to_owned()
}

/// Heading-only summary used when redaction cannot be guaranteed.
fn redaction_fallback() -> String {
    let bodies: [String; 7] = std::array::from_fn(|index| {
        if SUMMARY_HEADINGS[index] == "Critical Context" {
            REDACTION_UNAVAILABLE.to_owned()
        } else {
            String::new()
        }
    });
    assemble(&bodies)
}

/// Joins headings and bodies exactly as the final summary is written.
fn assemble(bodies: &[String; 7]) -> String {
    let mut out = String::new();
    for (heading, body) in SUMMARY_HEADINGS.into_iter().zip(bodies) {
        out.push_str("## ");
        out.push_str(heading);
        out.push('\n');
        if !body.is_empty() {
            out.push_str(body);
            out.push('\n');
        }
    }
    out.trim_end().to_owned()
}

/// The remaining byte and token budget for section bodies.
struct Budget {
    bytes: usize,
    tokens: u64,
}

impl Budget {
    /// Reserves the fixed heading lines and their line breaks.
    fn new(max_bytes: usize, max_tokens: u64) -> Self {
        let headings: String = SUMMARY_HEADINGS
            .iter()
            .map(|heading| format!("## {heading}\n"))
            .collect();
        Self {
            bytes: max_bytes.saturating_sub(headings.len()),
            tokens: max_tokens.saturating_sub(estimate_tokens(&headings) as u64),
        }
    }

    /// Truncates `body` to the remaining budget and consumes what it used,
    /// including the newline that follows a non-empty body.
    fn take(&mut self, body: &str) -> String {
        if body.is_empty() || self.bytes == 0 || self.tokens == 0 {
            return String::new();
        }
        // Reserve one byte for the newline that follows the body, so the
        // assembled output never exceeds the ceiling by a chunk boundary.
        let body_bytes = self.bytes.saturating_sub(1);
        let mut candidate = truncate_to_limits(&format!("{body}\n"), body_bytes, self.tokens);
        if candidate.ends_with('\n') {
            candidate.pop();
        }
        if candidate.is_empty() {
            return candidate;
        }
        let used = format!("{candidate}\n");
        self.bytes = self.bytes.saturating_sub(used.len());
        self.tokens = self.tokens.saturating_sub(estimate_tokens(&used) as u64);
        candidate
    }
}

/// Renders active todos with `status` as `- [status] content`.
fn render_todos(todos: &[TodoItem], status: TodoStatus) -> String {
    todos
        .iter()
        .filter(|todo| todo.status == status)
        .map(|todo| format!("- [{}] {}", todo.status.as_str(), todo.content))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Collects tool names and file paths in first-appearance order, de-duplicated.
///
/// The path argument precedence is `args.path`, then `args.file_path`, so a
/// tool that carries both is recorded once under its primary path argument.
fn tool_facts(messages: &[SessionMessage]) -> (Vec<String>, Vec<String>) {
    let mut tools = Vec::new();
    let mut paths = Vec::new();
    for message in messages {
        for block in &message.content {
            let ContentBlock::ToolCall { name, args, .. } = block else {
                continue;
            };
            push_unique(&mut tools, name);
            if let Some(path) = args
                .get("path")
                .or_else(|| args.get("file_path"))
                .and_then(|value| value.as_str())
            {
                push_unique(&mut paths, path);
            }
        }
    }
    (tools, paths)
}

/// Pushes `value` when non-empty and not already present.
fn push_unique(target: &mut Vec<String>, value: &str) {
    if !value.is_empty() && !target.iter().any(|seen| seen == value) {
        target.push(value.to_owned());
    }
}

/// Truncates `text` to both limits, preferring a complete sentence.
///
/// The forward scan keeps the longest prefix that fits both ceilings. The
/// result then ends at the last sentence terminator inside that prefix; if
/// there is none, it ends at the prefix's `char` boundary. A `.` that is not
/// followed by whitespace or the prefix end is treated as part of a token such
/// as a file name, not as a sentence end, so paths are never cut at their
/// extension dot.
fn truncate_to_limits(text: &str, max_bytes: usize, max_tokens: u64) -> String {
    if text.len() <= max_bytes && estimate_tokens(text) as u64 <= max_tokens {
        return text.to_owned();
    }

    let mut ascii = 0;
    let mut non_ascii = 0;
    let mut end = 0;
    for (index, ch) in text.char_indices() {
        let next_end = index + ch.len_utf8();
        let next = if ch.is_ascii() {
            (ascii + 1, non_ascii)
        } else {
            (ascii, non_ascii + 1)
        };
        if next_end > max_bytes || tokens_from_counts(next.0, next.1) as u64 > max_tokens {
            break;
        }
        ascii = next.0;
        non_ascii = next.1;
        end = next_end;
    }

    let prefix = &text[..end];
    if let Some((cut, terminator)) = prefix
        .char_indices()
        .rev()
        .find(|(cut, ch)| is_sentence_end(prefix, *cut, *ch))
    {
        return prefix[..cut + terminator.len_utf8()].to_owned();
    }
    prefix.trim_end().to_owned()
}

/// True when `ch` at `cut` ends a sentence inside `prefix`.
///
/// Full stops are ambiguous: `src/main.rs` contains one that does not end a
/// sentence. A `.` counts only when it is followed by whitespace or ends the
/// prefix. CJK and other punctuation are unambiguous.
fn is_sentence_end(prefix: &str, cut: usize, ch: char) -> bool {
    match ch {
        '.' => prefix
            .get(cut + 1..)
            .and_then(|rest| rest.chars().next())
            .is_none_or(char::is_whitespace),
        '。' | '!' | '?' | '！' | '？' => true,
        _ => false,
    }
}
