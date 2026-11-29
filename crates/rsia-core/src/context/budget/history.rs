//! Old-first whole-group history planning (spec 35 rule 3, AC-23).
//!
//! History entries already carry the processed tool-result view written at
//! result time (p46), so planning never rewrites text: `mandatory_tail_tokens`
//! and `plan_history` decide which whole groups survive a budget. The mandatory
//! tail (last `User`, last `System`, first unclosed tool chain) is always kept,
//! and earlier groups are admitted from newest to oldest while the next whole
//! group still fits.

use rsia_extension::SegmentKind;
use rsia_protocol::{ContentBlock, MessageRole, SeqRange, SessionMessage, ToolCallId};

use crate::context::budget::error::{BudgetShortfall, ContextBudgetError};
use crate::context::budget::types::HistoryEntry;
use crate::context::cost::history_message_cost;
use crate::context::records::{TruncationReason, TruncationRecord};

/// The outbound view of the History channel after truncation and selection.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct HistoryPlan {
    /// The kept entries in ascending `seq` order.
    pub kept: Vec<HistoryEntry>,
    /// The token cost of every kept message.
    pub tokens: usize,
    /// The token cost of the kept `Tool` messages alone.
    pub tool_result_tokens: usize,
    /// The truncation records produced by the selection (the `History` channel
    /// drop).
    pub records: Vec<TruncationRecord>,
}

/// A contiguous run of entries kept or dropped as a unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Group {
    /// Index of the first entry in the group.
    start: usize,
    /// Index of the last entry in the group, inclusive.
    end: usize,
    /// Whether the group's assistant tool calls are unanswered at its end.
    unclosed: bool,
}

/// The tool-call ids carried by an assistant message, or none for other roles.
fn assistant_calls(message: &SessionMessage) -> Vec<ToolCallId> {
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

/// Splits `entries` into whole-drop groups (spec 35 rule 3).
///
/// A non-assistant entry (and an assistant without tool calls) is a one-element
/// group. An assistant entry carrying tool calls opens a group that absorbs the
/// consecutive `Tool` messages answering those calls; the group ends when all
/// calls are answered or the next entry is not a matching tool result.
fn group_entries(entries: &[HistoryEntry]) -> Vec<Group> {
    let mut groups = Vec::new();
    let mut i = 0;
    while i < entries.len() {
        let mut remaining = assistant_calls(&entries[i].message);
        if remaining.is_empty() {
            groups.push(Group {
                start: i,
                end: i,
                unclosed: false,
            });
            i += 1;
            continue;
        }

        let mut end = i;
        while end + 1 < entries.len() {
            let next = &entries[end + 1].message;
            if next.role != MessageRole::Tool {
                break;
            }
            let Some(id) = next.tool_call_id else {
                break;
            };
            if !remaining.contains(&id) {
                break;
            }
            remaining.retain(|r| *r != id);
            end += 1;
        }

        let unclosed = !remaining.is_empty();
        groups.push(Group {
            start: i,
            end,
            unclosed,
        });
        i = end + 1;
    }
    groups
}

/// The group index containing `entry_index`; every entry belongs to one group.
fn group_of(groups: &[Group], entry_index: usize) -> usize {
    groups
        .iter()
        .position(|g| g.start <= entry_index && entry_index <= g.end)
        .expect("every entry belongs to exactly one group")
}

/// The grouped view of one history slice: the tool-pair groups and the start
/// index of the mandatory tail. Computing this once lets the builder reserve
/// the tail and plan the kept suffix without regrouping the history.
pub(crate) struct HistoryLayout {
    groups: Vec<Group>,
    start: usize,
}

impl HistoryLayout {
    /// Groups `entries` and locates the mandatory tail start.
    pub(crate) fn new(entries: &[HistoryEntry]) -> Self {
        let groups = group_entries(entries);
        let start = mandatory_start(&groups, entries);
        Self { groups, start }
    }

    /// The token cost of the mandatory tail.
    pub(crate) fn tail_tokens(&self, entries: &[HistoryEntry]) -> usize {
        cost_of(entries, self.start, entries.len()).0
    }
}

/// The start entry index of the mandatory tail: the earliest of the group
/// holding the last `User`, the group holding the last `System`, and the first
/// unclosed group. Returns `entries.len()` when none of those anchors exist.
fn mandatory_start(groups: &[Group], entries: &[HistoryEntry]) -> usize {
    if groups.is_empty() {
        return 0;
    }

    let mut candidates = Vec::new();
    if let Some(i) = entries
        .iter()
        .rposition(|e| e.message.role == MessageRole::User)
    {
        candidates.push(group_of(groups, i));
    }
    if let Some(i) = entries
        .iter()
        .rposition(|e| e.message.role == MessageRole::System)
    {
        candidates.push(group_of(groups, i));
    }
    if let Some(i) = groups.iter().position(|g| g.unclosed) {
        candidates.push(i);
    }

    match candidates.into_iter().min() {
        Some(g) => groups[g].start,
        None => entries.len(),
    }
}

/// The `(total, tool-result)` token cost of `entries[start..end]`.
pub(crate) fn cost_of(entries: &[HistoryEntry], start: usize, end: usize) -> (usize, usize) {
    let mut total = 0usize;
    let mut tool = 0usize;
    for entry in &entries[start..end] {
        let cost = history_message_cost(&entry.message);
        total += cost;
        if entry.message.role == MessageRole::Tool {
            tool += cost;
        }
    }
    (total, tool)
}

/// The token cost of the mandatory tail: the suffix starting at the earliest
/// mandatory anchor group.
#[cfg(test)]
pub(crate) fn mandatory_tail_tokens(entries: &[HistoryEntry]) -> usize {
    HistoryLayout::new(entries).tail_tokens(entries)
}

/// Plans which history groups survive `available_tokens`.
///
/// Returns [`ContextBudgetError::ContextBudgetTooSmall`] when the mandatory
/// tail alone exceeds the budget. Otherwise keeps the mandatory tail and walks
/// backward over whole groups, stopping at the first group that would not fit.
#[cfg(test)]
pub(crate) fn plan_history(
    entries: &[HistoryEntry],
    available_tokens: usize,
) -> Result<HistoryPlan, ContextBudgetError> {
    let layout = HistoryLayout::new(entries);
    plan_history_with(
        &layout,
        entries,
        available_tokens,
        TruncationReason::EmergencyOverflow,
    )
}

/// Plans the kept history from an already-grouped [`HistoryLayout`].
pub(crate) fn plan_history_with(
    layout: &HistoryLayout,
    entries: &[HistoryEntry],
    available_tokens: usize,
    reason: TruncationReason,
) -> Result<HistoryPlan, ContextBudgetError> {
    let start = layout.start;
    let (tail_cost, mut tool_result_tokens) = cost_of(entries, start, entries.len());

    if tail_cost > available_tokens {
        return Err(ContextBudgetError::ContextBudgetTooSmall(BudgetShortfall {
            reason: "mandatory history tail does not fit",
            needed: tail_cost,
            available: available_tokens,
            tool_count: None,
            tool_table_bytes: None,
        }));
    }

    let mut keep_start = start;
    let mut tokens = tail_cost;

    let mut g = if start >= entries.len() {
        layout.groups.len()
    } else {
        group_of(&layout.groups, start)
    };
    while g > 0 {
        let candidate = &layout.groups[g - 1];
        let (cost, tool_cost) = cost_of(entries, candidate.start, candidate.end + 1);
        if tokens + cost > available_tokens {
            break;
        }
        tokens += cost;
        tool_result_tokens += tool_cost;
        keep_start = candidate.start;
        g -= 1;
    }

    let kept: Vec<HistoryEntry> = entries[keep_start..].to_vec();

    let mut records = Vec::new();
    if kept.len() < entries.len()
        && let (Some(first), Some(last)) = (kept.first(), kept.last())
    {
        records.push(TruncationRecord {
            kind: SegmentKind::History,
            source: "surface".to_string(),
            reason,
            dropped: (entries.len() - kept.len()) as u64,
            kept_seqs: Some(SeqRange {
                first: first.seq,
                last: last.seq,
            }),
            bytes_original: None,
        });
    }

    Ok(HistoryPlan {
        kept,
        tokens,
        tool_result_tokens,
        records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_protocol::{MessageId, MessageSource, Timestamp};

    fn user(seq: u64, text: &str) -> HistoryEntry {
        HistoryEntry {
            seq,
            message: SessionMessage::new(
                MessageId::new(),
                MessageRole::User,
                vec![ContentBlock::Text { text: text.into() }],
                MessageSource {
                    producer: "cli".into(),
                    form: None,
                },
                None,
                false,
                Timestamp::from_millis(seq as i64),
            )
            .unwrap(),
        }
    }

    fn assistant_call(seq: u64, call: &str) -> HistoryEntry {
        HistoryEntry {
            seq,
            message: SessionMessage::new(
                MessageId::new(),
                MessageRole::Assistant,
                vec![ContentBlock::ToolCall {
                    id: ToolCallId::parse(call).unwrap(),
                    name: "bash".into(),
                    args: serde_json::json!({}),
                }],
                MessageSource {
                    producer: "agent".into(),
                    form: None,
                },
                None,
                false,
                Timestamp::from_millis(seq as i64),
            )
            .unwrap(),
        }
    }

    fn tool_result(seq: u64, call: &str, text: &str) -> HistoryEntry {
        HistoryEntry {
            seq,
            message: SessionMessage::new(
                MessageId::new(),
                MessageRole::Tool,
                vec![ContentBlock::Text { text: text.into() }],
                MessageSource {
                    producer: "tool".into(),
                    form: None,
                },
                Some(ToolCallId::parse(call).unwrap()),
                false,
                Timestamp::from_millis(seq as i64),
            )
            .unwrap(),
        }
    }

    fn assistant_multi(seq: u64, calls: &[&str]) -> HistoryEntry {
        HistoryEntry {
            seq,
            message: SessionMessage::new(
                MessageId::new(),
                MessageRole::Assistant,
                calls
                    .iter()
                    .map(|call| ContentBlock::ToolCall {
                        id: ToolCallId::parse(call).unwrap(),
                        name: "bash".into(),
                        args: serde_json::json!({}),
                    })
                    .collect(),
                MessageSource {
                    producer: "agent".into(),
                    form: None,
                },
                None,
                false,
                Timestamp::from_millis(seq as i64),
            )
            .unwrap(),
        }
    }

    #[test]
    fn oldest_whole_groups_drop_first() {
        let entries: Vec<_> = (0..5).map(|i| user(i, &format!("m{i}"))).collect();
        let plan = plan_history(&entries, 10).unwrap(); // 5 tokens per message, keep 2
        let kept: Vec<_> = plan.kept.iter().map(|e| e.seq).collect();
        assert_eq!(kept.last(), Some(&4));
        assert!(kept.len() < 5);
        assert!(kept.windows(2).all(|w| w[0] < w[1]));
        let rec = plan.records.first().unwrap();
        assert_eq!(
            (rec.kind, rec.reason),
            (SegmentKind::History, TruncationReason::EmergencyOverflow)
        );
    }

    #[test]
    fn a_tool_pair_is_never_split() {
        let entries = vec![
            assistant_call(0, "01JCE7Y8Z6QK4M2N8V3T5B9X1E"),
            tool_result(1, "01JCE7Y8Z6QK4M2N8V3T5B9X1E", "result"),
            user(2, "after"),
        ];
        let pair_cost =
            history_message_cost(&entries[0].message) + history_message_cost(&entries[1].message);
        let tail_cost = history_message_cost(&entries[2].message);
        let plan = plan_history(&entries, tail_cost + pair_cost - 1).unwrap();
        assert_eq!(plan.kept.iter().map(|e| e.seq).collect::<Vec<_>>(), [2]);
        assert_eq!(plan.records[0].dropped, 2);
        assert!(matches!(
            plan_history(&entries, tail_cost - 1).unwrap_err(),
            ContextBudgetError::ContextBudgetTooSmall(_)
        ));
    }

    #[test]
    fn an_unclosed_trailing_chain_is_mandatory() {
        let entries = vec![
            user(0, "hello"),
            assistant_call(1, "01JCE7Y8Z6QK4M2N8V3T5B9X1E"),
        ];
        assert_eq!(
            mandatory_tail_tokens(&entries),
            plan_history(&entries, 100_000).unwrap().tokens
        );
        assert!(plan_history(&entries, 1).is_err());
    }

    #[test]
    fn the_last_system_and_user_are_kept() {
        let mut entries = vec![user(0, "old")];
        entries.push(HistoryEntry {
            seq: 1,
            message: SessionMessage::new(
                MessageId::new(),
                MessageRole::System,
                vec![ContentBlock::Text {
                    text: "prompt".into(),
                }],
                MessageSource {
                    producer: "agent".into(),
                    form: None,
                },
                None,
                false,
                Timestamp::from_millis(1),
            )
            .unwrap(),
        });
        entries.push(user(2, "current"));
        let tail = mandatory_tail_tokens(&entries);
        let plan = plan_history(&entries, tail).unwrap();
        assert!(
            plan.kept
                .iter()
                .any(|e| e.message.role == MessageRole::System)
        );
        assert_eq!(plan.kept.last().unwrap().seq, 2);
        assert!(!plan.kept.iter().any(|e| e.seq == 0));
    }

    #[test]
    fn an_oversized_tool_result_is_not_truncated_again() {
        let body = "y".repeat(64 * 1024);
        let entries = vec![
            user(0, "go"),
            tool_result(1, "01JCE7Y8Z6QK4M2N8V3T5B9X1E", &body),
        ];
        let plan = plan_history(&entries, 1_000_000).unwrap();
        let text = match &plan.kept[1].message.content[0] {
            ContentBlock::Text { text } => text.clone(),
            _ => panic!("text"),
        };
        assert_eq!(text, body);
        assert!(!text.contains("[context truncated:"));
    }

    #[test]
    fn multiple_results_close_one_assistant_group() {
        let entries = vec![
            assistant_multi(
                0,
                &["01JCE7Y8Z6QK4M2N8V3T5B9X1A", "01JCE7Y8Z6QK4M2N8V3T5B9X1B"],
            ),
            tool_result(1, "01JCE7Y8Z6QK4M2N8V3T5B9X1A", "r1"),
            tool_result(2, "01JCE7Y8Z6QK4M2N8V3T5B9X1B", "r2"),
            user(3, "after"),
        ];
        let groups = group_entries(&entries);
        assert_eq!(groups.len(), 2);
        assert_eq!((groups[0].start, groups[0].end), (0, 2));
        assert!(!groups[0].unclosed);
        // The assistant and both results are kept or dropped together.
        let plan = plan_history(&entries, 100_000).unwrap();
        assert_eq!(
            plan.kept.iter().map(|e| e.seq).collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
    }
}
