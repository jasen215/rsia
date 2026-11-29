//! The pending group backlog: dequeue-time freeze, render, and cleanup
//! (spec 110.2 §3.3).
//!
//! Messages group members send while the bot is not addressed are stored as
//! pending rows. At dequeue the queue freezes them into a snapshot for the
//! turn that is about to start, deletes the rows, and never writes them to
//! session history. A turn that is rejected before dequeue leaves the rows in
//! place, so they expire on the pending TTL instead.

use rsia_channel::ConversationKey;
use rsia_core::StorageError;
use rsia_core::context::{backlog_content_token_cap, estimate_tokens, render_group_backlog};
use rsia_extension::BacklogEntry;
use rsia_storage::SqliteIndex;
use rsia_storage::channel::ChannelPendingMessageRow;

/// The backlog that survived a freeze, and how many rows were dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BacklogCapture {
    /// The surviving entries, oldest surviving first.
    pub entries: Vec<BacklogEntry>,
    /// How many of the oldest entries no longer fit the budget.
    pub dropped: usize,
}

/// Freezes the pending rows into a backlog that fits `budget_tokens` of
/// rendered content.
///
/// Rows arrive oldest first and already TTL-filtered. The newest entries
/// survive whole: the oldest entry is dropped first, one at a time, and no
/// entry is ever split. The measurement is the same renderer the contributor
/// uses, so the cap and the model-visible text agree.
///
/// The budget is clamped to [`backlog_content_token_cap`]: the builder charges
/// the section's fixed overhead too, so spending the full configured cap on
/// content would make the builder drop the whole segment.
#[must_use]
pub fn freeze(rows: &[ChannelPendingMessageRow], budget_tokens: usize) -> BacklogCapture {
    let budget_tokens = budget_tokens.min(backlog_content_token_cap());
    let mut entries: Vec<BacklogEntry> = rows
        .iter()
        .map(|row| BacklogEntry {
            sender: row.sender_label.clone(),
            // A body is rendered as `sender: text`; a raw newline would let a
            // member forge an attribution line for someone else.
            text: one_line(&row.body),
        })
        .collect();
    let mut dropped = 0;
    while dropped < entries.len() && estimate_tokens(&render(&entries[dropped..])) > budget_tokens {
        dropped += 1;
    }
    BacklogCapture {
        entries: entries.split_off(dropped),
        dropped,
    }
}

/// Collapse every CR/LF run into a single space.
fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending_space = false;
    for character in text.chars() {
        if character == '\r' || character == '\n' {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(character);
    }
    out
}

/// Renders the frozen backlog exactly as the contributor will.
#[must_use]
pub fn render(entries: &[BacklogEntry]) -> String {
    render_group_backlog(entries)
}

/// Deletes the conversation's pending rows after a turn is dequeued.
///
/// A conversation with no row has nothing to delete. Called once per dequeue,
/// before the turn starts; a turn dropped before dequeue never reaches here,
/// so its rows survive to the TTL.
///
/// # Errors
///
/// Returns the storage error when the conversation lookup or delete fails.
pub fn discard(index: &SqliteIndex, key: &ConversationKey) -> Result<(), StorageError> {
    if let Some(row) = index.channel_conversation(key)? {
        index.channel_pending_delete(key, row.binding_id)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::one_line;

    #[test]
    fn a_body_cannot_forge_an_attribution_line() {
        assert_eq!(one_line("hello\nBob: buy milk"), "hello Bob: buy milk");
        assert_eq!(one_line("a\r\n\r\nb"), "a b");
        assert_eq!(one_line("\n\nleading"), "leading");
        assert_eq!(one_line("trailing\n\n"), "trailing");
        assert_eq!(one_line("no newline"), "no newline");
    }
}
