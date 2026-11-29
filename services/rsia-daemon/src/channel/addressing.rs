//! The daemon-side mention gate (spec 110.2 §3.5 rule 7).
//!
//! The adapter only reports facts: a mention flag, the ids of the message it
//! replies to and the root of its thread, and the text. This module decides
//! whether the event addresses the bot. The five tests run in the spec's order
//! and the first match wins.

use rsia_channel::{ChannelError, InboundEvent};

use crate::channel::commands;

/// Whether `event` addresses the bot.
///
/// `binding_normal` is the status of the group's binding and
/// `conversation_exists` reports a `channel_conversations` row for the same
/// full `ConversationKey`; together they implement rule 7 test 5. `anchor_exists`
/// checks the bot's outbox for one platform message id and implements tests 2
/// and 3.
///
/// # Errors
///
/// Returns [`ChannelError::Transport`] when an outbox lookup fails.
pub fn is_addressed(
    event: &InboundEvent,
    binding_normal: bool,
    conversation_exists: bool,
    anchor_exists: impl Fn(&str) -> Result<bool, ChannelError>,
) -> Result<bool, ChannelError> {
    // 1. A direct mention addresses the bot, with no other evidence needed.
    if event.mentions_bot {
        return Ok(true);
    }

    // 2. A reply to a message the bot sent.
    if let Some(parent) = event.parent_message_id.as_deref()
        && anchor_exists(parent)?
    {
        return Ok(true);
    }

    // 3. A topic root the bot opened. Only a topic has a thread; in a plain
    // group `root_message_id` is just the reply chain's root.
    if event.thread_id.is_some()
        && let Some(root) = event.root_message_id.as_deref()
        && anchor_exists(root)?
    {
        return Ok(true);
    }

    // 4. A known control command at the start of the text. The adapter already
    // drops the bot's own mention and expands everyone else's to `@name`, so a
    // leading mention here belongs to another person and must not be removed:
    // `@Alice /new` is addressed to Alice, not to the bot. An unknown `/xxx`
    // stays ordinary text.
    if event
        .text
        .as_deref()
        .is_some_and(|text| commands::starts_with_command(text.trim_start()))
    {
        return Ok(true);
    }

    // 5. An established topic conversation under a binding that is still
    // `Normal`. The thread check keeps plain groups out; the binding status
    // keeps a unbound or frozen topic from becoming permanently open.
    Ok(event.thread_id.is_some() && conversation_exists && binding_normal)
}
