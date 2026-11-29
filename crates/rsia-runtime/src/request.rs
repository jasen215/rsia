//! Assembling one model call's request from the budgeted context (spec 38
//! rule 10).
//!
//! A request is exactly three parts in a fixed order: one leading `System`
//! message, the budgeted `BuiltContext.outbound_history`, and the snapshot
//! message the turn appended this call. No part carries a separate `system`
//! field, and the tool table is the frozen visible set.

use rsia_core::context::estimate_tokens;
use rsia_core::surface::Surface;
use rsia_extension::{CompletionRequest, ToolSpec};
use rsia_protocol::{
    ContentBlock, ContextForm, MessageId, MessageRole, MessageSource, SessionMessage, Timestamp,
};

use crate::TurnError;

/// The `System` message a turn sends.
///
/// # Errors
///
/// Returns [`TurnError::Precondition`] when the protocol rejects the message.
pub fn system_message(
    id: MessageId,
    text: &str,
    created_at: Timestamp,
) -> Result<SessionMessage, TurnError> {
    SessionMessage::new(
        id,
        MessageRole::System,
        vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        MessageSource {
            producer: "kernel:prompt".to_owned(),
            form: None,
        },
        None,
        false,
        created_at,
    )
    .map_err(|_| TurnError::Precondition("the system message is not valid"))
}

/// One `User(form=Snapshot)` message the kernel appends.
///
/// # Errors
///
/// Returns [`TurnError::Precondition`] when the protocol rejects the message.
pub fn snapshot_message(
    id: MessageId,
    text: &str,
    created_at: Timestamp,
) -> Result<SessionMessage, TurnError> {
    SessionMessage::new(
        id,
        MessageRole::User,
        vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        MessageSource {
            producer: "kernel:snapshot".to_owned(),
            form: Some(ContextForm::Snapshot),
        },
        None,
        false,
        created_at,
    )
    .map_err(|_| TurnError::Precondition("the snapshot message is not valid"))
}

/// The synthetic `user` message a continuation appends to one request.
///
/// It exists only in the assembled request: it is never appended to the journal,
/// so it never reaches `session_messages`, the search index, or a replay
/// (spec 38.1 §3.4). The producer is an inert marker: it is never journaled or
/// logged, so it never reaches a diagnostic.
///
/// # Errors
///
/// Returns [`TurnError::Precondition`] when the protocol rejects the message.
pub fn continuation_message(
    id: MessageId,
    prompt: &str,
    created_at: Timestamp,
) -> Result<SessionMessage, TurnError> {
    SessionMessage::new(
        id,
        MessageRole::User,
        vec![ContentBlock::Text {
            text: prompt.to_owned(),
        }],
        MessageSource {
            producer: "kernel:continuation".to_owned(),
            form: None,
        },
        None,
        false,
        created_at,
    )
    .map_err(|_| TurnError::Precondition("the continuation message is not valid"))
}

/// The body of the last `source.form=Snapshot` message in the projection.
///
/// This is the "last effective" value the snapshot state machine compares
/// against, not merely the last snapshot the current turn appended.
#[must_use]
pub fn last_snapshot_text(surface: &Surface) -> Option<String> {
    surface
        .messages
        .iter()
        .rev()
        .find(|message| message.source.form == Some(ContextForm::Snapshot))
        .map(message_text)
}

/// Every text block of one message, concatenated.
#[must_use]
pub fn message_text(message: &SessionMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

/// A rough input-token estimate for a provider that reported no usage.
///
/// It counts the text the request actually carries plus the frozen tool table,
/// so the estimate moves with the same bytes the provider saw.
#[must_use]
pub fn request_token_estimate(messages: &[SessionMessage], tools: &[ToolSpec]) -> u64 {
    let mut text = String::new();
    for message in messages {
        text.push_str(&message_text(message));
    }
    text.push_str(&serde_json::to_string(tools).unwrap_or_default());
    u64::try_from(estimate_tokens(&text)).unwrap_or(u64::MAX)
}

/// The byte index of the first difference between two strings.
///
/// A prefix counts as a difference at the shorter length, so the reported
/// index is never past either end.
#[must_use]
pub fn first_difference(left: &str, right: &str) -> usize {
    left.bytes()
        .zip(right.bytes())
        .position(|(a, b)| a != b)
        .unwrap_or_else(|| left.len().min(right.len()))
}

/// The parts one request is assembled from.
pub struct RequestParts<'a> {
    /// The model string sent on the wire.
    pub model: &'a str,
    /// The single leading `System` message.
    pub system: SessionMessage,
    /// The budgeted outbound history.
    pub outbound_history: Vec<SessionMessage>,
    /// The snapshot message this turn appended, when it appended one.
    pub appended_snapshot: Option<SessionMessage>,
    /// The frozen visible tool table.
    pub tools: Vec<ToolSpec>,
    /// The call's output ceiling.
    pub cap: u64,
    /// The id the completion must carry.
    pub assistant_id: MessageId,
    /// The frozen reasoning effort, when the turn has one.
    pub reasoning_effort: Option<&'a str>,
}

/// Builds the request for one model call.
#[must_use]
pub fn completion_request(parts: RequestParts<'_>) -> CompletionRequest {
    let mut messages = Vec::with_capacity(2 + parts.outbound_history.len());
    messages.push(parts.system);
    messages.extend(parts.outbound_history);
    if let Some(snapshot) = parts.appended_snapshot {
        messages.push(snapshot);
    }
    let request = CompletionRequest::new(parts.model, messages, parts.tools, parts.cap)
        .with_message_id(parts.assistant_id);
    match parts.reasoning_effort {
        Some(effort) => request.with_reasoning_effort(effort),
        None => request,
    }
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{ContentBlock, MessageId, MessageRole, Timestamp};

    use super::continuation_message;

    #[test]
    fn the_continuation_message_is_a_user_prompt_with_a_kernel_producer() {
        let message =
            continuation_message(MessageId::new(), "continue now", Timestamp::from_millis(7))
                .expect("the continuation message is valid");

        assert_eq!(message.role, MessageRole::User);
        assert_eq!(message.source.producer, "kernel:continuation");
        assert_eq!(message.source.form, None);
        assert_eq!(message.tool_call_id, None);
        assert!(!message.is_error);
        assert_eq!(message.created_at, Timestamp::from_millis(7));
        assert_eq!(
            message.content,
            vec![ContentBlock::Text {
                text: "continue now".into()
            }]
        );
    }
}
