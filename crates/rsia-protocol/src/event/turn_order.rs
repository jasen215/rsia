//! The per-turn ordering rules for `ContextBuilt` and `turn.start`
//! (spec 17 §3 rule 6, extended by p38.0 §3.1).
//!
//! A turn may build its context more than once, once per model call. The
//! first `ContextBuilt` of a turn has `model_call_index = 0` and must precede
//! that turn's first `Message`; every later index is exactly the previous one
//! plus one. A turn that never calls a model may close without any
//! `ContextBuilt` when it ends `failed`, `cancelled`, or `budget_exceeded`.
//! A `completed` turn must have a `ContextBuilt` and an assistant message.
//! `turn.start.input_message_id` must name an earlier `role=user` message.
//!
//! Failures name one field so operators can grep for a single string:
//! `context_built` for ordering, `model_call_index` for numbering,
//! `input_message_id` for the input reference, and `output_message_id` for a
//! completed turn with no assistant message.

use std::collections::HashMap;

use serde_json::json;

use super::{Event, SessionEvent};
use crate::{DomainError, ErrorCode, MessageId, MessageRole, TurnEndReason, TurnId};

/// A turn whose end is missing or out of order.
fn misordered(field: &str, turn_id: TurnId) -> DomainError {
    DomainError::new(
        ErrorCode::Validation_,
        "context built event is missing or misordered",
    )
    .with_details(json!({
        "field": field,
        "turn_id": turn_id.to_string(),
    }))
}

struct OpenTurn {
    turn_id: TurnId,
    last_model_call_index: Option<u32>,
    assistant_message_count: u32,
}

impl OpenTurn {
    fn context_built_count(&self) -> u32 {
        self.last_model_call_index
            .map_or(0, |index| index.saturating_add(1))
    }
}

/// Validate turns in log order.
pub fn validate_turn_context_order(events: &[Event]) -> Result<(), DomainError> {
    let mut roles: HashMap<MessageId, MessageRole> = HashMap::new();
    let mut open: Option<OpenTurn> = None;

    for event in events {
        match &event.event {
            SessionEvent::TurnStart {
                turn_id,
                input_message_id,
            } => {
                if let Some(previous) = open.take()
                    && previous.context_built_count() == 0
                {
                    return Err(misordered("context_built", previous.turn_id));
                }
                if roles.get(input_message_id) != Some(&MessageRole::User) {
                    return Err(misordered("input_message_id", *turn_id));
                }
                open = Some(OpenTurn {
                    turn_id: *turn_id,
                    last_model_call_index: None,
                    assistant_message_count: 0,
                });
            }
            SessionEvent::ContextBuilt {
                turn_id,
                model_call_index,
                ..
            } => {
                let Some(current) = open.as_mut() else {
                    return Err(misordered("context_built", *turn_id));
                };
                if current.turn_id != *turn_id {
                    return Err(misordered("context_built", *turn_id));
                }
                let expected = current.last_model_call_index.map_or(0, |index| index + 1);
                if *model_call_index != expected {
                    return Err(misordered("model_call_index", *turn_id));
                }
                current.last_model_call_index = Some(*model_call_index);
            }
            SessionEvent::Message(message) => {
                roles.insert(message.id, message.role);
                if let Some(current) = open.as_mut() {
                    if current.context_built_count() == 0 {
                        return Err(misordered("context_built", current.turn_id));
                    }
                    if message.role == MessageRole::Assistant {
                        current.assistant_message_count += 1;
                    }
                }
            }
            SessionEvent::TurnEnd {
                turn_id, reason, ..
            } => {
                let Some(current) = open.take() else {
                    return Err(misordered("context_built", *turn_id));
                };
                if current.turn_id != *turn_id {
                    return Err(misordered("context_built", current.turn_id));
                }
                let allows_empty = matches!(
                    reason,
                    TurnEndReason::Failed
                        | TurnEndReason::Cancelled
                        | TurnEndReason::BudgetExceeded
                );
                if current.context_built_count() == 0 && !allows_empty {
                    return Err(misordered("context_built", current.turn_id));
                }
                if *reason == TurnEndReason::Completed && current.assistant_message_count == 0 {
                    return Err(misordered("output_message_id", current.turn_id));
                }
            }
            _ => {}
        }
    }
    Ok(())
}
