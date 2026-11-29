//! The event envelope and its closed variant set (spec 17).
//!
//! An event is the only fact a session log stores. The envelope fixes field
//! order, the variant tag is the [`EventKind`] string, and an unknown tag
//! becomes [`ParsedEvent::Unknown`] so a newer writer never breaks an older
//! reader (spec 17 §3 rule 3).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{CorrelationId, DomainError, ErrorCode, EventId, SessionId, Timestamp, TurnContextId};

pub mod payload;
pub mod session_event;
pub mod turn_order;

pub use payload::{
    AbortCauseView, AgentMessageKind, ApprovalStatus, DedupMeta, HookEvent, PlanStatus,
    SegmentMeta, SeqRange, SessionHeader, SkillSkipMeta, TruncationRecord, TurnEndReason,
    TurnUsage,
};
pub use session_event::{
    CUSTOM_KIND_WHITELIST, EventKind, MAX_CUSTOM_PAYLOAD_BYTES, SESSION_EFFORT_KIND,
    SESSION_MODEL_KIND, SessionEvent, TASK_DELEGATED_KIND, TASK_RESULT_KIND, TODO_UPDATED_KIND,
};
pub use turn_order::validate_turn_context_order;

/// One line of a session log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "EventDef")]
pub struct Event {
    pub id: EventId,
    pub session_id: SessionId,
    pub seq: u64,
    pub event: SessionEvent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub causation_id: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<CorrelationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_context_id: Option<TurnContextId>,
    pub created_at: Timestamp,
}

/// Field-for-field mirror used only for deserialization, so every event is
/// validated exactly once, on its way in.
#[derive(Deserialize)]
struct EventDef {
    id: EventId,
    session_id: SessionId,
    seq: u64,
    event: SessionEvent,
    #[serde(default)]
    causation_id: Option<EventId>,
    #[serde(default)]
    correlation_id: Option<CorrelationId>,
    #[serde(default)]
    turn_context_id: Option<TurnContextId>,
    created_at: Timestamp,
}

impl TryFrom<EventDef> for Event {
    type Error = DomainError;

    fn try_from(def: EventDef) -> Result<Self, Self::Error> {
        let event = Self {
            id: def.id,
            session_id: def.session_id,
            seq: def.seq,
            event: def.event,
            causation_id: def.causation_id,
            correlation_id: def.correlation_id,
            turn_context_id: def.turn_context_id,
            created_at: def.created_at,
        };
        event.validate()?;
        Ok(event)
    }
}

/// What one log line turned out to be.
///
/// `Known` boxes the event because an `Event` is several times the size of
/// the unknown-tag case; a parsed page is a `Vec` of these.
#[derive(Debug, Clone, PartialEq)]
pub enum ParsedEvent {
    /// A variant this build understands.
    Known(Box<Event>),
    /// A variant from a newer writer. The reader counts it and moves on.
    Unknown(UnknownEvent),
}

/// A line whose variant tag is not in the closed set.
#[derive(Debug, Clone, PartialEq)]
pub struct UnknownEvent {
    /// The tag that was found.
    pub kind: String,
    /// The whole parsed line, kept so it can be re-emitted unchanged.
    pub raw: Value,
}

impl Event {
    /// Build an event, rejecting a zero `seq` or an invalid payload.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: EventId,
        session_id: SessionId,
        seq: u64,
        event: SessionEvent,
        causation_id: Option<EventId>,
        correlation_id: Option<CorrelationId>,
        created_at: Timestamp,
    ) -> Result<Self, DomainError> {
        let event = Self {
            id,
            session_id,
            seq,
            event,
            causation_id,
            correlation_id,
            turn_context_id: None,
            created_at,
        };
        event.validate()?;
        Ok(event)
    }

    /// Tag this event as belonging to a turn's immutable context.
    pub fn with_turn_context(mut self, id: TurnContextId) -> Self {
        self.turn_context_id = Some(id);
        self
    }

    /// Envelope and payload invariants that hold without the surrounding log.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.seq == 0 {
            return Err(
                DomainError::new(ErrorCode::EventLogGap, "event seq must be positive")
                    .with_details(json!({ "field": "seq", "seq": 0 })),
            );
        }
        self.event.validate()
    }

    /// The stable kind of the carried variant.
    pub const fn kind(&self) -> EventKind {
        self.event.kind()
    }

    /// Parse one log line.
    ///
    /// A corrupt line (bad JSON, a missing or non-object `event`, two tags)
    /// is `ParseError`; an unknown tag is `ParsedEvent::Unknown`; a zero
    /// `seq` is `EventLogGap`.
    pub fn parse(line: &str) -> Result<ParsedEvent, DomainError> {
        let value: Value = serde_json::from_str(line).map_err(|_| corrupt_line())?;
        let object = value
            .get("event")
            .and_then(Value::as_object)
            .filter(|object| object.len() == 1)
            .ok_or_else(corrupt_line)?;
        let kind = object
            .keys()
            .next()
            .expect("the filter guarantees exactly one key");
        if EventKind::from_wire(kind).is_none() {
            return Ok(ParsedEvent::Unknown(UnknownEvent {
                kind: kind.clone(),
                raw: value,
            }));
        }
        if value.get("seq").and_then(Value::as_u64) == Some(0) {
            return Err(
                DomainError::new(ErrorCode::EventLogGap, "event seq must be positive")
                    .with_details(json!({ "field": "seq", "seq": 0 })),
            );
        }
        let event: Event = serde_json::from_value(value).map_err(|_| corrupt_line())?;
        Ok(ParsedEvent::Known(Box::new(event)))
    }
}

fn corrupt_line() -> DomainError {
    DomainError::new(ErrorCode::ParseError, "corrupt event line")
        .with_details(json!({ "field": "line" }))
}

/// Require `seq` to be the next number after `last_seq`, starting at 1.
pub fn check_seq_continuity(last_seq: u64, seq: u64) -> Result<(), DomainError> {
    let expected = last_seq.checked_add(1);
    if seq != 0 && expected == Some(seq) {
        return Ok(());
    }
    Err(
        DomainError::new(ErrorCode::EventLogGap, "event log gap").with_details(json!({
            "last_seq": last_seq,
            "seq": seq,
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ErrorCode, SessionEvent};
    use serde_json::json;

    const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
    const EVENT: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1C";

    fn event(seq: u64, event: SessionEvent) -> Event {
        Event::new(
            EventId::parse(EVENT).unwrap(),
            SessionId::parse(SESSION).unwrap(),
            seq,
            event,
            None,
            None,
            Timestamp::from_millis(1_793_232_000_000),
        )
        .unwrap()
    }

    #[test]
    fn envelope_serializes_in_declared_order_and_omits_absent_optionals() {
        let line = serde_json::to_string(&event(
            1,
            SessionEvent::Reset {
                reason: "user".into(),
            },
        ))
        .unwrap();
        assert_eq!(
            line,
            r#"{"id":"01JCE7Y8Z6QK4M2N8V3T5B9X1C","session_id":"01JCE7Y8Z6QK4M2N8V3T5B9X1B","seq":1,"event":{"reset":{"reason":"user"}},"created_at":1793232000000}"#
        );
        assert!(!line.contains("causation_id"));
        assert!(!line.contains("correlation_id"));
    }

    #[test]
    fn a_known_line_parses_back_to_the_same_event() {
        let original = event(
            3,
            SessionEvent::Reset {
                reason: "user".into(),
            },
        );
        let parsed = Event::parse(&serde_json::to_string(&original).unwrap()).unwrap();
        assert_eq!(parsed, ParsedEvent::Known(Box::new(original)));
    }

    #[test]
    fn an_unknown_variant_is_returned_with_its_raw_line() {
        let line = format!(
            r#"{{"id":"{EVENT}","session_id":"{SESSION}","seq":9,"event":{{"future.variant":{{"x":1}}}},"created_at":1793232000000}}"#
        );
        match Event::parse(&line).unwrap() {
            ParsedEvent::Unknown(unknown) => {
                assert_eq!(unknown.kind, "future.variant");
                assert_eq!(unknown.raw["event"]["future.variant"]["x"], json!(1));
            }
            ParsedEvent::Known(other) => panic!("expected an unknown variant, got {other:?}"),
        }
    }

    #[test]
    fn a_corrupt_event_member_is_a_parse_error() {
        for line in [
            format!(r#"{{"id":"{EVENT}","session_id":"{SESSION}","seq":1,"created_at":1}}"#),
            format!(
                r#"{{"id":"{EVENT}","session_id":"{SESSION}","seq":1,"event":"reset","created_at":1}}"#
            ),
            format!(
                r#"{{"id":"{EVENT}","session_id":"{SESSION}","seq":1,"event":{{"reset":{{"reason":"x"}},"plan":{{}}}},"created_at":1}}"#
            ),
            "not json".to_string(),
        ] {
            let error = Event::parse(&line).unwrap_err();
            assert_eq!(error.code, ErrorCode::ParseError, "{line}");
            assert_eq!(error.details.unwrap()["field"], "line");
        }
    }

    #[test]
    fn an_unknown_nested_enum_fails_the_event() {
        let line = format!(
            r#"{{"id":"{EVENT}","session_id":"{SESSION}","seq":1,"event":{{"turn.end":{{"turn_id":"01JCE7Y8Z6QK4M2N8V3T5B9X1E","reason":"canceled"}}}},"created_at":1}}"#
        );
        let error = Event::parse(&line).unwrap_err();
        assert_eq!(error.code, ErrorCode::ParseError);
    }

    #[test]
    fn seq_continuity_rejects_zero_gap_repeat_and_overflow() {
        assert_eq!(check_seq_continuity(0, 1), Ok(()));
        assert_eq!(check_seq_continuity(1, 2), Ok(()));
        assert_eq!(check_seq_continuity(41, 42), Ok(()));
        for (last, next) in [(0, 0), (1, 1), (1, 3), (41, 40), (u64::MAX, 1)] {
            let error = check_seq_continuity(last, next).unwrap_err();
            assert_eq!(error.code, ErrorCode::EventLogGap, "{last}->{next}");
        }
        let error = Event::new(
            EventId::parse(EVENT).unwrap(),
            SessionId::parse(SESSION).unwrap(),
            0,
            SessionEvent::Reset { reason: "x".into() },
            None,
            None,
            Timestamp::from_millis(1),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::EventLogGap);
    }
}
