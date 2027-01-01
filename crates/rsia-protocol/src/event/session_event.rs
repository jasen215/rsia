//! The closed session event set and its stable kind table (spec 17 §3).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::event::payload::{
    AbortCauseView, AgentMessageKind, ApprovalStatus, DedupMeta, HookEvent, PlanStatus,
    SegmentMeta, SessionHeader, SkillSkipMeta, TruncationRecord, TurnEndReason, TurnUsage,
};
use crate::goal::GOAL_UPDATED_KIND;
use crate::provider_retry::PROVIDER_RETRY_KIND;
use crate::route::{ROUTE_ATTEMPT_KIND, ROUTE_DECISION_KIND};
use crate::{
    AgentMessageId, ApprovalId, DomainError, ErrorCode, EventId, FileChangeId, FinishReasonView,
    HookId, MemoryId, MessageId, PermissionMatcherView, PlanId, SessionId, SessionMessage, TurnId,
};

/// The largest `Custom.payload` allowed, measured as serialized JSON bytes.
pub const MAX_CUSTOM_PAYLOAD_BYTES: usize = 64 * 1024;

/// Omit a `u32` default that must not appear in old-shaped goldens.
fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// The known `Custom.kind` values. Everything else is stored opaquely and
/// must carry `display: false`; a known kind may be shown, except that the
/// archive and attachment kinds are written with `display: false`
/// (spec 17 §3 rule 5).
pub const TODO_UPDATED_KIND: &str = "todo.updated";
pub const TASK_DELEGATED_KIND: &str = "task.delegated";
pub const TASK_RESULT_KIND: &str = "task.result";
/// The per-session model override (p60.19). Written with `display: false`.
pub const SESSION_MODEL_KIND: &str = "session.model";
/// The per-session reasoning-effort override (p60.20). `display: false`.
pub const SESSION_EFFORT_KIND: &str = "session.effort";

pub const CUSTOM_KIND_WHITELIST: &[&str] = &[
    TODO_UPDATED_KIND,
    GOAL_UPDATED_KIND,
    TASK_DELEGATED_KIND,
    TASK_RESULT_KIND,
    ROUTE_ATTEMPT_KIND,
    ROUTE_DECISION_KIND,
    "session.archived",
    "attachment.opened",
    "attachment.closed",
    "approval_rule",
    SESSION_MODEL_KIND,
    SESSION_EFFORT_KIND,
    PROVIDER_RETRY_KIND,
];

/// One stable kind per event variant. The wire tag and this table are the
/// same strings, so an index and a projection cannot drift apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventKind {
    Header,
    Message,
    TurnStart,
    ContextBuilt,
    TurnEnd,
    Compaction,
    Branch,
    Reset,
    Permission,
    Memory,
    Approval,
    Rewind,
    Plan,
    Hook,
    FileChanged,
    AgentMessage,
    Custom,
}

impl EventKind {
    /// Every kind, in spec order.
    pub const ALL: &'static [EventKind] = &[
        EventKind::Header,
        EventKind::Message,
        EventKind::TurnStart,
        EventKind::ContextBuilt,
        EventKind::TurnEnd,
        EventKind::Compaction,
        EventKind::Branch,
        EventKind::Reset,
        EventKind::Permission,
        EventKind::Memory,
        EventKind::Approval,
        EventKind::Rewind,
        EventKind::Plan,
        EventKind::Hook,
        EventKind::FileChanged,
        EventKind::AgentMessage,
        EventKind::Custom,
    ];

    /// The stable wire name, identical to the serde tag.
    pub const fn as_str(self) -> &'static str {
        match self {
            EventKind::Header => "header",
            EventKind::Message => "message",
            EventKind::TurnStart => "turn.start",
            EventKind::ContextBuilt => "context.built",
            EventKind::TurnEnd => "turn.end",
            EventKind::Compaction => "compaction",
            EventKind::Branch => "branch",
            EventKind::Reset => "reset",
            EventKind::Permission => "permission",
            EventKind::Memory => "memory",
            EventKind::Approval => "approval",
            EventKind::Rewind => "rewind",
            EventKind::Plan => "plan",
            EventKind::Hook => "hook",
            EventKind::FileChanged => "file.changed",
            EventKind::AgentMessage => "agent.message",
            EventKind::Custom => "custom",
        }
    }

    /// The kind for a wire tag, or `None` when the tag is unknown.
    pub fn from_wire(text: &str) -> Option<Self> {
        EventKind::ALL
            .iter()
            .copied()
            .find(|kind| kind.as_str() == text)
    }
}

/// The closed event set. Only features that cannot express their meaning as
/// `Custom` add a variant, and only by growing the set (spec 17 §3 rule 2).
#[allow(clippy::large_enum_variant)] // ContextBuilt is a frozen wire record; boxing would change every constructor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionEvent {
    Header(SessionHeader),
    Message(SessionMessage),
    #[serde(rename = "turn.start")]
    TurnStart {
        turn_id: TurnId,
        input_message_id: MessageId,
    },
    #[serde(rename = "context.built")]
    ContextBuilt {
        turn_id: TurnId,
        #[serde(default, skip_serializing_if = "is_zero")]
        model_call_index: u32,
        context_hash: String,
        system_prompt_hash: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snapshot_hash: Option<String>,
        tokens_estimated: u64,
        segments: Vec<SegmentMeta>,
        truncated: Vec<TruncationRecord>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool_table_tokens: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        truncated_total: Option<u64>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        deduped: Vec<DedupMeta>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        skill_skipped: Vec<SkillSkipMeta>,
        /// The resolved model context window (p32.1 §3.10).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model_context_window: Option<u64>,
        /// The turn-level model input ceiling.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model_input_limit: Option<u64>,
        /// The turn-level output reservation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model_output_reservation: Option<u64>,
        /// Where the context window came from.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model_window_source: Option<String>,
        /// Where the input limit came from.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model_input_source: Option<String>,
        /// The legacy alias for `model_input_source`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model_limit_source: Option<String>,
        /// The calibration EMA of actual over estimated tokens.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        estimate_ratio: Option<f64>,
        /// The calibration multiplier applied to preflight estimates.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        estimate_factor: Option<f64>,
        /// Whether a conservative default limit was used.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fallback: Option<bool>,
        /// Whether observed usage exceeded the window.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_above_window: Option<bool>,
        /// The model-catalog resolution outcome.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        catalog_status: Option<String>,
        /// Where the vision capability came from (p32.6).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model_capability_vision_source: Option<String>,
        /// The first outbound history seq.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        history_first_seq: Option<u64>,
        /// The last outbound history seq.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        history_last_seq: Option<u64>,
        /// The number of outbound history entries.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        history_entry_count: Option<u64>,
        /// The number of wire messages after mapping.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        history_wire_message_count: Option<u64>,
        /// The rolling hash over the outbound history wire messages.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        history_prefix_hash: Option<String>,
        /// The relationship to the previous outbound request.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix_state: Option<String>,
    },
    #[serde(rename = "turn.end")]
    TurnEnd {
        turn_id: TurnId,
        reason: TurnEndReason,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_message_id: Option<MessageId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        finish_reason: Option<FinishReasonView>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        usage: Option<TurnUsage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<ErrorCode>,
        /// The abort trigger, when the turn was cancelled or over budget (p58).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        abort_cause: Option<AbortCauseView>,
    },
    Compaction {
        summary: String,
        shadowed_event_ids: Vec<EventId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        first_kept_event_id: Option<EventId>,
        tokens_before: u64,
        tokens_after: u64,
    },
    Branch {
        parent_session_id: SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fork_event_id: Option<EventId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inherited_cut: Option<EventId>,
    },
    Reset {
        reason: String,
    },
    Permission {
        preset: String,
    },
    Memory {
        entry_id: MemoryId,
        action: String,
    },
    Approval {
        approval_id: ApprovalId,
        status: ApprovalStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        /// The authority port of a network target (spec 309.3 §3.1); `Some`
        /// exactly when `host` is. Omitted when absent, so an event from a
        /// build without this field serializes byte for byte the same.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        rule_ids: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        targets: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        suggestions: Vec<PermissionMatcherView>,
    },
    Rewind {
        to_event_id: EventId,
    },
    Plan {
        plan_id: PlanId,
        status: PlanStatus,
    },
    Hook {
        hook_id: HookId,
        event: HookEvent,
        decision: String,
    },
    #[serde(rename = "file.changed")]
    FileChanged {
        event_id: FileChangeId,
        path: String,
    },
    #[serde(rename = "agent.message")]
    AgentMessage {
        message_id: AgentMessageId,
        kind: AgentMessageKind,
    },
    Custom {
        kind: String,
        payload: Value,
        display: bool,
    },
}

impl SessionEvent {
    /// An approval event with no optional history fields.
    #[must_use]
    pub fn approval(approval_id: ApprovalId, status: ApprovalStatus) -> Self {
        Self::Approval {
            approval_id,
            status,
            key: None,
            host: None,
            port: None,
            rule_ids: Vec::new(),
            reason: None,
            targets: Vec::new(),
            suggestions: Vec::new(),
        }
    }

    /// The stable kind of this variant.
    pub const fn kind(&self) -> EventKind {
        match self {
            SessionEvent::Header(_) => EventKind::Header,
            SessionEvent::Message(_) => EventKind::Message,
            SessionEvent::TurnStart { .. } => EventKind::TurnStart,
            SessionEvent::ContextBuilt { .. } => EventKind::ContextBuilt,
            SessionEvent::TurnEnd { .. } => EventKind::TurnEnd,
            SessionEvent::Compaction { .. } => EventKind::Compaction,
            SessionEvent::Branch { .. } => EventKind::Branch,
            SessionEvent::Reset { .. } => EventKind::Reset,
            SessionEvent::Permission { .. } => EventKind::Permission,
            SessionEvent::Memory { .. } => EventKind::Memory,
            SessionEvent::Approval { .. } => EventKind::Approval,
            SessionEvent::Rewind { .. } => EventKind::Rewind,
            SessionEvent::Plan { .. } => EventKind::Plan,
            SessionEvent::Hook { .. } => EventKind::Hook,
            SessionEvent::FileChanged { .. } => EventKind::FileChanged,
            SessionEvent::AgentMessage { .. } => EventKind::AgentMessage,
            SessionEvent::Custom { .. } => EventKind::Custom,
        }
    }

    /// Payload rules that do not depend on the surrounding log.
    ///
    /// `Custom` must carry a non-empty kind, a whitelisted kind when
    /// `display` is set, and a payload within 64 KiB. `TurnEnd` must attribute
    /// its outcome: a `completed` turn has no `error_code` and a `failed`
    /// turn has one (p38.0 §3.1 rule 3).
    pub fn validate(&self) -> Result<(), DomainError> {
        if let SessionEvent::TurnEnd {
            reason, error_code, ..
        } = self
        {
            let wrong = match reason {
                TurnEndReason::Completed => error_code.is_some(),
                TurnEndReason::Failed => error_code.is_none(),
                _ => false,
            };
            if wrong {
                return Err(
                    DomainError::new(ErrorCode::Validation_, "turn end is not attributed")
                        .with_details(json!({ "field": "error_code" })),
                );
            }
            return Ok(());
        }
        let SessionEvent::Custom {
            kind,
            payload,
            display,
        } = self
        else {
            return Ok(());
        };
        if kind.is_empty() || (*display && !CUSTOM_KIND_WHITELIST.contains(&kind.as_str())) {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                "custom event kind is not displayable",
            )
            .with_details(json!({ "field": "custom.kind" })));
        }
        let len = serde_json::to_vec(payload)
            .map_err(|_| {
                DomainError::new(ErrorCode::Validation_, "custom payload is not serializable")
                    .with_details(json!({ "field": "payload" }))
            })?
            .len();
        if len > MAX_CUSTOM_PAYLOAD_BYTES {
            return Err(
                DomainError::new(ErrorCode::Validation_, "custom payload exceeds 64 KiB")
                    .with_details(json!({ "field": "payload", "bytes": len })),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApprovalId, MessageId, TurnId};

    #[test]
    fn an_old_shaped_approval_event_reads_the_new_fields_as_empty() {
        let id = ApprovalId::new();
        let old = json!({"approval": {"approval_id": id, "status": "pending"}});
        let event: SessionEvent = serde_json::from_value(old).expect("old shape");
        assert_eq!(event, SessionEvent::approval(id, ApprovalStatus::Pending));
    }

    #[test]
    fn an_old_turn_end_without_abort_cause_reads_none() {
        let old = json!({"turn.end":{"turn_id":TurnId::new(),"reason":"cancelled"}});
        let event: SessionEvent = serde_json::from_value(old).expect("old shape");
        assert!(matches!(
            event,
            SessionEvent::TurnEnd {
                abort_cause: None,
                ..
            }
        ));
    }

    #[test]
    fn an_approval_event_round_trips_its_history_fields() {
        let event = SessionEvent::Approval {
            approval_id: ApprovalId::new(),
            status: ApprovalStatus::Denied,
            key: Some("ab".repeat(32)),
            host: Some("example.com".into()),
            port: Some(443),
            rule_ids: vec!["shell.risk.shell_operator".into()],
            reason: Some("timeout".into()),
            targets: vec!["/outside".into()],
            suggestions: vec![],
        };
        let text = serde_json::to_string(&event).expect("serialize");
        let back: SessionEvent = serde_json::from_str(&text).expect("round trip");
        assert_eq!(back, event);
    }

    #[test]
    fn an_approval_event_round_trips_the_port() {
        let event = SessionEvent::Approval {
            approval_id: ApprovalId::new(),
            status: ApprovalStatus::Approved,
            key: None,
            host: Some("example.com".into()),
            port: Some(443),
            rule_ids: Vec::new(),
            reason: None,
            targets: Vec::new(),
            suggestions: vec![],
        };
        let text = serde_json::to_string(&event).expect("serialize");
        assert!(text.contains("\"port\":443"), "{text}");
        let back: SessionEvent = serde_json::from_str(&text).expect("round trip");
        assert_eq!(back, event);
    }

    #[test]
    fn an_approval_event_without_a_port_serializes_like_before() {
        let approval_id = ApprovalId::new();
        let event = SessionEvent::Approval {
            approval_id,
            status: ApprovalStatus::Approved,
            key: None,
            host: None,
            port: None,
            rule_ids: Vec::new(),
            reason: None,
            targets: Vec::new(),
            suggestions: vec![],
        };
        assert_eq!(
            serde_json::to_string(&event).expect("serialize"),
            format!(
                "{{\"approval\":{{\"approval_id\":\"{approval_id}\",\"status\":\"approved\"}}}}"
            )
        );
    }

    #[test]
    fn approval_event_with_suggestions_round_trips() {
        use crate::{PathAccess, PermissionMatcherView};
        let suggestions = vec![
            PermissionMatcherView::Tool {
                tool_id: "mcp__docs__search".into(),
            },
            PermissionMatcherView::CommandPrefix {
                argv: vec!["cargo".into(), "test".into()],
            },
            PermissionMatcherView::Path {
                path: "/repo/docs".into(),
                access: PathAccess::Read,
            },
        ];
        let event = SessionEvent::Approval {
            approval_id: ApprovalId::new(),
            status: ApprovalStatus::Approved,
            key: None,
            host: None,
            port: None,
            rule_ids: Vec::new(),
            reason: None,
            targets: Vec::new(),
            suggestions: suggestions.clone(),
        };
        let text = serde_json::to_string(&event).expect("serialize");
        assert!(text.contains("\"suggestions\""), "{text}");
        let back: SessionEvent = serde_json::from_str(&text).expect("round trip");
        assert_eq!(back, event);

        let empty = SessionEvent::approval(ApprovalId::new(), ApprovalStatus::Pending);
        let text = serde_json::to_string(&empty).expect("serialize");
        assert!(!text.contains("suggestions"), "{text}");
    }

    #[test]
    fn an_approval_event_without_suggestions_deserializes_to_empty() {
        for status in ["pending", "approved", "denied", "expired"] {
            let id = ApprovalId::new();
            let old = json!({"approval": {"approval_id": id, "status": status}});
            let event: SessionEvent = serde_json::from_value(old).expect("old shape");
            let SessionEvent::Approval { suggestions, .. } = &event else {
                panic!("an approval event");
            };
            assert!(suggestions.is_empty(), "{status}");
        }
    }

    fn custom(kind: &str, payload: Value, display: bool) -> SessionEvent {
        SessionEvent::Custom {
            kind: kind.into(),
            payload,
            display,
        }
    }

    #[test]
    fn the_kind_set_has_seventeen_stable_tags() {
        let tags = [
            "header",
            "message",
            "turn.start",
            "context.built",
            "turn.end",
            "compaction",
            "branch",
            "reset",
            "permission",
            "memory",
            "approval",
            "rewind",
            "plan",
            "hook",
            "file.changed",
            "agent.message",
            "custom",
        ];
        assert_eq!(EventKind::ALL.len(), 17);
        for (kind, tag) in EventKind::ALL.iter().zip(tags) {
            assert_eq!(kind.as_str(), tag);
            assert_eq!(EventKind::from_wire(tag), Some(*kind));
        }
        assert_eq!(EventKind::from_wire("turn.started"), None);
        assert_eq!(EventKind::from_wire("message.completed"), None);
    }

    #[test]
    fn every_variant_reports_its_kind() {
        assert_eq!(
            SessionEvent::Reset { reason: "x".into() }.kind(),
            EventKind::Reset
        );
        assert_eq!(
            SessionEvent::TurnStart {
                turn_id: TurnId::new(),
                input_message_id: MessageId::new(),
            }
            .kind(),
            EventKind::TurnStart
        );
        assert_eq!(
            custom("plugin.note", json!({}), false).kind(),
            EventKind::Custom
        );
        assert_eq!(
            SessionEvent::TurnEnd {
                turn_id: TurnId::new(),
                reason: TurnEndReason::Completed,
                output_message_id: None,
                finish_reason: None,
                usage: None,
                error_code: None,
                abort_cause: None,
            }
            .kind(),
            EventKind::TurnEnd
        );
    }

    #[test]
    fn custom_payload_size_boundary_is_measured_on_the_serialized_form() {
        let fits = custom("plugin.note", json!("x".repeat(65_534)), false);
        assert_eq!(fits.validate(), Ok(()));
        let does_not_fit = custom("plugin.note", json!("x".repeat(65_535)), false);
        let error = does_not_fit.validate().unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation_);
        assert_eq!(error.details.unwrap()["field"], "payload");
    }

    #[test]
    fn custom_display_requires_a_whitelisted_kind() {
        assert_eq!(custom("todo.updated", json!({}), true).validate(), Ok(()));
        assert_eq!(custom("plugin.note", json!({}), false).validate(), Ok(()));
        let error = custom("plugin.note", json!({}), true)
            .validate()
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation_);
        assert_eq!(error.details.unwrap()["field"], "custom.kind");
        let empty = custom("", json!({}), false).validate().unwrap_err();
        assert_eq!(empty.details.unwrap()["field"], "custom.kind");
        assert!(CUSTOM_KIND_WHITELIST.contains(&"todo.updated"));
    }
}
