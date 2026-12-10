//! Payload types carried by the closed event set (spec 17 §3).
//!
//! These shapes were defined by the superseded domain model and are frozen
//! here because the current spec set has no other owner for them. Every
//! optional member is omitted rather than serialized as `null`.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{AgentId, Budget, DomainError, ErrorCode, PresetId, SessionId, Timestamp, WorkspaceId};

/// What one turn consumed, reported on `turn.end` (p38.0 §3.1).
///
/// `budget` holds the amount used, not the limits. The cache counters refine
/// `tokens_in` and are never added to it a second time. `estimated` is true
/// when the provider returned no usage and feature 59 estimated one.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TurnUsage {
    pub budget: Budget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
    /// Reported reasoning tokens, already included in output tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    /// Model candidate attempts accounted for by this turn.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub attempts: u32,
    pub estimated: bool,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// The first event of a session: identity, format version, and origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionHeader {
    pub id: SessionId,
    pub format_version: u16,
    pub created_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<SessionId>,
    pub delegation_depth: u8,
    pub origin: String,
    // The binding is all-or-nothing; `validate_binding` is the only check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<AgentId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<WorkspaceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<PresetId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_generation: Option<u64>,
    /// The security profile the session requested at create (spec 240.1 §3.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_profile: Option<String>,
}

impl SessionHeader {
    /// `Ok(())` when all five binding values are present or all five are
    /// absent, and `Validation_` naming the first missing field when mixed.
    pub fn validate_binding(&self) -> Result<(), DomainError> {
        let present = [
            self.agent_id.is_some(),
            self.workspace_id.is_some(),
            self.workspace_generation.is_some(),
            self.preset_id.is_some(),
            self.preset_generation.is_some(),
        ];
        if present.iter().all(|found| *found) || present.iter().all(|found| !*found) {
            return Ok(());
        }
        let field = [
            "agent_id",
            "workspace_id",
            "workspace_generation",
            "preset_id",
            "preset_generation",
        ]
        .into_iter()
        .zip(present)
        .find(|(_, found)| !*found)
        .map(|(name, _)| name)
        .expect("a mixed binding has a missing field");
        Err(
            DomainError::new(ErrorCode::Validation_, "incomplete session binding")
                .with_details(serde_json::json!({ "field": field })),
        )
    }
}

/// Metadata for one context segment. It never carries the segment text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentMeta {
    pub kind: String,
    pub channel: String,
    pub source: String,
    pub bytes: u64,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<u64>,
}

/// An inclusive `seq` interval, kept as a named struct so the golden is
/// self-describing rather than a bare two-element array.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeqRange {
    pub first: u64,
    pub last: u64,
}

/// One truncation decision, recoverable from the `context.built` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TruncationRecord {
    pub kind: String,
    pub dropped: u64,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_seqs: Option<SeqRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_original: Option<u64>,
}

/// One same-kind content dedup decision, kept so `context.built` can report
/// which source survived and which was dropped as a duplicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupMeta {
    pub kind: String,
    pub kept_source: String,
    pub dropped_source: String,
}

/// A skill that was skipped or truncated before the budget ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillSkipMeta {
    pub path: String,
    pub reason: String,
}

macro_rules! closed_enum {
    ($name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        /// A closed wire set: an unknown name fails, never falls back.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $($variant),+
        }

        impl $name {
            /// Every value, in spec order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The stable wire name.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire),+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }
    };
}

closed_enum!(TurnEndReason {
    Completed => "completed",
    Cancelled => "cancelled",
    Failed => "failed",
    Forked => "forked",
    BudgetExceeded => "budget_exceeded",
});

closed_enum!(AbortCauseView {
    UserCancel => "user_cancel",
    BudgetExceeded => "budget_exceeded",
    Estop => "estop",
    Shutdown => "shutdown",
});

closed_enum!(ApprovalStatus {
    Pending => "pending",
    Approved => "approved",
    Denied => "denied",
    Expired => "expired",
});

closed_enum!(PlanStatus {
    Draft => "draft",
    WaitingApproval => "waiting_approval",
    Approved => "approved",
    Rejected => "rejected",
    Executing => "executing",
    Completed => "completed",
});

closed_enum!(HookEvent {
    SessionStart => "session_start",
    PreToolUse => "pre_tool_use",
    PostToolUse => "post_tool_use",
    PermissionRequest => "permission_request",
    Stop => "stop",
    SessionEnd => "session_end",
});

closed_enum!(AgentMessageKind {
    Notice => "notice",
    Request => "request",
    Reply => "reply",
});

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_table<T>(all: &[T], wire: &[&str])
    where
        T: Copy + Serialize + serde::de::DeserializeOwned + PartialEq + fmt::Debug,
    {
        assert_eq!(all.len(), wire.len());
        for (value, name) in all.iter().zip(wire) {
            let json = serde_json::to_string(value).unwrap();
            assert_eq!(json, format!("\"{name}\""));
            assert_eq!(serde_json::from_str::<T>(&json).unwrap(), *value);
            assert!(name.is_empty() || !name.contains(char::is_uppercase));
        }
    }

    #[test]
    fn enum_wire_names_are_snake_case_and_closed() {
        assert_table(
            TurnEndReason::ALL,
            &[
                "completed",
                "cancelled",
                "failed",
                "forked",
                "budget_exceeded",
            ],
        );
        assert_table(
            ApprovalStatus::ALL,
            &["pending", "approved", "denied", "expired"],
        );
        assert_table(
            PlanStatus::ALL,
            &[
                "draft",
                "waiting_approval",
                "approved",
                "rejected",
                "executing",
                "completed",
            ],
        );
        assert_table(
            HookEvent::ALL,
            &[
                "session_start",
                "pre_tool_use",
                "post_tool_use",
                "permission_request",
                "stop",
                "session_end",
            ],
        );
        assert_table(AgentMessageKind::ALL, &["notice", "request", "reply"]);
        assert_table(
            AbortCauseView::ALL,
            &["user_cancel", "budget_exceeded", "estop", "shutdown"],
        );
        assert_eq!(PlanStatus::WaitingApproval.as_str(), "waiting_approval");
        assert_eq!(TurnEndReason::BudgetExceeded.as_str(), "budget_exceeded");
        assert_eq!(HookEvent::PreToolUse.to_string(), "pre_tool_use");
    }

    #[test]
    fn unknown_payload_value_is_an_error_not_a_skip() {
        for bad in ["\"canceled\"", "\"Cancelled\"", "\"\"", "1", "null"] {
            assert!(serde_json::from_str::<TurnEndReason>(bad).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<PlanStatus>("\"waiting\"").is_err());
        assert!(serde_json::from_str::<HookEvent>("\"preToolUse\"").is_err());
        assert!(serde_json::from_str::<AgentMessageKind>("\"broadcast\"").is_err());
    }

    #[test]
    fn header_and_truncation_omit_absent_optionals() {
        let header = SessionHeader {
            id: SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
            format_version: 1,
            created_at: Timestamp::from_millis(1_793_232_000_000),
            cwd: None,
            parent_session_id: None,
            delegation_depth: 0,
            origin: "cli".into(),
            agent_id: None,
            workspace_id: None,
            workspace_generation: None,
            preset_id: None,
            preset_generation: None,
            security_profile: None,
        };
        assert_eq!(
            serde_json::to_string(&header).unwrap(),
            r#"{"id":"01JCE7Y8Z6QK4M2N8V3T5B9X1B","format_version":1,"created_at":1793232000000,"delegation_depth":0,"origin":"cli"}"#
        );
        let record = TruncationRecord {
            kind: "history".into(),
            dropped: 2,
            reason: "budget".into(),
            kept_seqs: None,
            source: None,
            bytes_original: None,
        };
        assert_eq!(
            serde_json::to_string(&record).unwrap(),
            r#"{"kind":"history","dropped":2,"reason":"budget"}"#
        );
        let kept = TruncationRecord {
            kept_seqs: Some(SeqRange { first: 3, last: 9 }),
            ..record
        };
        assert_eq!(
            serde_json::to_string(&kept).unwrap(),
            r#"{"kind":"history","dropped":2,"reason":"budget","kept_seqs":{"first":3,"last":9}}"#
        );
        assert_eq!(
            serde_json::from_str::<TruncationRecord>(
                r#"{"kind":"history","dropped":2,"reason":"budget","kept_seqs":{"first":3,"last":9}}"#
            )
            .unwrap(),
            kept
        );
    }
}
