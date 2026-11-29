//! The notification catalog and its event-source rule (spec 24 §3.4).

use serde_json::json;

use crate::{
    DomainError, ErrorCode, Notification, NotificationEnvelope, NotificationScope,
    SESSION_EFFORT_KIND, SESSION_MODEL_KIND, TODO_UPDATED_KIND,
};

/// Where a notification comes from. Every committed event has at least one
/// rebuildable notification; the rest may be live-only enhancements
/// (spec 60.8 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationSource {
    /// The event variant with this wire kind.
    Event(&'static str),
    /// The whitelisted `Custom.kind` with this name.
    Custom(&'static str),
    /// Any event wire kind, used only by `event.appended`.
    EventAny,
    /// A `Custom` event with `display: true`, used by `notice.appended`.
    CustomAny,
    /// A live enhancement that is never replayed.
    LiveOnly,
    /// Derived from usage; the only notification that is not persisted.
    Derived(&'static str),
    /// A daemon log record (feature 66).
    DaemonLog,
}

/// One notification: scope, payload keys, and source.
#[derive(Debug, Clone, Copy)]
pub struct NotificationSpec {
    pub name: &'static str,
    pub scope: NotificationScope,
    pub required_payload: &'static [&'static str],
    pub optional_payload: &'static [&'static str],
    pub source: NotificationSource,
}

macro_rules! notification {
    ($name:literal, $scope:ident, [$($required:literal),* $(,)?], [$($optional:literal),* $(,)?], $source:expr) => {
        NotificationSpec {
            name: $name,
            scope: NotificationScope::$scope,
            required_payload: &[$($required),*],
            optional_payload: &[$($optional),*],
            source: $source,
        }
    };
}

impl NotificationSpec {
    /// Every notification, in spec table order.
    pub const ALL: &'static [NotificationSpec] = &[
        notification!(
            "turn.started",
            Session,
            ["turn_id"],
            [],
            NotificationSource::Event("turn.start")
        ),
        notification!(
            "message.created",
            Session,
            ["message_id", "role"],
            [
                "content",
                "tool_call_id",
                "is_error",
                "result",
                "producer",
                "form"
            ],
            NotificationSource::Event("message")
        ),
        notification!(
            "message.delta",
            Stream,
            ["turn_id", "message_id", "revision", "offset", "text"],
            [],
            NotificationSource::Derived("stream")
        ),
        notification!(
            "message.completed",
            Session,
            ["turn_id", "message_id", "usage"],
            ["finish_reason", "context_tokens"],
            NotificationSource::LiveOnly
        ),
        notification!(
            "tool.call",
            Session,
            ["turn_id", "tool_call_id", "tool_id", "args_preview"],
            [],
            NotificationSource::LiveOnly
        ),
        notification!(
            "tool.result",
            Session,
            ["turn_id", "tool_call_id", "status"],
            ["output_ref"],
            NotificationSource::LiveOnly
        ),
        notification!(
            "turn.finished",
            Session,
            ["turn_id", "reason", "usage"],
            [
                "output_message_id",
                "finish_reason",
                "error_code",
                "abort_cause"
            ],
            NotificationSource::Event("turn.end")
        ),
        notification!(
            "session.warning",
            Session,
            ["code", "message"],
            ["dimension", "used", "limit", "threshold_percent"],
            NotificationSource::Derived("usage")
        ),
        notification!(
            "approval.requested",
            Session,
            ["approval_id", "kind", "turn_id", "summary", "deadline"],
            [
                "plan_id",
                "tool_call_id",
                "tool_id",
                "origin_session_id",
                "task_id"
            ],
            NotificationSource::LiveOnly
        ),
        notification!(
            "approval.decided",
            Session,
            ["approval_id", "decision", "decided_by"],
            [],
            NotificationSource::LiveOnly
        ),
        notification!(
            "todo.updated",
            Session,
            ["version", "fingerprint", "item_count"],
            ["todos"],
            NotificationSource::Custom(TODO_UPDATED_KIND)
        ),
        notification!(
            "notice.appended",
            Session,
            ["kind", "text"],
            [],
            NotificationSource::CustomAny
        ),
        notification!(
            "compaction.created",
            Session,
            ["summary", "tokens_before"],
            [],
            NotificationSource::Event("compaction")
        ),
        notification!(
            "event.appended",
            Session,
            ["kind"],
            [],
            NotificationSource::EventAny
        ),
        notification!(
            "attachment.opened",
            Session,
            ["attachment_id", "replayed_through", "last_seq"],
            [],
            NotificationSource::LiveOnly
        ),
        notification!(
            "attachment.closed",
            Session,
            ["attachment_id", "reason"],
            [],
            NotificationSource::LiveOnly
        ),
        notification!(
            "daemon.warning",
            Daemon,
            ["code", "message"],
            [],
            NotificationSource::DaemonLog
        ),
        notification!(
            "security.state_changed",
            Daemon,
            ["engaged", "scope", "reason"],
            ["area"],
            NotificationSource::DaemonLog
        ),
        notification!(
            "cron.changed",
            Daemon,
            ["job_id", "revision"],
            ["display"],
            NotificationSource::LiveOnly
        ),
        notification!(
            "session.model",
            Session,
            [],
            ["provider_id", "model", "reset"],
            NotificationSource::Custom(SESSION_MODEL_KIND)
        ),
        notification!(
            "session.effort",
            Session,
            [],
            ["effort", "reset"],
            NotificationSource::Custom(SESSION_EFFORT_KIND)
        ),
        notification!(
            "shell.user_finished",
            Daemon,
            [
                "session_id",
                "run_id",
                "exit_code",
                "duration_ms",
                "cwd",
                "sandbox",
                "output_tail",
                "truncated",
                "cancelled",
                "denial",
                "error"
            ],
            [],
            NotificationSource::LiveOnly
        ),
    ];

    /// The spec for a wire method name, or `None` for an unknown notification.
    pub fn find(name: &str) -> Option<&'static NotificationSpec> {
        NotificationSpec::ALL.iter().find(|spec| spec.name == name)
    }

    /// Whether this notification is a control frame rather than a session
    /// event.
    ///
    /// Approvals are anchored at the parent's `task.delegated` seq, so many
    /// frames share one seq. They must be delivered immediately and never
    /// deduped, buffered as a gap, or allowed to move a watermark.
    #[must_use]
    pub fn is_control_frame(&self) -> bool {
        matches!(self.name, "approval.requested" | "approval.decided")
    }

    /// Every notification name, in table order.
    pub fn names() -> Vec<&'static str> {
        NotificationSpec::ALL.iter().map(|spec| spec.name).collect()
    }
}

/// Validate a notification frame against its catalog row.
pub fn validate_notification(
    frame: &Notification,
) -> Result<(NotificationEnvelope, &'static NotificationSpec), DomainError> {
    let envelope = NotificationEnvelope::from_notification(frame)?;
    let spec = NotificationSpec::find(&frame.method).ok_or_else(|| {
        DomainError::new(ErrorCode::Validation_, "unknown notification")
            .with_details(json!({"field": "method"}))
    })?;
    if envelope.scope != spec.scope {
        return Err(DomainError::new(
            ErrorCode::Validation_,
            "notification scope does not match its catalog row",
        )
        .with_details(json!({"field": "scope"})));
    }
    for key in spec.required_payload {
        if envelope.payload.get(*key).is_none() {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                "notification payload is incomplete",
            )
            .with_details(json!({"path": format!("payload.{key}")})));
        }
    }
    Ok((envelope, spec))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EventId, Timestamp};

    fn event() -> EventId {
        EventId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C").unwrap()
    }

    #[test]
    fn a_daemon_notification_carrying_seq_is_rejected() {
        let mut frame = NotificationEnvelope::daemon(
            "daemon.warning",
            "1.0",
            event(),
            Timestamp::from_millis(1),
            json!({"code": "x", "message": "y"}),
        )
        .to_notification();
        frame.params["seq"] = json!(1);
        assert_eq!(
            validate_notification(&frame).unwrap_err().code,
            ErrorCode::Validation_
        );
    }

    #[test]
    fn a_session_notification_missing_seq_is_rejected() {
        let mut frame = NotificationEnvelope::session(
            "turn.started",
            "1.0",
            event(),
            crate::SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
            1,
            Timestamp::from_millis(1),
            json!({"turn_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1D"}),
        )
        .to_notification();
        frame.params.as_object_mut().unwrap().remove("seq");
        assert_eq!(
            validate_notification(&frame).unwrap_err().code,
            ErrorCode::Validation_
        );
    }

    #[test]
    fn a_mis_scoped_notification_is_rejected() {
        let frame = NotificationEnvelope::session(
            "daemon.warning",
            "1.0",
            event(),
            crate::SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
            1,
            Timestamp::from_millis(1),
            json!({"code": "x", "message": "y"}),
        )
        .to_notification();
        assert_eq!(
            validate_notification(&frame).unwrap_err().code,
            ErrorCode::Validation_
        );
    }

    #[test]
    fn an_unknown_notification_is_rejected_by_validation() {
        let frame = NotificationEnvelope::daemon(
            "turn.paused",
            "1.0",
            event(),
            Timestamp::from_millis(1),
            json!({}),
        )
        .to_notification();
        assert_eq!(
            validate_notification(&frame).unwrap_err().code,
            ErrorCode::Validation_
        );
    }
}
