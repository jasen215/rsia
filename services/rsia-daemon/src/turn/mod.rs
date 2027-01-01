//! The daemon side of one turn (spec 38 §3): the event journal, the transient
//! notification port, the delta sink, the context rebuild, the loop, the
//! `turn.start` handler, startup recovery, and the owned runtime bundle.

use rsia_core::{EventStore, StorageError};
use rsia_protocol::{ErrorCode, ErrorObject, Event, SessionId, Timestamp, TurnId};
use rsia_storage::{SqliteIndex, record_turn_end};

use crate::log::DaemonLog;

mod active;
mod cancel;
mod compaction;
mod compaction_adapter;
mod dispatch;
mod error;
mod event_sink;
mod fs_config;
mod handler;
mod inputs;
mod journal;
mod log_sink;
mod notice_sink;
mod notify;
pub(crate) mod policy_integrity;
mod provider_adapter;
mod recovery;
mod route;
mod run;
mod runtime;
mod sandbox_policy;
mod sandbox_prep;
mod sandbox_rebind;
mod session_meter;
mod session_notice;
mod session_shell;
mod session_store;
pub(crate) mod session_sweep;
mod session_warning;
mod shell_config;
mod shell_sessions;
mod spill_dir;
mod tooling;
mod tooling_hooks;

pub use active::{ActiveTurn, ActiveTurnRegistry, TurnRegistration};
pub use cancel::{SessionCancelHandler, TurnCancelHandler};
pub use compaction::{
    AUDIT_KIND, CompactionDeps, CompactionFlightGuard, CompactionOutcome, CompactionService,
    NoopInvalidator, ProviderSessionInvalidator,
};
pub use compaction_adapter::DaemonCompaction;
pub use error::TurnError;
pub use event_sink::DaemonEventSink;
pub use handler::{ChannelTurnInput, TurnStartHandler};
pub use inputs::{
    PENDING_INPUT_CAPACITY, QueueFull, QueuedInput, SessionInputQueue, TurnInputQueue,
};
pub use journal::{AppendedEvent, TurnJournal};
pub use log_sink::DaemonLogSink;
pub use notice_sink::DaemonNoticeSink;
pub use notify::{
    ConnectionNotifier, DeltaNotice, DraftNotifier, DraftSnapshot, MessageCompletedNotice,
    SessionWarningNotice, TeeNotifier, ToolCallNotice, ToolResultNotice, TurnNotifier,
    turn_finished_payload, turn_started_payload,
};
pub use provider_adapter::DaemonProvider;
pub use recovery::{RecoveredTurn, recover_running_turns};
pub use route::RouteCooldowns;
pub use rsia_runtime::TurnSink;
pub use run::{TurnInput, TurnPorts, run_turn};
pub use runtime::{ApprovalDeniedSink, TurnRuntime};
pub use session_meter::SessionMeterService;
pub use session_notice::DaemonSessionNotices;
pub(crate) use session_shell::session_shell_config;
pub use session_store::DaemonSessionStore;
pub use session_warning::SessionWarningTracker;
pub use shell_sessions::{DaemonShellSessions, session_redaction_policy};
pub use tooling::{
    ToolingDeps, ToolingError, TurnTooling, build_turn_tooling, turn_tool_policy,
    workspace_bound_posture,
};
pub use tooling_hooks::DaemonSessionLifecycleAudit;
pub(crate) use tooling_hooks::{DaemonPolicyClock, ProxyAuditLog};
pub use tooling_hooks::{GroupAuditFacts, audit_line};

/// How many events one log read asks for.
pub(crate) const READ_PAGE: usize = 4096;

/// Reads every event page of one session with one termination rule.
///
/// The only stop condition is an empty page: a short page is not treated as the
/// end, because a store may return fewer events than asked even when the log
/// continues. `on_page` sees each page in log order.
///
/// # Errors
///
/// Returns the store's error when a page cannot be read.
pub(crate) fn read_pages(
    events: &dyn EventStore,
    session_id: SessionId,
    mut on_page: impl FnMut(&[Event]),
) -> Result<(), StorageError> {
    let mut from = 0;
    loop {
        let page = events.read_from(session_id, from, READ_PAGE)?;
        if page.is_empty() {
            return Ok(());
        }
        on_page(&page);
        // The page is non-empty, so `last` always advances the cursor.
        from = page
            .last()
            .map_or(from, |event| event.seq.saturating_add(1));
    }
}

/// Updates the `sessions` row after a durable `turn.end`, logging a failure.
///
/// `turn.end` is already fsynced, so a miss or a failed row update is logged
/// and left for the next import; neither rolls the turn back.
pub(crate) fn record_session_row(
    index: &SqliteIndex,
    log: &DaemonLog,
    session: SessionId,
    turn: TurnId,
    seq: u64,
    created_at: Timestamp,
) -> Result<(), StorageError> {
    match record_turn_end(index, session, seq, created_at) {
        Ok(true) => Ok(()),
        Ok(false) => {
            log.line(&format!(
                "turn.session_row_missing session={session} turn={turn} seq={seq}"
            ));
            Ok(())
        }
        Err(error) => {
            log.line(&format!(
                "turn.session_row_failed session={session} turn={turn} error={error}"
            ));
            Err(error)
        }
    }
}

/// The opaque internal error the wire carries.
pub(crate) fn internal() -> ErrorObject {
    ErrorObject::from_code(
        ErrorCode::InternalError,
        ErrorCode::InternalError.default_message(),
    )
}

/// A malformed-body parameter error, matching the path the router's
/// canonicalization would name.
pub(crate) fn invalid_params() -> ErrorObject {
    ErrorObject::from_code(ErrorCode::InvalidParams, "invalid params")
        .with_details(serde_json::json!({ "path": "params" }))
}
