//! Startup recovery for children a crash left running (spec 87.2 §3.7).
//!
//! A child is never resumed: the previous process's turn is gone and its
//! provider streams are unrecoverable. The child is marked `blocked` with the
//! reason `interrupted`, archived, and left for the parent to rediscover.

use rsia_core::StorageError;
use rsia_core::delegation::{Evidence, EvidenceKind, ResultEnvelope, TaskBudget, TaskStatus};
use rsia_core::turn::Clock;
use rsia_protocol::{Event, EventId, SessionEvent, SessionId, TASK_RESULT_KIND, TaskId, UlidId};
use rsia_storage::JsonlEventStore;
use rsia_storage::SqliteIndex;
use rsia_storage::registry::Registry;

use crate::log::DaemonLog;
use crate::turn::read_pages;

/// Marks every still-active child session `blocked`/`interrupted`, archives it,
/// and returns how many were repaired.
///
/// The audit id is derived from the child session, because no row survives the
/// crash to name the task.
///
/// # Errors
///
/// Returns the store's error when a child log cannot be read or written. An
/// archive failure is logged and retried by the next startup instead.
pub fn recover_interrupted_children(
    registry: &dyn Registry,
    events: &JsonlEventStore,
    _index: &SqliteIndex,
    clock: &dyn Clock,
    log: &DaemonLog,
) -> Result<usize, StorageError> {
    let children = match registry.active_child_sessions() {
        Ok(children) => children,
        Err(error) => {
            return Err(StorageError::Database {
                detail: error.to_string(),
            });
        }
    };
    let mut marked = 0;
    for child in children {
        let envelope = interrupted_envelope();
        let payload = serde_json::json!({
            "task_id": TaskId::from_ulid(child.into_inner()),
            "status": envelope.status.as_str(),
            "reason": "interrupted",
            "result": envelope,
            "child_session_id": child,
        });
        append(
            events,
            clock,
            child,
            SessionEvent::Custom {
                kind: TASK_RESULT_KIND.to_owned(),
                payload,
                display: false,
            },
        )?;
        if let Err(error) = registry.archive_session(child) {
            log.line(&format!(
                "recovery subagent_archive_failed session={child} error={error}"
            ));
            continue;
        }
        marked += 1;
    }
    Ok(marked)
}

/// The synthesized result an interrupted child receives.
fn interrupted_envelope() -> ResultEnvelope {
    ResultEnvelope {
        status: TaskStatus::Blocked,
        summary: "the child session was interrupted by a daemon restart".to_owned(),
        artifacts: Vec::new(),
        evidence: vec![Evidence {
            kind: EvidenceKind::Output,
            detail: "startup recovery marked the unfinished child interrupted".to_owned(),
        }],
        open_questions: Vec::new(),
        budget_used: TaskBudget::default(),
        reason: Some("interrupted".to_owned()),
    }
}

/// Appends one event after the child log's current tail.
fn append(
    events: &JsonlEventStore,
    clock: &dyn Clock,
    session: SessionId,
    event: SessionEvent,
) -> Result<(), StorageError> {
    let mut next_seq = 1;
    read_pages(events, session, |page| {
        if let Some(last) = page.last() {
            next_seq = last.seq.saturating_add(1);
        }
    })?;
    let event = Event::new(
        EventId::new(),
        session,
        next_seq,
        event,
        None,
        None,
        clock.now(),
    )
    .map_err(|error| StorageError::Database {
        detail: error.to_string(),
    })?;
    events.append(event)?;
    Ok(())
}
