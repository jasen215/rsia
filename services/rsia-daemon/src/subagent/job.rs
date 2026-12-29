//! One child job: the context start, the child turn, the result event, and the
//! archive (spec 87.2 §3.1, §3.5).
//!
//! [`run_job`] never returns an error. A start, tooling, run, or log failure
//! still produces a synthesized result envelope and still archives the child,
//! so the supervisor has one shape to handle.

use std::sync::Arc;

use rsia_core::config::{ProviderConfig, SecurityProfile};
use rsia_core::delegation::{
    Evidence, EvidenceKind, ResultEnvelope, TaskBudget, TaskEnvelope, TaskStatus,
};
use rsia_core::domain::{ResolvedWorkspace, SessionBinding};
use rsia_core::turn::{AbortCause, AbortCell, Meter, SessionBudgetDimension, TurnOutcome};
use rsia_extension::{CredentialHandle, Provider};
use rsia_protocol::{
    BlobRef, Budget, ContentBlock, ErrorCode, Event, FinishReasonView, MessageId, MessageRole,
    MessageSource, PresetRef, PromptRole, SessionEvent, SessionId, SessionMessage,
    TASK_RESULT_KIND, TaskId, Timestamp, ToolCallId, TurnContextId, TurnEndReason, TurnId,
    TurnUsage,
};
use rsia_provider::secret::SecretScrubber;
use rsia_runtime::request::message_text;
use rsia_runtime::{TurnInput, TurnNoticeSink, TurnPorts, run_turn};

use crate::subagent::{CompletionSink, TaskToolContext};
use crate::turn::{
    DaemonCompaction, DaemonEventSink, DaemonLogSink, DaemonProvider, DaemonSessionStore,
    ToolingDeps, TurnJournal, TurnRuntime, build_turn_tooling,
};
use crate::turn_context::{PrefetchedTurn, TurnStartOptions};

/// Everything one child job needs from the supervisor.
pub struct JobPlan {
    /// The delegated task's identifier.
    pub task_id: TaskId,
    /// The child session this job drives.
    pub child_session_id: SessionId,
    /// The session whose turn delegated the task.
    pub parent_session_id: SessionId,
    /// The parent turn that delegated the task.
    pub parent_turn_id: TurnId,
    /// The parent's frozen context.
    pub parent_turn_context_id: TurnContextId,
    /// The validated task the child sees.
    pub envelope: TaskEnvelope,
    /// The non-task tools the parent granted.
    pub tool_ids: Vec<rsia_extension::ToolId>,
    /// The provider instance the child calls.
    pub provider: Arc<dyn Provider>,
    /// The credential resolved for that provider.
    pub credential: Option<CredentialHandle>,
    /// The provider configuration the credential was resolved from.
    pub provider_config: Arc<ProviderConfig>,
    /// The model the parent turn resolved, which the child keeps.
    pub model: String,
    /// The child session's pinned binding.
    pub binding: SessionBinding,
    /// The child workspace generation.
    pub generation: ResolvedWorkspace,
    /// The delegation root whose lease the child writes under.
    pub root_session: SessionId,
    /// The parent's `task.delegated` seq every child approval is anchored at.
    pub approval_anchor: u64,
    /// The parent's frozen tool policy hash child approvals are keyed by.
    pub parent_tool_policy_hash: BlobRef,
    /// The parent turn's frozen group scope, inherited by the child.
    pub inherited_group_scope: Option<rsia_core::tools::policy::GroupToolScope>,
    /// The parent turn's audit facts, inherited by the child.
    pub inherited_group_audit: Option<crate::turn::GroupAuditFacts>,
    /// The parent turn's frozen profile, inherited by the child.
    pub parent_security_profile: Option<SecurityProfile>,
    /// The parent turn's channel conversation, inherited by the child so a
    /// delegated approval reaches the same Owner.
    pub parent_approval_key: Option<rsia_channel::ConversationKey>,
    /// Whether the parent turn was started by the local operator.
    pub parent_local_operator: bool,
    /// The parent cancellation the child follows.
    pub parent_cancel: rsia_extension::CancelToken,
}

/// What one child job produced.
pub struct JobOutcome {
    /// The result the parent consumes.
    pub envelope: ResultEnvelope,
    /// The `seq` of the child's `task.result` event, or `0` when it could not be
    /// written.
    pub child_result_seq: u64,
    /// The child session, already archived.
    pub child_session_id: SessionId,
}

// Child skill mounts are selected from its own frozen snapshot during tooling
// construction, not inherited from the parent's external add-dir grants.
fn subagent_external_add_dirs() -> &'static [rsia_core::permissions::OneShotRoot] {
    &[]
}

/// Runs one child session end to end.
///
/// The order is: start the frozen context, append the user `TaskEnvelope`
/// message and `turn.start`, build the child tooling, run one turn, read the
/// child log, take the accepted result or synthesize one, write `task.result`,
/// and archive the child.
pub async fn run_job(runtime: Arc<TurnRuntime>, plan: JobPlan) -> JobOutcome {
    let child = plan.child_session_id;
    let turn_id = TurnId::new();
    let text = plan.envelope.render();
    let scrubber = SecretScrubber::new();

    // The child runs as the parent's agent, so a global or agent-scoped stop
    // covers it: no child turn is started, and the parent sees a failed
    // delegation rather than an empty success.
    let snapshot = crate::estop::snapshot(&runtime.index);
    if crate::estop::blocks(
        &snapshot.state,
        Some((child, plan.binding.agent_id.clone())),
    ) {
        runtime
            .log
            .line(&format!("subagent.estop_blocked session={child}"));
        return finish_without_turn(
            &runtime,
            &plan,
            synthesize_result(None, String::new(), None),
        );
    }

    // A child on the parent's route reuses the parent credential and reads the
    // same cache entry. A prefetch failure is not a failed child: the turn
    // starts from the cache or configuration only.
    let prefetched = match runtime
        .context
        .prefetch_model_limits_with(
            child,
            Some((
                plan.provider_config.provider_id.as_str(),
                plan.model.as_str(),
            )),
            plan.credential.as_ref(),
            Some(plan.provider_config.as_ref()),
            &scrubber,
        )
        .await
    {
        Ok(prefetched) => prefetched,
        Err(error) => {
            runtime.log.line(&format!(
                "subagent.model_limits_failed session={child} error={error}"
            ));
            PrefetchedTurn::default()
        }
    };

    let parts = match runtime.context.start_with_options(
        child,
        turn_id,
        TurnStartOptions {
            role: PromptRole::Subagent,
            budget_limits: None,
            max_tool_rounds: None,
            allowed_tool_ids: Some(plan.tool_ids.clone()),
            model_limits: prefetched.limits,
            inherited_group_scope: plan.inherited_group_scope.clone(),
            inherited_group_audit: plan.inherited_group_audit.clone(),
            inherited_security_profile: plan.parent_security_profile,
            approval_key: plan.parent_approval_key.clone(),
            local_operator: plan.parent_local_operator,
            provider_override: Some((plan.provider_config.provider_id.clone(), plan.model.clone())),
            ..TurnStartOptions::default()
        },
    ) {
        Ok(start) => start.into_parts(),
        Err(error) => {
            runtime.log.line(&format!(
                "subagent.start_failed session={child} error={error}"
            ));
            return finish_without_turn(
                &runtime,
                &plan,
                synthesize_result(None, String::new(), None),
            );
        }
    };
    if parts.build.context.provider() != plan.provider_config.provider_id {
        runtime.log.line(&format!(
            "subagent.provider_mismatch session={child} context={} provider={}",
            parts.build.context.provider(),
            plan.provider_config.provider_id
        ));
    }

    let started = open_child_turn(&runtime, child, turn_id, parts.build.context.id(), &text);
    let opened = match started {
        Ok(opened) => opened,
        Err(message) => {
            runtime.log.line(&format!(
                "subagent.log_failed session={child} error={message}"
            ));
            return finish_without_turn(&runtime, &plan, synthesize_log_failure(String::new()));
        }
    };
    let input_message_id = opened.input_message_id;
    let mut journal = opened.journal;

    // The cell is the child turn's abort source: the loop watches it and the
    // parent's cancel raises through the watcher spawned before the run.
    let cell = Arc::new(AbortCell::new());

    let sink = Arc::new(CompletionSink::new());
    let task = Arc::new(TaskToolContext {
        session_id: child,
        turn_id,
        turn_context_id: parts.build.context.id(),
        provider_id: parts.build.context.provider().to_owned(),
        model: parts.build.context.model().to_owned(),
        binding: plan.binding.clone(),
        cwd: std::path::PathBuf::from(parts.build.context.cwd()),
        child_tool_allowlist: Vec::new(),
        parent_tool_policy_hash: plan.parent_tool_policy_hash.clone(),
        group_scope: parts.group_scope.clone(),
        group_audit: parts.group_audit.clone(),
        security_profile: SecurityProfile::parse(parts.build.context.permission_preset()),
        approval_key: parts.approval_key.clone(),
        local_operator: parts.build.context.local_operator(),
        completion: Some(Arc::clone(&sink)),
        delegate: None,
    });

    let sandbox_service = match runtime.sandbox_for(child) {
        Ok(service) => service,
        Err(error) => {
            runtime.log.line(&format!(
                "subagent.sandbox_config_failed session={child} error={error}"
            ));
            return finish_started_failure(
                &runtime,
                &plan,
                &mut journal,
                turn_id,
                child,
                parts.lease,
            );
        }
    };

    let capabilities = runtime.registry.tool_capabilities(PresetRef {
        preset_id: plan.binding.preset_id,
        generation: plan.binding.preset_generation,
    });
    let config_snapshot = runtime.config.snapshot().0;
    let tooling = match capabilities {
        Ok(capabilities) => {
            build_turn_tooling(
                &parts.build,
                &plan.binding,
                &plan.generation,
                ToolingDeps {
                    index: &runtime.index,
                    writer: &runtime.writer,
                    todo_store: &runtime.todo,
                    goal_store: &runtime.goal,
                    goal_turn: rsia_core::tools::goal::GoalToolFacts {
                        input_is_user: false,
                        goal_round: false,
                    },
                    memory: runtime.context.memory(),
                    sandbox: &sandbox_service,
                    sandbox_proxy: &runtime.sandbox_proxy,
                    deployment: &config_snapshot.deployment,
                    leases: &runtime.leases,
                    lease_holder: plan.root_session,
                    approval_root: plan.parent_session_id,
                    host_processes: Some(&runtime.host_processes),
                    approval_anchor: Some(plan.approval_anchor),
                    parent_tool_policy_hash: plan.parent_tool_policy_hash.clone(),
                    write_locks: &runtime.write_locks,
                    allowed_tool_ids: Some(plan.tool_ids.clone()),
                    cron_origin: false,
                    excluded_tool_ids: &[],
                    excluded_tool_prefixes: &[],
                    approvals: &runtime.approvals,
                    meter: Arc::clone(&runtime.meter) as Arc<dyn rsia_core::turn::Meter>,
                    clock: Arc::clone(&runtime.clock),
                    log: &runtime.log,
                    capabilities: &capabilities,
                    task: Some(task),
                    mcp: &runtime.mcp,
                    cron: runtime.cron.get().and_then(std::sync::Weak::upgrade),
                    mcp_specs: &parts.mcp_specs,
                    add_dirs: subagent_external_add_dirs(),
                    permissions: &runtime.permissions,
                    approval_denied: runtime.approval_denied.get().cloned(),
                    approval_timeout_ms: runtime.context.approval_timeout_ms(plan.root_session),
                    group_scope: parts.group_scope.as_ref(),
                    group_audit: parts.group_audit.as_ref(),
                    // The child inherits the parent's channel conversation, so a
                    // delegated call under an `inherit` group reaches the Owner.
                    approval_key: parts.approval_key.as_ref(),
                    client_env: None,
                },
            )
            .await
        }
        Err(error) => {
            runtime.log.line(&format!(
                "subagent.tool_capabilities_failed session={child} error={error}"
            ));
            return finish_started_failure(
                &runtime,
                &plan,
                &mut journal,
                turn_id,
                child,
                parts.lease,
            );
        }
    };
    let tooling = match tooling {
        Ok(tooling) => tooling,
        Err(error) => {
            runtime.log.line(&format!(
                "subagent.tooling_failed session={child} error={error}"
            ));
            return finish_started_failure(
                &runtime,
                &plan,
                &mut journal,
                turn_id,
                child,
                parts.lease,
            );
        }
    };

    let registration = runtime.active.register(
        child,
        plan.binding.agent_id.clone(),
        turn_id,
        Arc::clone(&cell),
    );
    // A stop that landed after the gate read but before this registration is
    // invisible to `raise_scope`, which only sees registered turns; the
    // re-read closes that window for the child as it does for a root turn.
    crate::estop::abort_if_blocked(&runtime.index, child, &plan.binding.agent_id, &cell);
    // The watcher only exists for the running turn, so a tooling failure below
    // never leaves it behind.
    let watcher = {
        let cell = Arc::clone(&cell);
        let cancel = plan.parent_cancel.clone();
        tokio::spawn(async move {
            cancel.cancelled().await;
            cell.raise(AbortCause::UserCancel);
        })
    };
    let provider = DaemonProvider::new(plan.provider.as_ref(), plan.credential.clone());
    let events_sink = DaemonEventSink::new(runtime.writer.as_ref());
    let session_store = DaemonSessionStore::new(
        runtime.events.as_ref(),
        runtime.index.as_ref(),
        runtime.log.as_ref(),
    );
    let log_sink = DaemonLogSink::new(runtime.log.as_ref(), &scrubber);
    let compaction = DaemonCompaction::new(
        runtime.compaction.as_ref(),
        &session_store,
        runtime.meter.as_ref(),
        &provider,
        cell.as_ref(),
        runtime.clock.as_ref(),
        runtime.ids.as_ref(),
        &log_sink,
        runtime.blob_reader.as_ref(),
    );
    let input = TurnInput {
        build: &parts.build,
        input_message_id,
        abort: cell.as_ref(),
        session_budget: Budget::default(),
        max_tool_rounds: parts.max_tool_rounds,
        retry: plan.provider_config.retry.clone(),
    };
    let notices = NullNoticeSink;
    let outcome = {
        let ports = TurnPorts {
            provider: &provider,
            tooling: Some(&tooling),
            events: &events_sink,
            notices: &notices,
            session: &session_store,
            meter: runtime.meter.as_ref(),
            session_meter: runtime.session_meter.as_ref(),
            clock: runtime.clock.as_ref(),
            ids: runtime.ids.as_ref(),
            log: &log_sink,
            compaction: &compaction,
            blobs: runtime.blob_reader.as_ref(),
            inputs: &rsia_runtime::NoTurnInputs,
        };
        run_turn(input, &ports).await
    };
    // The child turn is the hard boundary for its process sessions too
    // (spec 52.1 §3 rules 4 and 13): nothing it started outlives its turn.
    let reason = if cell.cause().is_some() {
        rsia_core::tools::shell::TerminationReason::Cancelled
    } else {
        rsia_core::tools::shell::TerminationReason::Killed
    };
    tooling.shutdown_sessions(reason).await;

    drop(registration);
    watcher.abort();
    drop(parts.lease);

    let mut envelope = sink.take().unwrap_or_else(|| {
        synthesize_result(
            outcome.as_ref().ok(),
            last_assistant_text_from_log(runtime.events.as_ref(), child),
            cell.cause(),
        )
    });
    let usage = runtime.meter.usage(turn_id);
    envelope.budget_used = TaskBudget {
        tokens: usage
            .budget
            .tokens_in
            .saturating_add(usage.budget.tokens_out),
        wall_time_ms: usage.budget.wall_time_ms,
    };
    let mut child_result_seq = 0;
    if let Ok(stamp) = journal.append(result_event(&plan, &envelope)) {
        child_result_seq = stamp.seq;
    } else {
        runtime
            .log
            .line(&format!("subagent.result_append_failed session={child}"));
    }
    archive(&runtime, child);

    JobOutcome {
        envelope,
        child_result_seq,
        child_session_id: child,
    }
}

/// One `task.result` payload for the child log.
fn result_event(plan: &JobPlan, envelope: &ResultEnvelope) -> SessionEvent {
    SessionEvent::Custom {
        kind: TASK_RESULT_KIND.to_owned(),
        payload: serde_json::json!({
            "task_id": plan.task_id,
            "status": envelope.status.as_str(),
            "result": envelope,
            "child_session_id": plan.child_session_id,
        }),
        display: false,
    }
}

/// The message and `turn.start` a started child turn begins with.
struct OpenedTurn<'a> {
    journal: TurnJournal<'a>,
    input_message_id: MessageId,
}

/// Appends the rendered task message and `turn.start`, or reports why not.
fn open_child_turn<'a>(
    runtime: &'a TurnRuntime,
    child: SessionId,
    turn_id: TurnId,
    turn_context_id: TurnContextId,
    text: &str,
) -> Result<OpenedTurn<'a>, String> {
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        MessageSource {
            producer: "delegation".to_owned(),
            form: None,
        },
        None,
        false,
        runtime.clock.now(),
    )
    .map_err(|error| error.to_string())?;
    let mut journal =
        TurnJournal::load_after(runtime.writer.as_ref(), child, Some(turn_context_id))
            .map_err(|error| error.to_string())?;
    journal
        .append(SessionEvent::Message(message.clone()))
        .map_err(|error| error.to_string())?;
    journal
        .append(SessionEvent::TurnStart {
            turn_id,
            input_message_id: message.id,
        })
        .map_err(|error| error.to_string())?;
    Ok(OpenedTurn {
        journal,
        input_message_id: message.id,
    })
}

/// Closes a turn whose tooling could not be built, then synthesizes and
/// archives.
fn finish_started_failure(
    runtime: &Arc<TurnRuntime>,
    plan: &JobPlan,
    journal: &mut TurnJournal<'_>,
    turn_id: TurnId,
    child: SessionId,
    lease: crate::turn_context::TurnLease,
) -> JobOutcome {
    let _ = journal.append(SessionEvent::TurnEnd {
        turn_id,
        reason: TurnEndReason::Failed,
        output_message_id: None,
        finish_reason: None,
        usage: None,
        error_code: Some(ErrorCode::InternalError),
        abort_cause: None,
    });
    drop(lease);
    let envelope = synthesize_result(None, String::new(), None);
    let mut child_result_seq = 0;
    if let Ok(stamp) = journal.append(result_event(plan, &envelope)) {
        child_result_seq = stamp.seq;
    } else {
        runtime.log.line(&format!(
            "subagent.result_append_failed session={child} turn={turn_id}"
        ));
    }
    archive(runtime, child);
    JobOutcome {
        envelope,
        child_result_seq,
        child_session_id: child,
    }
}

/// Synthesizes, writes the result, and archives, for a job that never opened a
/// turn.
fn finish_without_turn(
    runtime: &Arc<TurnRuntime>,
    plan: &JobPlan,
    envelope: ResultEnvelope,
) -> JobOutcome {
    let child = plan.child_session_id;
    let child_result_seq = write_result(runtime, plan, &envelope);
    archive(runtime, child);
    JobOutcome {
        envelope,
        child_result_seq,
        child_session_id: child,
    }
}

/// Appends `task.result` to the child log, returning its `seq` or `0`.
fn write_result(runtime: &Arc<TurnRuntime>, plan: &JobPlan, envelope: &ResultEnvelope) -> u64 {
    let child = plan.child_session_id;
    let appended = TurnJournal::load_after(runtime.writer.as_ref(), child, None)
        .and_then(|mut journal| journal.append(result_event(plan, envelope)));
    match appended {
        Ok(stamp) => stamp.seq,
        Err(error) => {
            runtime.log.line(&format!(
                "subagent.result_append_failed session={child} error={error}"
            ));
            0
        }
    }
}

/// Archives the child, dropping its approval alias first.
fn archive(runtime: &Arc<TurnRuntime>, child: SessionId) {
    runtime.approvals.router().clear_session(child);
    if let Err(error) = runtime.registry.archive_session(child) {
        runtime.log.line(&format!(
            "subagent.archive_failed session={child} error={error}"
        ));
    }
}

/// Streams one session's log and returns its last assistant text.
///
/// Only the last assistant message is retained, so a long child log does not
/// become a full in-memory copy just to synthesize a missing result.
fn last_assistant_text_from_log(events: &dyn rsia_core::EventStore, session: SessionId) -> String {
    let mut last = String::new();
    let _ = crate::turn::read_pages(events, session, |page| {
        for event in page {
            if let SessionEvent::Message(message) = &event.event
                && message.role == MessageRole::Assistant
            {
                last = message_text(message);
            }
        }
    });
    last
}

/// The text of the last assistant message on `events`, concatenated.
pub fn last_assistant_text(events: &[Event]) -> String {
    events
        .iter()
        .rev()
        .find_map(|event| match &event.event {
            SessionEvent::Message(message) if message.role == MessageRole::Assistant => {
                Some(message_text(message))
            }
            _ => None,
        })
        .unwrap_or_default()
}

/// Builds the result a child turn could not report itself.
///
/// The cause order matches the supervisor: a parent cancel outranks an
/// exhausted budget, which outranks a turn that never opened.
pub fn synthesize_result(
    outcome: Option<&TurnOutcome>,
    last_text: String,
    cause: Option<AbortCause>,
) -> ResultEnvelope {
    let reason = if cause == Some(AbortCause::UserCancel) {
        "cancelled"
    } else if outcome.is_some_and(|outcome| outcome.reason == TurnEndReason::BudgetExceeded) {
        "budget_exceeded"
    } else if outcome.is_none() {
        "start_failed"
    } else {
        "no result"
    };
    let status = if reason == "no result" {
        TaskStatus::Failed
    } else {
        TaskStatus::Blocked
    };
    synthesized(status, reason, last_text)
}

/// Builds the result for a child whose log could not be opened after its
/// context started.
///
/// The context start succeeded, so this is not `start_failed`; the child is
/// `blocked` because no turn could run.
pub fn synthesize_log_failure(last_text: String) -> ResultEnvelope {
    synthesized(TaskStatus::Blocked, "log_failed", last_text)
}

/// Builds one synthesized envelope with a summary that always validates.
///
/// A tool-only turn leaves no assistant text, so an empty `last_text` falls
/// back to a sentence naming the reason rather than an empty summary.
fn synthesized(status: TaskStatus, reason: &str, last_text: String) -> ResultEnvelope {
    let summary = if last_text.trim().is_empty() {
        format!("child session ended with {reason}")
    } else {
        last_text
    };
    ResultEnvelope {
        status,
        summary,
        artifacts: Vec::new(),
        evidence: vec![Evidence {
            kind: EvidenceKind::Output,
            detail: format!("child session ended with {reason}"),
        }],
        open_questions: Vec::new(),
        budget_used: TaskBudget::default(),
        reason: Some(reason.to_owned()),
    }
}

/// A notice sink that drops every live notification.
///
/// A child session has no attached connection, so nothing reads its deltas;
/// the durable log is the only output a child turn produces.
pub struct NullNoticeSink;

impl TurnNoticeSink for NullNoticeSink {
    fn delta(
        &self,
        _session: SessionId,
        _turn: TurnId,
        _message: MessageId,
        _revision: u32,
        _offset: u64,
        _text: &str,
        _created_at: Timestamp,
    ) {
    }

    fn message_completed(
        &self,
        _session: SessionId,
        _turn: TurnId,
        _message: MessageId,
        _seq: u64,
        _created_at: Timestamp,
        _usage: &TurnUsage,
        _finish_reason: Option<FinishReasonView>,
        _context_tokens: Option<u64>,
    ) {
    }

    fn tool_call(
        &self,
        _session: SessionId,
        _turn: TurnId,
        _call: ToolCallId,
        _tool_id: &str,
        _args: &str,
        _seq: u64,
        _created_at: Timestamp,
    ) {
    }

    fn tool_result(
        &self,
        _session: SessionId,
        _turn: TurnId,
        _call: ToolCallId,
        _is_error: bool,
        _seq: u64,
        _created_at: Timestamp,
    ) {
    }

    fn session_warning(
        &self,
        _session: SessionId,
        _seq: u64,
        _created_at: Timestamp,
        _dimension: SessionBudgetDimension,
        _used: u64,
        _limit: u64,
    ) {
    }

    fn turn_finished(
        &self,
        _session: SessionId,
        _turn: TurnId,
        _seq: u64,
        _created_at: Timestamp,
        _reason: TurnEndReason,
        _usage: Option<&TurnUsage>,
        _output_message_id: Option<MessageId>,
        _finish_reason: Option<FinishReasonView>,
        _error_code: Option<ErrorCode>,
    ) {
    }
}

#[cfg(test)]
mod tests {
    use super::subagent_external_add_dirs;

    #[test]
    fn child_turn_external_add_dirs_are_empty() {
        assert!(subagent_external_add_dirs().is_empty());
    }
}
