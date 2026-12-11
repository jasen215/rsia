//! The subagent execution slice (spec 87.2).

pub mod completion;
pub mod job;
pub mod recovery;

pub use completion::{CompletionSink, complete_tool_call};
pub use job::{
    JobOutcome, JobPlan, NullNoticeSink, last_assistant_text, run_job, synthesize_log_failure,
    synthesize_result,
};
pub use recovery::recover_interrupted_children;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rsia_core::config::SecurityProfile;
use rsia_core::context::turn_context::TurnBuild;
use rsia_core::delegation::{
    DelegationError, ResultEnvelope, TaskBudget, TaskDelegateArgs, TaskEnvelope, TaskStatus,
};
use rsia_core::domain::SessionBinding;
use rsia_core::tools::TASK_DELEGATE_ID;
use rsia_extension::{CancelToken, SeamFuture, ToolId, ToolSpec};
use rsia_protocol::{
    BlobRef, PresetId, SessionEvent, SessionId, TASK_DELEGATED_KIND, TASK_RESULT_KIND, TaskId,
    ToolCallId, TurnContextId, TurnId, UlidId,
};
use rsia_provider::config::resolve_credential;
use rsia_provider::secret::SecretScrubber;
use rsia_storage::registry::{CreateSubagentSession, builtin_preset_ids};
use tokio::sync::{Notify, Semaphore};

use crate::sync::lock;
use crate::turn::{TurnJournal, TurnRuntime};

/// How many child jobs run at once for the whole process.
pub const MAX_CONCURRENT_SUBAGENTS: usize = 4;
/// How many delegations one parent turn may start.
pub const MAX_DELEGATIONS_PER_TURN: u32 = 8;

/// Which task tool one turn may reach.
///
/// A child has a completion sink and no delegate arm; a parent has the delegate
/// arm and no completion sink.
pub trait TaskDelegate: Send + Sync {
    /// Run one delegated task and return the child's result.
    fn delegate<'a>(
        &'a self,
        task: &'a TaskToolContext,
        call: ToolCallId,
        args: TaskDelegateArgs,
        parent_cancel: CancelToken,
    ) -> SeamFuture<'a, Result<ResultEnvelope, DelegationError>>;
}

/// The task-tool seam for one turn (spec 87.2 §3.5).
///
/// The context is `Clone` because the builtin dispatcher holds a clone; the
/// parent-only delegate arm is a trait so this slice compiles without the
/// supervisor.
#[derive(Clone)]
pub struct TaskToolContext {
    /// The session whose turn holds this context.
    pub session_id: SessionId,
    /// The turn the task tools belong to.
    pub turn_id: TurnId,
    /// The frozen context the turn was built from.
    pub turn_context_id: TurnContextId,
    /// The provider id the frozen context resolved.
    pub provider_id: String,
    /// The model the frozen context resolved.
    pub model: String,
    /// The parent's pinned binding.
    pub binding: SessionBinding,
    /// The parent's frozen working directory.
    pub cwd: PathBuf,
    /// The tool ids a child of this turn may hold (empty for a child turn).
    pub child_tool_allowlist: Vec<ToolId>,
    /// The frozen parent tool policy hash approvals are keyed by.
    pub parent_tool_policy_hash: BlobRef,
    /// The parent turn's frozen group scope, which a child inherits.
    pub group_scope: Option<rsia_core::tools::policy::GroupToolScope>,
    /// The parent turn's audit facts, so the child's calls keep the human
    /// attribution.
    pub group_audit: Option<crate::turn::GroupAuditFacts>,
    /// The profile the parent turn froze, inherited by the child.
    pub security_profile: Option<SecurityProfile>,
    /// The channel conversation the parent turn came from, when one did.
    ///
    /// A child inherits it so a delegated call in an `inherit` group can reach
    /// the Owner instead of failing closed for want of an approver.
    pub approval_key: Option<rsia_channel::ConversationKey>,
    /// Whether the parent turn was started by the local operator.
    ///
    /// A child inherits the fact so the workspace write gate freezes the same
    /// posture as its parent.
    pub local_operator: bool,
    /// The child's one-result sink, present only on a child turn.
    pub completion: Option<Arc<CompletionSink>>,
    /// The parent's delegation seam, present only on a parent turn.
    pub delegate: Option<Arc<dyn TaskDelegate>>,
}

/// One delegation's shared completion slot.
#[derive(Default)]
struct JobState {
    /// The child's result, or the delegation failure, once the job finished.
    result: Mutex<Option<Result<ResultEnvelope, DelegationError>>>,
    /// Wakes every waiter when `result` is set.
    notify: Notify,
}

impl JobState {
    /// Whether the job has finished.
    fn is_done(&self) -> bool {
        lock(&self.result).is_some()
    }

    /// Stores the terminal value and wakes every waiter.
    fn finish(&self, result: Result<ResultEnvelope, DelegationError>) {
        *lock(&self.result) = Some(result);
        self.notify.notify_waiters();
    }
}

/// One per-turn delegation slot, refunded unless the job is admitted.
struct DelegationSlot<'a> {
    delegations: &'a Mutex<HashMap<(SessionId, TurnId), u32>>,
    key: (SessionId, TurnId),
    committed: bool,
}

impl DelegationSlot<'_> {
    /// Keeps the count when the child job is spawned.
    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for DelegationSlot<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut delegations = lock(self.delegations);
        if let Some(count) = delegations.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                delegations.remove(&self.key);
            }
        }
    }
}

/// The process-wide delegation supervisor (spec 87.2 §3.1).
///
/// One instance lives in [`TurnRuntime::subagent`]; the `Arc` cycle it forms
/// with the runtime is deliberate because both live for the process.
pub struct SubagentSupervisor {
    runtime: Arc<TurnRuntime>,
    permits: Arc<Semaphore>,
    jobs: Mutex<HashMap<(SessionId, ToolCallId), Arc<JobState>>>,
    delegations: Mutex<HashMap<(SessionId, TurnId), u32>>,
    idle: Arc<Notify>,
}

impl SubagentSupervisor {
    /// A supervisor over one process runtime.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>) -> Self {
        Self {
            runtime,
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_SUBAGENTS)),
            jobs: Mutex::new(HashMap::new()),
            delegations: Mutex::new(HashMap::new()),
            idle: Arc::new(Notify::new()),
        }
    }

    /// Waits until no child job of `parent` is still running, then forgets the
    /// parent's job and delegation entries.
    ///
    /// The idle check runs after the waiter is registered, so a completion
    /// between a check and the await cannot be lost.
    pub async fn wait_idle(&self, parent: SessionId) {
        loop {
            let notified = self.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.has_live_job(parent) {
                break;
            }
            notified.await;
        }
        lock(&self.jobs).retain(|(session, _), _| *session != parent);
        lock(&self.delegations).retain(|(session, _), _| *session != parent);
    }

    /// Whether any job of `parent` has not stored its result yet.
    fn has_live_job(&self, parent: SessionId) -> bool {
        lock(&self.jobs)
            .iter()
            .any(|((session, _), state)| *session == parent && !state.is_done())
    }

    /// The whole delegation body.
    async fn delegate_inner(
        &self,
        task: &TaskToolContext,
        call_id: ToolCallId,
        args: TaskDelegateArgs,
        parent_cancel: CancelToken,
    ) -> Result<ResultEnvelope, DelegationError> {
        let key = (task.session_id, call_id);
        let (state, is_new) = {
            let mut jobs = lock(&self.jobs);
            match jobs.get(&key) {
                Some(state) => (Arc::clone(state), false),
                None => {
                    let state = Arc::new(JobState::default());
                    jobs.insert(key, Arc::clone(&state));
                    (state, true)
                }
            }
        };
        // A replayed call awaits the same job instead of starting a second
        // child (spec 87.2 §3.1).
        if !is_new {
            return await_job(&state).await;
        }
        match self
            .start_job(task, call_id, args, parent_cancel, &state)
            .await
        {
            Ok(()) => await_job(&state).await,
            Err(error) => {
                // The state is terminal for a setup failure too, so a
                // concurrent duplicate that already awaits it returns the same
                // error instead of hanging. The entry stays until `wait_idle`.
                state.finish(Err(error.clone()));
                Err(error)
            }
        }
    }

    /// Counts one admitted delegation for the turn, or refuses the ninth.
    fn admit_delegation(
        &self,
        session: SessionId,
        turn: TurnId,
    ) -> Result<DelegationSlot<'_>, DelegationError> {
        let key = (session, turn);
        let mut delegations = lock(&self.delegations);
        let count = delegations.entry(key).or_insert(0);
        if *count >= MAX_DELEGATIONS_PER_TURN {
            return Err(DelegationError::validation(format!(
                "a turn may delegate at most {MAX_DELEGATIONS_PER_TURN} tasks"
            )));
        }
        *count += 1;
        drop(delegations);
        Ok(DelegationSlot {
            delegations: &self.delegations,
            key,
            committed: false,
        })
    }

    /// Validates, creates the child, records the delegation, and spawns the
    /// job.
    async fn start_job(
        &self,
        task: &TaskToolContext,
        call_id: ToolCallId,
        args: TaskDelegateArgs,
        parent_cancel: CancelToken,
        state: &Arc<JobState>,
    ) -> Result<(), DelegationError> {
        let envelope = TaskEnvelope::from_args(args.clone())?;

        let preset_id = match args.preset_id {
            None => task.binding.preset_id,
            Some(preset_id) => {
                let agent = self
                    .runtime
                    .registry
                    .get_agent(task.binding.agent_id.clone())
                    .map_err(registry_error)?;
                let allowed = agent.allowed_preset_ids.contains(&preset_id);
                let builtin = builtin_preset_ids().contains(&preset_id);
                if !allowed || !builtin {
                    return Err(DelegationError::forbidden(
                        "the requested preset is not available to this agent",
                    ));
                }
                preset_id
            }
        };

        let tools = task.child_tool_allowlist.clone();

        // Only a validated attempt consumes the 8/turn count; the slot refunds
        // itself if the child is never admitted.
        let slot = self.admit_delegation(task.session_id, task.turn_id)?;

        // A fair permit preserves call order between delegations of one batch,
        // so it is taken before the child is created or its credential is
        // resolved: queueing must not reorder the batch. Every early return
        // below drops it.
        if parent_cancel.is_cancelled() {
            state.finish(Ok(cancelled_envelope()));
            return Ok(());
        }
        let permit = tokio::select! {
            biased;
            () = parent_cancel.cancelled() => {
                state.finish(Ok(cancelled_envelope()));
                return Ok(());
            }
            permit = Arc::clone(&self.permits).acquire_owned() => {
                permit.map_err(|_| DelegationError::internal("the delegation gate closed"))?
            }
        };

        let parent_row = self
            .runtime
            .registry
            .get_session(task.session_id)
            .map_err(registry_error)?;
        let child = self
            .runtime
            .registry
            .create_subagent_session(CreateSubagentSession {
                parent_session_id: task.session_id,
                agent_id: parent_row.agent_id,
                workspace_id: parent_row.workspace_id,
                workspace_generation: parent_row.workspace_generation,
                cwd: Some(task.cwd.to_string_lossy().into_owned()),
                client_id: parent_row.client_id,
                preset_id,
            })
            .map_err(registry_error)?
            .session_id;
        let child_session_id = child;

        // Every approval of this child is answered by the parent's approvers.
        // The alias is dropped by every archive path below.
        self.runtime
            .approvals
            .router()
            .alias_child(child, task.session_id);

        // The task id is derived from the child session so it is stable across
        // a restart even though no row stores it.
        let task_id = TaskId::from_ulid(child.into_inner());
        let approval_anchor = match self.append_delegated(task, call_id, child, preset_id, &tools) {
            Ok(seq) => seq,
            Err(error) => {
                self.runtime.log.line(&format!(
                    "subagent.delegated_append_failed parent={} child={child} error={error}",
                    task.session_id
                ));
                self.archive_quietly(child);
                return Err(DelegationError::internal(
                    "the delegation could not be recorded",
                ));
            }
        };

        // Resolve the provider instance and its credential exactly as a parent
        // turn does.
        let (_, _, providers) = self.runtime.config.publication();
        let Some(snapshot) = providers.get(&task.provider_id) else {
            self.runtime.log.line(&format!(
                "subagent.provider_missing session={child} parent_provider={}",
                task.provider_id
            ));
            self.archive_quietly(child);
            return Err(DelegationError::internal(format!(
                "the parent provider {} is not registered",
                task.provider_id
            )));
        };
        let credential = {
            let scrubber = SecretScrubber::new();
            let resolved = resolve_credential(
                &snapshot.config,
                Arc::clone(&self.runtime.secrets),
                &scrubber,
                Some(self.runtime.oauth.as_ref()),
            )
            .await;
            match resolved {
                Ok(credential) => credential,
                _ => {
                    self.archive_quietly(child);
                    return Err(DelegationError::internal(
                        "the provider credential could not be resolved",
                    ));
                }
            }
        };
        let binding = match self.runtime.registry.session_binding(child) {
            Ok(binding) => binding,
            Err(error) => {
                self.archive_quietly(child);
                return Err(registry_error(error));
            }
        };
        let generation = match self.runtime.registry.resolve_workspace_generation(
            binding.workspace_id.clone(),
            binding.workspace_generation,
        ) {
            Ok(generation) => generation,
            Err(error) => {
                self.archive_quietly(child);
                return Err(registry_error(error));
            }
        };

        let plan = JobPlan {
            task_id,
            child_session_id,
            parent_session_id: task.session_id,
            parent_turn_id: task.turn_id,
            parent_turn_context_id: task.turn_context_id,
            envelope,
            tool_ids: tools,
            provider: Arc::clone(&snapshot.provider),
            credential,
            provider_config: Arc::clone(&snapshot.config),
            model: task.model.clone(),
            binding,
            generation,
            root_session: task.session_id,
            approval_anchor,
            parent_tool_policy_hash: task.parent_tool_policy_hash.clone(),
            inherited_group_scope: task.group_scope.clone(),
            inherited_group_audit: task.group_audit.clone(),
            parent_security_profile: task.security_profile,
            parent_approval_key: task.approval_key.clone(),
            parent_local_operator: task.local_operator,
            parent_cancel,
        };

        let runtime = Arc::clone(&self.runtime);
        let idle = Arc::clone(&self.idle);
        let state = Arc::clone(state);
        let parent = task.session_id;
        let parent_ctx = task.turn_context_id;
        slot.commit();
        tokio::spawn(async move {
            let outcome = run_job(Arc::clone(&runtime), plan).await;
            drop(permit);
            finish_job(
                &runtime, &state, &idle, parent, parent_ctx, task_id, call_id, outcome,
            );
        });
        Ok(())
    }

    /// Archives a failed child best-effort, logging a failure to archive.
    fn archive_quietly(&self, child: SessionId) {
        self.runtime.approvals.router().clear_session(child);
        if let Err(error) = self.runtime.registry.archive_session(child) {
            self.runtime.log.line(&format!(
                "subagent.archive_failed session={child} error={error}"
            ));
        }
    }

    /// Appends the parent's `task.delegated` audit event, returning its `seq`
    /// so the child's approvals can anchor at it.
    fn append_delegated(
        &self,
        task: &TaskToolContext,
        call_id: ToolCallId,
        child: SessionId,
        preset_id: PresetId,
        tools: &[ToolId],
    ) -> Result<u64, rsia_core::StorageError> {
        let mut journal = TurnJournal::load_after(
            self.runtime.writer.as_ref(),
            task.session_id,
            Some(task.turn_context_id),
        )?;
        let stamp = journal.append(SessionEvent::Custom {
            kind: TASK_DELEGATED_KIND.to_owned(),
            payload: serde_json::json!({
                "task_id": TaskId::from_ulid(child.into_inner()),
                "tool_call_id": call_id,
                "child_session_id": child,
                "preset_id": preset_id,
                "tools": tools,
                "remaining_depth": 0,
            }),
            display: false,
        })?;
        Ok(stamp.seq)
    }
}

impl TaskDelegate for SubagentSupervisor {
    fn delegate<'a>(
        &'a self,
        task: &'a TaskToolContext,
        call: ToolCallId,
        args: TaskDelegateArgs,
        parent_cancel: CancelToken,
    ) -> SeamFuture<'a, Result<ResultEnvelope, DelegationError>> {
        Box::pin(self.delegate_inner(task, call, args, parent_cancel))
    }
}

/// The tool ids a delegated child may hold.
///
/// The list is exactly the parent's frozen visible set minus the parent-only
/// tools (`task.delegate` and `memory.write`). The child then sees this list
/// plus its own `task.complete`, which the role filter in `rsia-core` adds, so
/// the gate and the child context agree.
/// Approval-required tools stay visible; a call that needs approval is routed
/// to the delegating root's approvers (spec 87.3 §3.4).
#[must_use]
pub fn subagent_child_tools(build: &TurnBuild) -> Vec<ToolId> {
    child_tool_ids(&build.frozen.tools)
}

/// Filters the parent-only tools out of a visibility set.
fn child_tool_ids(tools: &[ToolSpec]) -> Vec<ToolId> {
    tools
        .iter()
        .filter(|spec| {
            !matches!(
                spec.id.as_str(),
                TASK_DELEGATE_ID | rsia_core::memory::MEMORY_WRITE_ID
            ) && !rsia_core::tools::goal::GOAL_TOOL_IDS.contains(&spec.id.as_str())
        })
        .map(|spec| spec.id.clone())
        .collect()
}

/// The envelope a delegation returns when the parent cancelled it while it was
/// still queued for a permit: no child ever started, so this is `blocked`, not
/// an internal failure.
fn cancelled_envelope() -> ResultEnvelope {
    ResultEnvelope {
        status: TaskStatus::Blocked,
        summary: "the delegation was cancelled before it started".to_owned(),
        artifacts: Vec::new(),
        evidence: Vec::new(),
        open_questions: Vec::new(),
        budget_used: TaskBudget::default(),
        reason: Some("cancelled".to_owned()),
    }
}

/// Waits for one job's terminal value.
async fn await_job(state: &JobState) -> Result<ResultEnvelope, DelegationError> {
    loop {
        let notified = state.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if let Some(result) = lock(&state.result).clone() {
            return result;
        }
        notified.await;
    }
}

/// Records the parent's `task.result`, stores the job's terminal value, and
/// wakes the parent's idle waiters.
#[allow(
    clippy::too_many_arguments,
    reason = "one call site; grouping the ids would only hide the job identity"
)]
fn finish_job(
    runtime: &TurnRuntime,
    state: &JobState,
    idle: &Notify,
    parent: SessionId,
    parent_ctx: TurnContextId,
    task_id: TaskId,
    call_id: ToolCallId,
    outcome: JobOutcome,
) {
    let mut failure = None;
    if outcome.child_result_seq == 0 {
        failure = Some(DelegationError::internal(
            "the child result could not be logged",
        ));
    } else if let Err(error) =
        append_parent_result(runtime, parent, parent_ctx, task_id, call_id, &outcome)
    {
        runtime.log.line(&format!(
            "subagent.parent_result_append_failed parent={parent} child={} error={error}",
            outcome.child_session_id
        ));
        failure = Some(DelegationError::internal(
            "the child result could not be delivered",
        ));
    }
    state.finish(match failure {
        Some(error) => Err(error),
        None => Ok(outcome.envelope),
    });
    idle.notify_waiters();
}

/// Appends the parent's `task.result` event.
fn append_parent_result(
    runtime: &TurnRuntime,
    parent: SessionId,
    parent_ctx: TurnContextId,
    task_id: TaskId,
    call_id: ToolCallId,
    outcome: &JobOutcome,
) -> Result<(), rsia_core::StorageError> {
    let mut journal = TurnJournal::load_after(runtime.writer.as_ref(), parent, Some(parent_ctx))?;
    journal.append(SessionEvent::Custom {
        kind: TASK_RESULT_KIND.to_owned(),
        payload: serde_json::json!({
            "task_id": task_id,
            "tool_call_id": call_id,
            "status": outcome.envelope.status.as_str(),
            "child_session_id": outcome.child_session_id,
            "result_seq": outcome.child_result_seq,
        }),
        display: false,
    })?;
    Ok(())
}

/// Projects a registry failure onto the tool's stable error code.
fn registry_error(error: rsia_storage::registry::RegistryError) -> DelegationError {
    match error {
        rsia_storage::registry::RegistryError::NotFound { .. }
        | rsia_storage::registry::RegistryError::Conflict { .. } => {
            DelegationError::conflict(error.to_string())
        }
        _ => DelegationError::internal(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_child_set_is_the_parent_set_minus_the_parent_only_tools() {
        let parent: Vec<_> = rsia_core::tools::builtin_tool_specs()
            .into_iter()
            .filter(|spec| spec.id.as_str() != rsia_core::tools::TASK_COMPLETE_ID)
            .collect();
        let ids = super::child_tool_ids(&parent);
        assert!(ids.iter().any(|id| id.as_str() == "fs.write"));
        assert!(ids.iter().any(|id| id.as_str() == "shell.exec"));
        assert!(
            !ids.iter()
                .any(|id| id.as_str() == rsia_core::tools::TASK_DELEGATE_ID)
        );
        assert!(
            !ids.iter()
                .any(|id| id.as_str() == rsia_core::memory::MEMORY_WRITE_ID),
            "a child never holds the parent-only memory tool"
        );
        for goal_id in rsia_core::tools::goal::GOAL_TOOL_IDS {
            assert!(
                !ids.iter().any(|id| id.as_str() == goal_id),
                "a child never holds the parent-only goal tool {goal_id}"
            );
        }
    }

    #[test]
    fn a_parent_with_only_delegate_yields_an_empty_child_set() {
        let parent = vec![rsia_core::tools::task_delegate_spec()];
        assert!(super::child_tool_ids(&parent).is_empty());
    }
}
