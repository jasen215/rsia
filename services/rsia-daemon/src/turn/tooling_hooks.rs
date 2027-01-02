//! Policy adapters the turn's tooling bundle registers with the gate.
//!
//! These are small adapters over the daemon's log, clock, and shell
//! preconditions. They live beside [`super`] so the per-turn construction file
//! stays within its production-line budget.

use std::sync::Arc;
use std::time::Duration;

use rsia_core::context::turn_context::TurnContext;
use rsia_core::host_ssh::audit::HostAuditRecord;
use rsia_core::permissions::EffectiveRoots;
use rsia_core::sandbox::{SandboxAuditEvent, SandboxAuditSink, SandboxUnavailableDiagnosis};
use rsia_core::tools::fs::{
    ExternalReadEvent, ExternalReadSink, FS_EDIT_ID, FS_LIST_ID, FS_READ_ID, FsEditArgs,
    FsListArgs, FsReadArgs,
};
use rsia_core::tools::git::{GIT_FETCH_ID, GitFetchPreExecution};
use rsia_core::tools::policy::{
    Access, ApprovalAllowedFacts, ApprovalRepeatGuardFacts, ApprovalRequestFacts, DispatchBudget,
    PathCheck, PolicyClock, PolicyError, PolicyObserver, PreExecutionPolicy, RepeatGuardOutcome,
};
use rsia_core::tools::shell::{
    CommandCapture, CommandExecutor, ExecRequest, SHELL_EXEC_ID, SessionLifecycleAction,
    ShellAuditEvent, ShellAuditSink, ShellError, ShellPreExecution, SpillAudit,
};
use rsia_core::tools::ssh::{SSH_EXEC_ID, SshAuditSink, SshExecPreExecution};
use rsia_core::turn::{Clock, Meter};
use rsia_extension::{CancelToken, SeamFuture, ToolCall, ToolId, ToolSpec};
use rsia_protocol::security::{EffectiveSecurityPolicy, ReadScope};
use rsia_protocol::{
    ApprovalStatus, Budget, GroupToolProfile, LogSource, PeerId, SessionId, Timestamp, ToolCallId,
    TurnId, TurnUsage, UserShellRunId,
};
use rsia_storage::LogRecord;

use crate::approval_history::{self, ApprovalEvent};
use crate::log::{DaemonLog, LogLevel};
use crate::permissions::ApprovalMetrics;
use crate::session_events::SessionEventWriter;

/// The finding id the wrapper counter tracks.
const WRAPPER_UNVERIFIED: &str = "shell.risk.wrapper_unverified";

/// The frozen facts every audited group tool call carries (spec 110.2 §3.3).
///
/// The sender is kept raw here so the log line can hash it; no line ever
/// renders it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupAuditFacts {
    /// The posture the turn runs under.
    pub profile: GroupToolProfile,
    /// The peer whose message started the turn.
    ///
    /// `None` for a local client, which has no peer to attribute the call to.
    pub sender: Option<PeerId>,
    /// The turn the call belongs to.
    pub turn_id: TurnId,
}

/// The one `channel.tool` line a group tool decision produces.
///
/// `path_hash` is present only when the call names a path, and it is a digest
/// prefix, never the argument. The sender is hashed for the same reason: a log
/// line never carries a raw peer id, a body, or an absolute path.
#[must_use]
pub fn audit_line(
    facts: &GroupAuditFacts,
    tool: &ToolId,
    path_hash: Option<&str>,
    result: &str,
) -> String {
    audit_line_named(facts, tool.as_str(), path_hash, result)
}

/// The one `channel.tool` line for a call whose name is not a frozen id.
///
/// `tool` must already be sanitized: it comes from model output for an
/// unresolved or skipped call.
#[must_use]
pub(crate) fn audit_line_named(
    facts: &GroupAuditFacts,
    tool: &str,
    path_hash: Option<&str>,
    result: &str,
) -> String {
    let mut line = format!(
        "channel.tool profile={} tool={}",
        facts.profile.as_str(),
        tool,
    );
    if let Some(sender) = facts.sender.as_ref() {
        line.push_str(&format!(
            " sender_hash={}",
            rsia_channel::feishu::event::peer_hash(sender)
        ));
    }
    if let Some(path_hash) = path_hash {
        line.push_str(&format!(" path_hash={path_hash}"));
    }
    line.push_str(&format!(" turn={} result={result}", facts.turn_id));
    line
}

/// Writes the gate's approval audit lines and late-result drops for one turn.
pub(crate) struct DaemonPolicyObserver {
    pub(crate) log: Arc<DaemonLog>,
    pub(crate) metrics: Arc<ApprovalMetrics>,
    pub(crate) writer: Arc<SessionEventWriter>,
    /// The turn whose approval audit lines this observer writes.
    pub(crate) turn_id: TurnId,
}

impl PolicyObserver for DaemonPolicyObserver {
    fn late_result_dropped(&self, tool_id: &rsia_extension::ToolId, tool_call_id: ToolCallId) {
        self.log.line(&format!(
            "tool.late_result_dropped tool={} call={}",
            tool_id.as_str(),
            tool_call_id
        ));
    }

    fn approval_requested(&self, session_id: SessionId, facts: &ApprovalRequestFacts<'_>) {
        let key = facts.key.map_or_else(|| "-".to_owned(), |key| key.hex());
        let rule = facts
            .rule_id
            .map_or_else(|| "-".to_owned(), |id| id.to_string());
        let rule_ids = render_rule_ids(facts.rule_ids);
        let suggestion = facts.suggestion.unwrap_or("-");
        let containment = facts.containment.unwrap_or("-");
        let capabilities = facts.capabilities.unwrap_or("-");
        let turn_field = turn_fields(Some(self.turn_id), None);
        self.log.line(&format!(
            "approval.audit event=request session={session_id} approval={} key={key} rule={rule} \
             rule_ids={rule_ids} suggestion={suggestion} suggestions={} \
             can_remember={} can_remember_session={} reason={} containment={containment} \
             capabilities={capabilities} {turn_field}",
            facts.approval_id,
            facts.suggestions,
            facts.can_remember,
            facts.can_remember_session,
            facts.reason
        ));
        let key = facts.key.map(|key| key.hex());
        approval_history::append(
            &self.writer,
            &self.log,
            ApprovalEvent {
                session: session_id,
                approval_id: facts.approval_id,
                status: ApprovalStatus::Pending,
                key: key.as_deref(),
                host: None,
                port: None,
                rule_ids: facts.rule_ids,
                reason: None,
                targets: facts.targets,
                suggestions: &[],
            },
        );
        self.metrics.record_approval_requested();
        self.count_wrapper_unverified(facts.rule_ids);
    }

    fn approval_allowed(&self, session_id: SessionId, facts: &ApprovalAllowedFacts<'_>) {
        let rule_ids = render_rule_ids(facts.rule_ids);
        let containment = facts.containment.unwrap_or("-");
        let capabilities = facts.capabilities.unwrap_or("-");
        let turn_field = turn_fields(Some(self.turn_id), None);
        self.log.line(&format!(
            "approval.audit event=allowed session={session_id} reason={} \
             rule_ids={rule_ids} containment={containment} grant={} fingerprint={} \
             capabilities={capabilities} {turn_field}",
            facts.reason, facts.grant, facts.fingerprint
        ));
        if facts.reason == "contained" {
            self.metrics.record_contained();
        }
        self.count_wrapper_unverified(facts.rule_ids);
    }

    fn approval_denied(
        &self,
        session_id: SessionId,
        facts: &rsia_core::tools::policy::ApprovalDeniedFacts<'_>,
    ) {
        let key = facts.key.unwrap_or("-");
        let expired =
            facts.reason == rsia_core::tools::policy::ApprovalDenyReason::Timeout.as_str();
        let event_word = if expired { "expired" } else { "denied" };
        let status = if expired {
            ApprovalStatus::Expired
        } else {
            ApprovalStatus::Denied
        };
        let timed_out = if expired {
            " decision=timed_out approver=none"
        } else {
            ""
        };
        let turn_field = turn_fields(Some(self.turn_id), None);
        self.log.line(&format!(
            "approval.audit event={event_word} session={session_id} reason={} approval={} key={key}{timed_out} {turn_field}",
            facts.reason, facts.approval_id
        ));
        approval_history::append(
            &self.writer,
            &self.log,
            ApprovalEvent {
                session: session_id,
                approval_id: facts.approval_id,
                status,
                key: facts.key,
                host: None,
                port: None,
                rule_ids: facts.rule_ids,
                reason: Some(facts.reason),
                targets: facts.targets,
                suggestions: &[],
            },
        );
    }

    fn approval_repeat_guard(&self, session_id: SessionId, facts: &ApprovalRepeatGuardFacts<'_>) {
        let (key, count, result) = match facts.outcome {
            RepeatGuardOutcome::FastFail { key_digest, count } => (key_digest, count, "fast_fail"),
            RepeatGuardOutcome::Unkeyed => ("-", 0, "unkeyed"),
        };
        self.log.line(&format!(
            "approval.repeat_guard session={session_id} turn={} tool={} key={key} count={count} result={result}",
            facts.turn_id, facts.tool_id
        ));
    }
}

impl DaemonPolicyObserver {
    /// Counts a decision whose verdict carried an unverified wrapper.
    fn count_wrapper_unverified(&self, rule_ids: &[String]) {
        if rule_ids.iter().any(|id| id == WRAPPER_UNVERIFIED) {
            self.metrics.record_wrapper_unverified();
        }
    }
}

/// Renders rule ids the way the audit lines spell an empty list.
fn render_rule_ids(rule_ids: &[String]) -> String {
    if rule_ids.is_empty() {
        "-".to_owned()
    } else {
        rule_ids.join(",")
    }
}

/// Charges each dispatched call against the strict turn `tool_calls` budget.
///
/// A zero limit means unlimited. The check runs before the increment, so a
/// refused call is never charged and the meter's `tool_calls` always equals
/// the number of calls the gate dispatched.
pub(crate) struct TurnDispatchBudget<'a> {
    pub(crate) meter: Arc<dyn Meter>,
    pub(crate) turn_id: TurnId,
    pub(crate) limits: Budget,
    pub(crate) session_budget: Option<(
        rsia_protocol::SessionId,
        &'a Budget,
        &'a dyn rsia_core::turn::SessionMeter,
    )>,
}

impl DispatchBudget for TurnDispatchBudget<'_> {
    fn charge_tool_call(&self) -> Result<(), PolicyError> {
        let usage = self.meter.usage(self.turn_id);
        if self.limits.tool_calls != 0 && usage.budget.tool_calls >= self.limits.tool_calls {
            return Err(PolicyError::BudgetExceeded {
                message: "tool_calls budget exceeded".to_string(),
            });
        }
        if let Some((session, limits, meter)) = self.session_budget
            && let Some(dimension) = meter.usage(session).plus_turn(&usage).exceeded(limits)
        {
            return Err(PolicyError::BudgetExceeded {
                message: format!("{} session budget exceeded", dimension.as_str()),
            });
        }
        self.meter.record(
            self.turn_id,
            &TurnUsage {
                budget: Budget {
                    tool_calls: 1,
                    ..Budget::default()
                },
                cache_read_tokens: None,
                cache_write_tokens: None,
                reasoning_tokens: None,
                attempts: 0,
                estimated: false,
            },
        );
        Ok(())
    }
}

/// The path check for the fs tools whose targets the older gate never saw.
///
/// Without these, an external `fs.read` never reaches the rule layer and is
/// silently allowed. `fs.write` is routed through its own hook, so it is
/// absent here.
pub(crate) fn fs_path_checks(tool_id: &str, call: &ToolCall) -> Option<Vec<PathCheck>> {
    match tool_id {
        FS_READ_ID => Some(string_path_check::<FsReadArgs>(call, Access::Read)),
        FS_LIST_ID => Some(list_check(call)),
        FS_EDIT_ID => Some(string_path_check::<FsEditArgs>(call, Access::Write)),
        _ => None,
    }
}

/// The single string `path` argument a `fs.read` or `fs.edit` call carries.
trait ArgsPath {
    fn path(&self) -> &str;
}

impl ArgsPath for FsReadArgs {
    fn path(&self) -> &str {
        &self.path
    }
}

impl ArgsPath for FsEditArgs {
    fn path(&self) -> &str {
        &self.path
    }
}

/// The path check for an fs tool whose target is a required string.
///
/// A malformed call yields no check: args validation rejects it before the
/// executor runs, and the hook never fails.
fn string_path_check<T>(call: &ToolCall, access: Access) -> Vec<PathCheck>
where
    T: serde::de::DeserializeOwned + ArgsPath,
{
    match serde_json::from_value::<T>(call.args.clone()) {
        Ok(args) => vec![PathCheck {
            path: args.path().to_owned(),
            access,
            escalated: false,
        }],
        Err(_) => Vec::new(),
    }
}

/// The path check for `fs.list`, whose target defaults to the cwd.
fn list_check(call: &ToolCall) -> Vec<PathCheck> {
    match serde_json::from_value::<FsListArgs>(call.args.clone()) {
        Ok(args) => vec![PathCheck {
            path: args.path.unwrap_or_else(|| ".".to_owned()),
            access: Access::Read,
            escalated: false,
        }],
        Err(_) => Vec::new(),
    }
}

/// Writes one `ssh.exec` audit line to the daemon log.
pub(crate) struct DaemonSshAuditSink {
    pub(crate) log: Arc<DaemonLog>,
}

impl SshAuditSink for DaemonSshAuditSink {
    fn record(&self, record: &HostAuditRecord) {
        self.log.line(&format!("ssh.exec {}", record.line()));
    }
}

/// Runs the shell and SSH preconditions before approval; every other tool allows.
pub(crate) struct DaemonPreExecution {
    pub(crate) shell: ShellPreExecution,
    pub(crate) shell_session: rsia_core::tools::shell::session::ShellSessionPreExecution,
    pub(crate) ssh: SshExecPreExecution,
    pub(crate) git_fetch: GitFetchPreExecution,
}

impl PreExecutionPolicy for DaemonPreExecution {
    fn check(
        &self,
        call: &ToolCall,
        spec: &ToolSpec,
        ctx: &TurnContext,
    ) -> Result<(), PolicyError> {
        match call.tool_id.as_str() {
            SHELL_EXEC_ID => self.shell.check(call, spec, ctx),
            rsia_core::tools::shell::session::SHELL_SESSION_ID => {
                self.shell_session.check(call, spec, ctx)
            }
            SSH_EXEC_ID => self.ssh.check(call, spec, ctx),
            GIT_FETCH_ID => self.git_fetch.check(call, spec, ctx),
            _ => Ok(()),
        }
    }

    fn check_with_roots(
        &self,
        call: &ToolCall,
        spec: &ToolSpec,
        ctx: &TurnContext,
        roots: &EffectiveRoots,
    ) -> Result<(), PolicyError> {
        match call.tool_id.as_str() {
            SHELL_EXEC_ID => self.shell.check_with_roots(call, spec, ctx, roots),
            rsia_core::tools::shell::session::SHELL_SESSION_ID => {
                self.shell_session.check(call, spec, ctx)
            }
            SSH_EXEC_ID => self.ssh.check_with_roots(call, spec, ctx, roots),
            GIT_FETCH_ID => self.git_fetch.check_with_roots(call, spec, ctx, roots),
            _ => self.check(call, spec, ctx),
        }
    }
}

/// The daemon clock the approval broker waits against.
pub(crate) struct DaemonPolicyClock {
    pub(crate) clock: Arc<dyn Clock>,
}

impl PolicyClock for DaemonPolicyClock {
    fn now(&self) -> Timestamp {
        self.clock.now()
    }

    fn sleep_until(&self, deadline: Timestamp) -> SeamFuture<'_, ()> {
        let millis = deadline
            .as_millis()
            .saturating_sub(self.clock.now().as_millis())
            .max(0);
        let millis = u64::try_from(millis).unwrap_or(u64::MAX);
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(millis)).await;
        })
    }
}

/// The executor an unavailable sandbox hands to the shell tool.
pub(crate) struct UnavailableExecutor {
    pub(crate) diagnosis: SandboxUnavailableDiagnosis,
    pub(crate) log: Arc<DaemonLog>,
    pub(crate) session: SessionId,
    pub(crate) turn: Option<TurnId>,
}

impl CommandExecutor for UnavailableExecutor {
    fn execute(
        &self,
        _request: ExecRequest,
        _cancel: CancelToken,
    ) -> SeamFuture<'_, Result<CommandCapture, ShellError>> {
        let diagnosis = self.diagnosis.clone();
        let log = Arc::clone(&self.log);
        let session = self.session;
        let turn = self.turn;
        Box::pin(async move {
            let reason = diagnosis.class.as_str();
            let missing = diagnosis.missing_detail();
            let detail = diagnosis.reasons_detail();
            let text = format!(
                "turn.sandbox_unavailable reason={reason} missing={missing} detail={detail}"
            );
            let mut record = LogRecord::new(
                LogLevel::Warn,
                LogSource::Sandbox,
                "turn.sandbox_unavailable",
                text,
            )
            .field("reason", reason)
            .field("missing", missing)
            .field("detail", detail)
            .session(session);
            if let Some(turn) = turn {
                record = record.turn(turn);
            }
            log.record(record);
            Err(ShellError::SandboxUnavailable { diagnosis })
        })
    }
    fn spawn_session(
        &self,
        _request: ExecRequest,
        _cancel: CancelToken,
    ) -> SeamFuture<'_, Result<Box<dyn rsia_extension::SandboxProcess>, ShellError>> {
        let diagnosis = self.diagnosis.clone();
        Box::pin(async move { Err(ShellError::SandboxUnavailable { diagnosis }) })
    }
}

/// Writes sandbox and shell audit events to the daemon log.
pub(crate) struct DaemonSandboxAudit {
    pub(crate) log: Arc<DaemonLog>,
    /// The model turn this audit belongs to, or `None` for a user shell run.
    pub(crate) turn_id: Option<TurnId>,
    pub(crate) session_id: SessionId,
    /// The user shell run that produced the audit, when there is no turn.
    pub(crate) run_id: Option<UserShellRunId>,
    /// Whether this turn's writable roots contain the daemon binary
    /// (spec 343 §3.3.2): a turn-level fact, appended to the agent turn's
    /// `shell.audit` lines only.
    pub(crate) policy_binary_allowance: bool,
}

/// The turn fields of an audit line.
///
/// A model tool keeps its `turn=<id>` spelling byte for byte. A user shell run
/// has no turn, so it names its origin and run id instead.
fn turn_fields(turn_id: Option<TurnId>, run_id: Option<UserShellRunId>) -> String {
    match (turn_id, run_id) {
        (Some(turn), _) => format!("turn={turn}"),
        (None, Some(run)) => format!("turn=- origin=user_shell run={run}"),
        (None, None) => "turn=-".to_owned(),
    }
}

/// The session field shared by both audit sinks.
fn session_field(session: Option<SessionId>) -> String {
    session
        .map(|session| session.to_string())
        .unwrap_or_else(|| "-".to_owned())
}

/// The read scope one turn runs under.
///
/// The turn-start snapshot producer is not wired yet (spec 309 §1.6 P-4), so
/// a missing frozen policy fails closed to `scoped` (AC-7). Once that producer
/// lands, its caller passes the turn's frozen `EffectiveSecurityPolicy`.
pub(crate) fn turn_read_scope(policy: Option<&EffectiveSecurityPolicy>) -> ReadScope {
    policy.map_or(ReadScope::Scoped, |policy| policy.read_scope)
}

/// Writes one `external_read` line for a successful external fs read.
pub(crate) struct DaemonExternalReadSink {
    pub(crate) log: Arc<DaemonLog>,
    pub(crate) turn_id: Option<TurnId>,
    pub(crate) session_id: SessionId,
}

impl ExternalReadSink for DaemonExternalReadSink {
    fn record(&self, event: ExternalReadEvent) {
        self.log.line(&format!(
            "sandbox.audit kind=external_read {} session={} read_scope={} path={}",
            turn_fields(self.turn_id, None),
            session_field(Some(self.session_id)),
            event.read_scope.as_str(),
            event.canonical
        ));
    }
}

/// The profile suffix shared by both audit sinks; omitted when unknown.
fn profile_suffix(profile: Option<&str>) -> String {
    profile
        .map(|profile| format!(" profile={profile}"))
        .unwrap_or_default()
}

/// The daemon log a session proxy's lifecycle events go to.
pub(crate) struct ProxyAuditLog {
    pub(crate) log: Arc<DaemonLog>,
}

impl SandboxAuditSink for ProxyAuditLog {
    fn record(&self, event: SandboxAuditEvent) {
        self.log.line(&format!(
            "sandbox.audit kind={} session={} requested={} selected={} reasons={}{}",
            event.kind.as_str(),
            session_field(event.session_id),
            event.requested.as_str(),
            event.selected.as_str(),
            event.reasons.join(","),
            profile_suffix(
                event
                    .profile
                    .map(rsia_core::config::SecurityProfile::as_str)
            )
        ));
    }
}

/// The one `sandbox.audit` line a sandbox event produces.
///
/// The turn fields and session id are the caller's scope; the profile is
/// appended only when the event carries one, so a probe or proxy event keeps
/// its existing line.
fn sandbox_audit_line(
    event: &SandboxAuditEvent,
    turn_id: Option<TurnId>,
    run_id: Option<UserShellRunId>,
    session_id: Option<SessionId>,
) -> String {
    format!(
        "sandbox.audit kind={} {} session={} requested={} selected={} reasons={}{}",
        event.kind.as_str(),
        turn_fields(turn_id, run_id),
        session_field(session_id),
        event.requested.as_str(),
        event.selected.as_str(),
        event.reasons.join(","),
        profile_suffix(
            event
                .profile
                .map(rsia_core::config::SecurityProfile::as_str)
        )
    )
}

impl SandboxAuditSink for DaemonSandboxAudit {
    fn record(&self, event: SandboxAuditEvent) {
        let line = sandbox_audit_line(&event, self.turn_id, self.run_id, Some(self.session_id));
        self.log.line(&line);
    }
}

impl ShellAuditSink for DaemonSandboxAudit {
    fn record(&self, event: ShellAuditEvent) {
        let turn = turn_fields(self.turn_id, self.run_id);
        let session = session_field(Some(self.session_id));
        let line = shell_audit_line(
            &event,
            Some((&turn, &session)),
            self.policy_binary_allowance,
        );
        self.log.line(&line);
    }
}

/// The lifecycle audit sink of the daemon-held process session registry (spec
/// 52.7 §3 rule 5, plan P-9): it has no turn, and `session=` is the recorded
/// owner.
pub struct DaemonSessionLifecycleAudit {
    pub(crate) log: Arc<DaemonLog>,
}

impl DaemonSessionLifecycleAudit {
    /// A sink over the daemon log.
    #[must_use]
    pub fn new(log: Arc<DaemonLog>) -> Self {
        Self { log }
    }
}

impl ShellAuditSink for DaemonSessionLifecycleAudit {
    fn record(&self, event: ShellAuditEvent) {
        let line = shell_audit_line(&event, None, false);
        self.log.line(&line);
    }
}

/// One `shell.audit` line of a shell or session lifecycle event.
///
/// A `SessionLifecycle` event has no turn and names its owner as `session=`,
/// whatever the sink's own scope; every other event keeps the sink's turn and
/// session fields byte for byte (spec 52.5 §3 rule 7, spec 52.7 §3 rule 5).
/// The turn's daemon-binary allowance, when set, appends one field at the tail
/// of an agent turn's line and leaves every other line unchanged
/// (spec 343 §3.3.2).
fn shell_audit_line(
    event: &ShellAuditEvent,
    scope: Option<(&str, &str)>,
    policy_binary_allowance: bool,
) -> String {
    let generation = event
        .generation
        .map_or_else(|| "-".to_owned(), |value| value.to_string());
    // The accepted-baseline generation and the paths a policy change reported
    // (spec 325 §3.5.1). A line with neither keeps the two columns as `-`.
    let policy_writes = if event.policy_writes.is_empty() {
        "-".to_owned()
    } else {
        event.policy_writes.join(",")
    };
    let policy_baseline_gen = event
        .policy_baseline_gen
        .map_or_else(|| "-".to_owned(), |value| value.to_string());
    let (spill_path, spill_bytes, spill_failure) = match &event.spill {
        Some(SpillAudit::Saved(saved)) => (saved.path.as_str(), Some(saved.bytes), "-"),
        Some(SpillAudit::Failed { kind }) => ("-", None, kind.as_str()),
        None => ("-", None, "-"),
    };
    let spill_bytes = spill_bytes.map_or_else(|| "-".to_owned(), |bytes| bytes.to_string());
    // Only a `SessionWrite` carries the write payload, so every other line
    // keeps its columns unchanged (spec 52.5 §3 rule 7).
    let write_fields = match &event.session_write {
        Some(write) => format!(
            " write_session={} write_text={} write_keys={} write_paste={}",
            write.session,
            write.text.as_deref().unwrap_or("-"),
            if write.keys.is_empty() {
                "-".to_owned()
            } else {
                write.keys.join(",")
            },
            write.paste
        ),
        None => String::new(),
    };
    // A `SessionLifecycle` event has no turn and names its owner as
    // `session=`, whatever the sink's own scope; every other event keeps the
    // sink's turn and session fields byte for byte (spec 52.5 §3 rule 7, spec
    // 52.7 §3 rule 5).
    let (turn, session, lifecycle_fields, is_turn_line) = match &event.session_lifecycle {
        Some(lifecycle) => {
            // Only a `HandedOff` event carries the two owners and the
            // purpose, so every earlier lifecycle line stays byte for byte
            // the same (spec 52.9 §3 rule 10).
            let handoff_fields = match lifecycle.action {
                SessionLifecycleAction::HandedOff => format!(
                    " lifecycle_from_owner={} lifecycle_to_owner={} lifecycle_note={}",
                    lifecycle.from_owner.as_deref().unwrap_or("-"),
                    lifecycle.to_owner.as_deref().unwrap_or("-"),
                    lifecycle.note.as_deref().unwrap_or("-"),
                ),
                _ => String::new(),
            };
            (
                "turn=-",
                lifecycle.owner.as_str(),
                format!(
                    " lifecycle_session={} lifecycle_owner={} lifecycle_action={} lifecycle_source={} lifecycle_reason={} lifecycle_ttl_ms={} lifecycle_expires_at_ms={} lifecycle_cause={}{handoff_fields}",
                    lifecycle.session,
                    lifecycle.owner,
                    lifecycle.action.as_str(),
                    lifecycle.source.as_deref().unwrap_or("-"),
                    lifecycle.reason.as_deref().unwrap_or("-"),
                    lifecycle
                        .ttl_ms
                        .map_or_else(|| "-".to_owned(), |value| value.to_string()),
                    lifecycle
                        .expires_at_ms
                        .map_or_else(|| "-".to_owned(), |value| value.to_string()),
                    lifecycle.cause.map_or("-", |cause| cause.as_str()),
                ),
                false,
            )
        }
        None => {
            let (turn, session) = scope.unwrap_or(("turn=-", "-"));
            (turn, session, String::new(), true)
        }
    };
    // The allowance is a turn-level fact, so only an agent turn's line carries
    // it (spec 343 §3.3.2).
    let allowance = if policy_binary_allowance && is_turn_line {
        " policy_binary_allowance=1"
    } else {
        ""
    };
    format!(
        "shell.audit kind={:?} {turn} session={session} origin={} backend={} isolation={} authorization={} roots_fingerprint={} generation={generation} approval={} started={} group_kill={} run_id={} level={} ruleset={} rule_ids={} policy_writes={policy_writes} policy_baseline_gen={policy_baseline_gen} fingerprint={} spill_path={spill_path} spill_bytes={spill_bytes} spill_failure={spill_failure}{write_fields}{lifecycle_fields}{allowance}",
        event.kind,
        event.origin.as_str(),
        event.backend.as_str(),
        event.isolation,
        event.authorization.as_deref().unwrap_or("-"),
        event.roots_fingerprint.as_deref().unwrap_or("-"),
        event.approval.as_str(),
        event.started,
        event.group_kill.as_str(),
        event.run_id.as_deref().unwrap_or("-"),
        event.level.as_str(),
        event.ruleset,
        event.rule_ids.join(","),
        event.fingerprint,
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use rsia_core::sandbox::{
        BackendPreference, SandboxAuditEvent, SandboxAuditKind, SandboxBackend,
    };
    use rsia_core::tools::fs::{ExternalReadEvent, ExternalReadSink};
    use rsia_core::tools::policy::{
        ApprovalAllowedFacts, ApprovalDeniedFacts, ApprovalRepeatGuardFacts, ApprovalRequestFacts,
        PolicyObserver, RepeatGuardOutcome,
    };
    use rsia_core::turn::Clock;
    use rsia_core::{EventStore, StorageError};
    use rsia_protocol::security::{
        Action, EffectiveSecurityPolicy, ReadScope, ResourcePolicy, SourceTrust,
    };
    use rsia_protocol::{
        ApprovalId, ApprovalPolicy, ApprovalStatus, Event, SandboxMode, SessionEvent, SessionId,
        Timestamp, TurnId, WorkspaceTrust,
    };

    use super::{
        DaemonExternalReadSink, DaemonPolicyObserver, sandbox_audit_line, turn_read_scope,
    };
    use crate::log::DaemonLog;
    use crate::permissions::ApprovalMetrics;
    use crate::session_events::SessionEventWriter;

    #[derive(Default)]
    struct CaptureStore {
        events: Mutex<Vec<Event>>,
    }

    impl CaptureStore {
        fn events(&self) -> Vec<Event> {
            self.events.lock().unwrap().clone()
        }
    }

    impl EventStore for CaptureStore {
        fn append(&self, event: Event) -> Result<u64, StorageError> {
            let seq = event.seq;
            self.events.lock().unwrap().push(event);
            Ok(seq)
        }

        fn read_from(
            &self,
            _session: SessionId,
            _seq: u64,
            _limit: usize,
        ) -> Result<Vec<Event>, StorageError> {
            Ok(Vec::new())
        }
    }

    struct FixedClock;

    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_millis(1)
        }
    }

    /// An observer over a fresh log and event store; the tempdir keeps the log
    /// file alive.
    fn observer_with_log() -> (
        tempfile::TempDir,
        std::sync::Arc<DaemonLog>,
        std::sync::Arc<CaptureStore>,
        DaemonPolicyObserver,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let log = std::sync::Arc::new(DaemonLog::open(dir.path()).unwrap());
        let store = std::sync::Arc::new(CaptureStore::default());
        let writer = std::sync::Arc::new(SessionEventWriter::new(
            store.clone(),
            std::sync::Arc::new(FixedClock),
        ));
        let turn = TurnId::new();
        let observer = DaemonPolicyObserver {
            log: log.clone(),
            metrics: std::sync::Arc::new(ApprovalMetrics::default()),
            writer,
            turn_id: turn,
        };
        (dir, log, store, observer)
    }

    #[test]
    fn the_observer_writes_pending_and_expired_lines_and_events() {
        let (_dir, log, store, observer) = observer_with_log();
        let turn = observer.turn_id;
        let session = SessionId::new();
        let approval_id = ApprovalId::new();
        let rule_ids = vec!["rule.a".to_owned()];
        let targets = vec!["/outside".to_owned()];

        observer.approval_requested(
            session,
            &ApprovalRequestFacts {
                approval_id,
                key: None,
                rule_id: None,
                rule_ids: &rule_ids,
                targets: &targets,
                suggestion: None,
                suggestions: 0,
                can_remember: false,
                can_remember_session: false,
                reason: "shell_risk",
                containment: None,
                capabilities: None,
            },
        );
        observer.approval_denied(
            session,
            &ApprovalDeniedFacts {
                approval_id,
                reason: "timeout",
                key: Some("ab"),
                rule_ids: &rule_ids,
                targets: &targets,
            },
        );
        log.flush();

        let text = std::fs::read_to_string(log.path()).unwrap();
        assert!(
            text.contains(&format!(
                "approval.audit event=request session={session} approval={approval_id}"
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "approval.audit event=expired session={session} reason=timeout approval={approval_id} key=ab"
            )),
            "{text}"
        );
        for event in ["request", "expired"] {
            let line = text
                .lines()
                .find(|line| line.contains(&format!("approval.audit event={event}")))
                .unwrap_or_else(|| panic!("the {event} audit line"));
            assert!(line.ends_with(&format!(" turn={turn}")), "{line}");
        }

        let events = store.events();
        assert_eq!(events.len(), 2);
        let SessionEvent::Approval {
            approval_id: pending_id,
            status: ApprovalStatus::Pending,
            key: None,
            host: None,
            port: None,
            rule_ids: pending_rules,
            reason: None,
            targets: pending_targets,
            suggestions: pending_suggestions,
        } = &events[0].event
        else {
            panic!("a pending approval event");
        };
        assert_eq!(pending_id, &approval_id);
        assert_eq!(pending_rules, &rule_ids);
        assert_eq!(pending_targets, &targets);
        assert!(pending_suggestions.is_empty());

        let SessionEvent::Approval {
            status: ApprovalStatus::Expired,
            key,
            reason,
            ..
        } = &events[1].event
        else {
            panic!("an expired approval event");
        };
        assert_eq!(key.as_deref(), Some("ab"));
        assert_eq!(reason.as_deref(), Some("timeout"));
    }

    #[test]
    fn the_repeat_guard_line_names_the_turn_tool_count_and_result() {
        let (_dir, log, store, observer) = observer_with_log();
        let session = SessionId::new();
        let turn = TurnId::new();
        observer.approval_repeat_guard(
            session,
            &ApprovalRepeatGuardFacts {
                turn_id: turn,
                tool_id: "shell.exec",
                outcome: RepeatGuardOutcome::FastFail {
                    key_digest: "0123456789abcdef",
                    count: 2,
                },
            },
        );
        observer.approval_repeat_guard(
            session,
            &ApprovalRepeatGuardFacts {
                turn_id: turn,
                tool_id: "shell.exec",
                outcome: RepeatGuardOutcome::Unkeyed,
            },
        );
        log.flush();

        let text = std::fs::read_to_string(log.path()).unwrap();
        assert!(
            text.contains(&format!(
                "approval.repeat_guard session={session} turn={turn} tool=shell.exec key=0123456789abcdef count=2 result=fast_fail"
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "approval.repeat_guard session={session} turn={turn} tool=shell.exec key=- count=0 result=unkeyed"
            )),
            "{text}"
        );
        assert!(
            store.events().is_empty(),
            "a repeat-guard line writes no approval history"
        );
        assert!(
            !text.contains("approval.audit"),
            "a repeat-guard line is not an audit line: {text}"
        );
    }

    #[test]
    fn a_cancelled_no_decision_still_writes_denied() {
        let (_dir, log, store, observer) = observer_with_log();
        let turn = observer.turn_id;
        let session = SessionId::new();
        let approval_id = ApprovalId::new();
        observer.approval_denied(
            session,
            &ApprovalDeniedFacts {
                approval_id,
                reason: "cancelled",
                key: None,
                rule_ids: &[],
                targets: &[],
            },
        );
        log.flush();
        let text = std::fs::read_to_string(log.path()).unwrap();
        assert!(text.contains(&format!(
            "approval.audit event=denied session={session} reason=cancelled approval={approval_id} key=-"
        )));
        let line = text
            .lines()
            .find(|line| line.contains("approval.audit event=denied"))
            .expect("the denied audit line");
        assert!(line.ends_with(&format!(" turn={turn}")), "{line}");
        let SessionEvent::Approval {
            status: ApprovalStatus::Denied,
            reason,
            ..
        } = &store.events()[0].event
        else {
            panic!("a denied approval event");
        };
        assert_eq!(reason.as_deref(), Some("cancelled"));
    }

    #[test]
    fn the_observer_appends_the_turn_to_every_approval_audit_line() {
        let dir = tempfile::tempdir().unwrap();
        let log = std::sync::Arc::new(DaemonLog::open(dir.path()).unwrap());
        let store = std::sync::Arc::new(CaptureStore::default());
        let writer = std::sync::Arc::new(SessionEventWriter::new(
            store,
            std::sync::Arc::new(FixedClock),
        ));
        let turn = TurnId::new();
        let observer = DaemonPolicyObserver {
            log: log.clone(),
            metrics: std::sync::Arc::new(ApprovalMetrics::default()),
            writer,
            turn_id: turn,
        };
        let session = SessionId::new();
        let approval_id = ApprovalId::new();
        let rule_ids = vec!["rule.a".to_owned()];
        let targets = vec!["/outside".to_owned()];

        observer.approval_requested(
            session,
            &ApprovalRequestFacts {
                approval_id,
                key: None,
                rule_id: None,
                rule_ids: &rule_ids,
                targets: &targets,
                suggestion: None,
                suggestions: 0,
                can_remember: false,
                can_remember_session: false,
                reason: "shell_risk",
                containment: None,
                capabilities: None,
            },
        );
        observer.approval_allowed(
            session,
            &ApprovalAllowedFacts {
                reason: "rule",
                rule_ids: &rule_ids,
                containment: None,
                capabilities: None,
                grant: "-",
                fingerprint: "-",
            },
        );
        observer.approval_denied(
            session,
            &ApprovalDeniedFacts {
                approval_id,
                reason: "timeout",
                key: Some("ab"),
                rule_ids: &rule_ids,
                targets: &targets,
            },
        );
        observer.approval_denied(
            session,
            &ApprovalDeniedFacts {
                approval_id,
                reason: "cancelled",
                key: None,
                rule_ids: &[],
                targets: &[],
            },
        );
        log.flush();

        let text = std::fs::read_to_string(log.path()).unwrap();
        // The four audit lines are pinned after their log prefix: every existing
        // field and its order stays byte for byte, and the turn is appended at
        // the end of the line.
        let expected = [
            format!(
                "approval.audit event=request session={session} approval={approval_id} key=- rule=- rule_ids=rule.a suggestion=- suggestions=0 can_remember=false can_remember_session=false reason=shell_risk containment=- capabilities=- turn={turn}"
            ),
            format!(
                "approval.audit event=allowed session={session} reason=rule rule_ids=rule.a containment=- grant=- fingerprint=- capabilities=- turn={turn}"
            ),
            format!(
                "approval.audit event=expired session={session} reason=timeout approval={approval_id} key=ab decision=timed_out approver=none turn={turn}"
            ),
            format!(
                "approval.audit event=denied session={session} reason=cancelled approval={approval_id} key=- turn={turn}"
            ),
        ];
        for body in &expected {
            assert!(
                text.lines().any(|line| line.ends_with(body.as_str())),
                "missing audit line `{body}` in:\n{text}"
            );
        }
        assert_eq!(
            text.lines()
                .filter(|line| line.contains("approval.audit event="))
                .count(),
            4,
            "{text}"
        );
    }

    #[test]
    fn the_sandbox_audit_line_appends_the_profile_only_when_known() {
        let event = SandboxAuditEvent {
            kind: SandboxAuditKind::AllowUnavailable,
            requested: BackendPreference::Auto,
            selected: SandboxBackend::None,
            reasons: vec!["launcher_missing".to_owned()],
            turn_id: Some(TurnId::new()),
            session_id: Some(SessionId::new()),
            profile: Some(rsia_core::config::SecurityProfile::ReadOnly),
        };
        let line = sandbox_audit_line(&event, Some(TurnId::new()), None, Some(SessionId::new()));
        assert!(line.ends_with("profile=read-only"), "{line}");
    }

    #[test]
    fn the_sandbox_audit_line_omits_an_unknown_profile() {
        let event = SandboxAuditEvent {
            kind: SandboxAuditKind::AllowUnavailable,
            requested: BackendPreference::Auto,
            selected: SandboxBackend::None,
            reasons: Vec::new(),
            turn_id: None,
            session_id: None,
            profile: None,
        };
        assert!(
            !sandbox_audit_line(&event, None, None, Some(SessionId::new())).contains("profile=")
        );
    }

    #[test]
    fn a_missing_frozen_policy_fails_closed_to_scoped() {
        assert_eq!(turn_read_scope(None), ReadScope::Scoped);
    }

    #[test]
    fn a_frozen_policy_read_scope_is_returned() {
        let policy = EffectiveSecurityPolicy {
            profile: SandboxMode::WorkspaceWrite,
            source: SourceTrust::LocalInteractive,
            trust: WorkspaceTrust::Trusted,
            read_scope: ReadScope::FullDisk,
            actions: vec![Action::FsRead],
            resources: ResourcePolicy {
                workspace_roots: Vec::new(),
                denied_paths: Vec::new(),
            },
            approval: ApprovalPolicy::Ask,
        };
        assert_eq!(turn_read_scope(Some(&policy)), ReadScope::FullDisk);
    }

    #[test]
    fn an_external_read_sink_logs_one_sandbox_audit_line() {
        let dir = tempfile::tempdir().unwrap();
        let log = std::sync::Arc::new(DaemonLog::open(dir.path()).unwrap());
        let turn = TurnId::new();
        let session = SessionId::new();
        let sink = DaemonExternalReadSink {
            log: std::sync::Arc::clone(&log),
            turn_id: Some(turn),
            session_id: session,
        };
        sink.record(ExternalReadEvent {
            read_scope: ReadScope::FullDisk,
            canonical: "/tmp/outside.txt".to_owned(),
        });
        log.flush();
        let text = std::fs::read_to_string(log.path()).unwrap();
        let lines: Vec<_> = text
            .lines()
            .filter(|line| line.contains("sandbox.audit kind=external_read"))
            .collect();
        assert_eq!(lines.len(), 1, "{text}");
        assert!(
            lines[0].contains(&format!(
                "sandbox.audit kind=external_read turn={turn} session={session} read_scope=full_disk path=/tmp/outside.txt"
            )),
            "{}",
            lines[0]
        );
    }

    #[test]
    fn shell_audit_line_carries_policy_writes_and_baseline_gen() {
        use rsia_core::process::lifecycle::GroupKill;
        use rsia_core::tools::shell::{
            ApprovalDisclosure, ExecutionBackend, RiskLevel, ShellAuditEvent, ShellAuditKind,
            ShellOrigin,
        };

        let event = |policy_writes: Vec<String>, policy_baseline_gen| ShellAuditEvent {
            kind: ShellAuditKind::PolicyChanged,
            origin: ShellOrigin::Agent,
            backend: ExecutionBackend::Host,
            isolation: "none".into(),
            approval: ApprovalDisclosure::NotRequired,
            started: false,
            group_kill: GroupKill::Ok,
            policy_writes,
            run_id: None,
            authorization: None,
            roots_fingerprint: None,
            generation: Some(4),
            policy_baseline_gen,
            level: RiskLevel::Low,
            ruleset: "rsia.shell.risk.v4".into(),
            rule_ids: vec!["shell.policy.changed".into()],
            fingerprint: "fp".into(),
            spill: None,
            session_write: None,
            session_lifecycle: None,
        };
        let scope = Some(("turn=t1", "session=s1"));
        let changed = super::shell_audit_line(
            &event(vec!["/data/config.toml".into()], Some(7)),
            scope,
            false,
        );
        assert!(
            changed.contains(
                "generation=4 approval=not_required started=false group_kill=ok run_id=- level=low ruleset=rsia.shell.risk.v4 rule_ids=shell.policy.changed policy_writes=/data/config.toml policy_baseline_gen=7 fingerprint=fp"
            ),
            "{changed}"
        );
        let plain = super::shell_audit_line(&event(Vec::new(), None), scope, false);
        assert!(
            plain.contains(
                "rule_ids=shell.policy.changed policy_writes=- policy_baseline_gen=- fingerprint=fp"
            ),
            "{plain}"
        );
        assert!(
            plain.contains("generation=4 "),
            "the container generation stays the workspace posture: {plain}"
        );
    }

    #[test]
    fn shell_audit_line_appends_the_spill_columns() {
        use rsia_core::process::lifecycle::GroupKill;
        use rsia_core::tools::shell::{
            ApprovalDisclosure, ExecutionBackend, OutputSpill, RiskLevel, ShellAuditEvent,
            ShellAuditKind, ShellAuditSink, ShellOrigin, SpillAudit, SpillFailure,
        };

        let dir = tempfile::tempdir().unwrap();
        let log = std::sync::Arc::new(DaemonLog::open(dir.path()).unwrap());
        let turn = TurnId::new();
        let session = SessionId::new();
        let audit = super::DaemonSandboxAudit {
            log: std::sync::Arc::clone(&log),
            turn_id: Some(turn),
            session_id: session,
            run_id: None,
            policy_binary_allowance: false,
        };
        let event = |spill| ShellAuditEvent {
            kind: ShellAuditKind::OutputSpill,
            origin: ShellOrigin::Agent,
            backend: ExecutionBackend::Process,
            isolation: "none".into(),
            approval: ApprovalDisclosure::NotRequired,
            started: true,
            group_kill: GroupKill::Ok,
            policy_writes: Vec::new(),
            run_id: None,
            authorization: None,
            roots_fingerprint: None,
            generation: None,
            policy_baseline_gen: None,
            level: RiskLevel::Low,
            ruleset: "rsia.shell.risk.v4".into(),
            rule_ids: Vec::new(),
            fingerprint: "fp".into(),
            spill,
            session_write: None,
            session_lifecycle: None,
        };
        audit.record(event(Some(SpillAudit::Saved(OutputSpill {
            path: "/tmp/p.log".into(),
            bytes: 12,
        }))));
        audit.record(event(Some(SpillAudit::Failed {
            kind: SpillFailure::Write,
        })));
        audit.record(event(None));
        log.flush();
        let text = std::fs::read_to_string(log.path()).unwrap();
        let lines: Vec<_> = text
            .lines()
            .filter(|line| line.contains("shell.audit kind=OutputSpill"))
            .collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert!(
            lines[0].ends_with("spill_path=/tmp/p.log spill_bytes=12 spill_failure=-"),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].ends_with("spill_path=- spill_bytes=- spill_failure=write"),
            "{}",
            lines[1]
        );
        assert!(
            lines[2].ends_with("spill_path=- spill_bytes=- spill_failure=-"),
            "{}",
            lines[2]
        );
    }

    #[test]
    fn lifecycle_audit_lines_name_the_owner_as_session_and_append_their_columns() {
        use rsia_core::tools::shell::{
            SessionEvictionCause, SessionLifecycleAction, SessionLifecycleAudit, ShellAuditEvent,
            ShellAuditSink,
        };

        let dir = tempfile::tempdir().unwrap();
        let log = std::sync::Arc::new(DaemonLog::open(dir.path()).unwrap());
        let owner = SessionId::new();
        let sink = super::DaemonSessionLifecycleAudit::new(std::sync::Arc::clone(&log));
        sink.record(ShellAuditEvent::session_lifecycle(SessionLifecycleAudit {
            session: "ps-1".to_owned(),
            owner: owner.to_string(),
            action: SessionLifecycleAction::Terminated,
            source: Some("ttl_sweep".to_owned()),
            reason: Some("timeout".to_owned()),
            ttl_ms: Some(60_000),
            expires_at_ms: Some(120_000),
            cause: None,
            from_owner: None,
            to_owner: None,
            note: None,
        }));
        // A lifecycle event routed through a turn-scoped sink still has no
        // turn and names the owner, not the sink's own session.
        let turn = TurnId::new();
        let other = SessionId::new();
        let turn_sink = super::DaemonSandboxAudit {
            log: std::sync::Arc::clone(&log),
            turn_id: Some(turn),
            session_id: other,
            run_id: None,
            policy_binary_allowance: false,
        };
        turn_sink.record(ShellAuditEvent::session_lifecycle(SessionLifecycleAudit {
            session: "ps-2".to_owned(),
            owner: owner.to_string(),
            action: SessionLifecycleAction::Evicted,
            source: None,
            reason: None,
            ttl_ms: Some(60_000),
            expires_at_ms: Some(120_000),
            cause: Some(SessionEvictionCause::Expired),
            from_owner: None,
            to_owner: None,
            note: None,
        }));
        log.flush();
        let text = std::fs::read_to_string(log.path()).unwrap();
        let lines: Vec<_> = text
            .lines()
            .filter(|line| line.contains("shell.audit kind=SessionLifecycle"))
            .collect();
        assert_eq!(lines.len(), 2, "{text}");
        for line in &lines {
            assert!(
                line.contains(&format!(
                    "shell.audit kind=SessionLifecycle turn=- session={owner} "
                )),
                "{line}"
            );
        }
        assert!(
            lines[0].ends_with(&format!(
                " lifecycle_session=ps-1 lifecycle_owner={owner} lifecycle_action=terminated lifecycle_source=ttl_sweep lifecycle_reason=timeout lifecycle_ttl_ms=60000 lifecycle_expires_at_ms=120000 lifecycle_cause=-"
            )),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].ends_with(&format!(
                " lifecycle_session=ps-2 lifecycle_owner={owner} lifecycle_action=evicted lifecycle_source=- lifecycle_reason=- lifecycle_ttl_ms=60000 lifecycle_expires_at_ms=120000 lifecycle_cause=expired"
            )),
            "{}",
            lines[1]
        );
    }

    #[test]
    fn a_handed_off_line_appends_both_owners_and_the_note() {
        use rsia_core::tools::shell::{
            SessionLifecycleAction, SessionLifecycleAudit, ShellAuditEvent, ShellAuditSink,
        };

        let dir = tempfile::tempdir().unwrap();
        let log = std::sync::Arc::new(DaemonLog::open(dir.path()).unwrap());
        let parent = SessionId::new();
        let child = SessionId::new();
        let sink = super::DaemonSessionLifecycleAudit::new(std::sync::Arc::clone(&log));
        sink.record(ShellAuditEvent::session_lifecycle(SessionLifecycleAudit {
            session: "ps-3".to_owned(),
            owner: parent.to_string(),
            action: SessionLifecycleAction::HandedOff,
            source: None,
            reason: None,
            ttl_ms: None,
            expires_at_ms: None,
            cause: None,
            from_owner: Some(child.to_string()),
            to_owner: Some(parent.to_string()),
            note: Some("run the dev server".to_owned()),
        }));
        log.flush();
        let text = std::fs::read_to_string(log.path()).unwrap();
        let line = text
            .lines()
            .find(|line| line.contains("shell.audit kind=SessionLifecycle"))
            .expect("the lifecycle line");
        assert!(
            line.contains(&format!("turn=- session={parent} ")),
            "{line}"
        );
        assert!(
            line.ends_with(&format!(
                " lifecycle_session=ps-3 lifecycle_owner={parent} lifecycle_action=handed_off lifecycle_source=- lifecycle_reason=- lifecycle_ttl_ms=- lifecycle_expires_at_ms=- lifecycle_cause=- lifecycle_from_owner={child} lifecycle_to_owner={parent} lifecycle_note=run the dev server"
            )),
            "{line}"
        );
    }

    #[test]
    fn shell_audit_line_appends_the_binary_allowance_only_when_set() {
        use rsia_core::process::lifecycle::GroupKill;
        use rsia_core::tools::shell::{
            ApprovalDisclosure, ExecutionBackend, RiskLevel, SessionLifecycleAction,
            SessionLifecycleAudit, ShellAuditEvent, ShellAuditKind, ShellAuditSink, ShellOrigin,
        };

        let dir = tempfile::tempdir().unwrap();
        let log = std::sync::Arc::new(DaemonLog::open(dir.path()).unwrap());
        let turn = TurnId::new();
        let session = SessionId::new();
        let sink = |allowance| super::DaemonSandboxAudit {
            log: std::sync::Arc::clone(&log),
            turn_id: Some(turn),
            session_id: session,
            run_id: None,
            policy_binary_allowance: allowance,
        };
        let executed = || ShellAuditEvent {
            kind: ShellAuditKind::Executed,
            origin: ShellOrigin::Agent,
            backend: ExecutionBackend::Host,
            isolation: "none".into(),
            approval: ApprovalDisclosure::NotRequired,
            started: true,
            group_kill: GroupKill::Ok,
            policy_writes: Vec::new(),
            run_id: None,
            authorization: None,
            roots_fingerprint: None,
            generation: None,
            policy_baseline_gen: None,
            level: RiskLevel::Low,
            ruleset: "rsia.shell.risk.v6".into(),
            rule_ids: Vec::new(),
            fingerprint: "fp".into(),
            spill: None,
            session_write: None,
            session_lifecycle: None,
        };
        sink(true).record(executed());
        sink(false).record(executed());
        sink(true).record(ShellAuditEvent::session_lifecycle(SessionLifecycleAudit {
            session: "ps-1".to_owned(),
            owner: session.to_string(),
            action: SessionLifecycleAction::Terminated,
            source: None,
            reason: None,
            ttl_ms: None,
            expires_at_ms: None,
            cause: None,
            from_owner: None,
            to_owner: None,
            note: None,
        }));
        log.flush();
        let text = std::fs::read_to_string(log.path()).unwrap();
        let lines: Vec<_> = text
            .lines()
            .filter(|line| line.contains("shell.audit kind="))
            .collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert!(
            lines[0]
                .ends_with("spill_path=- spill_bytes=- spill_failure=- policy_binary_allowance=1"),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].ends_with("spill_path=- spill_bytes=- spill_failure=-"),
            "{}",
            lines[1]
        );
        assert!(
            !lines[1].contains("policy_binary_allowance"),
            "{}",
            lines[1]
        );
        assert!(
            !lines[2].contains("policy_binary_allowance"),
            "a lifecycle line never carries the turn allowance: {}",
            lines[2]
        );
    }
}
