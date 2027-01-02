//! The scripted delegation provider and log helpers shared by the 87.2
//! parent-delegation tests.
//!
//! A request whose last user message starts with `# Delegated task` is a child;
//! every other request is the parent, whose first call emits the plan and whose
//! later calls answer with plain text.

#![cfg(unix)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_core::EventStore as _;
use rsia_core::delegation::{
    Evidence, EvidenceKind, ResultEnvelope, TaskBudget, TaskDelegateArgs, TaskStatus,
};
use rsia_core::tools::{TASK_COMPLETE_NAME, TASK_DELEGATE_NAME};
use rsia_daemon::{Handler, RequestMeta};
use rsia_extension::{
    CallCtx, Completion, CompletionRequest, DeltaSink, FinishReason, Provider, ProviderError,
    ProviderId, SeamFuture, ToolCall, ToolCallDelta, ToolId, Usage,
};
use rsia_protocol::{
    ContentBlock, Event, MessageId, MessageRole, SessionEvent, SessionId, TASK_DELEGATED_KIND,
    TASK_RESULT_KIND, TurnId,
};
use rsia_storage::registry::Registry;
use serde_json::{Value, json};

use super::method_fixture::{Fixture, receipt_turn_id, user_message};

pub const CHILD_SLEEP: Duration = Duration::from_millis(250);

/// The parent call plan: one tool-call id and the arguments it carries.
pub type Plan = Vec<(rsia_protocol::ToolCallId, TaskDelegateArgs)>;

/// The usage every scripted completion reports, so a test can prove the fold.
pub fn scripted_usage() -> Usage {
    let mut usage = Usage::default();
    usage.input_tokens = 13;
    usage.output_tokens = 7;
    usage
}

/// A provider that answers by the delegated objective and scripts the parent.
///
/// Answering by content, rather than by call order, keeps parallel children
/// deterministic.
pub struct DelegatingProvider {
    plan: Plan,
    /// Non-delegate calls emitted before the plan on the parent's first turn.
    prefix: Mutex<Vec<ToolCall>>,
    /// The file the child's `check` objective tests for existence.
    watched: Mutex<Option<std::path::PathBuf>>,
    parent_calls: AtomicUsize,
    live: AtomicUsize,
    max_live: AtomicUsize,
    /// Every objective a child request named, in completion order.
    seen: Mutex<Vec<String>>,
    /// Runs once, inside the parent's first model call.
    on_first_parent: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl DelegatingProvider {
    pub fn new(plan: Plan) -> Arc<Self> {
        Arc::new(Self {
            plan,
            prefix: Mutex::new(Vec::new()),
            watched: Mutex::new(None),
            parent_calls: AtomicUsize::new(0),
            live: AtomicUsize::new(0),
            max_live: AtomicUsize::new(0),
            seen: Mutex::new(Vec::new()),
            on_first_parent: Mutex::new(None),
        })
    }

    /// Runs `hook` inside the parent's first call, after its credential was
    /// already resolved and before the children resolve theirs.
    pub fn on_first_parent(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.on_first_parent.lock().expect("hook slot") = Some(Box::new(hook));
    }

    /// Emits `calls` before the plan on the parent's first turn.
    ///
    /// Used to script a mixed batch such as `[fs.write, task.delegate]`; the
    /// slot is set after the fixture exists because the write path is usually
    /// workspace-relative while the check needs an absolute path.
    pub fn with_prefix(self: &Arc<Self>, calls: Vec<ToolCall>) -> Arc<Self> {
        *self.prefix.lock().expect("prefix slot") = calls;
        Arc::clone(self)
    }

    /// Sets the file a child with the `check` objective looks for.
    pub fn watch_file(self: &Arc<Self>, path: std::path::PathBuf) -> Arc<Self> {
        *self.watched.lock().expect("watch slot") = Some(path);
        Arc::clone(self)
    }

    pub fn max_live(&self) -> usize {
        self.max_live.load(Ordering::SeqCst)
    }

    fn enter_slow(&self) {
        let live = self.live.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_live.fetch_max(live, Ordering::SeqCst);
    }

    fn leave_slow(&self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Provider for DelegatingProvider {
    fn id(&self) -> ProviderId {
        ProviderId::new("delegating").expect("a non-empty provider id")
    }

    fn complete<'a>(
        &'a self,
        req: CompletionRequest,
        sink: &'a dyn DeltaSink,
        ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        Box::pin(async move {
            let Some(message_id) = req.message_id else {
                return Err(ProviderError::InternalError);
            };
            match delegated_task(&req.messages) {
                Some(text) => {
                    self.child(&req, sink, ctx, message_id, objective(&text))
                        .await
                }
                None => self.parent(sink, message_id),
            }
        })
    }
}

impl DelegatingProvider {
    fn parent(
        &self,
        sink: &dyn DeltaSink,
        message_id: MessageId,
    ) -> Result<Completion, ProviderError> {
        if self.parent_calls.fetch_add(1, Ordering::SeqCst) == 0 {
            if let Some(hook) = self.on_first_parent.lock().expect("hook slot").take() {
                hook();
            }
            let mut calls = std::mem::take(&mut *self.prefix.lock().expect("prefix slot"));
            calls.extend(self.plan.iter().map(|(id, args)| {
                ToolCall::new(
                    *id,
                    ToolId::new(TASK_DELEGATE_NAME).expect("task_delegate"),
                    delegate_args_json(args),
                )
            }));
            emit_calls(sink, message_id, calls)
        } else {
            emit_text(sink, message_id, "parent done")
        }
    }

    async fn child(
        &self,
        req: &CompletionRequest,
        sink: &dyn DeltaSink,
        ctx: &CallCtx<'_>,
        message_id: MessageId,
        objective: String,
    ) -> Result<Completion, ProviderError> {
        let (behaviour, argument) = objective
            .split_once(':')
            .map_or((objective.as_str(), ""), |(head, tail)| (head, tail));
        let wrote = {
            let mut seen = self.seen.lock().expect("seen list");
            seen.push(objective.clone());
            req.messages
                .iter()
                .any(|message| message.role == MessageRole::Tool)
        };

        // The completion contract accepts exactly one result; answer the next
        // round so the child turn closes instead of retrying `task.complete`.
        if last_tool_text(&req.messages).contains("\"accepted\":true") {
            return emit_text(sink, message_id, "child done");
        }

        match behaviour {
            "slow" => {
                self.enter_slow();
                let cancelled = sleep_or_cancel(CHILD_SLEEP, ctx).await;
                self.leave_slow();
                if cancelled {
                    return Err(ProviderError::Aborted);
                }
                emit_completion(sink, message_id, completed(argument))
            }
            "fail" => emit_completion(sink, message_id, failed(argument)),
            // Answers whether the watched file exists at the moment the child
            // runs.
            "check" => {
                let present = self
                    .watched
                    .lock()
                    .expect("watch slot")
                    .as_deref()
                    .is_some_and(std::path::Path::exists);
                if present {
                    emit_completion(sink, message_id, completed("present"))
                } else {
                    emit_completion(sink, message_id, blocked("missing"))
                }
            }
            "noisy" => emit_text(sink, message_id, "child finished without a result"),
            "hang" => {
                ctx.cancel.cancelled().await;
                Err(ProviderError::Aborted)
            }
            "slow-write" if !wrote => {
                if sleep_or_cancel(Duration::from_millis(150), ctx).await {
                    return Err(ProviderError::Aborted);
                }
                emit_calls(sink, message_id, vec![write_call(argument)])
            }
            "write" if !wrote => emit_calls(sink, message_id, vec![write_call(argument)]),
            "write-slow" if !wrote => emit_calls(sink, message_id, vec![write_call(argument)]),
            "write-slow" => {
                if sleep_or_cancel(Duration::from_millis(300), ctx).await {
                    return Err(ProviderError::Aborted);
                }
                emit_completion(sink, message_id, completed(argument))
            }
            "write" | "slow-write" => {
                if last_tool_text(&req.messages).contains("stale_read") {
                    emit_completion(sink, message_id, blocked("stale_read"))
                } else {
                    emit_completion(sink, message_id, completed(argument))
                }
            }
            _ => emit_completion(
                sink,
                message_id,
                completed(if argument.is_empty() {
                    &objective
                } else {
                    argument
                }),
            ),
        }
    }
}

fn objective(text: &str) -> String {
    text.split("## Objective\n")
        .nth(1)
        .and_then(|rest| rest.lines().next())
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// The rendered task envelope, when this request is a delegated child's.
///
/// A snapshot message can follow the envelope as the last user message, so the
/// whole request is scanned instead of only its tail.
fn delegated_task(messages: &[rsia_protocol::SessionMessage]) -> Option<String> {
    messages
        .iter()
        .find(|message| {
            message.role == MessageRole::User && text_of(message).starts_with("# Delegated task")
        })
        .map(text_of)
}

pub fn last_tool_text(messages: &[rsia_protocol::SessionMessage]) -> String {
    messages
        .iter()
        .rev()
        .find(|message| message.role == MessageRole::Tool)
        .map(text_of)
        .unwrap_or_default()
}

pub fn text_of(message: &rsia_protocol::SessionMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn write_call(path: &str) -> ToolCall {
    ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        ToolId::new(rsia_core::tools::fs::FS_WRITE_NAME).expect("fs_write"),
        json!({ "path": path, "content": "written by a child\n" }),
    )
}

pub fn completed(summary: &str) -> ResultEnvelope {
    ResultEnvelope {
        status: TaskStatus::Completed,
        summary: summary.to_owned(),
        artifacts: Vec::new(),
        evidence: vec![Evidence {
            kind: EvidenceKind::Output,
            detail: "the child ran".to_owned(),
        }],
        open_questions: Vec::new(),
        budget_used: TaskBudget::default(),
        reason: None,
    }
}

pub fn failed(summary: &str) -> ResultEnvelope {
    ResultEnvelope {
        status: TaskStatus::Failed,
        summary: summary.to_owned(),
        artifacts: Vec::new(),
        evidence: Vec::new(),
        open_questions: Vec::new(),
        budget_used: TaskBudget::default(),
        reason: Some("failed".to_owned()),
    }
}

pub fn blocked(reason: &str) -> ResultEnvelope {
    ResultEnvelope {
        status: TaskStatus::Blocked,
        summary: format!("blocked: {reason}"),
        artifacts: Vec::new(),
        evidence: Vec::new(),
        open_questions: Vec::new(),
        budget_used: TaskBudget::default(),
        reason: Some(reason.to_owned()),
    }
}

fn completion(
    message_id: MessageId,
    blocks: Vec<ContentBlock>,
    finish_reason: FinishReason,
) -> Completion {
    let message = rsia_protocol::SessionMessage::new(
        message_id,
        MessageRole::Assistant,
        blocks,
        rsia_protocol::MessageSource {
            producer: "delegating-test".to_owned(),
            form: None,
        },
        None,
        false,
        rsia_protocol::Timestamp::from_millis(0),
    )
    .expect("a valid assistant message");
    Completion::new(message, scripted_usage(), finish_reason)
}

fn emit_text(
    sink: &dyn DeltaSink,
    message_id: MessageId,
    text: &str,
) -> Result<Completion, ProviderError> {
    sink.text(text).map_err(|_| ProviderError::Aborted)?;
    Ok(completion(
        message_id,
        vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        FinishReason::Stop,
    ))
}

fn emit_calls(
    sink: &dyn DeltaSink,
    message_id: MessageId,
    calls: Vec<ToolCall>,
) -> Result<Completion, ProviderError> {
    let mut blocks = Vec::with_capacity(calls.len());
    for (index, call) in calls.into_iter().enumerate() {
        let delta = ToolCallDelta {
            index: u32::try_from(index).unwrap_or(u32::MAX),
            id: Some(call.id.to_string()),
            name: Some(call.tool_id.as_str().to_owned()),
            arguments_delta: call.args.to_string(),
        };
        sink.tool_call(&delta).map_err(|_| ProviderError::Aborted)?;
        blocks.push(ContentBlock::ToolCall {
            id: call.id,
            name: call.tool_id.as_str().to_owned(),
            args: call.args,
        });
    }
    Ok(completion(message_id, blocks, FinishReason::ToolCalls))
}

pub fn emit_completion(
    sink: &dyn DeltaSink,
    message_id: MessageId,
    envelope: ResultEnvelope,
) -> Result<Completion, ProviderError> {
    let call = ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        ToolId::new(TASK_COMPLETE_NAME).expect("task_complete"),
        complete_args(&envelope),
    );
    emit_calls(sink, message_id, vec![call])
}

async fn sleep_or_cancel(duration: Duration, ctx: &CallCtx<'_>) -> bool {
    tokio::select! {
        () = tokio::time::sleep(duration) => false,
        () = ctx.cancel.cancelled() => true,
    }
}

/// The `task.complete` arguments for one envelope.
pub fn complete_args(envelope: &ResultEnvelope) -> Value {
    let mut value = serde_json::to_value(envelope).expect("serialize the result");
    let object = value.as_object_mut().expect("an object");
    if object.get("reason").is_some_and(Value::is_null) {
        object.remove("reason");
    }
    if envelope.evidence.is_empty() {
        object.remove("evidence");
    }
    value
}

/// The `task.delegate` arguments for one plan entry.
pub fn delegate_args_json(args: &TaskDelegateArgs) -> Value {
    let mut value = serde_json::Map::new();
    value.insert("objective".to_owned(), json!(args.objective));
    value.insert("acceptance".to_owned(), json!(args.acceptance));
    if !args.inputs.is_empty() {
        value.insert("inputs".to_owned(), json!(args.inputs));
    }
    if !args.constraints.is_empty() {
        value.insert("constraints".to_owned(), json!(args.constraints));
    }
    if let Some(preset_id) = args.preset_id {
        value.insert("preset_id".to_owned(), json!(preset_id));
    }
    Value::Object(value)
}

pub fn args(objective: &str) -> TaskDelegateArgs {
    TaskDelegateArgs {
        objective: objective.to_owned(),
        inputs: Vec::new(),
        constraints: Vec::new(),
        acceptance: vec!["the task is reported".to_owned()],
        preset_id: None,
    }
}

/// Starts one parent turn and returns its id.
pub async fn start_turn(fixture: &Fixture) -> TurnId {
    let handler = fixture.handler();
    let (params, _) = user_message("delegate the work");
    let receipt = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start is served");
    receipt_turn_id(&receipt)
}

/// Waits for `turn.finished`.
pub async fn finish_turn(fixture: &mut Fixture) -> Value {
    fixture.notification("turn.finished").await.params
}

/// Every event of one session, in log order.
pub fn read_log(fixture: &Fixture, session: SessionId) -> Vec<Event> {
    let mut events = Vec::new();
    let mut from = 0;
    loop {
        let page = fixture
            .store
            .read_from(session, from, 4096)
            .expect("read the log");
        if page.is_empty() {
            return events;
        }
        from = page
            .last()
            .map_or(from, |event| event.seq.saturating_add(1));
        events.extend(page);
    }
}

/// Every `task.result` payload on one session's log.
pub fn results(fixture: &Fixture, session: SessionId) -> Vec<Value> {
    read_log(fixture, session)
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == TASK_RESULT_KIND => Some(payload),
            _ => None,
        })
        .collect()
}

/// Every `task.delegated` payload on the parent log.
pub fn delegations(fixture: &Fixture) -> Vec<Value> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == TASK_DELEGATED_KIND => {
                Some(payload)
            }
            _ => None,
        })
        .collect()
}

/// Every `task.result` payload on the parent log.
pub fn parent_results(fixture: &Fixture) -> Vec<Value> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == TASK_RESULT_KIND => Some(payload),
            _ => None,
        })
        .collect()
}

/// Every tool-result body the parent log pairs with `call`, in log order.
pub fn tool_results(fixture: &Fixture, call: rsia_protocol::ToolCallId) -> Vec<Value> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message)
                if message.role == MessageRole::Tool && message.tool_call_id == Some(call) =>
            {
                serde_json::from_str(&text_of(&message)).ok()
            }
            _ => None,
        })
        .collect()
}

/// The tool-result body the parent log pairs with `call`, decoded as JSON.
pub fn tool_result(fixture: &Fixture, call: rsia_protocol::ToolCallId) -> Value {
    let message = fixture
        .events()
        .into_iter()
        .find_map(|event| match event.event {
            SessionEvent::Message(message)
                if message.role == MessageRole::Tool && message.tool_call_id == Some(call) =>
            {
                Some(message)
            }
            _ => None,
        })
        .expect("the parent log pairs the call with a result");
    let text = text_of(&message);
    serde_json::from_str(&text).expect("the delegation result is JSON")
}

pub fn total_sessions(fixture: &Fixture) -> usize {
    fixture
        .registry
        .list_sessions(fixture.agent.clone(), true, None, 100)
        .expect("list sessions")
        .items
        .len()
}

pub fn workspace_root(fixture: &Fixture) -> std::path::PathBuf {
    fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace")
        .roots[0]
        .path
        .clone()
}

/// The summed `tokens_in`/`tokens_out` of every `turn.end` on `session`.
pub fn turn_tokens(fixture: &Fixture, session: SessionId) -> (u64, u64) {
    read_log(fixture, session)
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::TurnEnd { usage, .. } => {
                usage.map(|usage| (usage.budget.tokens_in, usage.budget.tokens_out))
            }
            _ => None,
        })
        .fold((0, 0), |(tin, tout), (in_, out)| {
            (tin.saturating_add(in_), tout.saturating_add(out))
        })
}
