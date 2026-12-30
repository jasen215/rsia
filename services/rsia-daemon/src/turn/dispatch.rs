//! Routes a gate-approved tool call to the provider that owns its id.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsia_core::context::skill_tool::{
    SKILL_MANAGE_ID, SkillManageArgs, SkillManageOutput, execute_skill_manage,
};
use rsia_core::context::turn_context::TurnContext;
use rsia_core::cron::CRON_TOOL_IDS;
use rsia_core::delegation::{TaskDelegateArgs, TaskStatus};
use rsia_core::memory::MEMORY_WRITE_ID;
use rsia_core::permissions::EffectiveRoots;
use rsia_core::tools::fs::FsToolProvider;
use rsia_core::tools::git::{GIT_FETCH_ID, GIT_PUSH_ID, GitFetchTool, GitPushTool};
use rsia_core::tools::goal::{GOAL_CREATE_ID, GOAL_READ_ID, GOAL_UPDATE_ID, GoalToolFacts};
use rsia_core::tools::permission_request::{
    PERMISSION_REQUEST_ID, PermissionRequestArgs, PermissionRequestRoot, render_output,
};
use rsia_core::tools::policy::ToolDispatch;
use rsia_core::tools::shell::session::{SHELL_SESSION_ID, ShellSessionProvider};
use rsia_core::tools::shell::{SHELL_EXEC_ID, ShellToolProvider};
use rsia_core::tools::ssh::{SSH_EXEC_ID, SshExecToolProvider};
use rsia_core::tools::task::{TASK_COMPLETE_ID, TASK_DELEGATE_ID};
use rsia_core::tools::todo::TODO_WRITE_ID;
use rsia_core::tools::{META_DESCRIBE_ID, META_SEARCH_ID, TurnToolSet};
use rsia_extension::{
    CallCtx, SeamFuture, SkillSnapshot, ToolCall, ToolError, ToolProvider, ToolResult,
};
use rsia_protocol::{SessionId, ToolCallId};

use crate::cron::CronService;
use crate::goal::{GoalStore, GoalTool};
use crate::log::DaemonLog;
use crate::mcp::McpHost;
use crate::memory::{MemoryStore, MemoryTool};
use crate::permissions::PermissionService;
use crate::subagent::{TaskToolContext, complete_tool_call};
use crate::todo::{TodoTool, TodoWriteStore};

/// `tool.search` arguments.
#[derive(serde::Deserialize)]
struct MetaSearchArgs {
    query: String,
    #[serde(default)]
    limit: Option<usize>,
}

/// `tool.describe` arguments.
#[derive(serde::Deserialize)]
struct MetaDescribeArgs {
    names: Vec<String>,
}

/// Routes a gate-approved call to the builtin provider that owns its id.
pub(crate) struct BuiltinDispatch {
    pub(crate) fs: Arc<FsToolProvider>,
    pub(crate) shell: Arc<ShellToolProvider>,
    pub(crate) sessions: Arc<ShellSessionProvider>,
    pub(crate) ssh: Arc<SshExecToolProvider>,
    pub(crate) git_push: Arc<GitPushTool>,
    pub(crate) git_fetch: Arc<GitFetchTool>,
    pub(crate) skills: Arc<SkillSnapshot>,
    pub(crate) memory: Arc<MemoryTool>,
    pub(crate) todo: Arc<TodoTool>,
    pub(crate) goal: Arc<GoalTool>,
    pub(crate) task: Option<Arc<TaskToolContext>>,
    pub(crate) mcp: Arc<McpHost>,
    pub(crate) turn_set: Arc<TurnToolSet>,
    pub(crate) cron: Option<Arc<CronService>>,
    pub(crate) session_id: SessionId,
    pub(crate) cron_origin: bool,
    pub(crate) permissions: Arc<PermissionService>,
    pub(crate) cwd: PathBuf,
}

impl BuiltinDispatch {
    /// Builds one turn's dispatch over the frozen tools it routes to.
    #[allow(
        clippy::too_many_arguments,
        reason = "the constructor mirrors the dispatch fields it wires"
    )]
    pub(crate) fn new(
        fs: Arc<FsToolProvider>,
        shell: Arc<ShellToolProvider>,
        sessions: Arc<ShellSessionProvider>,
        ssh: Arc<SshExecToolProvider>,
        git_push: Arc<GitPushTool>,
        git_fetch: Arc<GitFetchTool>,
        skills: Arc<SkillSnapshot>,
        memory_store: Arc<MemoryStore>,
        todo_store: Arc<TodoWriteStore>,
        goal_store: Arc<GoalStore>,
        goal_turn: GoalToolFacts,
        context: &TurnContext,
        log: Arc<DaemonLog>,
        task: Option<Arc<TaskToolContext>>,
        mcp: Arc<McpHost>,
        turn_set: Arc<TurnToolSet>,
        cron_origin: bool,
        cron: Option<Arc<CronService>>,
        permissions: Arc<PermissionService>,
    ) -> Self {
        let memory = Arc::new(MemoryTool::new(
            memory_store,
            context.memory_scope().cloned(),
            rsia_core::memory::memory_slice(context.context_budget().workspace_memory),
            Arc::clone(&log),
        ));
        let todo = Arc::new(TodoTool::new(
            todo_store,
            context.session_id(),
            context.agent_id(),
            context.id(),
            Arc::clone(&log),
        ));
        let goal = Arc::new(GoalTool::new(
            goal_store,
            context.session_id(),
            context.agent_id(),
            context.id(),
            goal_turn,
            log,
        ));
        Self {
            fs,
            shell,
            sessions,
            ssh,
            git_push,
            git_fetch,
            skills,
            memory,
            todo,
            goal,
            task,
            mcp,
            turn_set,
            cron,
            session_id: context.session_id(),
            cron_origin,
            permissions,
            cwd: PathBuf::from(context.cwd()),
        }
    }

    /// Renders the gate-approved `permission.request` result (spec 305 §3.2.3).
    ///
    /// The call has no filesystem effect of its own: it re-resolves every
    /// entry through the same rule-creation validation the hook used and
    /// reports the stored-form roots. A refusal here is unreachable after
    /// `policy_error`, so it fails closed as `InvalidParams` rather than
    /// panicking.
    fn permission_request(
        &self,
        call: ToolCall,
        ctx: &CallCtx<'_>,
    ) -> Result<ToolResult, ToolError> {
        let args: PermissionRequestArgs = rsia_core::tools::parse_args(call.args)?;
        let mut roots = Vec::with_capacity(args.entries.len());
        for (index, entry) in args.entries.iter().enumerate() {
            let path = Path::new(&entry.path);
            let resolved = if path.is_absolute() {
                path.to_path_buf()
            } else {
                self.cwd.join(path)
            };
            let root = self
                .permissions
                .add_dir_root(&resolved, entry.access.is_write())
                .map_err(|error| ToolError::InvalidParams {
                    field: format!("entries[{index}].path"),
                    message: error.to_string(),
                })?;
            roots.push(PermissionRequestRoot {
                path: resolved.display().to_string(),
                access: entry.access,
                mount_root: root.path.display().to_string(),
            });
        }
        let output = render_output(ctx.approval, roots);
        let json = serde_json::to_string(&output).map_err(|_error| ToolError::InternalError)?;
        Ok(ToolResult::new(call.id, json, false))
    }
}

/// A dispatch-level refusal the model can read and act on.
fn forbidden_result(call_id: ToolCallId, message: &str) -> ToolResult {
    let body = serde_json::json!({
        "code": "forbidden",
        "message": message,
        "field": serde_json::Value::Null,
    });
    ToolResult::new(call_id, body.to_string(), true)
}

/// The two dispatch refusals for a cron tool, or `None` when it may run.
#[must_use]
fn cron_dispatch_refusal(
    cron_origin: bool,
    cron_available: bool,
    call_id: ToolCallId,
) -> Option<ToolResult> {
    if cron_origin {
        return Some(forbidden_result(
            call_id,
            "cron tools are unavailable in a cron-originated turn",
        ));
    }
    if !cron_available {
        return Some(forbidden_result(
            call_id,
            "cron is not available in this process",
        ));
    }
    None
}

impl ToolDispatch for BuiltinDispatch {
    fn invoke<'a>(
        &'a self,
        call: ToolCall,
        ctx: &'a CallCtx<'_>,
        roots: &'a EffectiveRoots,
    ) -> SeamFuture<'a, Result<ToolResult, ToolError>> {
        // The branch borrows its own clone so the moved `call` cannot conflict
        // with the match scrutinee.
        let tool_id = call.tool_id.clone();
        Box::pin(async move {
            let id = tool_id.as_str();
            // The synthesized meta tools are executed by the frozen turn set,
            // never by a provider.
            if id == META_SEARCH_ID {
                let args: MetaSearchArgs = rsia_core::tools::parse_args(call.args.clone())?;
                let hits = self.turn_set.search(&args.query, args.limit)?;
                let json =
                    serde_json::to_string(&hits).map_err(|_error| ToolError::InternalError)?;
                return Ok(ToolResult::new(call.id, json, false));
            }
            if id == META_DESCRIBE_ID {
                let args: MetaDescribeArgs = rsia_core::tools::parse_args(call.args.clone())?;
                let descriptions = self.turn_set.describe(&args.names)?;
                let json = serde_json::to_string(&descriptions)
                    .map_err(|_error| ToolError::InternalError)?;
                return Ok(ToolResult::new(call.id, json, false));
            }
            if CRON_TOOL_IDS.contains(&id) {
                if let Some(refused) =
                    cron_dispatch_refusal(self.cron_origin, self.cron.is_some(), call.id)
                {
                    return Ok(refused);
                }
                let cron = self
                    .cron
                    .as_ref()
                    .expect("the refusal helper covers a missing service");
                return Ok(cron.execute_tool(id, self.session_id, call).await);
            }
            if id.starts_with("fs.") {
                return self.fs.invoke_with_roots(call, ctx, roots).await;
            }
            if id.starts_with("mcp.") {
                // The turn's frozen table names this id, so a host that no
                // longer routes it has lost the server: report the fast-fail
                // degradation rather than a catalog miss.
                return match self.mcp.invoke(call, ctx).await {
                    Err(ToolError::ToolNotFound) => Err(ToolError::Degraded),
                    other => other,
                };
            }
            match id {
                SHELL_EXEC_ID => self.shell.invoke_with_roots(call, ctx, roots).await,
                SHELL_SESSION_ID => self.sessions.run(call, ctx).await,
                SSH_EXEC_ID => self.ssh.invoke(call, ctx).await,
                GIT_PUSH_ID => self.git_push.execute(call, ctx, roots).await,
                GIT_FETCH_ID => self.git_fetch.execute(call, ctx, roots).await,
                PERMISSION_REQUEST_ID => self.permission_request(call, ctx),
                MEMORY_WRITE_ID => self.memory.execute(call, ctx),
                TODO_WRITE_ID => self.todo.execute(call, ctx),
                GOAL_CREATE_ID | GOAL_READ_ID | GOAL_UPDATE_ID => self.goal.execute(call, ctx),
                SKILL_MANAGE_ID => {
                    let args: SkillManageArgs = rsia_core::tools::parse_args(call.args)?;
                    let output: SkillManageOutput = execute_skill_manage(&args, &self.skills)?;
                    let json = serde_json::to_string(&output)
                        .map_err(|_error| ToolError::InternalError)?;
                    Ok(ToolResult::new(call.id, json, false))
                }
                TASK_COMPLETE_ID => {
                    let sink = self
                        .task
                        .as_ref()
                        .and_then(|task| task.completion.as_ref())
                        .ok_or(ToolError::ToolNotFound)?;
                    complete_tool_call(sink, call.id, call.args.clone())
                }
                TASK_DELEGATE_ID => {
                    let task = self.task.as_ref().ok_or(ToolError::ToolNotFound)?;
                    let delegate = task.delegate.as_ref().ok_or(ToolError::ToolNotFound)?;
                    let args: TaskDelegateArgs = rsia_core::tools::parse_args(call.args.clone())?;
                    match delegate
                        .delegate(task, call.id, args, ctx.cancel.clone())
                        .await
                    {
                        Ok(envelope) => {
                            let output = serde_json::to_string(&envelope)
                                .map_err(|_error| ToolError::InternalError)?;
                            Ok(ToolResult::new(
                                call.id,
                                output,
                                envelope.status != TaskStatus::Completed,
                            ))
                        }
                        Err(error) => Ok(ToolResult::new(call.id, error.to_tool_output(), true)),
                    }
                }
                _ => Err(ToolError::ToolNotFound),
            }
        })
    }
}
