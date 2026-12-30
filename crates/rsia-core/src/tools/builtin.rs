//! The compiled-in (kernel) tool provider (spec 44).

use rsia_extension::{
    CallCtx, SeamFuture, ToolCall, ToolError, ToolProvider, ToolQuery, ToolResult, ToolSpec,
};

/// Every builtin tool, in registration order, under the default foreground
/// budget (spec 52.4 §2.1 item 5).
#[must_use]
pub fn builtin_tool_specs() -> Vec<ToolSpec> {
    builtin_tool_specs_with_default_handoff(
        Some(crate::config::DEFAULT_FOREGROUND_BUDGET_MS),
        false,
    )
}

/// Every builtin tool, in registration order, with the `shell.exec` description
/// for `foreground_budget_ms` (spec 52.4 §2.1 item 5) and the sticky switch
/// (spec 52.6 §3 rule 11); `None` omits the default-handoff paragraph.
#[must_use]
pub fn builtin_tool_specs_with_default_handoff(
    foreground_budget_ms: Option<u64>,
    sticky: bool,
) -> Vec<ToolSpec> {
    let mut specs = crate::tools::fs::fs_tool_specs();
    specs.push(crate::tools::shell::shell_exec_spec_with_default_handoff(
        foreground_budget_ms,
        sticky,
    ));
    specs.push(crate::tools::shell::session::shell_session_spec());
    specs.push(crate::tools::ssh::ssh_exec_spec());
    specs.push(crate::context::skill_manage_spec());
    specs.push(crate::memory::memory_write_spec());
    specs.push(crate::tools::todo::todo_write_spec());
    specs.extend(crate::tools::goal::goal_tool_specs());
    specs.extend(crate::tools::cron::cron_tool_specs());
    specs.extend(crate::tools::task::task_tool_specs());
    specs.push(crate::tools::git::git_fetch_spec());
    specs.push(crate::tools::git::git_push_spec());
    specs.push(crate::tools::permission_request::permission_request_spec());
    specs
}

/// Owns the tools compiled into the kernel.
///
/// The kernel executes builtin tools itself (feature 45), so `invoke` is never
/// routed through the host and returns [`ToolError::InternalError`].
#[derive(Debug, Clone)]
pub struct BuiltinToolProvider {
    specs: Vec<ToolSpec>,
}

impl BuiltinToolProvider {
    /// Wraps the compiled-in specs.
    #[must_use]
    pub fn new(specs: Vec<ToolSpec>) -> Self {
        Self { specs }
    }
}

impl ToolProvider for BuiltinToolProvider {
    fn list(&self, _query: &ToolQuery) -> Vec<ToolSpec> {
        self.specs.clone()
    }

    fn invoke(
        &self,
        _call: ToolCall,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<ToolResult, ToolError>> {
        Box::pin(async { Err(ToolError::InternalError) })
    }
}

#[cfg(test)]
mod tests {
    use super::builtin_tool_specs;

    #[test]
    fn the_static_tool_catalog_is_exactly_twenty_three_builtins() {
        let specs = builtin_tool_specs();
        let ids: Vec<&str> = specs.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "fs.read",
                "fs.list",
                "fs.write",
                "fs.edit",
                "shell.exec",
                "shell.session",
                "ssh.exec",
                "skill.manage",
                "memory.write",
                "todo.write",
                "goal.create",
                "goal.read",
                "goal.update",
                "cron.create",
                "cron.list",
                "cron.get",
                "cron.update",
                "cron.delete",
                "task.delegate",
                "task.complete",
                "git.fetch",
                "git.push",
                "permission.request"
            ]
        );
    }
}
