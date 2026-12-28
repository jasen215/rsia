//! The host executor: the daemon's own user, filesystem, and network.
//!
//! It shares [`crate::process::exec`]'s deadline, cancellation, process group,
//! and bounded capture with the sandbox path. It performs no filesystem,
//! network, or credential isolation, and it does not claim any.

use std::process::Stdio;
use std::sync::Arc;

use rsia_extension::{CancelToken, SeamFuture};
use tokio::process::Command;

use super::error::ShellError;
use super::exec::{
    CommandCapture, CommandExecutor, ExecRequest, SIGTERM_GRACE_MS, map_process_error,
};
use super::types::{ExecutionBackend, Launch};
use crate::process::exec::ProcessRunOptions;
use crate::process::identity::IdentityRegistry;

/// Runs a command as the daemon's own OS user.
#[derive(Debug, Clone, Default)]
pub struct HostExecutor {
    grace_ms: u64,
    identity_registry: Option<Arc<IdentityRegistry>>,
}

impl HostExecutor {
    /// Builds a host executor with the fixed termination grace.
    #[must_use]
    pub fn new(grace_ms: u64, identity_registry: Option<Arc<IdentityRegistry>>) -> Self {
        Self {
            grace_ms: grace_ms.max(SIGTERM_GRACE_MS),
            identity_registry,
        }
    }
}

impl CommandExecutor for HostExecutor {
    fn execute(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> SeamFuture<'_, Result<CommandCapture, ShellError>> {
        Box::pin(async move { self.run(request, cancel).await })
    }
}

impl HostExecutor {
    async fn run(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> Result<CommandCapture, ShellError> {
        let ExecRequest {
            plan,
            capture_max_bytes,
            git_author,
            client_env: _,
            grace_ms,
            identity_registry,
            call_id: _,
            protected_write: _,
        } = request;
        let mut command = match &plan.launch {
            Launch::Argv(argv) if argv.is_empty() => {
                return Err(ShellError::Spawn {
                    detail: "argv is empty".to_owned(),
                });
            }
            Launch::Argv(argv) => {
                let mut command = Command::new(&argv[0]);
                command.args(&argv[1..]);
                command
            }
            Launch::Shell {
                shell,
                command: line,
            } => {
                if !super::shell_path::is_supported_shell(shell) {
                    return Err(ShellError::Internal {
                        detail: format!(
                            "the host executor does not accept {} as a shell",
                            shell.display()
                        ),
                    });
                }
                let mut command = Command::new(shell);
                command.args(super::shell_path::shell_args(shell, line));
                command
            }
        };
        command
            .current_dir(&plan.cwd)
            .env_clear()
            .envs(plan.env.iter().map(|(key, value)| (key, value)))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(author) = git_author.as_ref() {
            command.envs(crate::sandbox::git::agent_env(author));
        }
        let capture = crate::process::exec::run_with_options(
            &mut command,
            ProcessRunOptions {
                timeout_ms: plan.timeout_ms,
                grace_ms: grace_ms.max(self.grace_ms),
                max_bytes: capture_max_bytes,
                parent_death_signal: true,
                identity_registry: identity_registry.or_else(|| self.identity_registry.clone()),
            },
            cancel,
        )
        .await
        .map_err(map_process_error)?;
        Ok(CommandCapture {
            status: capture.status,
            timed_out: capture.timed_out,
            duration_ms: capture.duration_ms,
            stdout: capture.stdout,
            stderr: capture.stderr,
            denied: false,
            denial_reason: None,
            denied_hosts: Vec::new(),
            backend: ExecutionBackend::Host,
            started: true,
            group_kill: capture.group_kill,
        })
    }
}
