//! The shared host spawn for process sessions (spec 52.1 §3 rule 5).
//!
//! A started process uses the same launcher, environment, process group,
//! parent-death signal, close-on-exec sweep, git identity, and orphan-recovery
//! identity record as a one-shot host execution. Only the lifetime differs:
//! the session owns the child and reaps it.

use std::io::{Read, Write};
use std::process::{Child, Stdio};
use std::sync::Arc;

use rsia_extension::{GitAuthor, SandboxProcess};

use crate::process::exec;
use crate::process::identity::{IdentityRegistry, ProcessIdentity};
use crate::tools::shell::{Plan, ShellError};

/// A host child owned by one process session.
pub(crate) struct HostChild {
    child: Child,
    /// The identity record, removed from the registry once the child is reaped.
    identity: Option<ProcessIdentity>,
    registry: Option<Arc<IdentityRegistry>>,
}

impl HostChild {
    /// Owns `child` and records its identity for orphan recovery.
    pub(crate) fn new(child: Child, registry: Option<Arc<IdentityRegistry>>) -> Self {
        let identity = match registry.as_ref() {
            Some(registry) => ProcessIdentity::capture(child.id()).inspect(|identity| {
                let _ = registry.record(identity);
            }),
            None => None,
        };
        Self {
            child,
            identity,
            registry,
        }
    }

    /// Drops the identity record after the child was observed to exit.
    fn release_identity(&mut self) {
        if let (Some(registry), Some(identity)) = (self.registry.as_ref(), self.identity.take()) {
            let _ = registry.remove(&identity);
        }
    }
}

impl SandboxProcess for HostChild {
    fn pid(&self) -> Option<u32> {
        Some(self.child.id())
    }

    fn take_stdin(&mut self) -> Option<Box<dyn Write + Send>> {
        self.child
            .stdin
            .take()
            .map(|stdin| Box::new(stdin) as Box<dyn Write + Send>)
    }

    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        self.child
            .stdout
            .take()
            .map(|stdout| Box::new(stdout) as Box<dyn Read + Send>)
    }

    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        self.child
            .stderr
            .take()
            .map(|stderr| Box::new(stderr) as Box<dyn Read + Send>)
    }

    fn try_wait(&mut self) -> std::io::Result<Option<i32>> {
        let status = self.child.try_wait()?;
        if status.is_some() {
            self.release_identity();
        }
        Ok(status.map(exec::status_code))
    }

    fn wait(&mut self) -> std::io::Result<i32> {
        let status = self.child.wait()?;
        self.release_identity();
        Ok(exec::status_code(status))
    }
}

/// Starts one host process for a session (spec 52.1 §3 rule 5).
///
/// The child receives the plan's working directory and environment, the git
/// author override when one applies, and piped standard streams so the session
/// can write input and read output.
///
/// # Errors
///
/// Returns [`ShellError::Spawn`] when the plan has an empty argv or the child
/// cannot start, and [`ShellError::Internal`] when the plan names a shell the
/// host executor does not accept.
pub(crate) fn spawn_host(
    plan: &Plan,
    git_author: Option<&GitAuthor>,
    identity_registry: Option<Arc<IdentityRegistry>>,
) -> Result<Box<dyn SandboxProcess>, ShellError> {
    let mut command = session_command(plan, git_author)?;
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = exec::spawn_std_command(&mut command).map_err(|error| ShellError::Spawn {
        detail: error.to_string(),
    })?;
    Ok(Box::new(HostChild::new(child, identity_registry)))
}

/// The command shape every session spawn shares: the launch command, the
/// plan's working directory and environment, and the git author override. The
/// caller only adds the standard streams and the child setup.
///
/// # Errors
///
/// Returns [`ShellError`] the same way [`launch_command`] does.
///
/// [`launch_command`]: crate::tools::shell::command::launch_command
pub(crate) fn session_command(
    plan: &Plan,
    git_author: Option<&GitAuthor>,
) -> Result<std::process::Command, ShellError> {
    let mut command = crate::tools::shell::command::launch_command(plan)?;
    command
        .current_dir(&plan.cwd)
        .env_clear()
        .envs(plan.env.iter().map(|(key, value)| (key, value)));
    if let Some(author) = git_author {
        command.envs(crate::sandbox::git::agent_env(author));
    }
    Ok(command)
}
