//! The shared program-and-arguments build for one host execution plan.
//!
//! The one-shot host run and a process session start from the same command, so
//! the accepted shells and the empty-argv refusal live in one place.

use std::process::Command;

use super::error::ShellError;
use super::types::{Launch, Plan};

/// Builds the program and arguments for `plan`, without stdio or environment.
///
/// # Errors
///
/// Returns [`ShellError::Spawn`] when an argv launch has an empty argv, and
/// [`ShellError::Internal`] when a shell launch names a shell the host
/// executor does not accept.
pub(crate) fn launch_command(plan: &Plan) -> Result<Command, ShellError> {
    let argv = launch_argv(plan)?;
    let mut command = Command::new(&argv[0]);
    command.args(&argv[1..]);
    Ok(command)
}

/// The program and arguments for `plan` as one argv vector (spec 52.10 §3
/// rule 2).
///
/// A persist session hands this vector to its fixed wrapper, which runs it as
/// `"$@"` without `exec`, so the wrapper always writes the exit-code file.
///
/// # Errors
///
/// Same as [`launch_command`].
pub(crate) fn launch_argv(plan: &Plan) -> Result<Vec<String>, ShellError> {
    match &plan.launch {
        Launch::Argv(argv) if argv.is_empty() => Err(ShellError::Spawn {
            detail: "argv is empty".to_owned(),
        }),
        Launch::Argv(argv) => Ok(argv.clone()),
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
            let mut argv = vec![shell.to_string_lossy().into_owned()];
            argv.extend(super::shell_path::shell_args(shell, line));
            Ok(argv)
        }
    }
}
