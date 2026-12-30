//! The shared host spawn for process sessions (spec 52.1 §3 rule 5).
//!
//! A started process uses the same launcher, environment, process group,
//! parent-death signal, close-on-exec sweep, git identity, and orphan-recovery
//! identity record as a one-shot host execution. Only the lifetime differs:
//! the session owns the child and reaps it.

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Stdio};
use std::sync::Arc;

use rsia_extension::{GitAuthor, SandboxProcess};

use crate::process::exec::{self, StdChildSetup};
use crate::process::identity::{IdentityRegistry, ProcessIdentity};
use crate::tools::shell::exec::{PersistFiles, PersistProcess};
use crate::tools::shell::{Plan, ShellError};

/// The fixed wrapper a persist session runs under (spec 52.10 §3 rules 2 and
/// 7).
///
/// The user command arrives as argv and runs as `"$@"`, never under `exec`, so
/// the exit-code write always happens. The wrapper blocks on one gate line
/// before closing stdin, redirecting both streams into the output file, and
/// running the command; the registry writes the durable record before it sends
/// the gate line.
pub(crate) const PERSIST_WRAPPER: &str = "\
umask 077
_rsia_out=$1
_rsia_exit=$2
shift 2
IFS= read -r _rsia_gate || exit 127
exec 0</dev/null
exec >>\"$_rsia_out\" 2>&1
\"$@\"
_rsia_status=$?
printf '%d\\n' \"$_rsia_status\" > \"$_rsia_exit.tmp\" && mv \"$_rsia_exit.tmp\" \"$_rsia_exit\"
exit \"$_rsia_status\"
";

/// The exit code a companion file carries, when it parses (spec 52.10 §3 rule
/// 2).
pub(crate) fn read_exit_file(path: &std::path::Path) -> Option<i32> {
    let text = std::fs::read_to_string(path).ok()?;
    let value = text.trim().parse::<i64>().ok()?;
    Some(i32::try_from(value).unwrap_or(-1))
}

/// A persist child whose output and exit code live in files (spec 52.10 §3
/// rules 2 and 7).
pub(crate) struct PersistChild {
    child: Child,
    gate: Option<ChildStdin>,
    exit_path: std::path::PathBuf,
}

impl PersistChild {
    fn read_exit_code(&self) -> Option<i32> {
        read_exit_file(&self.exit_path)
    }
}

impl PersistProcess for PersistChild {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn release_gate(&mut self) -> std::io::Result<()> {
        let Some(mut gate) = self.gate.take() else {
            return Ok(());
        };
        let result = gate.write_all(b"1\n").and_then(|()| gate.flush());
        drop(gate);
        result
    }

    fn abort(&mut self) {
        drop(self.gate.take());
        let _ = self.child.wait();
    }

    fn exit_code(&self) -> Option<i32> {
        self.read_exit_code()
    }

    fn try_wait(&mut self) -> std::io::Result<Option<i32>> {
        Ok(self
            .child
            .try_wait()?
            .map(|_| self.read_exit_code().unwrap_or(-1)))
    }

    fn wait(&mut self) -> i32 {
        let _ = self.child.wait();
        self.read_exit_code().unwrap_or(-1)
    }
}

/// Starts one persist session under the fixed wrapper (spec 52.10 §3 rules 2,
/// 4 and 7).
///
/// The child is a new session leader with no parent-death signal, its output
/// and exit code go to `files`, and it stays blocked on the stdin gate until
/// the registry releases it.
///
/// # Errors
///
/// Returns [`ShellError::Spawn`] when the plan cannot be launched or the child
/// cannot start.
pub(crate) fn spawn_host_persist(
    plan: &Plan,
    git_author: Option<&GitAuthor>,
    files: PersistFiles,
) -> Result<Box<dyn PersistProcess>, ShellError> {
    let shell = crate::tools::shell::shell_path::default_shell();
    let mut argv = vec![shell.to_string_lossy().into_owned()];
    argv.extend(crate::tools::shell::shell_path::shell_args(
        &shell,
        PERSIST_WRAPPER,
    ));
    argv.push("rsia-persist".to_owned());
    argv.push(files.output.to_string_lossy().into_owned());
    argv.push(files.exit.to_string_lossy().into_owned());
    argv.extend(crate::tools::shell::command::launch_argv(plan)?);
    let mut command = std::process::Command::new(&argv[0]);
    command.args(&argv[1..]);
    shape_command(&mut command, plan, git_author);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = exec::spawn_std_command_with(
        &mut command,
        StdChildSetup {
            parent_death_signal: false,
            new_session: true,
        },
    )
    .map_err(|error| ShellError::Spawn {
        detail: error.to_string(),
    })?;
    let gate = child.stdin.take();
    Ok(Box::new(PersistChild {
        child,
        gate,
        exit_path: files.exit,
    }))
}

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
    shape_command(&mut command, plan, git_author);
    Ok(command)
}

/// Applies the plan's working directory, environment, and git author override
/// to a command (spec 52.1 §3 rule 5).
fn shape_command(command: &mut std::process::Command, plan: &Plan, git_author: Option<&GitAuthor>) {
    command
        .current_dir(&plan.cwd)
        .env_clear()
        .envs(plan.env.iter().map(|(key, value)| (key, value)));
    if let Some(author) = git_author {
        command.envs(crate::sandbox::git::agent_env(author));
    }
}

#[cfg(test)]
mod tests {
    use super::{PERSIST_WRAPPER, spawn_host_persist};
    use crate::tools::shell::command::launch_argv;
    use crate::tools::shell::exec::PersistFiles;
    use crate::tools::shell::{Launch, Plan, RiskLevel, RiskVerdict};
    use std::path::{Path, PathBuf};

    fn plan(shell: &str, command: &str) -> Plan {
        Plan {
            launch: Launch::Shell {
                shell: PathBuf::from(shell),
                command: command.to_owned(),
            },
            cwd: std::env::temp_dir(),
            env: vec![(
                "PATH".to_owned(),
                "/usr/bin:/bin:/usr/sbin:/sbin".to_owned(),
            )],
            timeout_ms: u64::MAX,
            verdict: RiskVerdict::new(RiskLevel::Safe),
            expanded_argv: None,
            unwrapped: None,
            paths: Vec::new(),
            destructive_targets: Vec::new(),
            policy_writes: Vec::new(),
        }
    }

    fn files(dir: &Path) -> PersistFiles {
        PersistFiles {
            output: dir.join("out"),
            exit: dir.join("exit"),
        }
    }

    fn starts(shell: &str, command: &str) -> (tempfile::TempDir, Box<dyn super::PersistProcess>) {
        let temp = tempfile::tempdir().expect("temp dir");
        let child =
            spawn_host_persist(&plan(shell, command), None, files(temp.path())).expect("spawns");
        (temp, child)
    }

    #[test]
    fn w02_launch_argv_keeps_argv_and_wraps_shells() {
        let argv_plan = Plan {
            launch: Launch::Argv(vec!["echo".to_owned(), "hi".to_owned()]),
            ..plan("/bin/sh", "true")
        };
        assert_eq!(
            launch_argv(&argv_plan).expect("argv"),
            vec!["echo".to_owned(), "hi".to_owned()]
        );
        assert_eq!(
            launch_argv(&plan("/bin/sh", "echo hi")).expect("sh"),
            vec!["/bin/sh".to_owned(), "-c".to_owned(), "echo hi".to_owned()]
        );
        assert_eq!(
            launch_argv(&plan("/bin/bash", "echo hi")).expect("bash"),
            vec![
                "/bin/bash".to_owned(),
                "--noprofile".to_owned(),
                "--norc".to_owned(),
                "-c".to_owned(),
                "echo hi".to_owned()
            ]
        );
    }

    #[test]
    fn w02_the_wrapper_keeps_the_fixed_statement_order() {
        assert!(!PERSIST_WRAPPER.contains("exec \"$@\""));
        let order = [
            "umask 077",
            "_rsia_out=$1",
            "_rsia_exit=$2",
            "shift 2",
            "IFS= read -r _rsia_gate || exit 127",
            "exec 0</dev/null",
            "exec >>\"$_rsia_out\" 2>&1",
            "\"$@\"",
            "_rsia_status=$?",
            "printf '%d\\n' \"$_rsia_status\" > \"$_rsia_exit.tmp\" && mv \"$_rsia_exit.tmp\" \"$_rsia_exit\"",
            "exit \"$_rsia_status\"",
        ];
        let mut last = 0;
        for needle in order {
            let position = PERSIST_WRAPPER
                .find(needle)
                .unwrap_or_else(|| panic!("wrapper is missing {needle:?}"));
            assert!(position >= last, "{needle:?} is out of order");
            last = position;
        }
    }

    #[test]
    fn w03_a_closed_gate_never_runs_the_command() {
        let temp = tempfile::tempdir().expect("temp dir");
        let marker = temp.path().join("marker");
        let command = format!("touch '{}'", marker.display());
        let mut child = spawn_host_persist(&plan("/bin/sh", &command), None, files(temp.path()))
            .expect("spawns");
        child.abort();
        assert!(!marker.exists(), "the gate kept the command from running");
        assert!(!temp.path().join("exit").exists());
    }

    #[test]
    fn w03_the_wrapper_merges_streams_and_always_writes_the_exit_code() {
        let (temp, mut child) = starts("/bin/sh", "printf out; printf err >&2; exit 6");
        child.release_gate().expect("gate");
        assert_eq!(child.wait(), 6);
        let output = std::fs::read(temp.path().join("out")).expect("output file");
        assert_eq!(output, b"outerr");
        let exit = std::fs::read_to_string(temp.path().join("exit")).expect("exit file");
        assert_eq!(exit, "6\n");
        assert!(!temp.path().join("exit.tmp").exists());
        assert_eq!(child.exit_code(), Some(6));
    }

    #[test]
    fn w03_exec_inside_the_command_cannot_skip_the_status_write() {
        let (temp, mut child) = starts("/bin/sh", "exec true");
        child.release_gate().expect("gate");
        assert_eq!(child.wait(), 0);
        let exit = std::fs::read_to_string(temp.path().join("exit")).expect("exit file");
        assert_eq!(exit, "0\n");
    }

    #[test]
    fn w03_stdin_is_dev_null_after_the_gate() {
        let (temp, mut child) = starts("/bin/sh", "read line; printf '%s' \"$?\"");
        child.release_gate().expect("gate");
        assert_eq!(child.wait(), 0);
        let output = std::fs::read_to_string(temp.path().join("out")).expect("output file");
        assert_eq!(output, "1", "read hits end of file at once");
    }

    #[test]
    fn w03_a_missing_exit_file_reads_as_minus_one() {
        let (temp, mut child) = starts("/bin/sh", "exit 0");
        child.release_gate().expect("gate");
        let exit_path = temp.path().join("exit");
        for _ in 0..200 {
            if exit_path.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(exit_path.exists(), "the wrapper wrote the exit file");
        std::fs::remove_file(&exit_path).expect("remove exit file");
        assert_eq!(child.wait(), -1, "a missing exit file never fakes success");
    }

    #[test]
    fn w04_a_persist_child_reports_its_pid_and_exit_code() {
        let (_temp, mut child) = starts("/bin/sh", "exit 3");
        assert!(child.pid() > 0);
        child.release_gate().expect("gate");
        let mut observed = None;
        for _ in 0..200 {
            if let Some(code) = child.try_wait().expect("try_wait") {
                observed = Some(code);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let code = observed.unwrap_or_else(|| child.wait());
        assert_eq!(code, 3);
        assert_eq!(child.exit_code(), Some(3));
    }
}
