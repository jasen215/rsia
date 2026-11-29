//! The platform boundary of the inhibitor (spec 168 §4.2, §7).

use std::future::Future;
use std::pin::Pin;

#[cfg(target_os = "linux")]
use tokio::io::{AsyncBufReadExt, BufReader};

/// One held platform lock; dropping or releasing it ends the hold.
pub trait InhibitGuard: Send {
    /// Whether the helper process that holds the lock is still alive.
    fn is_alive(&mut self) -> bool;
    /// End the hold now.
    fn release(&mut self);
}

/// One engage attempt's future.
pub type EngageFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn InhibitGuard>, String>> + Send + 'a>>;

/// Starts one platform helper bound to the daemon pid.
pub trait InhibitBackend: Send + Sync {
    /// The name this backend logs.
    fn name(&self) -> &'static str;
    /// Acquire the lock; resolves once the platform confirms or the attempt fails.
    fn engage(&self, daemon_pid: u32) -> EngageFuture<'_>;
}

/// The argv macOS passes to `caffeinate`.
///
/// `-i` is `PreventUserIdleSystemSleep` (display sleep is still allowed) and
/// `-w` binds the assertion to the daemon's lifetime.
#[cfg(target_os = "macos")]
#[must_use]
pub fn caffeinate_argv(daemon_pid: u32) -> Vec<String> {
    vec!["-i".to_owned(), "-w".to_owned(), daemon_pid.to_string()]
}

/// The argv Linux passes to `systemd-inhibit`.
///
/// `echo` is the readiness handshake: logind has taken the lock by the time
/// the child command starts. `tail --pid` keeps the lock tied to the daemon.
#[cfg(target_os = "linux")]
#[must_use]
pub fn systemd_inhibit_argv(daemon_pid: u32) -> Vec<String> {
    vec![
        "--what=idle:sleep".to_owned(),
        "--who=rsia".to_owned(),
        "--why=turn active".to_owned(),
        "--mode=block".to_owned(),
        "sh".to_owned(),
        "-c".to_owned(),
        format!("echo && exec tail --pid={daemon_pid} -f /dev/null"),
    ]
}

#[cfg(unix)]
mod process {
    use std::process::Stdio;

    use tokio::process::{Child, Command};

    use super::InhibitGuard;

    /// The longest the Linux backend waits for the readiness line.
    #[cfg(target_os = "linux")]
    pub(super) const READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

    /// A helper process group. Killing the group also kills `sh`/`tail`.
    pub(super) struct ChildGuard {
        child: Child,
    }

    impl ChildGuard {
        pub(super) fn new(child: Child) -> Self {
            Self { child }
        }
    }

    impl InhibitGuard for ChildGuard {
        fn is_alive(&mut self) -> bool {
            matches!(self.child.try_wait(), Ok(None))
        }

        fn release(&mut self) {
            if let Some(pid) = self.child.id()
                && let Some(pid) = rustix::process::Pid::from_raw(pid as i32)
            {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
            let _ = self.child.start_kill();
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            self.release();
        }
    }

    /// Configure a helper to be killable as a group and reaped by tokio.
    pub(super) fn configure(command: &mut Command) {
        command
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .process_group(0);
    }
}

#[cfg(target_os = "macos")]
struct Caffeinate;

#[cfg(target_os = "macos")]
impl InhibitBackend for Caffeinate {
    fn name(&self) -> &'static str {
        "caffeinate"
    }

    fn engage(&self, daemon_pid: u32) -> EngageFuture<'_> {
        Box::pin(async move {
            let mut command = tokio::process::Command::new("caffeinate");
            command
                .args(caffeinate_argv(daemon_pid))
                .stdout(std::process::Stdio::null());
            process::configure(&mut command);
            let child = command
                .spawn()
                .map_err(|error| format!("spawn caffeinate: {error}"))?;
            Ok(Box::new(process::ChildGuard::new(child)) as Box<dyn InhibitGuard>)
        })
    }
}

#[cfg(target_os = "linux")]
struct SystemdInhibit;

#[cfg(target_os = "linux")]
impl InhibitBackend for SystemdInhibit {
    fn name(&self) -> &'static str {
        "systemd-inhibit"
    }

    fn engage(&self, daemon_pid: u32) -> EngageFuture<'_> {
        Box::pin(async move {
            let mut command = tokio::process::Command::new("systemd-inhibit");
            command
                .args(systemd_inhibit_argv(daemon_pid))
                .stdout(std::process::Stdio::piped());
            process::configure(&mut command);
            let mut child = command
                .spawn()
                .map_err(|error| format!("spawn systemd-inhibit: {error}"))?;
            let stdout = child
                .stdout
                .take()
                .expect("stdout was piped when the helper was configured");
            // The guard releases on drop, so every failure arm below kills the
            // helper group without repeating the call.
            let guard = process::ChildGuard::new(child);
            let mut line = String::new();
            let ready = tokio::time::timeout(
                process::READY_TIMEOUT,
                BufReader::new(stdout).read_line(&mut line),
            )
            .await;
            match ready {
                Ok(Ok(_)) if line == "\n" => Ok(Box::new(guard) as Box<dyn InhibitGuard>),
                Ok(Ok(_)) => Err("systemd-inhibit exited before the logind lock".to_owned()),
                Ok(Err(error)) => Err(format!("systemd-inhibit readiness read: {error}")),
                Err(_) => Err("systemd-inhibit did not confirm the logind lock in time".to_owned()),
            }
        })
    }
}

/// The backend for this platform.
#[must_use]
pub fn platform_backend() -> Option<std::sync::Arc<dyn InhibitBackend>> {
    #[cfg(target_os = "macos")]
    {
        Some(std::sync::Arc::new(Caffeinate))
    }
    #[cfg(target_os = "linux")]
    {
        Some(std::sync::Arc::new(SystemdInhibit))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn caffeinate_binds_the_daemon_pid() {
        assert_eq!(caffeinate_argv(4321), ["-i", "-w", "4321"]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn systemd_inhibit_locks_idle_and_sleep_and_binds_the_pid() {
        assert_eq!(
            systemd_inhibit_argv(4321),
            [
                "--what=idle:sleep",
                "--who=rsia",
                "--why=turn active",
                "--mode=block",
                "sh",
                "-c",
                "echo && exec tail --pid=4321 -f /dev/null",
            ]
        );
    }
}
