//! Process-group termination and the parent-death contract.
//!
//! `TERM -> grace -> KILL` is a sequence, not a guarantee. This module reports
//! what actually happened: whether the group was registered, whether a signal
//! reached it, and whether the group was observed to disappear. A caller that
//! cannot confirm the exit must report it, never manufacture a clean one.

use std::io;
use std::time::{Duration, Instant};

use tokio::process::Child;

/// What happened to the process group during termination.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupKill {
    /// The group was signalled and observed to disappear.
    Ok,
    /// The group could not be registered, so only the direct child was killed.
    Degraded,
    /// The group was signalled but its disappearance could not be confirmed.
    #[default]
    Unobserved,
}

impl GroupKill {
    /// The frozen audit spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Unobserved => "unobserved",
        }
    }
}

/// What one termination attempt observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminationReport {
    /// The visibility result.
    pub group_kill: GroupKill,
    /// Whether at least one signal delivery call succeeded.
    pub signal_delivered: bool,
    /// Whether the group was gone before the final budget expired.
    pub confirmed_exit: bool,
}

impl TerminationReport {
    /// A report for a process that already exited without a signal.
    #[must_use]
    pub const fn clean() -> Self {
        Self {
            group_kill: GroupKill::Ok,
            signal_delivered: false,
            confirmed_exit: true,
        }
    }

    /// A report for a process whose group could not be observed.
    #[must_use]
    pub const fn unobserved() -> Self {
        Self {
            group_kill: GroupKill::Unobserved,
            signal_delivered: false,
            confirmed_exit: false,
        }
    }

    /// A report for a child whose group was never registered.
    #[must_use]
    pub const fn degraded() -> Self {
        Self {
            group_kill: GroupKill::Degraded,
            signal_delivered: false,
            confirmed_exit: true,
        }
    }
}

/// How long the final KILL round waits before giving up on observation.
const KILL_CONFIRM: Duration = Duration::from_secs(5);
/// Poll interval for group liveness.
const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Whether the child became the leader of its own process group.
#[must_use]
pub fn group_registered(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Some(pid) = raw_pid(pid) else {
            return false;
        };
        rustix::process::getpgid(Some(pid)).is_ok_and(|group| group == pid)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

/// Whether `pid` leads its own process group, retried briefly after spawn.
///
/// The child sets the group in `pre_exec`, which can run a moment after
/// `spawn` returns, so the first check can lose the race.
#[must_use]
pub fn group_ready(pid: u32) -> bool {
    for _ in 0..50 {
        if group_registered(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    false
}

/// Whether any process in the group still exists.
#[must_use]
pub fn group_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Some(pid) = raw_pid(pid) else {
            return false;
        };
        match rustix::process::test_kill_process_group(pid) {
            Ok(()) => true,
            Err(error) => error != rustix::io::Errno::SRCH,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Send `signal` to the process group led by `pid`.
///
/// # Errors
///
/// Returns the platform error. `ESRCH` means the group is already gone.
#[cfg(unix)]
pub fn send_group(pid: u32, signal: rustix::process::Signal) -> io::Result<()> {
    let Some(pid) = raw_pid(pid) else {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    };
    rustix::process::kill_process_group(pid, signal).map_err(io::Error::from)
}

/// Terminate a process group without an async child handle.
///
/// Used by the orphan reaper, which has only a recorded identity.
#[cfg(unix)]
#[must_use]
pub fn terminate_group(pid: u32, grace: Duration, confirm: Duration) -> TerminationReport {
    let registered = group_registered(pid);
    let mut delivered = false;
    if registered {
        delivered |= send_group(pid, rustix::process::Signal::TERM).is_ok();
    } else {
        delivered |= send_pid(pid, rustix::process::Signal::TERM).is_ok();
    }
    let deadline = Instant::now() + grace;
    while Instant::now() < deadline {
        if !group_alive(pid) {
            return TerminationReport {
                group_kill: GroupKill::Ok,
                signal_delivered: delivered,
                confirmed_exit: true,
            };
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    #[cfg(target_os = "macos")]
    {
        let _ = send_group(pid, rustix::process::Signal::STOP);
        std::thread::sleep(Duration::from_millis(50));
    }
    if registered {
        delivered |= send_group(pid, rustix::process::Signal::KILL).is_ok();
    } else {
        delivered |= send_pid(pid, rustix::process::Signal::KILL).is_ok();
    }
    let gone = wait_group_gone_blocking(pid, confirm);
    TerminationReport {
        group_kill: if gone {
            GroupKill::Ok
        } else {
            GroupKill::Unobserved
        },
        signal_delivered: delivered,
        confirmed_exit: gone,
    }
}

/// Terminate one Windows process tree.
#[cfg(not(unix))]
#[must_use]
pub fn terminate_group(pid: u32, _grace: Duration, _confirm: Duration) -> TerminationReport {
    let taskkill = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("taskkill.exe");
    let status = std::process::Command::new(taskkill)
        .args(["/T", "/F", "/PID", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    match status {
        Ok(status) if status.success() => TerminationReport {
            group_kill: GroupKill::Ok,
            signal_delivered: true,
            confirmed_exit: true,
        },
        _ => TerminationReport {
            group_kill: GroupKill::Unobserved,
            signal_delivered: false,
            confirmed_exit: false,
        },
    }
}

/// Terminate `child` and its group, then report what was observed.
pub async fn terminate(child: &mut Child, grace_ms: u64) -> TerminationReport {
    let Some(pid) = child.id() else {
        return TerminationReport::clean();
    };
    if !group_registered(pid) {
        let _ = child.start_kill();
        let _ = tokio::time::timeout(KILL_CONFIRM, child.wait()).await;
        return TerminationReport::degraded();
    }
    #[cfg(not(unix))]
    {
        let report = terminate_group(pid, Duration::from_millis(grace_ms), KILL_CONFIRM);
        let _ = tokio::time::timeout(KILL_CONFIRM, child.wait()).await;
        return report;
    }
    #[cfg(unix)]
    let mut delivered = send_group(pid, rustix::process::Signal::TERM).is_ok();
    #[cfg(unix)]
    let deadline = Instant::now() + Duration::from_millis(grace_ms);
    #[cfg(unix)]
    {
        let _ = tokio::time::timeout_at(deadline.into(), child.wait()).await;
        let mut gone = wait_group_gone_async(pid, deadline).await;
        if !gone {
            #[cfg(target_os = "macos")]
            {
                let _ = send_group(pid, rustix::process::Signal::STOP);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            delivered |= send_group(pid, rustix::process::Signal::KILL).is_ok();
            let _ = tokio::time::timeout(KILL_CONFIRM, child.wait()).await;
            gone = wait_group_gone_async(pid, Instant::now() + KILL_CONFIRM).await;
        }
        TerminationReport {
            group_kill: if gone {
                GroupKill::Ok
            } else {
                GroupKill::Unobserved
            },
            signal_delivered: delivered,
            confirmed_exit: gone,
        }
    }
}

#[cfg(unix)]
async fn wait_group_gone_async(pid: u32, deadline: Instant) -> bool {
    loop {
        if !group_alive(pid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

#[cfg(unix)]
fn wait_group_gone_blocking(pid: u32, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        if !group_alive(pid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(unix)]
fn raw_pid(pid: u32) -> Option<rustix::process::Pid> {
    let raw: i32 = pid.try_into().ok()?;
    rustix::process::Pid::from_raw(raw)
}

#[cfg(unix)]
fn send_pid(pid: u32, signal: rustix::process::Signal) -> io::Result<()> {
    let Some(pid) = raw_pid(pid) else {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    };
    rustix::process::kill_process(pid, signal).map_err(io::Error::from)
}

/// Mark every file descriptor above stdio close-on-exec in the child.
///
/// Marking rather than closing preserves std's exec-error pipe: `CLOEXEC`
/// applies only after a successful exec, so a failed exec can still report.
#[cfg(unix)]
#[allow(unsafe_code)] // fcntl and close_range only change integer fd flags.
pub fn mark_fds_close_on_exec(max_fd: i32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: close_range with CLOSE_RANGE_CLOEXEC only changes fd flags.
        let result =
            unsafe { libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) };
        if result == 0 {
            return Ok(());
        }
    }
    let max = if max_fd <= 0 { 1024 } else { max_fd };
    for fd in 3..max {
        // SAFETY: fcntl only reads or updates flags on the integer fd.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 {
            // SAFETY: the same fd is valid for this call.
            unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        }
    }
    Ok(())
}

/// The fd ceiling the child-side sweep iterates to.
#[cfg(unix)]
#[allow(unsafe_code)] // sysconf is a read-only query and runs in the parent.
#[must_use]
pub fn open_max() -> i32 {
    let max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    let configured = i32::try_from(max)
        .ok()
        .filter(|value| *value > 0)
        .unwrap_or(1024);
    #[cfg(target_os = "macos")]
    {
        // macOS has no close_range/CLOSEM here, so the child sweeps one fcntl
        // per fd. Bound the sweep to the highest descriptor the parent can
        // see plus headroom, instead of the 8192 default ceiling.
        let highest = std::fs::read_dir("/dev/fd").ok().and_then(|entries| {
            entries
                .flatten()
                .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
                .max()
        });
        if let Some(highest) = highest {
            return configured.min(highest.saturating_add(64)).max(1024);
        }
    }
    configured
}

/// Signals one process group with the shared TERM, grace, KILL sequence, off
/// the async worker (spec 52.1 §3 rule 9, spec 52.6 §3 rule 10).
///
/// `None` is an executor that reported no pid: nothing was signalled, and the
/// report says so.
pub async fn terminate_pid(pid: Option<u32>, grace_ms: u64) -> TerminationReport {
    let unobserved = TerminationReport::unobserved();
    let Some(pid) = pid else {
        return unobserved;
    };
    let grace = Duration::from_millis(grace_ms);
    match tokio::task::spawn_blocking(move || terminate_group(pid, grace, KILL_CONFIRM)).await {
        Ok(report) => report,
        Err(_) => unobserved,
    }
}

/// Terminates process groups on a detached thread, for the `Drop` paths of the
/// session manager and the sticky shell (spec 52.1 §3 rule 9, spec 52.6 §3
/// rule 10).
///
/// `Drop` can run on a tokio worker and one termination waits out a grace
/// period plus a confirm window, so the groups are killed off the worker.
pub fn terminate_groups_off_worker(thread_name: &str, grace_ms: u64, pids: Vec<u32>) {
    if pids.is_empty() {
        return;
    }
    let grace = Duration::from_millis(grace_ms);
    let _ = std::thread::Builder::new()
        .name(thread_name.to_owned())
        .spawn(move || {
            for pid in pids {
                let _ = terminate_group(pid, grace, KILL_CONFIRM);
            }
        });
}

/// Install the parent-death signal in the child, on Linux only.
///
/// A restricted environment (a user namespace or a seccomp policy) can refuse
/// the setting. The identity registry still reaps a recorded process after a
/// daemon crash, so a refusal is not fatal.
///
/// The parent pid is not rechecked here. A namespace can report a parent that
/// differs from the pid the spawning process captured, and turning that into a
/// spawn failure would block every command; the registry covers the race.
///
/// # Safety
///
/// Must be called from a `pre_exec` closure. Only async-signal-safe calls run
/// here: `prctl`, `getppid`, and an error return that lets std `_exit`.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)] // pre_exec requires an unsafe declaration by contract.
pub unsafe fn install_parent_death_signal() {
    // SAFETY: prctl only sets an attribute of the calling child process.
    let _ = unsafe {
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGTERM as libc::c_ulong,
            0,
            0,
            0,
        )
    };
}
