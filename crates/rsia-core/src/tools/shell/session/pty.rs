//! Opt-in pseudo-terminal sessions (spec 52.1 §3 rule 12, spec 52.5 §3
//! rule 5).
//!
//! A PTY session is only available on the local host backend on Unix. The
//! child runs in its own session with the slave as its controlling terminal,
//! in raw-ish mode (canonical mode and echo off, signals kept), sized 40 by
//! 160. The master side is one stream: the session writes input to it and one
//! reader thread reads output from it.

use std::io::{self, Read, Write};
use std::process::Stdio;

use rsia_extension::{GitAuthor, SandboxProcess};

use crate::process::identity::IdentityRegistry;
use crate::tools::shell::{Plan, ShellError};

use super::spawn::HostChild;

/// The default row count of a PTY session (spec 52.1 §3 rule 12).
pub const PTY_ROWS: u16 = 40;
/// The default column count of a PTY session (spec 52.1 §3 rule 12).
pub const PTY_COLS: u16 = 160;

/// A host child whose standard streams are the master side of its pty.
pub(crate) struct PtyChild {
    inner: HostChild,
    master_write: Option<std::fs::File>,
    master_read: Option<std::fs::File>,
}

impl SandboxProcess for PtyChild {
    fn pid(&self) -> Option<u32> {
        self.inner.pid()
    }

    fn take_stdin(&mut self) -> Option<Box<dyn Write + Send>> {
        self.master_write
            .take()
            .map(|file| Box::new(file) as Box<dyn Write + Send>)
    }

    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        self.master_read
            .take()
            .map(|file| Box::new(file) as Box<dyn Read + Send>)
    }

    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        // One pty is one stream; the child's stderr arrives on the master too.
        None
    }

    fn try_wait(&mut self) -> io::Result<Option<i32>> {
        self.inner.try_wait()
    }

    fn wait(&mut self) -> io::Result<i32> {
        self.inner.wait()
    }
}

/// Starts one host child behind a fresh pseudo-terminal (spec 52.1 §3
/// rule 12).
///
/// # Errors
///
/// Returns [`ShellError::Spawn`] when the pty cannot be created or the child
/// cannot start.
#[cfg(unix)]
pub(crate) fn open_pty_child(
    plan: &Plan,
    git_author: Option<&GitAuthor>,
    identity_registry: Option<std::sync::Arc<IdentityRegistry>>,
) -> Result<Box<dyn SandboxProcess>, ShellError> {
    let spawn_error = |detail: String| ShellError::Spawn { detail };
    let master =
        rustix::pty::openpt(rustix::pty::OpenptFlags::RDWR | rustix::pty::OpenptFlags::NOCTTY)
            .map_err(|error| spawn_error(format!("pty could not be created: {error}")))?;
    rustix::pty::grantpt(&master)
        .map_err(|error| spawn_error(format!("pty grantpt failed: {error}")))?;
    rustix::pty::unlockpt(&master)
        .map_err(|error| spawn_error(format!("pty unlockpt failed: {error}")))?;
    let slave_path = rustix::pty::ptsname(&master, Vec::new())
        .map_err(|error| spawn_error(format!("pty ptsname failed: {error}")))?;
    let slave = rustix::fs::open(
        slave_path.as_c_str(),
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY,
        rustix::fs::Mode::empty(),
    )
    .map_err(|error| spawn_error(format!("pty slave could not be opened: {error}")))?;
    if let Ok(mut termios) = rustix::termios::tcgetattr(&slave) {
        termios
            .local_modes
            .remove(rustix::termios::LocalModes::ICANON | rustix::termios::LocalModes::ECHO);
        let _ = rustix::termios::tcsetattr(&slave, rustix::termios::OptionalActions::Now, &termios);
    }
    let _ = rustix::termios::tcsetwinsize(
        &slave,
        rustix::termios::Winsize {
            ws_row: PTY_ROWS,
            ws_col: PTY_COLS,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
    );
    let stdin_fd = rustix::io::dup(&slave)
        .map_err(|error| spawn_error(format!("pty slave could not be duplicated: {error}")))?;
    let stdout_fd = rustix::io::dup(&slave)
        .map_err(|error| spawn_error(format!("pty slave could not be duplicated: {error}")))?;
    let stderr_fd = rustix::io::dup(&slave)
        .map_err(|error| spawn_error(format!("pty slave could not be duplicated: {error}")))?;
    let mut command = super::spawn::session_command(plan, git_author)?;
    command
        .stdin(Stdio::from(std::fs::File::from(stdin_fd)))
        .stdout(Stdio::from(std::fs::File::from(stdout_fd)))
        .stderr(Stdio::from(std::fs::File::from(stderr_fd)));
    install_pty_child_setup(&mut command);
    let child = command
        .spawn()
        .map_err(|error| spawn_error(error.to_string()))?;
    let master_file = std::fs::File::from(master);
    let master_read = master_file
        .try_clone()
        .map_err(|error| spawn_error(format!("pty master could not be duplicated: {error}")))?;
    Ok(Box::new(PtyChild {
        inner: HostChild::new(child, identity_registry),
        master_write: Some(master_file),
        master_read: Some(master_read),
    }))
}

/// Registers the child setup that makes the slave the controlling terminal.
#[cfg(unix)]
#[allow(unsafe_code)] // pre_exec is the only place to set async-signal-safe child state.
fn install_pty_child_setup(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt as _;
    // SAFETY: the closure only makes async-signal-safe syscalls.
    unsafe {
        command.pre_exec(|| pty_child_setup());
    }
}

/// Makes the child a session leader and its fd 0 (the slave) the controlling
/// terminal, then sweeps close-on-exec flags.
///
/// # Safety
///
/// Runs between `fork` and `exec`, so it only calls `setsid`, `ioctl`,
/// `prctl`, and close-on-exec helpers, and performs no allocation.
#[cfg(unix)]
#[allow(unsafe_code)]
unsafe fn pty_child_setup() -> io::Result<()> {
    // SAFETY: setsid and ioctl only change this child's session and terminal.
    if unsafe { libc::setsid() } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd 0 was set up to the slave before pre_exec closures run.
    if unsafe { libc::ioctl(0, libc::TIOCSCTTY as _, 0) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: this runs between fork and exec.
    unsafe {
        crate::process::exec::close_fds_and_parent_death(
            crate::process::lifecycle::open_max(),
            true,
        )
    }
}

#[cfg(not(unix))]
/// A pty is not available on this platform.
pub(crate) fn open_pty_child(
    _plan: &Plan,
    _git_author: Option<&GitAuthor>,
    _identity_registry: Option<std::sync::Arc<IdentityRegistry>>,
) -> Result<Box<dyn SandboxProcess>, ShellError> {
    Err(ShellError::Spawn {
        detail: "pty requires a unix host".to_owned(),
    })
}
