//! Host SSH agent relay and private `known_hosts` copy (spec 242).
//!
//! The sandbox never sees the host's `~/.ssh`; it gets a per-execution agent
//! relay at `$HOME/.a` and a copy of the host `known_hosts` at
//! `$HOME/known_hosts`. Git's SSH transport is pinned to those two paths by the
//! command this module builds.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

/// The relay socket name inside the execution's private home.
pub const SOCKET_NAME: &str = ".a";

/// The private `known_hosts` copy name inside the execution's private home.
pub const KNOWN_HOSTS_NAME: &str = "known_hosts";

/// The hidden `rsia` subcommand the SSH command invokes.
pub const HELPER_SUBCOMMAND: &str = "__sandbox-connect";

/// The longest helper path the SSH command accepts.
pub const HELPER_PATH_MAX: usize = 1024;

/// The largest host `known_hosts` file the daemon copies.
pub const MAX_KNOWN_HOSTS_BYTES: u64 = 1024 * 1024;

/// The execution-private directory that holds the `ssh` wrapper, relative to
/// the execution home.
pub const WRAPPER_DIR: &str = ".rsia/bin";

/// The `ssh` wrapper's file name.
pub const WRAPPER_NAME: &str = "ssh";

/// The hidden `rsia` subcommand the wrapper invokes.
pub const SSH_SUBCOMMAND: &str = "__sandbox-ssh";

/// The absolute `ssh` paths to prefer over `PATH`, in order.
pub const SSH_CANDIDATES: &[&str] = &[
    "/usr/bin/ssh",
    "/opt/homebrew/bin/ssh",
    "/usr/local/bin/ssh",
];

/// The host paths an execution needs for SSH.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostSsh {
    /// The host SSH agent socket, when the daemon inherited one.
    pub auth_sock: Option<PathBuf>,
    /// The host `known_hosts` path, when a home directory is known.
    pub known_hosts: Option<PathBuf>,
}

/// Reads the host SSH paths once per execution.
pub trait HostSshProbe: Send + Sync {
    /// The host paths in effect for this execution.
    fn probe(&self) -> HostSsh;
}

impl HostSshProbe for HostSsh {
    fn probe(&self) -> HostSsh {
        self.clone()
    }
}

/// The production probe, read from the daemon's own environment.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemHostSshProbe;

impl HostSshProbe for SystemHostSshProbe {
    fn probe(&self) -> HostSsh {
        let known_hosts = std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|home| home.join(".ssh").join(KNOWN_HOSTS_NAME));
        HostSsh {
            auth_sock: std::env::var_os("SSH_AUTH_SOCK").map(PathBuf::from),
            known_hosts,
        }
    }
}

/// One execution's agent relay.
#[cfg(unix)]
pub type AgentRelay = super::socket::ExecSocket;

/// The non-Unix placeholder; no sandbox backend relays agents there.
#[cfg(not(unix))]
pub struct AgentRelay;

/// Bind `socket` and relay each client to the host agent at `host`.
///
/// # Errors
///
/// Returns the bind or permission error when the socket cannot be created.
pub async fn spawn(socket: &Path, host: PathBuf) -> std::io::Result<AgentRelay> {
    #[cfg(unix)]
    {
        let expected_uid = current_uid();
        super::socket::ExecSocket::spawn(socket, move |listener| {
            serve(listener, host, expected_uid)
        })
        .await
    }
    #[cfg(not(unix))]
    {
        let _ = (socket, host);
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }
}

/// The effective uid of this process.
#[cfg(unix)]
pub(crate) fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The effective uid of this process on a platform without Unix ownership.
#[cfg(not(unix))]
pub(crate) fn current_uid() -> u32 {
    0
}

/// The uid of the process on the other end of a connected Unix socket.
#[cfg(target_os = "linux")]
fn peer_uid(stream: &tokio::net::UnixStream) -> std::io::Result<u32> {
    use std::os::fd::AsFd as _;
    rustix::net::sockopt::socket_peercred(stream.as_fd())
        .map(|cred| cred.uid.as_raw())
        .map_err(std::io::Error::from)
}

/// The uid of the process on the other end of a connected Unix socket.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn peer_uid(stream: &tokio::net::UnixStream) -> std::io::Result<u32> {
    use std::os::fd::AsRawFd as _;
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: `stream` owns a connected Unix socket for the duration of the
    // call, and `getpeereid` only writes the two out-parameters.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    if rc == 0 {
        Ok(uid)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// The uid of the process on the other end of a connected Unix socket.
// Unix-only: `serve`, the sole caller, and tokio's `UnixStream` exist only on
// Unix, so no non-Unix stub is needed.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn peer_uid(_stream: &tokio::net::UnixStream) -> std::io::Result<u32> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

#[cfg(unix)]
async fn serve(listener: tokio::net::UnixListener, host: PathBuf, expected_uid: u32) {
    loop {
        let Ok((mut client, _)) = listener.accept().await else {
            continue;
        };
        let Ok(mut upstream) = tokio::net::UnixStream::connect(&host).await else {
            continue;
        };
        if !matches!(peer_uid(&upstream), Ok(uid) if uid == expected_uid) {
            tracing::debug!(reason = "peer_uid", "sandbox.ssh.relay_rejected");
            continue;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    }
}

/// Whether `path` can be embedded in the SSH command without shell quoting.
#[must_use]
pub fn path_is_embeddable(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    path.is_absolute()
        && text.len() <= HELPER_PATH_MAX
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'+' | b'-')
        })
}

/// The one-line `core.sshCommand` value for `helper` and `ssh`, when both
/// paths are usable.
///
/// `ssh` must be the resolved real binary, not the wrapper: git runs this
/// value through a shell whose `PATH` puts the wrapper first.
///
/// Keep the proxy, host-key, and agent options in lockstep with the CLI's
/// `sandbox_ssh` helper.
#[must_use]
pub fn command(helper: &Path, ssh: &Path) -> Option<String> {
    // The real `ssh` starts a shell fragment, so it must pass the same
    // shell-safe check as the helper path.
    if !path_is_embeddable(helper) || !path_is_embeddable(ssh) {
        return None;
    }
    Some(format!(
        "{} -F /dev/null -o BatchMode=yes -o PreferredAuthentications=publickey \
         -o IdentityFile=none -o StrictHostKeyChecking=yes -o UpdateHostKeys=no \
         -o GlobalKnownHostsFile=/dev/null \
         -o UserKnownHostsFile=\"$HOME/{KNOWN_HOSTS_NAME}\" \
         -o ProxyCommand='{} {HELPER_SUBCOMMAND} %h %p'",
        ssh.display(),
        helper.display()
    ))
}

/// The fixed `sh` script that hands bare `ssh` to the hidden helper.
///
/// Returns `None` when `helper` cannot be embedded without shell quoting.
#[must_use]
pub fn wrapper_script(helper: &Path) -> Option<String> {
    if !path_is_embeddable(helper) {
        return None;
    }
    Some(format!(
        "#!/bin/sh\nexec '{}' {SSH_SUBCOMMAND} \"$@\"\n",
        helper.display()
    ))
}

/// Write the `ssh` wrapper into `home`'s private [`WRAPPER_DIR`].
///
/// The directory and file are owner-only. Any partial write is removed before
/// the error is returned.
///
/// # Errors
///
/// Returns an error when `helper` is unusable, a directory or file cannot be
/// created or written, or the platform has no Unix permissions (non-Unix).
pub fn write_wrapper(home: &Path, helper: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let script = wrapper_script(helper)
            .ok_or_else(|| invalid("the helper path cannot be embedded in the wrapper"))?;
        let bin = home.join(WRAPPER_DIR);
        let dir = bin
            .parent()
            .ok_or_else(|| invalid("the wrapper directory has no parent"))?;
        let wrapper = bin.join(WRAPPER_NAME);
        super::backend::create_private_dir(dir)?;
        super::backend::create_private_dir(&bin)?;
        write_private(&wrapper, script.as_bytes(), 0o700)
    }
    #[cfg(not(unix))]
    {
        let _ = (home, helper);
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }
}

/// Resolve the real `ssh` binary, preferring [`SSH_CANDIDATES`] over `PATH`.
///
/// `PATH` entries are used only when absolute, and any entry equal to
/// `skip_dir` (the execution's wrapper directory) is ignored.
#[must_use]
pub fn resolve_ssh(path: Option<&std::ffi::OsStr>, skip_dir: Option<&Path>) -> Option<PathBuf> {
    resolve_ssh_with(
        SSH_CANDIDATES.iter().copied().map(Path::new),
        path,
        skip_dir,
    )
}

fn resolve_ssh_with<'a>(
    candidates: impl IntoIterator<Item = &'a Path>,
    path: Option<&std::ffi::OsStr>,
    skip_dir: Option<&Path>,
) -> Option<PathBuf> {
    for candidate in candidates {
        if crate::command_profile::is_executable_file(candidate) {
            return Some(candidate.to_path_buf());
        }
    }
    let dirs: Vec<PathBuf> = std::env::split_paths(path?)
        .filter(|entry| entry.is_absolute())
        .filter(|entry| skip_dir.is_none_or(|skip| skip != entry.as_path()))
        .collect();
    super::host_tools::find(&dirs, WRAPPER_NAME)
}

/// Copy a host `known_hosts` file into the execution's private home.
///
/// # Errors
///
/// Returns an error when the source is missing, unreadable, not a regular
/// file, over [`MAX_KNOWN_HOSTS_BYTES`], or the target cannot be written.
pub fn copy_known_hosts(source: &Path, dest: &Path) -> std::io::Result<()> {
    let metadata = std::fs::metadata(source)?;
    if !metadata.is_file() || metadata.len() > MAX_KNOWN_HOSTS_BYTES {
        return Err(invalid(
            "known_hosts is not a regular file within the size limit",
        ));
    }
    let mut file = std::fs::File::open(source)?;
    let mut body = Vec::new();
    (&mut file)
        .take(MAX_KNOWN_HOSTS_BYTES + 1)
        .read_to_end(&mut body)?;
    if body.len() as u64 > MAX_KNOWN_HOSTS_BYTES {
        return Err(invalid("known_hosts exceeds the size limit"));
    }
    write_private(dest, &body, 0o600)
}

fn invalid(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

/// Write `body` to a new owner-only file with `mode`.
///
/// A failed write is removed; an existing file is never replaced.
fn write_private(path: &Path, body: &[u8], mode: u32) -> std::io::Result<()> {
    let _ = mode;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(mode);
    }
    let mut file = options.open(path)?;
    let result: std::io::Result<()> = (|| {
        file.write_all(body)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(path);
    }
    result
}

#[cfg(all(test, unix))]
mod tests;
