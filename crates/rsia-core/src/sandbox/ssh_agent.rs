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

/// Whether `helper` can be embedded in the SSH command without shell quoting.
#[must_use]
pub fn helper_is_usable(helper: &Path) -> bool {
    let Some(text) = helper.to_str() else {
        return false;
    };
    helper.is_absolute()
        && text.len() <= HELPER_PATH_MAX
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'+' | b'-')
        })
}

/// The one-line `core.sshCommand` value for `helper`, when its path is usable.
#[must_use]
pub fn command(helper: &Path) -> Option<String> {
    if !helper_is_usable(helper) {
        return None;
    }
    Some(format!(
        "ssh -F /dev/null -o BatchMode=yes -o PreferredAuthentications=publickey \
         -o IdentityFile=none -o StrictHostKeyChecking=yes -o UpdateHostKeys=no \
         -o GlobalKnownHostsFile=/dev/null \
         -o UserKnownHostsFile=\"$HOME/{KNOWN_HOSTS_NAME}\" \
         -o ProxyCommand='{} {HELPER_SUBCOMMAND} %h %p'",
        helper.display()
    ))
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
    let result = write_private(dest, &body);
    if result.is_err() {
        let _ = std::fs::remove_file(dest);
    }
    result
}

fn invalid(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

fn write_private(path: &Path, body: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[test]
    fn the_wire_identifiers_are_frozen() {
        assert_eq!(SOCKET_NAME, ".a");
        assert_eq!(KNOWN_HOSTS_NAME, "known_hosts");
        assert_eq!(HELPER_SUBCOMMAND, "__sandbox-connect");
        assert_eq!(MAX_KNOWN_HOSTS_BYTES, 1_048_576);
    }

    #[test]
    fn the_helper_path_charset_rejects_shell_metacharacters() {
        for bad in [
            "/opt/my rsia",
            "/opt/rsia'x",
            "/opt/$rsia",
            "/opt/rsia;x",
            "/opt/rsia%h",
            "/opt/rsia\"x",
            "/opt/rsia\\x",
            "rsia",
            "",
        ] {
            assert!(command(Path::new(bad)).is_none(), "{bad}");
        }
        assert!(command(Path::new("/opt/rsia-1.2_3+4/x")).is_some());
    }

    #[test]
    fn the_ssh_command_pins_every_isolation_option() {
        assert_eq!(
            command(Path::new("/opt/rsia")).unwrap(),
            "ssh -F /dev/null -o BatchMode=yes -o PreferredAuthentications=publickey -o IdentityFile=none -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile=\"$HOME/known_hosts\" -o ProxyCommand='/opt/rsia __sandbox-connect %h %p'"
        );
    }

    #[tokio::test]
    async fn bytes_flow_between_the_sandbox_client_and_the_host_agent() {
        let dir = tempfile::tempdir().unwrap();
        let host = dir.path().join("host.sock");
        let host_listener = tokio::net::UnixListener::bind(&host).unwrap();
        let host_task = tokio::spawn(async move {
            let (mut stream, _) = host_listener.accept().await.unwrap();
            let mut buffer = [0_u8; 5];
            stream.read_exact(&mut buffer).await.unwrap();
            stream.write_all(&buffer).await.unwrap();
        });
        let relay_path = dir.path().join(".a");
        let _relay = spawn(&relay_path, host).await.unwrap();
        let mut client = tokio::net::UnixStream::connect(&relay_path).await.unwrap();
        client.write_all(b"hello").await.unwrap();
        let mut got = [0_u8; 5];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        host_task.await.unwrap();
    }

    #[tokio::test]
    async fn a_second_connection_is_served_after_the_first_closes() {
        let dir = tempfile::tempdir().unwrap();
        let host = dir.path().join("host.sock");
        let host_listener = tokio::net::UnixListener::bind(&host).unwrap();
        let host_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = host_listener.accept().await.unwrap();
                let mut byte = [0_u8; 1];
                stream.read_exact(&mut byte).await.unwrap();
                stream.write_all(&byte).await.unwrap();
            }
        });
        let relay_path = dir.path().join(".a");
        let _relay = spawn(&relay_path, host).await.unwrap();
        for byte in *b"ab" {
            let mut client = tokio::net::UnixStream::connect(&relay_path).await.unwrap();
            client.write_all(&[byte]).await.unwrap();
            let mut got = [0_u8; 1];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [byte]);
        }
        host_task.await.unwrap();
    }

    #[tokio::test]
    async fn the_peer_uid_matches_the_current_process() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let client = tokio::net::UnixStream::connect(&path).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        assert_eq!(peer_uid(&server).unwrap(), current_uid());
        drop(client);
    }

    #[tokio::test]
    async fn a_connection_from_a_different_expected_uid_is_closed_without_forwarding() {
        let dir = tempfile::tempdir().unwrap();
        let host_path = dir.path().join("host.sock");
        let _host = tokio::net::UnixListener::bind(&host_path).unwrap();
        let relay_path = dir.path().join("relay.sock");
        let relay = tokio::net::UnixListener::bind(&relay_path).unwrap();
        let task = tokio::spawn(serve(relay, host_path, current_uid().wrapping_add(1)));
        let mut client = tokio::net::UnixStream::connect(&relay_path).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0_u8; 4];
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(1), client.read(&mut buf)).await;
        assert!(
            read.is_err() || read.unwrap().unwrap_or(0) == 0,
            "the relay must close, not echo"
        );
        task.abort();
    }

    #[tokio::test]
    async fn the_relay_socket_is_owner_only_and_removed_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let relay_path = dir.path().join(".a");
        let relay = spawn(&relay_path, dir.path().join("unused.sock"))
            .await
            .unwrap();
        let mode = std::fs::metadata(&relay_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        drop(relay);
        assert!(!relay_path.exists());
    }

    #[test]
    fn a_valid_known_hosts_file_is_copied_with_owner_only_mode() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("known_hosts");
        std::fs::write(&source, b"host ssh-ed25519 AAAA\n").unwrap();
        let dest = dir.path().join("copy");
        copy_known_hosts(&source, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"host ssh-ed25519 AAAA\n");
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_missing_or_oversized_known_hosts_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("copy");
        assert!(copy_known_hosts(&dir.path().join("missing"), &dest).is_err());
        assert!(!dest.exists());
        let source = dir.path().join("big");
        std::fs::write(
            &source,
            vec![b'a'; usize::try_from(MAX_KNOWN_HOSTS_BYTES + 1).unwrap()],
        )
        .unwrap();
        assert!(copy_known_hosts(&source, &dest).is_err());
        assert!(!dest.exists());
        assert!(copy_known_hosts(dir.path(), &dest).is_err());
    }

    #[test]
    fn the_static_probe_returns_its_paths() {
        let host = HostSsh {
            auth_sock: Some(PathBuf::from("/agent.sock")),
            known_hosts: Some(PathBuf::from("/known_hosts")),
        };
        assert_eq!(host.probe(), host);
    }
}
