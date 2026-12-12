//! A local OpenSSH server and agent for the SSH acceptance tests.
//!
//! The fixture is skipped when the host lacks a usable `sshd`; the caller must
//! treat that as "not run", not as a pass.

use std::io::Write as _;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rsia_core::sandbox::ssh_agent::HostSsh;

/// One running sshd and one running ssh-agent.
pub struct SshdFixture {
    /// The remote login name the test client uses.
    pub user: String,
    /// Whether this fixture created a login account for a root runner.
    pub created_account: bool,
    /// The loopback port sshd listens on.
    pub port: u16,
    /// The sshd address a proxy may forward to.
    pub addr: SocketAddr,
    /// The sshd stderr log.
    pub log: PathBuf,
    /// The host `known_hosts` with the pinned host key.
    pub known_hosts: PathBuf,
    /// The host agent socket.
    pub agent_sock: PathBuf,
    /// The client identity the registered profile uses.
    pub client_key: PathBuf,
    /// The sshd host key the pinned known_hosts admits.
    pub host_key: PathBuf,
    _sshd: Child,
    _agent: Option<Child>,
    _created_user: CreatedUser,
}

impl SshdFixture {
    /// The host SSH paths an execution uses.
    #[must_use]
    pub fn host_ssh(&self) -> HostSsh {
        HostSsh {
            auth_sock: self._agent.as_ref().map(|_| self.agent_sock.clone()),
            known_hosts: Some(self.known_hosts.clone()),
        }
    }

    /// Stop the fixture agent, leaving its socket path behind.
    ///
    /// `Drop` ignores both results, so a repeated kill and wait is harmless.
    pub fn stop_agent(&mut self) {
        if let Some(mut agent) = self._agent.take() {
            let _ = agent.kill();
            let _ = agent.wait();
        }
    }
}

impl Drop for SshdFixture {
    fn drop(&mut self) {
        if let Some(mut agent) = self._agent.take() {
            let _ = agent.kill();
            let _ = agent.wait();
        }
        let _ = self._sshd.kill();
        let _ = self._sshd.wait();
    }
}

/// A test account created only when the runner itself is `root`.
struct CreatedUser(Option<String>);

impl Drop for CreatedUser {
    fn drop(&mut self) {
        if let Some(user) = &self.0 {
            let _ = Command::new("userdel")
                .args(["-r"])
                .arg(user)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// Kill and reap one child unless ownership was handed to a fixture.
struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn take(&mut self) -> Child {
        self.0
            .take()
            .expect("the child is present until it is taken")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Start one foreground `ssh-agent` on `socket`, or return `None` with a skip.
fn spawn_agent(socket: &Path) -> Option<Child> {
    let Some(ssh_agent) = find("ssh-agent", &["/usr/bin/ssh-agent"]) else {
        eprintln!("skipping: a local ssh-agent is required for the ssh acceptance test");
        return None;
    };
    let mut child = match Command::new(&ssh_agent)
        .args(["-D", "-a"])
        .arg(socket)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => {
            eprintln!("skipping: a local ssh-agent is required for the ssh acceptance test");
            return None;
        }
    };
    if !wait_for_path(socket) {
        let _ = child.kill();
        let _ = child.wait();
        eprintln!("skipping: a local ssh-agent is required for the ssh acceptance test");
        return None;
    }
    Some(child)
}

/// Start sshd and ssh-agent under `root`, or return `None` with a skip notice.
#[must_use]
pub fn start_sshd(root: &Path) -> Option<SshdFixture> {
    start_sshd_inner(root, true)
}

/// Start sshd without an agent or a loaded identity.
#[must_use]
pub fn start_sshd_without_agent(root: &Path) -> Option<SshdFixture> {
    start_sshd_inner(root, false)
}

fn start_sshd_inner(root: &Path, with_agent: bool) -> Option<SshdFixture> {
    let (user, created) = test_user()?;
    let created_account = created.is_some();
    let created_user = CreatedUser(created);
    if created_user.0.is_some() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).ok()?;
        }
    }
    let Some(ssh_keygen) = find("ssh-keygen", &["/usr/bin/ssh-keygen"]) else {
        return skip("ssh-keygen");
    };
    let ssh_add = if with_agent {
        let Some(path) = find("ssh-add", &["/usr/bin/ssh-add"]) else {
            return skip("ssh-add");
        };
        Some(path)
    } else {
        None
    };
    let Some(sshd) = find(
        "sshd",
        &["/usr/sbin/sshd", "/usr/local/sbin/sshd", "/usr/bin/sshd"],
    ) else {
        return skip("sshd");
    };

    let host_key = root.join("host_key");
    let client_key = root.join("client_key");
    for key in [&host_key, &client_key] {
        let status = Command::new(&ssh_keygen)
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(key)
            .status();
        if !status.is_ok_and(|status| status.success()) {
            return skip("ssh-keygen");
        }
    }
    let host_pub = std::fs::read_to_string(root.join("host_key.pub")).ok()?;
    let client_pub = std::fs::read_to_string(root.join("client_key.pub")).ok()?;
    let authorized_keys = root.join("authorized_keys");
    std::fs::write(&authorized_keys, client_pub).ok()?;

    let listener = TcpListener::bind("127.0.0.1:0").ok()?;
    let port = listener.local_addr().ok()?.port();
    drop(listener);
    let config = root.join("sshd_config");
    let config_text = format!(
        "Port {port}\n\
         ListenAddress 127.0.0.1\n\
         HostKey {}\n\
         PidFile none\n\
         AuthorizedKeysFile {}\n\
         StrictModes no\n\
         UsePAM no\n\
         PasswordAuthentication no\n\
         KbdInteractiveAuthentication no\n\
         PubkeyAuthentication yes\n\
         AllowUsers {user}\n\
         LogLevel VERBOSE\n",
        host_key.display(),
        authorized_keys.display(),
    );
    if std::fs::write(&config, config_text).is_err() {
        return skip("sshd config");
    }
    let test = Command::new(&sshd)
        .args(["-t", "-f"])
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !test.is_ok_and(|status| status.success()) {
        return skip("sshd -t");
    }

    let log = root.join("sshd.log");
    let log_file = std::fs::File::create(&log).ok()?;
    let mut sshd_child = ChildGuard::new(
        Command::new(&sshd)
            .args(["-D", "-e", "-f"])
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(Stdio::from(log_file))
            .spawn()
            .ok()?,
    );
    if !wait_for_port(port) {
        return skip("sshd startup");
    }

    let agent_sock = root.join("agent.sock");
    let agent_child = if with_agent {
        let mut child = ChildGuard::new(spawn_agent(&agent_sock)?);
        let added = Command::new(ssh_add.as_deref()?)
            .arg(&client_key)
            .env("SSH_AUTH_SOCK", &agent_sock)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !added.is_ok_and(|status| status.success()) {
            return skip("ssh-add");
        }
        Some(child.take())
    } else {
        None
    };

    let known_hosts = root.join("known_hosts");
    let mut known = std::fs::File::create(&known_hosts).ok()?;
    writeln!(known, "[127.0.0.1]:{port} {}", host_pub.trim_end()).ok()?;
    Some(SshdFixture {
        user,
        created_account,
        port,
        addr: SocketAddr::from(([127, 0, 0, 1], port)),
        log,
        known_hosts,
        agent_sock,
        client_key,
        host_key,
        _sshd: sshd_child.take(),
        _agent: agent_child,
        _created_user: created_user,
    })
}

/// A known_hosts file that pins a different host key.
#[must_use]
pub fn wrong_known_hosts(root: &Path, port: u16) -> Option<PathBuf> {
    let ssh_keygen = find("ssh-keygen", &["/usr/bin/ssh-keygen"])?;
    let key = root.join("wrong_key");
    let status = Command::new(ssh_keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .status();
    if !status.is_ok_and(|status| status.success()) {
        return None;
    }
    let public = std::fs::read_to_string(root.join("wrong_key.pub")).ok()?;
    let known = root.join("wrong_known_hosts");
    let mut file = std::fs::File::create(&known).ok()?;
    writeln!(file, "[127.0.0.1]:{port} {}", public.trim_end()).ok()?;
    Some(known)
}

/// One running `ssh-agent` with no identities loaded.
pub struct EmptyAgent {
    /// The agent socket the execution may relay to.
    pub socket: PathBuf,
    _child: Child,
}

impl Drop for EmptyAgent {
    fn drop(&mut self) {
        let _ = self._child.kill();
        let _ = self._child.wait();
    }
}

/// Start an empty `ssh-agent` under `root`, or return `None` with a skip.
#[must_use]
pub fn start_empty_agent(root: &Path) -> Option<EmptyAgent> {
    let socket = root.join("empty-agent.sock");
    let child = spawn_agent(&socket)?;
    Some(EmptyAgent {
        socket,
        _child: child,
    })
}

/// The host `ssh-add`, when it exists.
#[must_use]
pub fn ssh_add_path() -> Option<PathBuf> {
    find("ssh-add", &["/usr/bin/ssh-add"])
}

fn current_user() -> Option<String> {
    Command::new("id")
        .arg("-un")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|user| user.trim().to_owned())
        .filter(|user| !user.is_empty())
        .or_else(|| std::env::var("USER").ok())
}

fn test_user() -> Option<(String, Option<String>)> {
    static NEXT_USER: AtomicUsize = AtomicUsize::new(0);
    let current = current_user()?;
    if current != "root" {
        return Some((current, None));
    }
    let user = format!("rsia-ssh-{}", NEXT_USER.fetch_add(1, Ordering::Relaxed));
    let added = Command::new("useradd")
        .args(["-m", "-s", "/bin/sh"])
        .arg(&user)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !added.is_ok_and(|status| status.success()) {
        eprintln!("skipping: a local sshd is required for the ssh acceptance test (useradd)");
        return None;
    }
    let unlocked = Command::new("passwd")
        .arg("-d")
        .arg(&user)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !unlocked.is_ok_and(|status| status.success()) {
        let _ = Command::new("userdel")
            .args(["-r"])
            .arg(&user)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        eprintln!("skipping: a local sshd is required for the ssh acceptance test (passwd)");
        return None;
    }
    Some((user.clone(), Some(user)))
}

/// The first candidate (or `PATH` entry) that names an existing file.
pub fn find(name: &str, candidates: &[&str]) -> Option<PathBuf> {
    for candidate in candidates {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
}

fn wait_for_port(port: u16) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

fn wait_for_path(path: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

fn skip(step: &str) -> Option<SshdFixture> {
    eprintln!("skipping: a local sshd is required for the ssh acceptance test ({step})");
    None
}
