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
        assert!(
            command(Path::new(bad), Path::new("/usr/bin/ssh")).is_none(),
            "{bad}"
        );
        assert!(
            command(Path::new("/opt/rsia"), Path::new(bad)).is_none(),
            "{bad}"
        );
    }
    assert!(command(Path::new("/opt/rsia-1.2_3+4/x"), Path::new("/usr/bin/ssh")).is_some());
}

#[test]
fn the_ssh_command_pins_every_isolation_option() {
    assert_eq!(
        command(Path::new("/opt/rsia"), Path::new("/usr/bin/ssh")).unwrap(),
        "/usr/bin/ssh -F /dev/null -o BatchMode=yes -o PreferredAuthentications=publickey -o IdentityFile=none -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile=\"$HOME/known_hosts\" -o ProxyCommand='/opt/rsia __sandbox-connect %h %p'"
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
    let read = tokio::time::timeout(std::time::Duration::from_secs(1), client.read(&mut buf)).await;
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

fn executable(path: &Path) {
    std::fs::write(path, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn the_bare_ssh_wrapper_script_is_fixed() {
    assert_eq!(
        wrapper_script(Path::new("/opt/rsia")).unwrap(),
        "#!/bin/sh\nexec '/opt/rsia' __sandbox-ssh \"$@\"\n"
    );
    assert!(wrapper_script(Path::new("/opt/my rsia")).is_none());
}

#[test]
fn the_wrapper_directory_and_file_are_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    write_wrapper(dir.path(), Path::new("/opt/rsia")).unwrap();
    let bin = dir.path().join(WRAPPER_DIR);
    let rsia = bin
        .parent()
        .expect("the wrapper directory has a parent")
        .to_path_buf();
    let wrapper = bin.join(WRAPPER_NAME);
    for path in [&rsia, &bin, &wrapper] {
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "{}", path.display());
    }
    assert_eq!(
        std::fs::read_to_string(&wrapper).unwrap(),
        wrapper_script(Path::new("/opt/rsia")).unwrap()
    );
}

#[test]
fn an_unusable_helper_path_writes_no_wrapper() {
    let dir = tempfile::tempdir().unwrap();
    assert!(write_wrapper(dir.path(), Path::new("/opt/my rsia")).is_err());
    assert!(!dir.path().join(WRAPPER_DIR).join(WRAPPER_NAME).exists());
}

#[test]
fn a_fixed_candidate_wins_over_path() {
    let candidates = tempfile::tempdir().unwrap();
    let on_path = tempfile::tempdir().unwrap();
    let candidate = candidates.path().join("ssh");
    executable(&candidate);
    executable(&on_path.path().join("ssh"));
    let path = std::ffi::OsString::from(format!("{}:", on_path.path().display()));
    assert_eq!(
        resolve_ssh_with(
            std::iter::once(candidate.as_path()),
            Some(path.as_os_str()),
            None
        ),
        Some(candidate)
    );
}

#[test]
fn the_wrapper_directory_is_skipped_when_resolving_the_real_ssh() {
    let wrapper = tempfile::tempdir().unwrap();
    let real = tempfile::tempdir().unwrap();
    let wrapper_ssh = wrapper.path().join("ssh");
    let real_ssh = real.path().join("ssh");
    executable(&wrapper_ssh);
    executable(&real_ssh);
    let path = std::ffi::OsString::from(format!(
        "{}:{}",
        wrapper.path().display(),
        real.path().display()
    ));
    assert_eq!(
        resolve_ssh_with(
            std::iter::empty::<&Path>(),
            Some(path.as_os_str()),
            Some(wrapper.path())
        ),
        Some(real_ssh)
    );
}

#[test]
fn a_missing_real_ssh_is_none() {
    let empty = tempfile::tempdir().unwrap();
    let path = std::ffi::OsString::from(empty.path().as_os_str());
    assert_eq!(
        resolve_ssh_with(std::iter::empty::<&Path>(), Some(path.as_os_str()), None),
        None
    );
}

#[test]
fn the_ssh_wire_identifiers_are_frozen() {
    assert_eq!(WRAPPER_DIR, ".rsia/bin");
    assert_eq!(WRAPPER_NAME, "ssh");
    assert_eq!(SSH_SUBCOMMAND, "__sandbox-ssh");
    assert_eq!(
        SSH_CANDIDATES,
        &[
            "/usr/bin/ssh",
            "/opt/homebrew/bin/ssh",
            "/usr/local/bin/ssh"
        ][..]
    );
}
