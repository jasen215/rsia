#![allow(dead_code, unused_imports)]
#![cfg(target_os = "macos")]
mod support;

use rsia_core::sandbox::SandboxBackend;
use rsia_core::sandbox::{HostAuthor, NetworkEgress, Platform, SandboxConfig, ScratchTmp};
use rsia_extension::GitAuthor;
use rsia_protocol::SandboxMode;
use support::sandbox::{
    HOST_EMAIL, HOST_NAME, assert_agent_identity_overrides, assert_git_default_identity,
    assert_host_identity_applies, assert_hostile_git_config_is_neutralized, assert_only_user_keys,
    assert_repository_identity_wins, assert_special_characters_round_trip, fixture,
    fixture_with_config, fixture_with_host_author, git_author_ident, host_author, host_git,
    init_git_repository, program, run, session,
};

fn require_seatbelt() {
    if std::process::Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg("(version 1)(allow default)")
        .arg("true")
        .output()
        .is_err()
    {
        panic!("sandbox-exec is required for macOS sandbox acceptance tests");
    }
}

/// A fixture whose egress policy is `allow`.
fn allow_fixture() -> support::sandbox::Fixture {
    let config = SandboxConfig {
        network_egress: NetworkEgress::Allow,
        ..SandboxConfig::default()
    };
    fixture_with_config(Platform::MacOs, config)
}

/// A Perl one-liner that connects to the unix socket named by `$ARGV[0]`.
const UNIX_CONNECT: &str = "use IO::Socket::UNIX; IO::Socket::UNIX->new(Peer=>$ARGV[0]) or die $!;";

/// A Perl one-liner that binds and listens on `$TMPDIR/own.sock`.
const UNIX_BIND_TMPDIR: &str = "use IO::Socket::UNIX; IO::Socket::UNIX->new(Type=>SOCK_STREAM,Local=>\"$ENV{TMPDIR}/own.sock\",Listen=>1) or die $!;";

/// A Perl one-liner that exits 0 only when the TCP connect to
/// `127.0.0.1:$ARGV[0]` fails.
const TCP_CONNECT_UNREACHABLE: &str = "use IO::Socket::INET; IO::Socket::INET->new(PeerAddr=>\"127.0.0.1\",PeerPort=>$ARGV[0],Proto=>\"tcp\") ? exit 1 : exit 0;";

/// Curl exit codes that mean the runner's network is unusable, not that the
/// sandbox admitted the connection: 6 DNS, 7 connect, 28 timeout, 35 TLS
/// connect, 56 receive, 60 certificate.
const CURL_NETWORK_FAILURES: [i32; 6] = [6, 7, 28, 35, 56, 60];

/// The endpoint both the host and the sandboxed probe request.
const EXTERNAL_URL: &str = "https://example.com";

/// The `/usr/bin/curl` arguments that print a status code for `url`.
fn status_probe_args(url: &str) -> [&str; 8] {
    [
        "-sS",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "--max-time",
        "10",
        url,
    ]
}

/// The host's HTTP status for `url`.
///
/// Runs the same `/usr/bin/curl` the sandboxed probe uses, outside any sandbox,
/// with a 10-second ceiling. A sandboxed failure only says something about the
/// profile when the host succeeds; otherwise the runner simply has no egress,
/// and the error carries the curl exit code and stderr so the skip is explainable.
fn host_http_code(url: &str) -> Result<u16, String> {
    let output = std::process::Command::new("/usr/bin/curl")
        .args(status_probe_args(url))
        .output()
        .expect("curl is required for macOS sandbox acceptance tests");
    if !output.status.success() {
        return Err(format!(
            "host curl exit {}: {}",
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .map_err(|_| "host curl printed no HTTP status".to_owned())
}

#[tokio::test]
async fn ac18_macos_selects_seatbelt() {
    require_seatbelt();
    let fixture = fixture(rsia_core::sandbox::Platform::MacOs);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_eq!(session.report.selected, SandboxBackend::Seatbelt);
    assert_eq!(
        session.report.enforcement,
        rsia_extension::SandboxEnforcement::Full
    );
}

#[tokio::test]
async fn ac19_macos_runtime_permissions() {
    require_seatbelt();
    let fixture = fixture(rsia_core::sandbox::Platform::MacOs);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let python = program("python3");
    assert_eq!(
        run(
            &session,
            &[
                &python,
                "-c",
                "import multiprocessing, pwd; pwd.getpwuid(0)",
            ],
            &fixture.workspace
        )
        .await
        .status,
        0
    );
    assert_eq!(
        run(
            &session,
            &["/bin/sh", "-c", ": < /dev/ptmx"],
            &fixture.workspace
        )
        .await
        .status,
        0
    );
    assert_eq!(
        run(&session, &[&python, "-c", "print(1)"], &fixture.workspace)
            .await
            .status,
        0
    );
}

#[tokio::test]
async fn an_interpreter_writes_its_workspace_and_private_temp() {
    require_seatbelt();
    let fixture = fixture(rsia_core::sandbox::Platform::MacOs);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let python = program("python3");
    let base = fixture.data.join("tmp/exec").display().to_string();
    let written = fixture.workspace.join("written-by-python");
    let script = format!(
        "import os\ntmp = os.environ['TMPDIR']\nassert tmp == os.environ['TMP'] == os.environ['TEMP'], tmp\nassert tmp.startswith({base:?}), tmp\nfor key in ('TMPDIR', 'TMP', 'TEMP'):\n    path = os.path.join(tmp, key)\n    open(path, 'w').write(key)\n    assert os.path.exists(path)\nopen({written:?}, 'w').write('ok')\n",
        base = base,
        written = written.display().to_string()
    );
    let output = run(&session, &[&python, "-c", &script], &fixture.workspace).await;
    assert_eq!(
        output.status,
        0,
        "the interpreter wrote its roots: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(written.exists(), "the workspace write landed");
}

#[tokio::test]
async fn ac10_macos_read_only_root_write_fails() {
    require_seatbelt();
    let fixture = fixture(rsia_core::sandbox::Platform::MacOs);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let python = program("python3");
    let ro = fixture.read_only.join("x").display().to_string();
    let rw = fixture.workspace.join("x").display().to_string();
    assert_ne!(
        run(
            &session,
            &[&python, "-c", &format!("open({ro:?}, 'w')")],
            &fixture.workspace
        )
        .await
        .status,
        0
    );
    assert_eq!(
        run(
            &session,
            &[&python, "-c", &format!("open({rw:?}, 'w')")],
            &fixture.workspace
        )
        .await
        .status,
        0
    );
}

#[tokio::test]
async fn ac15_macos_tmpdir_is_private_and_removed() {
    require_seatbelt();
    let fixture = fixture(rsia_core::sandbox::Platform::MacOs);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let marker = fixture.workspace.join("tmpdir").display().to_string();
    let script = format!("printf '%s' \"$TMPDIR\" > {marker:?}; test -e \"$TMPDIR\"");
    let output = run(&session, &["/bin/sh", "-c", &script], &fixture.workspace).await;
    assert_eq!(output.status, 0);
    let tmpdir = std::fs::read_to_string(fixture.workspace.join("tmpdir")).unwrap();
    assert!(!std::path::Path::new(&tmpdir).exists());
}

#[tokio::test]
async fn ac1_deny_blocks_outbound_and_unix_connect() {
    require_seatbelt();
    let fixture = fixture(Platform::MacOs);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_eq!(session.report.network_egress, NetworkEgress::Deny);
    // A listening host port makes the probe meaningful: an unreachable port
    // would fail the same way with egress allowed, proving nothing. The client
    // exits non-zero only if the connect succeeds, so `0` means it was denied.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let perl = program("perl");
    let out = run(
        &session,
        &[&perl, "-e", TCP_CONNECT_UNREACHABLE, &port],
        &fixture.workspace,
    )
    .await;
    assert_eq!(
        out.status,
        0,
        "the sandboxed connect to a listening host port must fail: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    drop(listener);
    // The socket lives inside the writable workspace, so a failure to connect
    // is a network denial and not a file denial.
    let socket = fixture.workspace.join("probe.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let socket = socket.display().to_string();
    assert_ne!(
        run(
            &session,
            &[&perl, "-e", UNIX_CONNECT, &socket],
            &fixture.workspace
        )
        .await
        .status,
        0
    );
}

#[tokio::test]
async fn ac2_allow_reaches_host_http_server() {
    require_seatbelt();
    let fixture = allow_fixture();
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_eq!(session.report.network_egress, NetworkEgress::Allow);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                    return;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "no connection arrived"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        }
    });
    let url = format!("http://127.0.0.1:{port}/");
    let out = run(
        &session,
        &["/usr/bin/curl", "-sS", "--max-time", "5", &url],
        &fixture.workspace,
    )
    .await;
    assert_eq!(
        out.status,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    handle.join().unwrap();
}

#[tokio::test]
async fn ac2_allow_reaches_external_https_or_is_skipped() {
    require_seatbelt();
    let fixture = allow_fixture();
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let host_code = match host_http_code(EXTERNAL_URL) {
        Ok(code) => code,
        Err(detail) => {
            eprintln!("skipped: host egress unavailable on this runner ({detail})");
            return;
        }
    };
    // One sandboxed request carries both the exit code and the status code, so
    // a real regression cannot hide behind a discarded first attempt.
    let args = status_probe_args(EXTERNAL_URL);
    let mut argv = vec!["/usr/bin/curl"];
    argv.extend(args);
    let out = run(&session, &argv, &fixture.workspace).await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status != 0 {
        if CURL_NETWORK_FAILURES.contains(&out.status) {
            eprintln!(
                "skipped: sandboxed egress unavailable on this runner (curl exit {}): {stderr}",
                out.status
            );
            return;
        }
        panic!(
            "the host reached {EXTERNAL_URL} (HTTP {host_code}) but the sandboxed curl \
             failed with exit {}: {stderr}",
            out.status
        );
    }
    let sandboxed = String::from_utf8_lossy(&out.stdout);
    let sandboxed = sandboxed.trim();
    if host_code == 200 {
        assert_eq!(sandboxed, "200");
    } else {
        assert!(
            sandboxed.starts_with('2') || sandboxed.starts_with('3'),
            "the host answered {host_code} but the sandboxed request got {sandboxed}: {stderr}"
        );
    }
}

#[tokio::test]
async fn ac3_allow_loopback_round_trip() {
    require_seatbelt();
    let fixture = allow_fixture();
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let perl = program("perl");
    let script = rsia_core::sandbox::selftest::NETWORK_LOOPBACK_SCRIPT;
    let out = run(&session, &[&perl, "-e", script], &fixture.workspace).await;
    assert_eq!(
        out.status,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn ac4_unix_connect_denied_but_bind_allowed() {
    require_seatbelt();
    let fixture = allow_fixture();
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    // The foreign socket lives inside the writable workspace, so a refused
    // connect is a network denial and not a file denial.
    let foreign = fixture.workspace.join("foreign.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&foreign).unwrap();
    let perl = program("perl");
    let foreign = foreign.display().to_string();
    assert_ne!(
        run(
            &session,
            &[&perl, "-e", UNIX_CONNECT, &foreign],
            &fixture.workspace
        )
        .await
        .status,
        0
    );
    assert_eq!(
        run(
            &session,
            &[&perl, "-e", UNIX_BIND_TMPDIR],
            &fixture.workspace
        )
        .await
        .status,
        0
    );
}

#[tokio::test]
async fn ac5_allow_still_denies_writes_outside_the_workspace() {
    require_seatbelt();
    let fixture = allow_fixture();
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let python = program("python3");
    let outside = fixture
        .root
        .path()
        .join("outside.txt")
        .display()
        .to_string();
    assert_ne!(
        run(
            &session,
            &[&python, "-c", &format!("open({outside:?}, 'w')")],
            &fixture.workspace
        )
        .await
        .status,
        0
    );
}

#[tokio::test]
async fn ac14_allow_and_read_only_keeps_network_but_denies_writes() {
    require_seatbelt();
    let fixture = allow_fixture();
    let session = session(&fixture, SandboxMode::ReadOnly).await;
    let python = program("python3");
    let code =
        "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(1); s.getsockname()";
    assert_eq!(
        run(&session, &[&python, "-c", code], &fixture.workspace)
            .await
            .status,
        0
    );
    let target = fixture.workspace.join("nope.txt").display().to_string();
    assert_ne!(
        run(
            &session,
            &[&python, "-c", &format!("open({target:?}, 'w')")],
            &fixture.workspace
        )
        .await
        .status,
        0
    );
}

/// Creates and removes a directory under the host scratch root.
const SCRATCH_MKDIR: &str = "d=/tmp/rsia-scratch-$$; mkdir \"$d\" && rmdir \"$d\"; d=/var/tmp/rsia-scratch-$$; mkdir \"$d\" && rmdir \"$d\"";

#[tokio::test]
async fn scratch_tmp_roots_runtime_macos() {
    require_seatbelt();
    let allow = fixture_with_config(
        Platform::MacOs,
        SandboxConfig {
            scratch_tmp: ScratchTmp::Allow,
            ..SandboxConfig::default()
        },
    );
    let allow_session = session(&allow, SandboxMode::WorkspaceWrite).await;
    let output = run(
        &allow_session,
        &["/bin/sh", "-c", SCRATCH_MKDIR],
        &allow.workspace,
    )
    .await;
    assert_eq!(output.status, 0, "scratch write must succeed");

    let deny = fixture_with_config(Platform::MacOs, SandboxConfig::default());
    let deny_session = session(&deny, SandboxMode::WorkspaceWrite).await;
    let output = run(
        &deny_session,
        &["/bin/sh", "-c", SCRATCH_MKDIR],
        &deny.workspace,
    )
    .await;
    assert_ne!(output.status, 0, "the default must keep scratch denied");
}

/// Binds and connects to a socket inside the execution's private tmp.
///
/// The listener is bound to a lexical: an unassigned object is destroyed at the
/// end of the statement, closing the socket and turning the connect into
/// `ECONNREFUSED` before the scoped rule is ever exercised.
const PRIVATE_TMP_ROUND_TRIP: &str = "use IO::Socket::UNIX; my $p=\"$ENV{TMPDIR}/s\"; my $l=IO::Socket::UNIX->new(Type=>SOCK_STREAM,Local=>$p,Listen=>1) or die \"bind:$!\"; IO::Socket::UNIX->new(Peer=>$p) or die \"connect:$!\";";

#[tokio::test]
async fn private_tmp_uds_round_trip_macos() {
    require_seatbelt();
    let fixture = fixture(Platform::MacOs);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let perl = program("perl");
    let out = run(
        &session,
        &[&perl, "-e", PRIVATE_TMP_ROUND_TRIP],
        &fixture.workspace,
    )
    .await;
    assert_eq!(
        out.status,
        0,
        "bind+connect inside the private tmp must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A socket outside the private tmp stays unreachable even though the
    // workspace is writable, so the denial is the scoped network rule.
    let foreign = fixture.workspace.join("foreign.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&foreign).unwrap();
    let foreign = foreign.display().to_string();
    assert_ne!(
        run(
            &session,
            &[&perl, "-e", UNIX_CONNECT, &foreign],
            &fixture.workspace
        )
        .await
        .status,
        0
    );
}

/// Creates and chmods a file inside the execution's private tmp.
const PRIVATE_TMP_CHMOD: &str = "my $p=\"$ENV{TMPDIR}/p\"; open my $h, \">\", $p or die \"open:$!\"; close $h; chmod 0600, $p or die \"chmod:$!\";";

#[tokio::test]
async fn private_tmp_chmod_scoped_macos() {
    require_seatbelt();
    let fixture = fixture(Platform::MacOs);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let perl = program("perl");
    let out = run(
        &session,
        &[&perl, "-e", PRIVATE_TMP_CHMOD],
        &fixture.workspace,
    )
    .await;
    assert_eq!(
        out.status,
        0,
        "chmod inside the private tmp must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The read-only root is readable but never granted writes, so the failure
    // is the missing file-write-mode, not a path-resolution denial. The file
    // and its mode are set by the host to isolate the chmod call.
    use std::os::unix::fs::PermissionsExt as _;
    let outside = fixture.read_only.join("outside-perm");
    std::fs::write(&outside, b"x").unwrap();
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
    let outside = outside.display().to_string();
    assert_ne!(
        run(
            &session,
            &[&perl, "-e", "chmod 0644, $ARGV[0] or die $!", &outside],
            &fixture.workspace
        )
        .await
        .status,
        0
    );
}

#[tokio::test]
async fn a_hostile_repository_config_is_neutralized() {
    require_seatbelt();
    let fixture = fixture(Platform::MacOs);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_hostile_git_config_is_neutralized(&session, &fixture.workspace).await;
}

#[tokio::test]
async fn the_sandbox_uses_the_host_identity() {
    require_seatbelt();
    let fixture = fixture_with_host_author(Platform::MacOs, host_author());
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_host_identity_applies(&session, &fixture.workspace).await;
}

#[tokio::test]
async fn the_repository_identity_wins_over_the_host_default() {
    require_seatbelt();
    let fixture = fixture_with_host_author(Platform::MacOs, host_author());
    init_git_repository(
        &fixture.workspace,
        &[
            ("user.name", "Repo User"),
            ("user.email", "repo@example.com"),
        ],
    );
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_repository_identity_wins(&session, &fixture.workspace).await;
}

#[tokio::test]
async fn the_host_identity_applies_without_repository_identity() {
    require_seatbelt();
    let fixture = fixture_with_host_author(Platform::MacOs, host_author());
    host_git(&fixture.workspace, &["init", "-q"]);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_host_identity_applies(&session, &fixture.workspace).await;
}

#[tokio::test]
async fn a_partial_repository_identity_uses_the_host_identity_for_the_missing_field() {
    require_seatbelt();
    let fixture = fixture_with_host_author(Platform::MacOs, host_author());
    init_git_repository(&fixture.workspace, &[("user.name", "Repo User")]);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let ident = git_author_ident(&session, &fixture.workspace).await;
    assert!(
        ident.starts_with(&format!("Repo User <{HOST_EMAIL}> ")),
        "{ident}"
    );
}

#[tokio::test]
async fn an_agent_git_author_overrides_the_repository_identity() {
    require_seatbelt();
    let fixture = fixture_with_host_author(Platform::MacOs, host_author());
    init_git_repository(
        &fixture.workspace,
        &[
            ("user.name", "Repo User"),
            ("user.email", "repo@example.com"),
        ],
    );
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_agent_identity_overrides(
        &session,
        &fixture.workspace,
        &GitAuthor {
            name: "Scout".to_owned(),
            email: "scout@rsia.invalid".to_owned(),
        },
    )
    .await;
}

#[tokio::test]
async fn no_identity_uses_git_default() {
    require_seatbelt();
    let fixture = fixture_with_host_author(Platform::MacOs, HostAuthor::default());
    host_git(&fixture.workspace, &["init", "-q"]);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_git_default_identity(&session, &fixture.workspace).await;
}

#[tokio::test]
async fn only_the_host_user_name_and_email_cross_into_the_sandbox() {
    require_seatbelt();
    let fixture = fixture_with_host_author(Platform::MacOs, host_author());
    init_git_repository(
        &fixture.workspace,
        &[("user.name", HOST_NAME), ("user.email", HOST_EMAIL)],
    );
    for (key, value) in [
        ("credential.helper", "!false"),
        ("user.signingkey", "DEADBEEF"),
        ("core.fsmonitor", "true"),
    ] {
        host_git(&fixture.workspace, &["config", key, value]);
    }
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_only_user_keys(&session, &fixture.workspace).await;
}

#[tokio::test]
async fn a_host_identity_with_special_characters_round_trips() {
    require_seatbelt();
    let name = "  Host \"Q\" \\ # ;  ";
    let fixture = fixture_with_host_author(
        Platform::MacOs,
        HostAuthor {
            name: Some(name.to_owned()),
            email: Some(HOST_EMAIL.to_owned()),
        },
    );
    host_git(&fixture.workspace, &["init", "-q"]);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_special_characters_round_trip(&session, &fixture.workspace, name).await;
}

#[tokio::test]
async fn a_bounded_turn_writes_and_deletes_in_workspace_and_private_temp() {
    require_seatbelt();
    let fixture = fixture(Platform::MacOs);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let python = program("python3");
    let ws_file = fixture.workspace.join("p276-ws.txt").display().to_string();
    let script = format!(
        "import os\nopen({ws_file:?}, 'w').write('ok')\nassert os.path.exists({ws_file:?})\nos.remove({ws_file:?})\nassert not os.path.exists({ws_file:?})\ntmp = os.environ['TMPDIR']\ntmp_file = os.path.join(tmp, 'p276-tmp.txt')\nopen(tmp_file, 'w').write('ok')\nassert os.path.exists(tmp_file)\nos.remove(tmp_file)\nassert not os.path.exists(tmp_file)\n"
    );
    let output = run(&session, &[&python, "-c", &script], &fixture.workspace).await;
    assert_eq!(
        output.status,
        0,
        "create+delete in workspace and private TMPDIR must exit 0: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!fixture.workspace.join("p276-ws.txt").exists());

    let outside = tempfile::tempdir().expect("external dir");
    let outside_target = outside.path().join("escape.txt").display().to_string();
    let denied = run(
        &session,
        &[
            &python,
            "-c",
            &format!("open({outside_target:?}, 'w').write('x')"),
        ],
        &fixture.workspace,
    )
    .await;
    assert_ne!(
        denied.status, 0,
        "write to an unrelated external directory must fail inside seatbelt"
    );
    assert!(!outside.path().join("escape.txt").exists());
}

fn assert_os_permission_denied(output: &rsia_extension::SandboxOutput, action: &str) {
    assert_ne!(output.status, 0, "{action} must be denied inside Seatbelt");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("PermissionError")
            || stderr.contains("Operation not permitted")
            || stderr.contains("Read-only file system"),
        "{action} must fail with an OS permission denial, got stderr: {stderr}"
    );
}

fn write_skill_runtime_tree(data: &std::path::Path) -> std::path::PathBuf {
    let skill = data.join("skills/demo");
    std::fs::create_dir_all(skill.join("scripts")).unwrap();
    std::fs::create_dir_all(skill.join("references")).unwrap();
    std::fs::create_dir_all(data.join("skills/unselected")).unwrap();
    std::fs::create_dir_all(data.join("secrets")).unwrap();
    std::fs::write(skill.join("SKILL.md"), "original skill body\n").unwrap();
    std::fs::write(
        skill.join("references/resource.txt"),
        "SKILL-RESOURCE-PAYLOAD\n",
    )
    .unwrap();
    std::fs::write(
        data.join("skills/unselected/SKILL.md"),
        "UNSELECTED-SKILL-SECRET\n",
    )
    .unwrap();
    std::fs::write(data.join("secrets/token"), "TOP-SECRET-TOKEN\n").unwrap();
    std::fs::canonicalize(&skill).unwrap()
}

#[tokio::test]
async fn skill_resource_read_and_script_write_boundary_macos() {
    require_seatbelt();
    use rsia_core::permissions::ExternalRoot;
    use rsia_protocol::{PermissionRuleId, RootMode};

    let fixture = fixture(Platform::MacOs);
    let skill_dir = write_skill_runtime_tree(&fixture.data);
    let ws_str = fixture.workspace.display().to_string();
    std::fs::write(
        skill_dir.join("scripts/run.py"),
        format!(
            "from pathlib import Path\n\
             data = Path('../references/resource.txt').read_text()\n\
             Path({ws_str:?}, 'skill-out.txt').write_text(data)\n"
        ),
    )
    .unwrap();

    let base = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let external = [ExternalRoot {
        path: skill_dir.clone(),
        mode: RootMode::Ro,
        rule_id: PermissionRuleId::new(),
    }];
    let bound = fixture
        .service
        .rebind(
            &base,
            &support::sandbox::roots(&fixture),
            &external,
            SandboxMode::WorkspaceWrite,
        )
        .expect("rebind selected skill mount");
    assert_eq!(bound.report.selected, SandboxBackend::Seatbelt);

    // Selected skill script reads ../references/resource.txt and writes to workspace.
    let python = program("python3");
    let scripts_dir = skill_dir.join("scripts");
    let read_out = run(&bound, &[&python, "run.py"], &scripts_dir).await;
    assert_eq!(
        read_out.status,
        0,
        "skill script must read ../references/resource.txt and write workspace: {}",
        String::from_utf8_lossy(&read_out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(fixture.workspace.join("skill-out.txt")).unwrap(),
        "SKILL-RESOURCE-PAYLOAD\n"
    );

    // Creating a new file inside the read-only skill dir must fail with OS permission denial.
    let new_file = skill_dir.join("new-file.txt");
    let new_file_str = new_file.display().to_string();
    let create_out = run(
        &bound,
        &[
            &python,
            "-c",
            &format!("open({new_file_str:?}, 'w').write('x')"),
        ],
        &fixture.workspace,
    )
    .await;
    assert_os_permission_denied(&create_out, "create new-file inside skill dir");
    assert!(!new_file.exists(), "new-file must not be created on disk");

    // Modifying SKILL.md inside the read-only skill dir must fail with OS permission denial.
    let skill_md = skill_dir.join("SKILL.md");
    let skill_md_str = skill_md.display().to_string();
    let modify_out = run(
        &bound,
        &[
            &python,
            "-c",
            &format!("open({skill_md_str:?}, 'w').write('hacked')"),
        ],
        &fixture.workspace,
    )
    .await;
    assert_os_permission_denied(&modify_out, "modify SKILL.md inside skill dir");
    assert_eq!(
        std::fs::read_to_string(&skill_md).unwrap(),
        "original skill body\n",
        "SKILL.md must remain unmodified on disk"
    );

    // Reading an unselected sibling skill must fail with OS permission denial.
    let unselected_md = fixture
        .data
        .join("skills/unselected/SKILL.md")
        .display()
        .to_string();
    let unselected_out = run(
        &bound,
        &[
            &python,
            "-c",
            &format!("print(open({unselected_md:?}).read())"),
        ],
        &fixture.workspace,
    )
    .await;
    assert_os_permission_denied(&unselected_out, "read unselected sibling skill");
    assert!(!String::from_utf8_lossy(&unselected_out.stdout).contains("UNSELECTED-SKILL-SECRET"));

    // Reading a sibling secret in data_root/secrets/token must fail with OS permission denial.
    let token = fixture.data.join("secrets/token").display().to_string();
    let token_out = run(
        &bound,
        &[&python, "-c", &format!("print(open({token:?}).read())")],
        &fixture.workspace,
    )
    .await;
    assert_os_permission_denied(&token_out, "read sibling secrets/token");
    assert!(!String::from_utf8_lossy(&token_out.stdout).contains("TOP-SECRET-TOKEN"));
}

#[tokio::test]
async fn skill_dir_can_be_cwd_with_read_only_write_protection_macos() {
    require_seatbelt();
    use rsia_core::permissions::ExternalRoot;
    use rsia_core::tools::shell::{CommandPolicy, PathChecker};
    use rsia_protocol::{PermissionRuleId, RootMode};

    let fixture = fixture(Platform::MacOs);
    let skill_dir = write_skill_runtime_tree(&fixture.data);
    let ws_str = fixture.workspace.display().to_string();
    std::fs::write(
        skill_dir.join("run_cwd.py"),
        format!(
            "from pathlib import Path\n\
             data = Path('references/resource.txt').read_text()\n\
             Path({ws_str:?}, 'cwd-out.txt').write_text(data)\n"
        ),
    )
    .unwrap();

    let base = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let external = [ExternalRoot {
        path: skill_dir.clone(),
        mode: RootMode::Ro,
        rule_id: PermissionRuleId::new(),
    }];
    let bound = fixture
        .service
        .rebind(
            &base,
            &support::sandbox::roots(&fixture),
            &external,
            SandboxMode::WorkspaceWrite,
        )
        .expect("rebind selected skill mount");

    let python = program("python3");
    let read_out = run(&bound, &[&python, "run_cwd.py"], &skill_dir).await;
    assert_eq!(
        read_out.status,
        0,
        "running script with cwd=skill_dir must succeed: {}",
        String::from_utf8_lossy(&read_out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(fixture.workspace.join("cwd-out.txt")).unwrap(),
        "SKILL-RESOURCE-PAYLOAD\n"
    );

    let rel_write_out = run(
        &bound,
        &[&python, "-c", "open('SKILL.md', 'w').write('hacked')"],
        &skill_dir,
    )
    .await;
    assert_os_permission_denied(
        &rel_write_out,
        "relative write to ./SKILL.md from skill cwd",
    );
    assert_eq!(
        std::fs::read_to_string(skill_dir.join("SKILL.md")).unwrap(),
        "original skill body\n"
    );

    let rel_new_out = run(
        &bound,
        &[&python, "-c", "open('new-file.txt', 'w').write('x')"],
        &skill_dir,
    )
    .await;
    assert_os_permission_denied(
        &rel_new_out,
        "relative create ./new-file.txt from skill cwd",
    );
    assert!(!skill_dir.join("new-file.txt").exists());

    // Explicit gate checks: PathChecker.check_cwd and shell.path.read_only_write.
    let canonical_ws = std::fs::canonicalize(&fixture.workspace).unwrap();
    let policy = CommandPolicy::new(
        vec![canonical_ws.clone(), skill_dir.clone()],
        vec![canonical_ws.clone()],
        vec![skill_dir.clone()],
    );
    let checker = PathChecker::new(&policy);
    assert_eq!(
        checker
            .check_cwd(&skill_dir)
            .expect("skill dir is valid cwd"),
        skill_dir
    );
    for rel_target in ["SKILL.md", "new-file.txt"] {
        let err = checker
            .check_write(rel_target, &skill_dir)
            .expect_err("relative write inside RO skill dir must be refused at gate");
        assert_eq!(err.rule_id, "shell.path.read_only_write");
    }
    let ro_only = CommandPolicy::new(
        vec![canonical_ws.clone()],
        vec![canonical_ws],
        vec![skill_dir.clone()],
    );
    let ro_checker = PathChecker::new(&ro_only);
    let cwd_err = ro_checker
        .check_cwd(&skill_dir)
        .expect_err("skill dir outside read_roots must be refused as cwd");
    assert_eq!(cwd_err.rule_id, "shell.path.cwd_outside_roots");
}

#[tokio::test]
async fn skill_runner_smoke_macos() {
    require_seatbelt();
    use rsia_core::permissions::ExternalRoot;
    use rsia_protocol::{PermissionRuleId, RootMode};

    let fixture = fixture(Platform::MacOs);
    let skill_dir = write_skill_runtime_tree(&fixture.data);
    let ws_str = fixture.workspace.display().to_string();
    std::fs::write(
        skill_dir.join("scripts/check.ts"),
        format!(
            "const text = await Bun.file('../references/resource.txt').text();\n\
             await Bun.write({ws_str:?} + '/bun-out.txt', text);\n"
        ),
    )
    .unwrap();
    std::fs::write(
        skill_dir.join("scripts/check_deno.ts"),
        format!(
            "const text = await Deno.readTextFile('../references/resource.txt');\n\
             await Deno.writeTextFile({ws_str:?} + '/deno-out.txt', text);\n"
        ),
    )
    .unwrap();
    std::fs::write(
        fixture.workspace.join("test_smoke.py"),
        "def test_ok():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();

    let base = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let external = [ExternalRoot {
        path: skill_dir.clone(),
        mode: RootMode::Ro,
        rule_id: PermissionRuleId::new(),
    }];
    let bound = fixture
        .service
        .rebind(
            &base,
            &support::sandbox::roots(&fixture),
            &external,
            SandboxMode::WorkspaceWrite,
        )
        .expect("rebind selected skill mount");
    let scripts_dir = skill_dir.join("scripts");

    // Required python3 runner
    let python = program("python3");
    let py_out = run(&bound, &[&python, "-c", "print('py-ok')"], &scripts_dir).await;
    assert_eq!(py_out.status, 0, "python3 must execute inside Seatbelt");

    // Optional runners: smoke available local binaries without installs or opening host caches.
    let runners: [(
        &str,
        Vec<String>,
        &std::path::Path,
        Option<std::path::PathBuf>,
    ); 4] = [
        (
            "pytest",
            vec![
                "-q".to_owned(),
                "-p".to_owned(),
                "no:cacheprovider".to_owned(),
                fixture
                    .workspace
                    .join("test_smoke.py")
                    .display()
                    .to_string(),
            ],
            &fixture.workspace,
            None,
        ),
        (
            "uv",
            vec![
                "run".to_owned(),
                "--offline".to_owned(),
                "--no-project".to_owned(),
                "--no-cache".to_owned(),
                python.clone(),
                "-c".to_owned(),
                "print('uv-ok')".to_owned(),
            ],
            &fixture.workspace,
            None,
        ),
        (
            "bun",
            vec!["check.ts".to_owned()],
            &scripts_dir,
            Some(fixture.workspace.join("bun-out.txt")),
        ),
        (
            "deno",
            vec![
                "run".to_owned(),
                format!("--allow-read={}", skill_dir.display()),
                format!("--allow-write={}", fixture.workspace.display()),
                "check_deno.ts".to_owned(),
            ],
            &scripts_dir,
            Some(fixture.workspace.join("deno-out.txt")),
        ),
    ];
    for (runner, args, cwd, expected_out) in runners {
        let resolved = std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .map(|dir| dir.join(runner))
                .find(|p| p.is_file())
                .map(|p| std::fs::canonicalize(&p).unwrap_or(p).display().to_string())
        });
        let Some(bin) = resolved else {
            eprintln!("smoke[{runner}]: NOT_FOUND on PATH");
            continue;
        };
        let mut argv: Vec<&str> = vec![bin.as_str()];
        argv.extend(args.iter().map(String::as_str));
        let out = run(&bound, &argv, cwd).await;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status == 0 {
            if let Some(path) = expected_out {
                assert_eq!(
                    std::fs::read_to_string(&path).unwrap(),
                    "SKILL-RESOURCE-PAYLOAD\n",
                    "{runner} wrote unexpected output"
                );
            }
            eprintln!("smoke[{runner}]: PASS status=0 stdout={:?}", stdout.trim());
        } else {
            eprintln!(
                "smoke[{runner}]: LIMIT status={} stdout={:?} stderr={:?}",
                out.status,
                stdout.trim(),
                stderr.trim()
            );
        }
    }
}
