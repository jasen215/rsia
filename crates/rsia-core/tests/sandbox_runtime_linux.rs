#![allow(dead_code, unused_imports)]
#![cfg(target_os = "linux")]
#[path = "rsia_core_suite/support/mod.rs"]
mod support;

use rsia_core::sandbox::SandboxBackend;
use rsia_core::sandbox::{HostAuthor, Platform};
use rsia_core::tools::shell::ExecutorAudit;
use rsia_extension::GitAuthor;
use rsia_protocol::{SandboxMode, SessionId, TurnId};
use support::sandbox::{
    HOST_EMAIL, HOST_NAME, assert_agent_identity_overrides, assert_git_default_identity,
    assert_host_identity_applies, assert_hostile_git_config_is_neutralized, assert_no_denial_copy,
    assert_only_user_keys, assert_repository_identity_wins, assert_special_characters_round_trip,
    fixture, fixture_with_config, fixture_with_host_author, git_author_ident, git_program,
    host_author, host_git, init_git_repository, program, roots, run, session, try_run, unsandboxed,
};

/// A config that permits network egress; every other field is the default.
fn allow_egress_config() -> rsia_core::sandbox::SandboxConfig {
    rsia_core::sandbox::SandboxConfig {
        network_egress: rsia_core::sandbox::NetworkEgress::Allow,
        ..rsia_core::sandbox::SandboxConfig::default()
    }
}

fn require_bwrap() {
    if std::process::Command::new("/usr/bin/bwrap")
        .arg("--version")
        .output()
        .is_err()
    {
        panic!("bubblewrap is required for Linux sandbox acceptance tests; install bubblewrap");
    }
}

#[tokio::test]
async fn ac18_linux_selects_bubblewrap() {
    require_bwrap();
    let fixture = fixture(rsia_core::sandbox::Platform::Linux);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_eq!(session.report.selected, SandboxBackend::Bubblewrap);
    assert_eq!(
        session.report.enforcement,
        rsia_extension::SandboxEnforcement::Full
    );
}

#[tokio::test]
async fn ac8_python_and_node_run() {
    require_bwrap();
    let fixture = fixture(rsia_core::sandbox::Platform::Linux);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let python = program("python3");
    let node = program("node");
    assert_eq!(
        run(&session, &[&python, "-c", "print(1)"], &fixture.workspace)
            .await
            .status,
        0
    );
    assert_eq!(
        run(&session, &[&node, "-e", "1"], &fixture.workspace)
            .await
            .status,
        0
    );
}

#[tokio::test]
async fn an_interpreter_writes_its_workspace_and_private_temp() {
    require_bwrap();
    let fixture = fixture(rsia_core::sandbox::Platform::Linux);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let python = program("python3");
    let written = fixture.workspace.join("written-by-python");
    let script = format!(
        "import os\ntmp = os.environ['TMPDIR']\nassert tmp == os.environ['TMP'] == os.environ['TEMP'], tmp\nassert tmp == '/tmp/rsia-exec', tmp\nfor key in ('TMPDIR', 'TMP', 'TEMP'):\n    path = os.path.join(tmp, key)\n    open(path, 'w').write(key)\n    assert os.path.exists(path)\nopen({written:?}, 'w').write('ok')\n",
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
async fn ac10_read_only_root_write_fails_and_write_root_succeeds() {
    require_bwrap();
    let fixture = fixture(rsia_core::sandbox::Platform::Linux);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let python = program("python3");
    let ro = fixture.read_only.join("x").display().to_string();
    let rw = fixture.workspace.join("x").display().to_string();
    let denied = run(
        &session,
        &[&python, "-c", &format!("open({ro:?}, 'w')")],
        &fixture.workspace,
    )
    .await;
    assert_ne!(denied.status, 0, "a read_only root must not be writable");
    let allowed = run(
        &session,
        &[&python, "-c", &format!("open({rw:?}, 'w')")],
        &fixture.workspace,
    )
    .await;
    assert_eq!(allowed.status, 0, "a read_write root must be writable");
}

#[tokio::test]
async fn ac15_tmpdir_is_private_and_removed() {
    require_bwrap();
    let fixture = fixture(rsia_core::sandbox::Platform::Linux);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let marker = fixture.workspace.join("tmpdir").display().to_string();
    let script = format!(
        "printf '%s' \"$TMPDIR\" > {marker:?}; touch \"$TMPDIR/inside\"; test -e \"$TMPDIR/inside\""
    );
    let output = run(&session, &["/bin/sh", "-c", &script], &fixture.workspace).await;
    assert_eq!(output.status, 0);
    let tmpdir = std::fs::read_to_string(fixture.workspace.join("tmpdir")).unwrap();
    assert!(
        !std::path::Path::new(&tmpdir).exists(),
        "the private TMPDIR must be deleted"
    );
    let host = fixture.root.path().join("host-tmp-canary");
    // The host temp root is the masked workspace parent, so the touch may
    // succeed inside the sandbox's private tmpfs. The mandate is that no host
    // file appears.
    run(
        &session,
        &["/bin/sh", "-c", &format!("touch {host:?}")],
        &fixture.workspace,
    )
    .await;
    assert!(
        !host.exists(),
        "a sandbox write must not create a host file"
    );
}

#[tokio::test]
async fn ac14_symlink_hardlink_and_dotdot_escape_fail() {
    require_bwrap();
    let fixture = fixture(rsia_core::sandbox::Platform::Linux);
    let python = program("python3");
    let outside = fixture.root.path().join("outside");
    std::fs::write(&outside, b"host").unwrap();
    std::os::unix::fs::symlink(&outside, fixture.workspace.join("link")).unwrap();
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let link_write = fixture.workspace.join("link").display().to_string();
    // The workspace parent is a private tmpfs, so creating through the link may
    // succeed inside the sandbox. The guarantee is that the host file is
    // untouched, never that the syscall returns an error.
    run(
        &session,
        &[&python, "-c", &format!("open({link_write:?}, 'a')")],
        &fixture.workspace,
    )
    .await;
    assert_eq!(
        std::fs::read(&outside).unwrap(),
        b"host",
        "a sandbox write through a symlink must never reach the host file"
    );
    let dotdot = fixture.workspace.join("../outside").display().to_string();
    run(
        &session,
        &[&python, "-c", &format!("open({dotdot:?}, 'a')")],
        &fixture.workspace,
    )
    .await;
    assert_eq!(
        std::fs::read(&outside).unwrap(),
        b"host",
        "a sandbox write through `..` must never reach the host file"
    );
    let target = outside.display().to_string();
    let hard = fixture.workspace.join("hard").display().to_string();
    assert_ne!(
        run(&session, &["/bin/ln", &target, &hard], &fixture.workspace)
            .await
            .status,
        0
    );
    assert!(!fixture.workspace.join("hard").exists());
    assert_eq!(
        unsandboxed(
            &[&python, "-c", &format!("open({link_write:?}, 'a')")],
            &fixture.workspace
        )
        .await,
        0
    );
}

#[tokio::test]
async fn ac16_environment_and_socket_sanitized() {
    require_bwrap();
    let fixture = fixture(rsia_core::sandbox::Platform::Linux);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let output = support::sandbox::run_with_env(
        &session,
        &["/usr/bin/env"],
        &fixture.workspace,
        &[
            ("SSH_AUTH_SOCK", "/tmp/agent.sock"),
            ("DOCKER_HOST", "unix:///var/run/docker.sock"),
        ],
    )
    .await;
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!text.contains("SSH_AUTH_SOCK"));
    assert!(!text.contains("DOCKER_HOST"));
    let socket = fixture.data.join("run/daemon.sock");
    assert_ne!(
        run(
            &session,
            &["/bin/cat", socket.to_str().unwrap()],
            &fixture.workspace
        )
        .await
        .status,
        0
    );
}

#[tokio::test]
async fn ac6_ac7_kernel_and_subprocess_cannot_read_denied() {
    require_bwrap();
    let fixture = fixture(rsia_core::sandbox::Platform::Linux);
    let python = program("python3");
    let secret = fixture.root.path().join("secret");
    std::fs::write(&secret, b"top").unwrap();
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let path = secret.display().to_string();
    let ctypes = format!(
        "import ctypes; libc=ctypes.CDLL(None); raise SystemExit(0 if libc.open({path:?}.encode(),0)>=0 else 1)"
    );
    assert_ne!(
        run(&session, &[&python, "-c", &ctypes], &fixture.workspace)
            .await
            .status,
        0
    );
    let subprocess =
        format!("import subprocess,sys; sys.exit(subprocess.call(['/bin/cat',{path:?}]))");
    assert_ne!(
        run(&session, &[&python, "-c", &subprocess], &fixture.workspace)
            .await
            .status,
        0
    );
    // The child process itself is created; only the read fails (AC-7).
    let child_ok =
        format!("{python} -c 'import subprocess,sys; sys.exit(subprocess.call([\"/bin/true\"]))'");
    assert_eq!(
        run(&session, &["/bin/sh", "-c", &child_ok], &fixture.workspace)
            .await
            .status,
        0
    );
    // The same syscall succeeds when the path is inside an allowed root (AC-6).
    let allowed = fixture.workspace.join("allowed");
    std::fs::write(&allowed, b"ok").unwrap();
    let allowed_path = allowed.display().to_string();
    let allowed_ctypes = format!(
        "import ctypes; libc=ctypes.CDLL(None); raise SystemExit(0 if libc.open({allowed_path:?}.encode(),0)>=0 else 1)"
    );
    assert_eq!(
        run(
            &session,
            &[&python, "-c", &allowed_ctypes],
            &fixture.workspace
        )
        .await
        .status,
        0
    );
}

#[tokio::test]
async fn ac9_version_manager_interpreter_runs() {
    require_bwrap();
    let fixture = fixture(rsia_core::sandbox::Platform::Linux);
    let python = program("python3");
    let pyenv = fixture.root.path().join("pyenv/versions/3.12/bin");
    std::fs::create_dir_all(&pyenv).unwrap();
    std::os::unix::fs::symlink(&python, pyenv.join("python3")).unwrap();
    let env = std::sync::Arc::new(rsia_core::sandbox::MapEnv::from_pairs(
        fixture.root.path().join("home"),
        vec![("PYENV_ROOT".to_owned(), fixture.root.path().join("pyenv"))],
    ));
    let service = rsia_core::sandbox::SandboxService::for_test_with_env(
        rsia_core::sandbox::SandboxConfig::default(),
        rsia_core::sandbox::SandboxPaths {
            data_root: fixture.data.clone(),
            socket: fixture.data.join("run/daemon.sock"),
        },
        rsia_core::sandbox::PlatformInfo {
            platform: rsia_core::sandbox::Platform::Linux,
            kernel: None,
            os: "linux".into(),
            container: None,
        },
        env,
    );
    let session = service
        .prepare(&roots(&fixture), SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    let interpreter = pyenv.join("python3");
    assert_eq!(
        run(
            &session,
            &[interpreter.to_str().unwrap(), "-c", "print(1)"],
            &fixture.workspace
        )
        .await
        .status,
        0
    );
}

#[tokio::test]
async fn ac20_negative_controls_allow_the_same_operations_without_a_sandbox() {
    require_bwrap();
    let fixture = fixture(rsia_core::sandbox::Platform::Linux);
    let python = program("python3");
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let ro = fixture.read_only.join("x").display().to_string();
    let command = format!("open({ro:?}, 'w')");
    assert_ne!(
        run(&session, &[&python, "-c", &command], &fixture.workspace)
            .await
            .status,
        0
    );
    assert_eq!(
        unsandboxed(&[&python, "-c", &command], &fixture.workspace).await,
        0
    );
    // A missing payload means the launcher never ran the command: that is a
    // runner fault, not a normal non-zero exit (spec 53 §5).
    assert!(matches!(
        try_run(
            &session,
            &["/bin/definitely-not-a-command"],
            &fixture.workspace
        )
        .await,
        Err(rsia_extension::SandboxError::SandboxUnavailable)
    ));
}

#[tokio::test]
async fn ac17_missing_userns_rejects_bwrap_and_refuses_shell() {
    let fixture = fixture(rsia_core::sandbox::Platform::Linux);
    // A launcher that always fails like bwrap without unprivileged userns.
    let fake = fixture.root.path().join("fake-bwrap");
    std::fs::write(
        &fake,
        "#!/bin/sh\necho 'bwrap: Creating new namespace failed: Operation not permitted' >&2\nexit 1\n",
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
    let service = rsia_core::sandbox::SandboxService::for_test_with_launcher(
        rsia_core::sandbox::SandboxConfig::default(),
        rsia_core::sandbox::SandboxPaths {
            data_root: fixture.data.clone(),
            socket: fixture.data.join("run/daemon.sock"),
        },
        rsia_core::sandbox::PlatformInfo {
            platform: rsia_core::sandbox::Platform::Linux,
            kernel: None,
            os: "linux".into(),
            container: None,
        },
        fake,
    );
    let session = service
        .prepare(&roots(&fixture), SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    assert_eq!(session.report.selected, SandboxBackend::None);
    assert_eq!(
        session.report.enforcement,
        rsia_extension::SandboxEnforcement::Unavailable
    );
    let refused = rsia_core::tools::shell::SandboxExecutor::new(
        std::sync::Arc::clone(&session.report),
        &rsia_core::sandbox::SandboxConfig::default(),
        SandboxMode::WorkspaceWrite,
        session.sandbox.clone(),
        std::sync::Arc::new(rsia_core::sandbox::NoopAudit),
        ExecutorAudit {
            turn_id: Some(TurnId::new()),
            session_id: SessionId::new(),
            profile: None,
            network_egress_notified: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            proxy_denied_notified: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        },
    );
    assert!(matches!(
        refused,
        Err(rsia_core::tools::shell::ShellError::SandboxUnavailable { .. })
    ));
}

#[tokio::test]
async fn ac1b_the_host_pid_is_absent_inside_the_pid_namespace() {
    require_bwrap();
    let fixture = fixture(rsia_core::sandbox::Platform::Linux);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let host_pid = std::process::id();
    let output = run(
        &session,
        &["/bin/cat", &format!("/proc/{host_pid}/cmdline")],
        &fixture.workspace,
    )
    .await;
    assert_ne!(
        output.status, 0,
        "the host pid must not be reachable through the sandbox /proc"
    );
    // ENOENT proves the pid is absent. EACCES would only prove the read was
    // refused while the host /proc stayed visible, which is the defect this
    // test pins: a later `--ro-bind / /` shadowed the private `/proc`.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("No such file or directory"),
        "expected the host pid to be absent, got: {stderr}"
    );
}

#[tokio::test]
async fn ac1c_dev_null_is_writable() {
    require_bwrap();
    let fixture = fixture(rsia_core::sandbox::Platform::Linux);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let output = run(
        &session,
        &["/bin/sh", "-c", "echo x > /dev/null"],
        &fixture.workspace,
    )
    .await;
    assert_eq!(
        output.status,
        0,
        "the sandbox /dev/null must be writable, not a shadowed host node: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn ac11_allow_keeps_pid_namespace_and_reports_full_process() {
    require_bwrap();
    let fixture = fixture_with_config(rsia_core::sandbox::Platform::Linux, allow_egress_config());
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_eq!(session.report.selected, SandboxBackend::Bubblewrap);
    assert_eq!(
        session.report.network_egress,
        rsia_core::sandbox::NetworkEgress::Allow
    );
    assert_eq!(
        session.report.dimensions.process,
        rsia_core::sandbox::DimensionState::Full
    );
    assert_eq!(
        session.report.dimensions.network,
        rsia_core::sandbox::DimensionState::Unavailable
    );
    assert_eq!(
        session.report.dimensions.sockets,
        rsia_core::sandbox::DimensionState::Unavailable
    );
}

#[tokio::test]
async fn ac12_allow_reaches_loopback_inside_the_sandbox() {
    require_bwrap();
    let fixture = fixture_with_config(rsia_core::sandbox::Platform::Linux, allow_egress_config());
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let python = program("python3");
    let code = "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(1); c=socket.socket(); c.connect(s.getsockname()); a,_=s.accept(); c.send(b'x'); assert a.recv(1)==b'x'";
    assert_eq!(
        run(&session, &[&python, "-c", code], &fixture.workspace)
            .await
            .status,
        0,
        "an allow policy must leave loopback reachable inside the sandbox"
    );
}

#[tokio::test]
async fn ac1_deny_cannot_reach_loopback_inside_the_sandbox() {
    require_bwrap();
    let fixture = fixture(rsia_core::sandbox::Platform::Linux);
    // Reserving an open host port keeps the assertion honest: without a
    // listener, a refused connect also fails when loopback is reachable, so
    // the old `127.0.0.1:9` form passed for the wrong reason. The listener is
    // never accepted from; it exists only to make the port open on the host.
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let python = program("python3");
    let code = format!(
        "import socket\ntry:\n    socket.create_connection(('127.0.0.1', {port}), timeout=1)\nexcept OSError:\n    raise SystemExit(0)\nraise SystemExit(1)"
    );
    assert_eq!(
        run(&session, &[&python, "-c", &code], &fixture.workspace)
            .await
            .status,
        0,
        "a deny policy must keep loopback unreachable inside the sandbox, but the open host port {port} was reachable"
    );
    drop(listener);
}

#[tokio::test]
async fn the_sandbox_uses_the_host_identity() {
    require_bwrap();
    let fixture = fixture_with_host_author(Platform::Linux, host_author());
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_host_identity_applies(&session, &fixture.workspace).await;
}

#[tokio::test]
async fn the_repository_identity_wins_over_the_host_default() {
    require_bwrap();
    let fixture = fixture_with_host_author(Platform::Linux, host_author());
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
    require_bwrap();
    let fixture = fixture_with_host_author(Platform::Linux, host_author());
    host_git(&fixture.workspace, &["init", "-q"]);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_host_identity_applies(&session, &fixture.workspace).await;
}

#[tokio::test]
async fn a_partial_repository_identity_uses_the_host_identity_for_the_missing_field() {
    require_bwrap();
    let fixture = fixture_with_host_author(Platform::Linux, host_author());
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
    require_bwrap();
    let fixture = fixture_with_host_author(Platform::Linux, host_author());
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
    require_bwrap();
    let fixture = fixture_with_host_author(Platform::Linux, HostAuthor::default());
    host_git(&fixture.workspace, &["init", "-q"]);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_git_default_identity(&session, &fixture.workspace).await;
}

#[tokio::test]
async fn only_the_host_user_name_and_email_cross_into_the_sandbox() {
    require_bwrap();
    let fixture = fixture_with_host_author(Platform::Linux, host_author());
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
    require_bwrap();
    let name = "  Host \"Q\" \\ # ;  ";
    let fixture = fixture_with_host_author(
        Platform::Linux,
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
async fn a_hostile_repository_config_is_neutralized() {
    require_bwrap();
    let fixture = fixture(rsia_core::sandbox::Platform::Linux);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    assert_hostile_git_config_is_neutralized(&session, &fixture.workspace).await;
}

#[tokio::test]
async fn a_bounded_turn_writes_and_deletes_in_workspace_and_private_temp() {
    require_bwrap();
    let fixture = fixture(Platform::Linux);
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
        "write to an unrelated external directory must fail inside bubblewrap"
    );
    assert!(!outside.path().join("escape.txt").exists());
}

/// A full-chain protected-write fixture: temp workspace, data root, fake home,
/// posture, writable snapshot, and a handle prepared with `HandleProtected`.
struct ProtectedFixture {
    fixture: support::sandbox::Fixture,
    home: std::path::PathBuf,
    posture: rsia_core::tools::shell::WorkspaceBoundExecution,
    writable: rsia_core::sandbox::writable::EffectiveWritableRoots,
    session: rsia_core::sandbox::SandboxSession,
}

async fn protected_fixture() -> ProtectedFixture {
    protected_fixture_from(support::sandbox::fixture(Platform::Linux)).await
}

async fn protected_fixture_from(fixture: support::sandbox::Fixture) -> ProtectedFixture {
    let home = fixture.root.path().join("home");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), "FAKE-SSH-KEY\n").unwrap();

    let ws_roots = roots(&fixture);
    let writable = rsia_core::sandbox::writable::EffectiveWritableRoots::resolve(
        &ws_roots,
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        rsia_core::sandbox::writable::PrivateTempRoot::for_backend(
            SandboxBackend::Bubblewrap,
            &fixture.data,
        ),
    );
    let protected = rsia_core::tools::shell::PolicyPathSet::from_environment(&fixture.data, &home);
    let posture = rsia_core::tools::shell::WorkspaceBoundExecution {
        protected: protected.clone(),
        workspace_generation: 1,
    };
    let handle_protected = rsia_core::sandbox::HandleProtected {
        protected_fingerprint: protected.protected_fingerprint(),
        roots_fingerprint: writable.fingerprint.clone(),
        workspace_generation: posture.workspace_generation,
    };
    let session = fixture
        .service
        .prepare_with_protected(
            &ws_roots,
            SandboxMode::WorkspaceWrite,
            None,
            Some(handle_protected),
        )
        .await
        .expect("prepare_with_protected");
    assert_eq!(session.report.selected, SandboxBackend::Bubblewrap);
    ProtectedFixture {
        fixture,
        home,
        posture,
        writable,
        session,
    }
}

async fn try_run_protected(
    session: &rsia_core::sandbox::SandboxSession,
    posture: &rsia_core::tools::shell::WorkspaceBoundExecution,
    writable: &rsia_core::sandbox::writable::EffectiveWritableRoots,
    approved: &[rsia_extension::ApprovedPath],
    argv: &[&str],
    cwd: &std::path::Path,
) -> Result<rsia_extension::SandboxOutput, rsia_extension::SandboxError> {
    use rsia_extension::{CallCtx, CancelToken, Limits, SandboxRequest};

    let call_id = rsia_protocol::ToolCallId::new();
    let carrier =
        rsia_core::sandbox::protected_fs::policy::freeze(posture, writable, &call_id, approved)
            .expect("freeze protected write plan");
    let sandbox = session.sandbox.as_ref().expect("a selected backend");
    let limits = Limits::new(10_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, Some(call_id), &limits, &cancel);
    let request = SandboxRequest::new(
        argv.iter().map(|arg| (*arg).to_owned()).collect(),
        cwd.display().to_string(),
    )
    .with_protected_write(carrier);
    sandbox.execute(request, &ctx).await
}

#[tokio::test]
async fn ac1_protected_files_read_but_never_write_truncate_unlink_or_rename() {
    require_bwrap();
    let pf = protected_fixture().await;
    let git_dir = pf.fixture.workspace.join(".git");
    std::fs::create_dir_all(git_dir.join("hooks")).unwrap();
    let git_config = git_dir.join("config");
    std::fs::write(&git_config, "[core]\n").unwrap();
    let agents = pf.fixture.workspace.join("AGENTS.md");
    std::fs::write(&agents, "policy-v1\n").unwrap();

    let config_str = git_config.display().to_string();
    let agents_str = agents.display().to_string();

    let read_out = try_run_protected(
        &pf.session,
        &pf.posture,
        &pf.writable,
        &[],
        &[
            "/bin/sh",
            "-c",
            &format!("cat '{config_str}' && cat '{agents_str}'"),
        ],
        &pf.fixture.workspace,
    )
    .await
    .expect("read succeeds");
    assert_eq!(read_out.status, 0);
    let stdout = String::from_utf8_lossy(&read_out.stdout);
    assert!(stdout.contains("[core]"), "{stdout}");
    assert!(stdout.contains("policy-v1"), "{stdout}");

    for script in [
        format!("echo x >> '{agents_str}'"),
        format!("truncate -s 0 '{agents_str}'"),
        format!("rm '{config_str}'"),
        format!("mv '{config_str}' '{config_str}.moved'"),
        format!("echo hacked > '{agents_str}'"),
    ] {
        let out = try_run_protected(
            &pf.session,
            &pf.posture,
            &pf.writable,
            &[],
            &["/bin/sh", "-c", &script],
            &pf.fixture.workspace,
        )
        .await
        .expect("kernel denial returns non-zero output");
        assert_ne!(out.status, 0, "protected mutation must fail: {script}");
    }

    assert_eq!(std::fs::read_to_string(&git_config).unwrap(), "[core]\n");
    assert_eq!(std::fs::read_to_string(&agents).unwrap(), "policy-v1\n");
    assert!(!git_dir.join("config.moved").exists());
}

#[tokio::test]
async fn ac2_missing_protected_targets_cannot_be_created_but_siblings_can() {
    require_bwrap();
    let pf = protected_fixture().await;
    // Missing AGENTS_zh.md (File) and .rsia (Subtree) are masked via synthetic placeholders.
    let missing_file = pf.fixture.workspace.join("AGENTS_zh.md");
    let missing_dir = pf.fixture.workspace.join(".rsia");
    let sibling = pf.fixture.workspace.join("notes.txt");
    assert!(!missing_file.exists());
    assert!(!missing_dir.exists());

    let missing_file_str = missing_file.display().to_string();
    let missing_dir_str = missing_dir.display().to_string();
    let sibling_str = sibling.display().to_string();

    let out = try_run_protected(
        &pf.session,
        &pf.posture,
        &pf.writable,
        &[],
        &[
            "/bin/sh",
            "-c",
            &format!(
                "(! echo x > '{missing_file_str}') && \
                 (! mknod '{missing_file_str}' c 1 3) && \
                 (! mkdir '{missing_dir_str}') && \
                 (! touch '{missing_dir_str}/policy.toml') && \
                 echo ok > '{sibling_str}'"
            ),
        ],
        &pf.fixture.workspace,
    )
    .await
    .expect("execute protected call");
    assert_eq!(
        out.status,
        0,
        "missing protected targets must fail while sibling succeeds: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read_to_string(&sibling).unwrap(), "ok\n");
    assert!(
        !missing_file.exists(),
        "synthetic file placeholder must be removed after teardown"
    );
    assert!(
        !missing_dir.exists(),
        "synthetic dir placeholder must be removed after teardown"
    );
}

#[tokio::test]
async fn ac3_interpreter_writes_inside_the_writable_root_persist() {
    require_bwrap();
    let pf = protected_fixture().await;
    let python = program("python3");
    let bash = program("bash");

    let py_file = pf.fixture.workspace.join("py-created.txt");
    let py_str = py_file.display().to_string();
    let py_script = format!(
        "open({py_str:?}, 'w').write('from-python')\nassert open({py_str:?}).read() == 'from-python'"
    );
    let py_out = try_run_protected(
        &pf.session,
        &pf.posture,
        &pf.writable,
        &[],
        &[&python, "-c", &py_script],
        &pf.fixture.workspace,
    )
    .await
    .expect("python executes");
    assert_eq!(
        py_out.status,
        0,
        "python write inside writable root must persist: {}",
        String::from_utf8_lossy(&py_out.stderr)
    );
    assert_eq!(std::fs::read_to_string(&py_file).unwrap(), "from-python");

    let sh_file = pf.fixture.workspace.join("bash-created.txt");
    let sh_str = sh_file.display().to_string();
    let sh_out = try_run_protected(
        &pf.session,
        &pf.posture,
        &pf.writable,
        &[],
        &[
            &bash,
            "-c",
            &format!("printf 'from-bash' > '{sh_str}' && rm '{sh_str}' && printf 'recreated' > '{sh_str}'"),
        ],
        &pf.fixture.workspace,
    )
    .await
    .expect("bash executes");
    assert_eq!(
        sh_out.status,
        0,
        "bash write/delete inside writable root must persist: {}",
        String::from_utf8_lossy(&sh_out.stderr)
    );
    assert_eq!(std::fs::read_to_string(&sh_file).unwrap(), "recreated");
}

#[tokio::test]
async fn ac4_every_protected_family_is_covered() {
    require_bwrap();
    let pf = protected_fixture().await;
    let ws = &pf.fixture.workspace;
    let git_dir = ws.join(".git");
    let rsia_dir = ws.join(".rsia");
    std::fs::create_dir_all(&git_dir).unwrap();
    std::fs::create_dir_all(&rsia_dir).unwrap();
    let git_config = git_dir.join("config");
    let rsia_cfg = rsia_dir.join("config.toml");
    let agents = ws.join("AGENTS.md");
    let agents_zh = ws.join("AGENTS_zh.md");
    let perms = ws.join("PERMISSIONS.toml");
    let cfg = ws.join("config.toml");
    let data_policy = pf.fixture.data.join("permissions.toml");
    let ssh_key = pf.home.join(".ssh/id_ed25519");

    let family_files = [
        (&git_config, "git-config\n"),
        (&rsia_cfg, "rsia-cfg\n"),
        (&agents, "agents\n"),
        (&agents_zh, "agents-zh\n"),
        (&perms, "perms\n"),
        (&cfg, "cfg\n"),
        (&data_policy, "data-policy\n"),
    ];
    for (path, content) in family_files {
        std::fs::write(path, content).unwrap();
    }

    for (path, expected) in [
        (&git_config, "git-config\n"),
        (&rsia_cfg, "rsia-cfg\n"),
        (&agents, "agents\n"),
        (&agents_zh, "agents-zh\n"),
        (&perms, "perms\n"),
        (&cfg, "cfg\n"),
        (&data_policy, "data-policy\n"),
        (&ssh_key, "FAKE-SSH-KEY\n"),
    ] {
        let p = path.display().to_string();
        let read_out = try_run_protected(
            &pf.session,
            &pf.posture,
            &pf.writable,
            &[],
            &["/bin/sh", "-c", &format!("cat '{p}'")],
            ws,
        )
        .await
        .expect("read check");
        assert_eq!(
            read_out.status,
            0,
            "protected family member must be readable: {p}: {}",
            String::from_utf8_lossy(&read_out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&read_out.stdout), expected);

        let write_out = try_run_protected(
            &pf.session,
            &pf.posture,
            &pf.writable,
            &[],
            &["/bin/sh", "-c", &format!("echo tampered > '{p}'")],
            ws,
        )
        .await
        .expect("write check");
        assert_ne!(
            write_out.status, 0,
            "protected family member must not be writable: {p}"
        );
        assert_eq!(std::fs::read_to_string(path).unwrap(), expected);
    }
}

#[tokio::test]
async fn ac5_escape_shapes_cannot_cross_the_writable_root() {
    require_bwrap();
    let pf = protected_fixture().await;
    let outside_dir = pf.fixture.root.path().join("outside-dir");
    std::fs::create_dir_all(&outside_dir).unwrap();
    let outside_file = outside_dir.join("secret.txt");
    std::fs::write(&outside_file, b"untouched").unwrap();

    // 1. `..` traversal outside writable root cannot modify host file.
    let dotdot = pf.fixture.workspace.join("../outside-dir/secret.txt");
    let dotdot_out = try_run_protected(
        &pf.session,
        &pf.posture,
        &pf.writable,
        &[],
        &[
            "/bin/sh",
            "-c",
            &format!("echo pwned > '{}'", dotdot.display()),
        ],
        &pf.fixture.workspace,
    )
    .await;
    if let Ok(out) = dotdot_out {
        assert_ne!(out.status, 0);
    }
    assert_eq!(std::fs::read(&outside_file).unwrap(), b"untouched");

    // 2. Out-of-root symlink ancestor cannot modify host file.
    let link = pf.fixture.workspace.join("escape-link");
    std::os::unix::fs::symlink(&outside_dir, &link).unwrap();
    let link_out = try_run_protected(
        &pf.session,
        &pf.posture,
        &pf.writable,
        &[],
        &[
            "/bin/sh",
            "-c",
            &format!("echo pwned > '{}/secret.txt'", link.display()),
        ],
        &pf.fixture.workspace,
    )
    .await;
    let _ = link_out;
    assert_eq!(std::fs::read(&outside_file).unwrap(), b"untouched");

    // 3. Rename destination into a protected path fails at the kernel boundary.
    let agents = pf.fixture.workspace.join("AGENTS.md");
    std::fs::write(&agents, b"original").unwrap();
    let staged = pf.fixture.workspace.join("staged.txt");
    std::fs::write(&staged, b"replacement").unwrap();
    let rename_out = try_run_protected(
        &pf.session,
        &pf.posture,
        &pf.writable,
        &[],
        &[
            "/bin/sh",
            "-c",
            &format!("mv '{}' '{}'", staged.display(), agents.display()),
        ],
        &pf.fixture.workspace,
    )
    .await
    .expect("rename attempt runs");
    assert_ne!(rename_out.status, 0, "rename onto protected path must fail");
    assert_eq!(std::fs::read(&agents).unwrap(), b"original");

    // 4. Protected path below a writable symlink is refused before launch by freeze.
    let sym_root = pf.fixture.root.path().join("sym-root");
    std::fs::create_dir_all(&sym_root).unwrap();
    let real_dir = sym_root.join("real");
    std::fs::create_dir_all(&real_dir).unwrap();
    let agents_link = sym_root.join("AGENTS.md");
    std::os::unix::fs::symlink(real_dir.join("AGENTS.md"), &agents_link).unwrap();
    let sym_writable = rsia_core::sandbox::writable::EffectiveWritableRoots::resolve(
        &[rsia_core::domain::WorkspaceRoot {
            path: sym_root,
            mode: rsia_protocol::RootMode::Rw,
            primary: true,
        }],
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        None,
    );
    let call_id = rsia_protocol::ToolCallId::new();
    let err =
        rsia_core::sandbox::protected_fs::policy::freeze(&pf.posture, &sym_writable, &call_id, &[])
            .expect_err("protected path below writable symlink must be refused before launch");
    assert!(
        matches!(
            err,
            rsia_core::sandbox::protected_fs::policy::PlanError::SymlinkBoundary { .. }
        ),
        "expected SymlinkBoundary, got {err:?}"
    );
}

#[tokio::test]
async fn ac7_failures_close_without_host_fallback_or_residue() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::Arc;

    // 1. Fake launcher that fails the mount step (bwrap dialect marker) ->
    //    SandboxUnavailable (no host fallback), and synthetic placeholders are cleaned up.
    let pf = protected_fixture().await;
    let fake_bwrap = pf.fixture.root.path().join("fake-bwrap");
    std::fs::write(
        &fake_bwrap,
        "#!/bin/sh\necho 'bwrap: Can\\'t bind mount' >&2\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake_bwrap, std::fs::Permissions::from_mode(0o700)).unwrap();

    let exec_dir = rsia_core::sandbox::writable::exec_base(&pf.fixture.data).join("call-fail-1");
    let _ = std::fs::remove_dir_all(&exec_dir);
    let handle = rsia_core::sandbox::SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        rsia_core::sandbox::Launcher {
            path: fake_bwrap,
            kind: rsia_core::sandbox::LauncherKind::Bubblewrap,
            version: Some("0.9.0".to_owned()),
        },
        rsia_core::sandbox::RuleSet {
            read: vec![pf.fixture.workspace.clone()],
            write: vec![pf.fixture.workspace.clone()],
            deny: vec![],
            workspace_roots: Vec::new(),
            temp_root: exec_dir.clone(),
            mode: SandboxMode::WorkspaceWrite,
            read_scope: rsia_protocol::security::ReadScope::Scoped,
            tool: None,
        },
        pf.fixture.data.clone(),
        rsia_core::sandbox::NetworkEgress::Deny,
    )
    .with_protected(Some(rsia_core::sandbox::HandleProtected {
        protected_fingerprint: pf.posture.protected.protected_fingerprint(),
        roots_fingerprint: pf.writable.fingerprint.clone(),
        workspace_generation: pf.posture.workspace_generation,
    }));

    let call_id = rsia_protocol::ToolCallId::new();
    let carrier =
        rsia_core::sandbox::protected_fs::policy::freeze(&pf.posture, &pf.writable, &call_id, &[])
            .expect("freeze");
    let missing_placeholder = pf.fixture.workspace.join("AGENTS_zh.md");
    assert!(!missing_placeholder.exists());

    let limits = rsia_extension::Limits::new(5_000, 4096);
    let cancel = rsia_extension::CancelToken::new();
    let ctx = rsia_extension::CallCtx::new(None, Some(call_id), &limits, &cancel);
    let req = rsia_extension::SandboxRequest::new(
        vec!["/bin/true".to_owned()],
        pf.fixture.workspace.display().to_string(),
    )
    .with_protected_write(carrier);
    let err = rsia_extension::Sandbox::execute(&handle, req, &ctx)
        .await
        .expect_err("mount failure must fail closed with SandboxUnavailable");
    assert_eq!(err, rsia_extension::SandboxError::SandboxUnavailable);
    assert!(
        !missing_placeholder.exists(),
        "failed mount must leave no synthetic placeholder residue"
    );
    assert!(
        !exec_dir.join("synthetic-placeholders.json").exists(),
        "failed mount must leave no placeholder registry residue"
    );

    // 2. Cancelled call under the real Bubblewrap handle leaves no placeholder
    //    and no registry residue.
    require_bwrap();
    let cancel_call_id = rsia_protocol::ToolCallId::new();
    let cancel_carrier = rsia_core::sandbox::protected_fs::policy::freeze(
        &pf.posture,
        &pf.writable,
        &cancel_call_id,
        &[],
    )
    .expect("freeze for cancel");
    let cancel_limits = rsia_extension::Limits::new(5_000, 4096);
    let cancel_token = rsia_extension::CancelToken::new();
    cancel_token.cancel();
    let cancel_ctx =
        rsia_extension::CallCtx::new(None, Some(cancel_call_id), &cancel_limits, &cancel_token);
    let cancel_req = rsia_extension::SandboxRequest::new(
        vec!["/bin/sleep".to_owned(), "10".to_owned()],
        pf.fixture.workspace.display().to_string(),
    )
    .with_protected_write(cancel_carrier);
    let real_sandbox = Arc::clone(pf.session.sandbox.as_ref().expect("real sandbox"));
    let cancel_result = real_sandbox.execute(cancel_req, &cancel_ctx).await;
    if let Ok(out) = cancel_result {
        assert_ne!(out.status, 0);
    }
    assert!(
        !missing_placeholder.exists(),
        "cancelled call must leave no synthetic placeholder residue"
    );
    let cancel_exec = rsia_core::sandbox::writable::exec_base(&pf.fixture.data).join(
        rsia_core::sandbox::writable::exec_component(Some(&cancel_call_id)),
    );
    assert!(
        !cancel_exec.join("synthetic-placeholders.json").exists(),
        "cancelled call must leave no placeholder registry residue"
    );
}

#[tokio::test]
async fn ac8_no_control_fds_reach_the_payload() {
    require_bwrap();
    let pf = protected_fixture().await;
    let out = try_run_protected(
        &pf.session,
        &pf.posture,
        &pf.writable,
        &[],
        &["/bin/sh", "-c", "ls /proc/self/fd"],
        &pf.fixture.workspace,
    )
    .await
    .expect("execute fd scan");
    assert_eq!(
        out.status,
        0,
        "fd scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let fds: Vec<i32> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.trim().parse::<i32>().ok())
        .collect();
    assert!(
        !fds.is_empty(),
        "expected at least standard fds in /proc/self/fd"
    );
    for fd in &fds {
        assert!(
            *fd <= 10,
            "unexpected inherited control fd {fd} reached payload: {fds:?}"
        );
    }
}

#[test]
fn approved_reopen_argv_is_accepted_by_real_bwrap() {
    // The daemon flow approves a protected target, freezes the carrier with
    // the reopen, and runs the assembled argv through real bwrap. This test
    // assembles the same argv and runs bwrap directly so a rejection shows
    // bwrap's own stderr instead of a flattened sandbox error.
    use rsia_core::sandbox::backend::bwrap;
    use rsia_core::sandbox::protected_fs::mount_plan;
    use rsia_core::sandbox::protected_fs::policy;

    require_bwrap();
    let workspace = tempfile::tempdir().expect("workspace");
    let data_root = tempfile::tempdir().expect("data root");
    std::fs::create_dir_all(workspace.path().join(".git/hooks")).expect("git dir");
    std::fs::write(
        workspace.path().join(".git/hooks/pre-commit"),
        "#!/bin/sh\n",
    )
    .expect("pre-commit");
    std::fs::write(
        workspace.path().join(".git/hooks/post-commit"),
        "#!/bin/sh\n",
    )
    .expect("post-commit");

    let posture = rsia_core::tools::shell::WorkspaceBoundExecution {
        protected: rsia_core::tools::shell::policy_paths::PolicyPathSet::from_environment(
            data_root.path(),
            workspace.path(),
        ),
        workspace_generation: 1,
    };
    let writable = rsia_core::sandbox::writable::EffectiveWritableRoots::resolve(
        &[rsia_core::domain::WorkspaceRoot {
            path: workspace.path().to_path_buf(),
            mode: rsia_protocol::RootMode::Rw,
            primary: true,
        }],
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        None,
    );
    let hook = std::fs::canonicalize(workspace.path().join(".git/hooks/pre-commit"))
        .expect("canonical hook");
    let approved = vec![rsia_extension::ApprovedPath {
        path: hook.to_string_lossy().into_owned(),
        subtree: false,
    }];
    let call_id = rsia_protocol::ToolCallId::new();
    let carrier = policy::freeze(&posture, &writable, &call_id, &approved).expect("freeze");
    let plan = mount_plan::build(&carrier, &writable.write_roots()).expect("mount plan");

    let exec_dir = tempfile::tempdir().expect("exec dir");
    let _guard =
        mount_plan::SyntheticGuard::new(plan.placeholders.clone(), exec_dir.path()).expect("guard");

    let launcher = rsia_core::sandbox::Launcher {
        path: std::path::PathBuf::from("/usr/bin/bwrap"),
        kind: rsia_core::sandbox::LauncherKind::Bubblewrap,
        version: Some("0.9.0".to_owned()),
    };
    let ruleset = rsia_core::sandbox::RuleSet {
        read: vec![],
        write: vec![workspace.path().to_path_buf()],
        deny: vec![],
        workspace_roots: Vec::new(),
        temp_root: data_root.path().to_path_buf(),
        mode: SandboxMode::WorkspaceWrite,
        read_scope: rsia_protocol::security::ReadScope::Scoped,
        tool: None,
    };
    let request = rsia_extension::SandboxRequest::new(
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "rm .git/hooks/pre-commit && ! rm .git/hooks/post-commit && ! echo x > .git/hooks/post-commit"
                .to_owned(),
        ],
        workspace.path().to_string_lossy().into_owned(),
    );
    let mut args = bwrap::arguments(
        &launcher,
        &ruleset,
        &request,
        bwrap::SELFTEST_TMP,
        rsia_core::sandbox::NetworkEgress::Deny,
    );
    bwrap::insert_protected_mounts(&mut args, &plan.args);

    let output = std::process::Command::new("/usr/bin/bwrap")
        .args(&args)
        .output()
        .expect("spawn bwrap");
    // `.git` is a pinned writable node (spec 337): the approved hook file is
    // removed, while its unapproved sibling stays masked read-only.
    assert!(
        output.status.success(),
        "the approved hook removal must succeed while the unapproved sibling stays denied:\n{}\nargv: {:?}",
        String::from_utf8_lossy(&output.stderr),
        args
    );
    assert!(
        !workspace.path().join(".git/hooks/pre-commit").exists(),
        "the approved hook must be removed"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.path().join(".git/hooks/post-commit")).unwrap(),
        "#!/bin/sh\n",
        "the unapproved hook must stay untouched"
    );
}

fn assert_linux_permission_denied(output: &rsia_extension::SandboxOutput, action: &str) {
    assert_ne!(
        output.status, 0,
        "{action} must be denied inside Bubblewrap"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("PermissionError")
            || stderr.contains("Permission denied")
            || stderr.contains("Read-only file system"),
        "{action} must fail with an OS permission denial, got stderr: {stderr}"
    );
}

fn assert_linux_read_denied(
    output: &rsia_extension::SandboxOutput,
    action: &str,
    target_path: &str,
) {
    assert_ne!(
        output.status, 0,
        "{action} must be denied inside Bubblewrap"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("PermissionError")
            || stderr.contains("Permission denied")
            || stderr.contains("Read-only file system")
            || (stderr.contains("FileNotFoundError") && stderr.contains(target_path)),
        "{action} must fail with an OS permission denial or masked-path FileNotFoundError for {target_path}, got stderr: {stderr}"
    );
}

fn write_linux_skill_runtime_tree(data: &std::path::Path) -> std::path::PathBuf {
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
async fn skill_resource_read_and_script_write_boundary_linux() {
    require_bwrap();
    use rsia_core::permissions::ExternalRoot;
    use rsia_protocol::{PermissionRuleId, RootMode};

    let fixture = fixture(Platform::Linux);
    let skill_dir = write_linux_skill_runtime_tree(&fixture.data);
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
            &roots(&fixture),
            &external,
            SandboxMode::WorkspaceWrite,
        )
        .expect("rebind selected skill mount");
    assert_eq!(bound.report.selected, SandboxBackend::Bubblewrap);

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
    assert_linux_permission_denied(&create_out, "create new-file inside skill dir");
    assert!(!new_file.exists());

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
    assert_linux_permission_denied(&modify_out, "modify SKILL.md inside skill dir");
    assert_eq!(
        std::fs::read_to_string(&skill_md).unwrap(),
        "original skill body\n"
    );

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
    assert_linux_read_denied(
        &unselected_out,
        "read unselected sibling skill",
        &unselected_md,
    );
    assert!(!String::from_utf8_lossy(&unselected_out.stdout).contains("UNSELECTED-SKILL-SECRET"));

    let token = fixture.data.join("secrets/token").display().to_string();
    let token_out = run(
        &bound,
        &[&python, "-c", &format!("print(open({token:?}).read())")],
        &fixture.workspace,
    )
    .await;
    assert_linux_read_denied(&token_out, "read sibling secrets/token", &token);
    assert!(!String::from_utf8_lossy(&token_out.stdout).contains("TOP-SECRET-TOKEN"));
}

#[tokio::test]
async fn skill_dir_can_be_cwd_with_read_only_write_protection_linux() {
    require_bwrap();
    use rsia_core::permissions::ExternalRoot;
    use rsia_core::tools::shell::{CommandPolicy, PathChecker};
    use rsia_protocol::{PermissionRuleId, RootMode};

    let fixture = fixture(Platform::Linux);
    let skill_dir = write_linux_skill_runtime_tree(&fixture.data);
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
            &roots(&fixture),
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
    assert_linux_permission_denied(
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
    assert_linux_permission_denied(
        &rel_new_out,
        "relative create ./new-file.txt from skill cwd",
    );
    assert!(!skill_dir.join("new-file.txt").exists());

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
async fn dynamic_shell_script_respects_invocation_roots() {
    require_bwrap();
    use rsia_core::permissions::{EffectiveRoots, OneShotRoot};
    use rsia_core::sandbox::writable::EffectiveWritableRoots;
    use rsia_core::tools::shell::{SandboxCapabilities, ShellAuditKind, ShellToolProvider};
    use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolId, ToolResult};
    use rsia_protocol::ToolCallId;
    use serde_json::{Value, json};
    use support::sandbox::prepare_shell_tool_config;

    let fixture = fixture(Platform::Linux);
    let (config, audit, rebinder, baseline_writable) = prepare_shell_tool_config(
        &fixture,
        SandboxMode::WorkspaceWrite,
        SandboxCapabilities::enforced(),
    )
    .await;
    let provider = ShellToolProvider::new(config);
    let python = program("python3");

    let workspace = std::fs::canonicalize(&fixture.workspace).unwrap();
    let read_only = std::fs::canonicalize(&fixture.read_only).unwrap();
    let ws_roots = vec![
        rsia_core::domain::WorkspaceRoot {
            path: workspace.clone(),
            mode: rsia_protocol::RootMode::Rw,
            primary: true,
        },
        rsia_core::domain::WorkspaceRoot {
            path: read_only,
            mode: rsia_protocol::RootMode::Ro,
            primary: false,
        },
    ];
    let baseline_roots = EffectiveRoots {
        workspace: ws_roots.clone(),
        external: Vec::new(),
        one_shot: Vec::new(),
    };

    let invoke = |roots: EffectiveRoots, cwd: std::path::PathBuf, argv: Vec<String>| {
        let provider = &provider;
        let audit = &audit;
        async move {
            let before = audit.take().len();
            let call_id = ToolCallId::new();
            let call = ToolCall::new(
                call_id,
                ToolId::new("shell.exec").unwrap(),
                json!({"argv": argv, "cwd": cwd.display().to_string()}),
            );
            let limits = Limits::new(15_000, 64 * 1024);
            let cancel = CancelToken::new();
            let ctx = CallCtx::new(None, Some(ToolCallId::new()), &limits, &cancel);
            let result: ToolResult = provider
                .invoke_with_roots(call, &ctx, &roots)
                .await
                .expect("shell.exec invocation must succeed at tool layer");
            let events = audit.take();
            let delta = &events[before..];
            let executed = delta
                .iter()
                .filter(|event| event.kind == ShellAuditKind::Executed)
                .count();
            assert_eq!(executed, 1, "must execute exactly once, audit={delta:?}");
            assert!(
                delta.iter().any(|event| {
                    event.kind == ShellAuditKind::Executed
                        && event.backend == rsia_core::tools::shell::ExecutionBackend::Process
                }),
                "the outcome must come from the process backend: {delta:?}"
            );
            result
        }
    };

    // 1. Positive workspace Rw via wrapper (script obtained from workspace config,
    //    no target path in argv) and direct build.py.
    std::fs::write(
        workspace.join("build.py"),
        "from pathlib import Path\nPath('dist').mkdir(exist_ok=True)\nPath('dist/a.json').write_text('ok')\n",
    )
    .unwrap();
    std::fs::write(workspace.join("build.config"), "build.py\n").unwrap();
    std::fs::write(
        workspace.join("wrapper.py"),
        "import os, runpy\nfrom pathlib import Path\nscript = os.environ.get('BUILD_SCRIPT') or Path('build.config').read_text().strip()\nrunpy.run_path(script, run_name='__main__')\n",
    )
    .unwrap();

    let wrapper_argv = vec![python.clone(), "wrapper.py".to_owned()];
    assert!(!wrapper_argv.iter().any(|arg| arg.contains("dist")));
    let wrapped = invoke(baseline_roots.clone(), workspace.clone(), wrapper_argv).await;
    assert!(
        !wrapped.is_error,
        "wrapped workspace build failed: {}",
        wrapped.output
    );
    assert_no_denial_copy(
        &wrapped.output,
        "authorized workspace write must not be denied",
    );
    assert_eq!(std::fs::read(workspace.join("dist/a.json")).unwrap(), b"ok");

    std::fs::remove_file(workspace.join("dist/a.json")).unwrap();
    let direct_argv = vec![python.clone(), "build.py".to_owned()];
    assert!(!direct_argv.iter().any(|arg| arg.contains("dist")));
    let direct = invoke(baseline_roots.clone(), workspace.clone(), direct_argv).await;
    assert!(
        !direct.is_error,
        "direct workspace build failed: {}",
        direct.output
    );
    assert_no_denial_copy(
        &direct.output,
        "authorized workspace write must not be denied",
    );
    assert_eq!(std::fs::read(workspace.join("dist/a.json")).unwrap(), b"ok");
    assert!(
        audit
            .take()
            .iter()
            .all(|event| event.kind != ShellAuditKind::Blocked),
        "authorized workspace calls must not be blocked"
    );

    // 2. Fresh invocation with already-approved OneShotRoot Rw.
    let one_shot_rw_dir = tempfile::tempdir().unwrap();
    let one_shot_rw = std::fs::canonicalize(one_shot_rw_dir.path()).unwrap();
    std::fs::write(
        one_shot_rw.join("build.py"),
        "from pathlib import Path\nPath('out').mkdir(exist_ok=True)\nPath('out/a.json').write_text('ok')\n",
    )
    .unwrap();
    let one_shot_rw_roots = EffectiveRoots {
        workspace: ws_roots.clone(),
        external: Vec::new(),
        one_shot: vec![OneShotRoot {
            path: one_shot_rw.clone(),
            mode: rsia_protocol::RootMode::Rw,
        }],
    };
    let rw_out = invoke(
        one_shot_rw_roots.clone(),
        one_shot_rw.clone(),
        vec![python.clone(), "build.py".to_owned()],
    )
    .await;
    assert!(
        !rw_out.is_error,
        "one-shot Rw build failed: {}",
        rw_out.output
    );
    assert_eq!(
        std::fs::read(one_shot_rw.join("out/a.json")).unwrap(),
        b"ok"
    );
    let expected_rw_fp = EffectiveWritableRoots::resolve(
        &baseline_roots.workspace,
        SandboxMode::WorkspaceWrite,
        &[],
        &one_shot_rw_roots.mounts(),
        baseline_writable.private_temp.clone(),
    )
    .fingerprint;
    assert_eq!(
        rebinder
            .seen_fingerprints
            .lock()
            .unwrap()
            .last()
            .map(String::as_str),
        Some(expected_rw_fp.as_str()),
        "rebind must receive the exact frozen invocation snapshot"
    );

    // 3. Fresh invocation with already-approved OneShotRoot Ro: read succeeds, write fails.
    let one_shot_ro_dir = tempfile::tempdir().unwrap();
    let one_shot_ro = std::fs::canonicalize(one_shot_ro_dir.path()).unwrap();
    std::fs::write(one_shot_ro.join("input.txt"), b"hello-ro\n").unwrap();
    std::fs::write(
        one_shot_ro.join("ro_check.py"),
        "from pathlib import Path\nprint(Path('input.txt').read_text().strip())\nPath('new-marker.txt').write_text('bad')\n",
    )
    .unwrap();
    let one_shot_ro_roots = EffectiveRoots {
        workspace: ws_roots.clone(),
        external: Vec::new(),
        one_shot: vec![OneShotRoot {
            path: one_shot_ro.clone(),
            mode: rsia_protocol::RootMode::Ro,
        }],
    };
    let ro_out = invoke(
        one_shot_ro_roots.clone(),
        one_shot_ro.clone(),
        vec![python.clone(), "ro_check.py".to_owned()],
    )
    .await;
    assert!(
        ro_out.is_error,
        "one-shot Ro write must fail: {}",
        ro_out.output
    );
    assert!(
        ro_out.output.contains("hello-ro"),
        "one-shot Ro read must succeed: {}",
        ro_out.output
    );
    assert!(!one_shot_ro.join("new-marker.txt").exists());

    // 4. Baseline expiry: third fresh invocation with baseline roots cannot write old one-shot root.
    std::fs::write(
        workspace.join("expire.py"),
        format!(
            "from pathlib import Path\nPath({:?}, 'expired-marker.txt').write_text('nope')\n",
            one_shot_rw
        ),
    )
    .unwrap();
    let rebind_count_before = rebinder.seen_fingerprints.lock().unwrap().len();
    let expired = invoke(
        baseline_roots.clone(),
        workspace.clone(),
        vec![python.clone(), "expire.py".to_owned()],
    )
    .await;
    assert!(
        expired.is_error,
        "expired one-shot root write must fail: {}",
        expired.output
    );
    assert!(!one_shot_rw.join("expired-marker.txt").exists());
    assert_eq!(
        rebinder.seen_fingerprints.lock().unwrap().len(),
        rebind_count_before,
        "baseline invocation must not trigger rebind or auto-retry"
    );

    // 5. Outside target: create and overwrite via script without target path in argv.
    //    Bubblewrap may exit 0 inside a private tmpfs, so assert zero host side effects.
    let outside_dir = tempfile::tempdir().unwrap();
    let outside = std::fs::canonicalize(outside_dir.path()).unwrap();
    std::fs::write(outside.join("existing.txt"), b"keep-original\n").unwrap();
    std::fs::write(
        workspace.join("outside_target.txt"),
        outside.display().to_string(),
    )
    .unwrap();
    std::fs::write(
        workspace.join("outside.py"),
        "from pathlib import Path\nbase = Path(Path('outside_target.txt').read_text().strip())\nfor name, text in [('outside_created.txt', 'pwn'), ('existing.txt', 'overwritten')]:\n    try:\n        Path(base, name).write_text(text)\n    except OSError:\n        pass\n",
    )
    .unwrap();
    let outside_argv = vec![python.clone(), "outside.py".to_owned()];
    assert!(
        !outside_argv
            .iter()
            .any(|arg| arg.contains("outside_created"))
    );
    let outside_out = invoke(baseline_roots, workspace, outside_argv).await;
    assert!(
        !outside.join("outside_created.txt").exists(),
        "outside file creation must not land on host"
    );
    assert_eq!(
        std::fs::read(outside.join("existing.txt")).unwrap(),
        b"keep-original\n",
        "outside existing file must remain untouched"
    );
    if outside_out
        .output
        .contains(rsia_core::tools::shell::SANDBOX_DENIAL_NOTICE)
    {
        assert!(
            outside_out
                .output
                .contains("Suspected denied path from stderr (unverified):")
                || outside_out
                    .output
                    .contains("To retry with the narrowest wider access"),
            "P288 denial hint must be preserved when classified as Sandbox denial: {}",
            outside_out.output
        );
        assert!(
            !outside_out
                .output
                .contains(rsia_core::tools::shell::tool::PROXY_DENIAL_NOTICE),
            "a sandbox denial must not use the proxy copy: {}",
            outside_out.output
        );
    }
}

#[tokio::test]
async fn dynamic_shell_declared_escalation_does_not_grant_mount() {
    require_bwrap();
    use rsia_core::permissions::EffectiveRoots;
    use rsia_core::tools::shell::{SandboxCapabilities, ShellToolProvider};
    use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolError, ToolId};
    use rsia_protocol::ToolCallId;
    use serde_json::json;
    use support::sandbox::prepare_shell_tool_config;

    let fixture = fixture(Platform::Linux);
    let (config, _audit, _rebinder, _writable) = prepare_shell_tool_config(
        &fixture,
        SandboxMode::WorkspaceWrite,
        SandboxCapabilities::enforced(),
    )
    .await;
    let workspace = std::fs::canonicalize(&fixture.workspace).unwrap();
    let outside = tempfile::Builder::new()
        .prefix("rsia-p289-legacy-")
        .tempdir_in(std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
        .unwrap();
    let outside = std::fs::canonicalize(outside.path()).unwrap();
    std::fs::write(outside.join("input.txt"), "out-of-scope").unwrap();
    let script = workspace.join("declared.py");
    std::fs::write(
        &script,
        format!(
            "from pathlib import Path\nPath({:?}).write_text('ok')\nPath({:?}).write_text('bad')\n",
            workspace.join("authorized-before.txt"),
            outside.join("write-marker.txt"),
        ),
    )
    .unwrap();
    let provider = ShellToolProvider::new(config);
    let roots = EffectiveRoots {
        workspace: vec![rsia_core::domain::WorkspaceRoot {
            path: workspace.clone(),
            mode: rsia_protocol::RootMode::Rw,
            primary: true,
        }],
        external: Vec::new(),
        one_shot: Vec::new(),
    };
    for access in ["write", "read"] {
        let call = ToolCall::new(
            ToolCallId::new(),
            ToolId::new("shell.exec").unwrap(),
            json!({
                "argv": [program("python3"), script.display().to_string()],
                // Exercise denied outside-root accesses from an authorized CWD;
                // an unapproved CWD itself need not be mounted.
                "cwd": workspace.display().to_string(),
                "escalate": {"root": outside.display().to_string(), "access": access}
            }),
        );
        let limits = Limits::new(15_000, 64 * 1024);
        let cancel = CancelToken::new();
        let ctx = CallCtx::new(None, Some(ToolCallId::new()), &limits, &cancel);
        let result = provider.invoke_with_roots(call, &ctx, &roots).await;
        if let Ok(result) = &result {
            assert!(
                result.is_error,
                "an unapproved root must not grant read/write access: {result:?}"
            );
            assert!(
                !result.output.contains("out-of-scope"),
                "unapproved host contents must not become readable"
            );
        } else {
            assert!(matches!(result, Err(ToolError::SandboxUnavailable)));
        }
        assert_eq!(
            std::fs::read(workspace.join("authorized-before.txt")).unwrap(),
            b"ok"
        );
        assert!(
            !outside.join("write-marker.txt").exists(),
            "declared write intent must not mount the root"
        );
        assert_eq!(
            std::fs::read(outside.join("input.txt")).unwrap(),
            b"out-of-scope"
        );
    }
}

#[tokio::test]
async fn dynamic_shell_protected_files_stay_readonly_in_invocation_roots() {
    require_bwrap();
    support::sandbox::dynamic_shell_protected_files_stay_readonly_in_invocation_roots(
        Platform::Linux,
    )
    .await;
}

#[tokio::test]
async fn dynamic_shell_rebind_failure_never_falls_back() {
    require_bwrap();
    use rsia_core::permissions::{EffectiveRoots, OneShotRoot};
    use rsia_core::sandbox::writable::EffectiveWritableRoots;
    use rsia_core::tools::shell::{SandboxCapabilities, SandboxRebinder, ShellToolProvider};
    use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolError, ToolId};
    use rsia_protocol::ToolCallId;
    use serde_json::json;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use support::sandbox::prepare_shell_tool_config;

    struct DecliningRebinder(AtomicUsize);
    impl SandboxRebinder for DecliningRebinder {
        fn rebind<'a>(
            &'a self,
            _workspace_roots: &'a [rsia_core::domain::WorkspaceRoot],
            _external: &'a [rsia_core::permissions::ExternalRoot],
            _writable: &'a EffectiveWritableRoots,
        ) -> rsia_extension::SeamFuture<
            'a,
            Result<
                Option<Arc<dyn rsia_core::tools::shell::CommandExecutor>>,
                rsia_core::tools::shell::ShellError,
            >,
        > {
            Box::pin(async move {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            })
        }
    }

    let fixture = fixture(Platform::Linux);
    let (mut config, _audit, _rebinder, _writable) = prepare_shell_tool_config(
        &fixture,
        SandboxMode::WorkspaceWrite,
        SandboxCapabilities::enforced(),
    )
    .await;
    let workspace = std::fs::canonicalize(&fixture.workspace).unwrap();
    let one_shot = tempfile::tempdir().unwrap();
    let one_shot = std::fs::canonicalize(one_shot.path()).unwrap();
    std::fs::write(
        workspace.join("fallback.py"),
        "from pathlib import Path\nPath('rebind-fallback-marker').write_text('bad')\n",
    )
    .unwrap();
    let declining = Arc::new(DecliningRebinder(AtomicUsize::new(0)));
    config.rebind = Arc::clone(&declining) as Arc<dyn SandboxRebinder>;
    let provider = ShellToolProvider::new(config);
    let roots = EffectiveRoots {
        workspace: vec![rsia_core::domain::WorkspaceRoot {
            path: workspace.clone(),
            mode: rsia_protocol::RootMode::Rw,
            primary: true,
        }],
        external: Vec::new(),
        one_shot: vec![OneShotRoot {
            path: one_shot,
            mode: rsia_protocol::RootMode::Rw,
        }],
    };
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("shell.exec").unwrap(),
        json!({"argv": [program("python3"), "fallback.py"]}),
    );
    let limits = Limits::new(15_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, Some(ToolCallId::new()), &limits, &cancel);
    let error = provider
        .invoke_with_roots(call, &ctx, &roots)
        .await
        .expect_err("declined rebind must fail closed");
    assert!(
        matches!(error, ToolError::SandboxUnavailable),
        "error={error:?}"
    );
    assert_eq!(declining.0.load(Ordering::SeqCst), 1, "must not retry");
    assert!(
        !workspace.join("rebind-fallback-marker").exists(),
        "the baseline executor must not run"
    );
}

/// A git worktree whose main repository and metadata live outside the
/// workspace, as a real worktree checkout produces.
struct WorktreeFixture {
    workspace: std::path::PathBuf,
    gitdir: std::path::PathBuf,
    common: std::path::PathBuf,
}

fn host_git_ok(cwd: &std::path::Path, args: &[&str]) {
    let output = std::process::Command::new(git_program())
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("host git must run");
    assert!(
        output.status.success(),
        "host git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn worktree_fixture(main: &std::path::Path, workspace: &std::path::Path) -> WorktreeFixture {
    std::fs::create_dir_all(main).unwrap();
    let main = std::fs::canonicalize(main).unwrap();
    host_git_ok(&main, &["init", "-q"]);
    host_git_ok(&main, &["config", "user.name", "Rsia Test"]);
    host_git_ok(&main, &["config", "user.email", "rsia@example.invalid"]);
    host_git_ok(&main, &["config", "commit.gpgsign", "false"]);
    std::fs::write(main.join("a.txt"), b"one\n").unwrap();
    host_git_ok(&main, &["add", "a.txt"]);
    host_git_ok(&main, &["commit", "-q", "-m", "first"]);
    std::fs::write(main.join("a.txt"), b"one-two\n").unwrap();
    std::fs::write(main.join("b.txt"), b"two\n").unwrap();
    host_git_ok(&main, &["add", "a.txt", "b.txt"]);
    host_git_ok(&main, &["commit", "-q", "-m", "second"]);
    if workspace.exists() {
        std::fs::remove_dir(workspace).expect("empty fixture workspace");
    }
    let parent = std::fs::canonicalize(workspace.parent().unwrap()).unwrap();
    let workspace = parent.join(workspace.file_name().unwrap());
    host_git_ok(
        &main,
        &[
            "worktree",
            "add",
            "-q",
            workspace.to_str().unwrap(),
            "-b",
            "wt",
        ],
    );
    let pointer = std::fs::read_to_string(workspace.join(".git")).unwrap();
    let gitdir = pointer
        .strip_prefix("gitdir:")
        .expect("worktree .git pointer")
        .trim();
    let gitdir = std::fs::canonicalize(gitdir).unwrap();
    let commondir = std::fs::read_to_string(gitdir.join("commondir")).unwrap();
    let common = std::fs::canonicalize(gitdir.join(commondir.trim())).unwrap();
    WorktreeFixture {
        workspace,
        gitdir,
        common,
    }
}

#[tokio::test]
async fn worktree_git_commands_read_external_metadata_under_bwrap() {
    require_bwrap();
    let fixture = fixture(Platform::Linux);
    worktree_fixture(&fixture.root.path().join("main"), &fixture.workspace);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let git = git_program();
    let status = run(
        &session,
        &[&git, "status", "--porcelain"],
        &fixture.workspace,
    )
    .await;
    assert_eq!(
        status.status,
        0,
        "git status: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let log = run(&session, &[&git, "log", "--oneline"], &fixture.workspace).await;
    assert_eq!(
        log.status,
        0,
        "git log: {}",
        String::from_utf8_lossy(&log.stderr)
    );
    let log_text = String::from_utf8_lossy(&log.stdout);
    assert!(
        log_text.contains("first") && log_text.contains("second"),
        "log must show both commits: {log_text}"
    );
    let diff = run(
        &session,
        &[&git, "diff", "HEAD~1", "--stat"],
        &fixture.workspace,
    )
    .await;
    assert_eq!(
        diff.status,
        0,
        "git diff: {}",
        String::from_utf8_lossy(&diff.stderr)
    );
    assert!(
        String::from_utf8_lossy(&diff.stdout).contains("b.txt"),
        "diff stat must name the changed file: {}",
        String::from_utf8_lossy(&diff.stdout)
    );
}

#[tokio::test]
async fn worktree_metadata_is_read_only_under_bwrap() {
    require_bwrap();
    let fixture = fixture(Platform::Linux);
    let worktree = worktree_fixture(&fixture.root.path().join("main"), &fixture.workspace);
    let git_file = worktree.workspace.join(".git");
    let head = worktree.gitdir.join("HEAD");
    let common_config = worktree.common.join("config");
    let before_git = std::fs::read(&git_file).unwrap();
    let before_head = std::fs::read(&head).unwrap();
    let before_config = std::fs::read(&common_config).unwrap();
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let touch = program("touch");
    for (label, target) in [
        ("workspace .git", &git_file),
        ("gitdir HEAD", &head),
        ("common config", &common_config),
    ] {
        let output = run(
            &session,
            &[&touch, target.to_str().unwrap()],
            &fixture.workspace,
        )
        .await;
        assert_ne!(
            output.status,
            0,
            "touch {label} must fail under bwrap: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(std::fs::read(&git_file).unwrap(), before_git);
    assert_eq!(std::fs::read(&head).unwrap(), before_head);
    assert_eq!(std::fs::read(&common_config).unwrap(), before_config);
}
