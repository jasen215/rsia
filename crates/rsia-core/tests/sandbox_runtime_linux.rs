#![cfg(target_os = "linux")]
mod support;

use rsia_core::sandbox::SandboxBackend;
use rsia_core::sandbox::{HostAuthor, Platform};
use rsia_core::tools::shell::ExecutorAudit;
use rsia_extension::GitAuthor;
use rsia_protocol::{SandboxMode, SessionId, TurnId};
use support::sandbox::{
    HOST_EMAIL, HOST_NAME, assert_agent_identity_overrides, assert_git_default_identity,
    assert_host_identity_applies, assert_hostile_git_config_is_neutralized, assert_only_user_keys,
    assert_repository_identity_wins, assert_special_characters_round_trip, fixture,
    fixture_with_config, fixture_with_host_author, git_author_ident, host_author, host_git,
    init_git_repository, program, roots, run, session, try_run, unsandboxed,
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
