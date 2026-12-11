mod support;

use std::path::PathBuf;

use rsia_core::sandbox::ssh_agent::HostSsh;
use rsia_core::sandbox::{
    HostAuthor, Launcher, LauncherKind, NetworkEgress, RuleSet, SandboxBackend, SandboxHandle,
};
use rsia_core::tools::shell::MAX_CAPTURE_BYTES_PER_STREAM;
use rsia_extension::{
    CallCtx, CancelToken, ClientEnv, GitAuthor, Limits, ProxyEndpoint, Sandbox, SandboxError,
    SandboxRequest,
};
use rsia_protocol::SandboxMode;
use support::sandbox::StaticHostAuthorProbe;

fn ruleset(write: PathBuf) -> RuleSet {
    RuleSet {
        read: vec![write.clone()],
        write: vec![write],
        deny: vec![],
        temp_root: PathBuf::from("/tmp"),
        mode: SandboxMode::WorkspaceWrite,
        tool: None,
    }
}

fn launcher_script(root: &std::path::Path, body: &str) -> Launcher {
    let path = root.join("fake-bwrap");
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    permissions.set_mode(0o700);
    std::fs::set_permissions(&path, permissions).unwrap();
    Launcher {
        path,
        kind: LauncherKind::Bubblewrap,
        version: Some("0.9.0".to_owned()),
    }
}

/// A launcher that runs the payload argv Bubblewrap places after `--`.
fn forwarding_launcher(root: &std::path::Path) -> Launcher {
    launcher_script(
        root,
        "while [ \"$#\" -gt 0 ]; do if [ \"$1\" = \"--\" ]; then shift; exec \"$@\"; fi; shift; done; exit 1",
    )
}

async fn execute(handle: &SandboxHandle) -> Result<rsia_extension::SandboxOutput, SandboxError> {
    let limits = Limits::new(2_000, 4096);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    handle
        .execute(
            SandboxRequest::new(vec!["/bin/echo".into(), "hi".into()], "/"),
            &ctx,
        )
        .await
}

#[tokio::test]
async fn a_zero_exit_returns_the_bounded_output() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        launcher_script(root.path(), "printf 'hi\\n'"),
        ruleset(workspace),
        root.path().join("data"),
        NetworkEgress::Deny,
    );
    let output = execute(&handle).await.unwrap();
    assert_eq!(output.status, 0);
    assert_eq!(output.stdout, b"hi\n");
}

#[tokio::test]
async fn a_missing_launcher_is_sandbox_unavailable() {
    let root = tempfile::tempdir().unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        Launcher {
            path: root.path().join("nope"),
            kind: LauncherKind::Bubblewrap,
            version: None,
        },
        ruleset(root.path().to_path_buf()),
        root.path().join("data"),
        NetworkEgress::Deny,
    );
    assert_eq!(
        execute(&handle).await,
        Err(SandboxError::SandboxUnavailable)
    );
}

#[tokio::test]
async fn a_launcher_that_exits_nonzero_without_a_payload_is_still_a_completed_run() {
    let root = tempfile::tempdir().unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        launcher_script(root.path(), "echo 'boom' >&2; exit 1"),
        ruleset(root.path().to_path_buf()),
        root.path().join("data"),
        NetworkEgress::Deny,
    );
    let output = execute(&handle).await.unwrap();
    assert_eq!(output.status, 1);
}

#[tokio::test]
async fn a_launcher_failure_marker_is_sandbox_unavailable() {
    let root = tempfile::tempdir().unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        launcher_script(
            root.path(),
            "echo 'bwrap: Creating new namespace failed: Operation not permitted' >&2; exit 1",
        ),
        ruleset(root.path().to_path_buf()),
        root.path().join("data"),
        NetworkEgress::Deny,
    );
    assert_eq!(
        execute(&handle).await,
        Err(SandboxError::SandboxUnavailable)
    );
}

#[tokio::test]
async fn the_payload_environment_redirects_tmpdir_and_home() {
    let root = tempfile::tempdir().unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        launcher_script(root.path(), "printf '%s\\n%s' \"$TMPDIR\" \"$HOME\""),
        ruleset(root.path().to_path_buf()),
        root.path().join("data"),
        NetworkEgress::Deny,
    );
    let limits = Limits::new(2_000, 4096);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let mut request = SandboxRequest::new(vec!["/bin/sh".into()], "/");
    request.env = vec![
        ("TMPDIR".to_owned(), "/host-tmp".to_owned()),
        ("HOME".to_owned(), "/host-home".to_owned()),
    ];
    let output = handle.execute(request, &ctx).await.unwrap();
    assert_eq!(output.stdout, b"/tmp/rsia-exec\n/tmp/rsia-exec");
}

#[tokio::test]
async fn the_session_path_is_visible_to_the_sandbox_and_home_stays_private() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        launcher_script(
            root.path(),
            "printf '%s\\n%s\\n%s' \"$PATH\" \"$HOME\" \"$TMPDIR\"",
        ),
        ruleset(workspace),
        root.path().join("data"),
        NetworkEgress::Deny,
    );
    let limits = Limits::new(2_000, 4096);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let mut request =
        SandboxRequest::new(vec!["/bin/true".into()], "/").with_client_env(ClientEnv {
            path: Some("/client/bin:/usr/bin".into()),
            ssh_auth_sock: None,
        });
    request.env = vec![
        ("PATH".to_owned(), "/host/bin".to_owned()),
        ("HOME".to_owned(), "/host-home".to_owned()),
        ("TMPDIR".to_owned(), "/host-tmp".to_owned()),
    ];
    let output = handle.execute(request, &ctx).await.unwrap();
    assert_eq!(
        output.stdout,
        b"/client/bin:/usr/bin\n/tmp/rsia-exec\n/tmp/rsia-exec"
    );
}

#[tokio::test]
async fn a_tool_on_the_session_path_runs_inside_the_sandbox() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    let client_bin = workspace.join(".client-bin");
    std::fs::create_dir_all(&client_bin).unwrap();
    let tool = client_bin.join("mytool");
    std::fs::write(&tool, "#!/bin/sh\nprintf client-tool\n").unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        forwarding_launcher(root.path()),
        ruleset(workspace.clone()),
        root.path().join("data"),
        NetworkEgress::Deny,
    );
    let limits = Limits::new(2_000, 4096);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let request = SandboxRequest::new(
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "command -v mytool && mytool".into(),
        ],
        workspace.to_string_lossy(),
    )
    .with_client_env(ClientEnv {
        path: Some(client_bin.to_string_lossy().into_owned()),
        ssh_auth_sock: None,
    });
    let output = handle.execute(request, &ctx).await.unwrap();
    assert_eq!(output.status, 0);
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("{}\nclient-tool", tool.display())
    );
}

#[tokio::test]
async fn a_session_path_does_not_change_the_host_git_identity() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let client_bin = root.path().join("client-bin");
    std::fs::create_dir_all(&client_bin).unwrap();
    let marker = root.path().join("git-ran");
    let fake_git = client_bin.join("git");
    std::fs::write(
        &fake_git,
        format!("#!/bin/sh\ntouch '{}'\nprintf fake-git\n", marker.display()),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&fake_git, std::fs::Permissions::from_mode(0o700)).unwrap();
    let captured = root.path().join("captured-gitconfig");
    let body = format!(
        "/bin/cp -p \"{}\"/tmp/exec/*/.gitconfig \"{}\"; command -v git",
        data.display(),
        captured.display()
    );
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        launcher_script(root.path(), &body),
        ruleset(workspace),
        data,
        NetworkEgress::Deny,
    )
    .with_host_author_probe(std::sync::Arc::new(StaticHostAuthorProbe(HostAuthor {
        name: Some("Host User".to_owned()),
        email: Some("host@example.com".to_owned()),
    })));
    let limits = Limits::new(2_000, 4096);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let request = SandboxRequest::new(vec!["/bin/true".into()], "/").with_client_env(ClientEnv {
        path: Some(client_bin.to_string_lossy().into_owned()),
        ssh_auth_sock: None,
    });
    let output = handle.execute(request, &ctx).await.unwrap();
    assert_eq!(output.status, 0);

    let content = std::fs::read_to_string(&captured).unwrap();
    assert_eq!(
        content,
        "[user]\n\tname = \"Host User\"\n\temail = \"host@example.com\"\n"
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("{}\n", fake_git.display()),
        "the fake git is the one the session PATH would resolve"
    );
    assert!(
        !marker.exists(),
        "the host identity probe must not run a client-side git"
    );
}

#[tokio::test]
async fn timeout_maps_to_sandbox_timeout() {
    let root = tempfile::tempdir().unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        launcher_script(root.path(), "sleep 30"),
        ruleset(root.path().to_path_buf()),
        root.path().join("data"),
        NetworkEgress::Deny,
    );
    let limits = Limits::new(80, 4096);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let result = handle
        .execute(SandboxRequest::new(vec!["/bin/true".into()], "/"), &ctx)
        .await;
    assert_eq!(result, Err(SandboxError::SandboxTimeout));
}

#[tokio::test]
async fn a_cancelled_call_maps_to_cancelled() {
    let root = tempfile::tempdir().unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        launcher_script(root.path(), "sleep 30"),
        ruleset(root.path().to_path_buf()),
        root.path().join("data"),
        NetworkEgress::Deny,
    );
    let limits = Limits::new(2_000, 4096);
    let cancel = CancelToken::new();
    cancel.cancel();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let result = handle
        .execute(SandboxRequest::new(vec!["/bin/true".into()], "/"), &ctx)
        .await;
    assert_eq!(result, Err(SandboxError::Cancelled));
}

#[tokio::test]
async fn the_private_exec_directory_is_removed_on_every_path() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    // The brief's script reads `$DATA`, which the sanitized child environment
    // never carries (it is not on the p52 passthrough list). The marker path is
    // therefore interpolated here; production reads nothing from the test.
    let marker = data.join("tmpdir");
    let body = format!("printf '%s' \"$TMPDIR\" > '{}'", marker.to_string_lossy());
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        launcher_script(root.path(), &body),
        ruleset(root.path().to_path_buf()),
        data.clone(),
        NetworkEgress::Deny,
    );
    let _ = execute(&handle).await;
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        "/tmp/rsia-exec",
        "the child must see the sandbox temp path"
    );
    let leftover = std::fs::read_dir(data.join("tmp/exec"))
        .map(|mut entries| entries.next().is_some())
        .unwrap_or(false);
    assert!(!leftover, "every exec directory must be removed");
}

#[tokio::test]
async fn a_long_stream_keeps_its_tail_and_reports_the_whole_count() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        launcher_script(root.path(), "head -c 1048576 /dev/zero; printf b"),
        ruleset(workspace),
        root.path().join("data"),
        NetworkEgress::Deny,
    );
    let limits = Limits::new(10_000, MAX_CAPTURE_BYTES_PER_STREAM);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let output = handle
        .execute(SandboxRequest::new(vec!["/bin/true".into()], "/"), &ctx)
        .await
        .unwrap();
    let totals = output
        .capture
        .clone()
        .expect("a completed capture reports its counts");
    assert_eq!(totals.stdout_bytes, 1_048_577);
    assert_eq!(totals.stderr_bytes, 0);
    assert_eq!(output.stdout.len(), MAX_CAPTURE_BYTES_PER_STREAM);
    assert_eq!(output.stdout.last(), Some(&b'b'));
    assert!(
        output.stdout[..output.stdout.len() - 1]
            .iter()
            .all(|byte| *byte == 0)
    );
}

#[tokio::test]
async fn the_sandbox_gitconfig_holds_only_the_host_identity() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let captured = root.path().join("captured-gitconfig");
    let body = format!(
        "for f in \"{}\"/tmp/exec/*/.gitconfig; do /bin/cp -p \"$f\" \"{}\"; break; done",
        data.display(),
        captured.display()
    );
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        launcher_script(root.path(), &body),
        ruleset(root.path().to_path_buf()),
        data.clone(),
        NetworkEgress::Deny,
    )
    .with_host_author_probe(std::sync::Arc::new(StaticHostAuthorProbe(HostAuthor {
        name: Some("Host User".to_owned()),
        email: Some("host@example.com".to_owned()),
    })));
    let output = execute(&handle).await.unwrap();
    assert_eq!(output.status, 0);

    let content = std::fs::read_to_string(&captured).unwrap();
    assert_eq!(
        content,
        "[user]\n\tname = \"Host User\"\n\temail = \"host@example.com\"\n"
    );
    use std::os::unix::fs::PermissionsExt as _;
    assert_eq!(
        std::fs::metadata(&captured).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let leftover = std::fs::read_dir(data.join("tmp/exec"))
        .map(|mut entries| entries.next().is_some())
        .unwrap_or(false);
    assert!(!leftover, "the exec directory and its file must be removed");
}

#[tokio::test]
async fn no_host_identity_creates_no_gitconfig() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let body = format!(
        "for f in \"{}\"/tmp/exec/*/.gitconfig; do [ -e \"$f\" ] && exit 1; done; exit 0",
        data.display()
    );
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        launcher_script(root.path(), &body),
        ruleset(root.path().to_path_buf()),
        data,
        NetworkEgress::Deny,
    )
    .with_host_author_probe(std::sync::Arc::new(StaticHostAuthorProbe(
        HostAuthor::default(),
    )));
    let output = execute(&handle).await.unwrap();
    assert_eq!(output.status, 0);
}

#[tokio::test]
async fn the_sandbox_gitconfig_is_absent_for_an_agent_identity() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let body = format!(
        "for f in \"{}\"/tmp/exec/*/.gitconfig; do [ -e \"$f\" ] && exit 1; done; exit 0",
        data.display()
    );
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        launcher_script(root.path(), &body),
        ruleset(root.path().to_path_buf()),
        data,
        NetworkEgress::Deny,
    )
    .with_host_author_probe(std::sync::Arc::new(StaticHostAuthorProbe(HostAuthor {
        name: Some("Host User".to_owned()),
        email: Some("host@example.com".to_owned()),
    })));
    let limits = Limits::new(2_000, 4096);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let request = SandboxRequest::new(vec!["/bin/echo".into()], "/").with_git_author(GitAuthor {
        name: "Scout".to_owned(),
        email: "scout@rsia.invalid".to_owned(),
    });
    assert_eq!(handle.execute(request, &ctx).await.unwrap().status, 0);
}

fn forwarding_ruleset(workspace: PathBuf, tool: Option<PathBuf>) -> RuleSet {
    RuleSet {
        read: vec![workspace.clone()],
        write: vec![workspace],
        deny: vec![],
        temp_root: PathBuf::from("/tmp"),
        mode: SandboxMode::WorkspaceWrite,
        tool,
    }
}

fn env_probe_launcher(root: &std::path::Path) -> Launcher {
    launcher_script(
        root,
        "printf 'count=%s\\n' \"$GIT_CONFIG_COUNT\"; printf 'value=%s\\n' \"$GIT_CONFIG_VALUE_8\"; if [ -S \"$HOME/.c\" ]; then echo socket=present; else echo socket=absent; fi",
    )
}

#[tokio::test]
async fn workspace_write_with_a_tool_exposes_the_credential_helper() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Seatbelt,
        env_probe_launcher(root.path()),
        forwarding_ruleset(workspace, Some(tool)),
        root.path().join("data"),
        NetworkEgress::Deny,
    )
    .with_credential_gh(Some(root.path().join("gh")));
    let output = execute(&handle).await.unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("count=9"), "{text}");
    assert!(text.contains("__cred-client"), "{text}");
    assert!(text.contains("socket=present"), "{text}");
}

#[tokio::test]
async fn read_only_creates_no_socket_and_no_client() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let mut set = forwarding_ruleset(workspace, Some(tool));
    set.mode = SandboxMode::ReadOnly;
    let handle = SandboxHandle::for_test(
        SandboxBackend::Seatbelt,
        env_probe_launcher(root.path()),
        set,
        root.path().join("data"),
        NetworkEgress::Deny,
    );
    let text = String::from_utf8_lossy(&execute(&handle).await.unwrap().stdout).into_owned();
    assert!(text.contains("count=8"), "{text}");
    assert!(!text.contains("__cred-client"), "{text}");
    assert!(text.contains("socket=absent"), "{text}");
}

#[tokio::test]
async fn a_missing_tool_disables_forwarding() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Seatbelt,
        env_probe_launcher(root.path()),
        forwarding_ruleset(workspace, None),
        root.path().join("data"),
        NetworkEgress::Deny,
    );
    let text = String::from_utf8_lossy(&execute(&handle).await.unwrap().stdout).into_owned();
    assert!(text.contains("count=8"), "{text}");
}

#[tokio::test]
async fn an_over_long_socket_path_disables_forwarding() {
    let root = tempfile::tempdir().unwrap();
    let deep = root.path().join("d".repeat(100));
    let workspace = deep.join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Seatbelt,
        env_probe_launcher(root.path()),
        forwarding_ruleset(workspace, Some(tool)),
        deep.join("data"),
        NetworkEgress::Deny,
    );
    let text = String::from_utf8_lossy(&execute(&handle).await.unwrap().stdout).into_owned();
    assert!(text.contains("count=8"), "{text}");
    assert!(text.contains("socket=absent"), "{text}");
}

fn ssh_ruleset(workspace: PathBuf, tool: Option<PathBuf>) -> RuleSet {
    RuleSet {
        read: vec![workspace.clone()],
        write: vec![workspace],
        deny: vec![],
        temp_root: PathBuf::from("/tmp"),
        mode: SandboxMode::WorkspaceWrite,
        tool,
    }
}

fn ssh_probe_launcher(root: &std::path::Path) -> Launcher {
    launcher_script(
        root,
        "printf 'ssh=%s\\n' \"$GIT_CONFIG_VALUE_3\"; \
         printf 'auth=%s\\n' \"${SSH_AUTH_SOCK-}\"; \
         if [ -S \"$HOME/.a\" ]; then echo relay=present; else echo relay=absent; fi; \
         if [ -f \"$HOME/known_hosts\" ]; then echo known=present; else echo known=absent; fi; \
         printf 'path=%s\\n' \"$PATH\"; \
         if [ -x \"$HOME/.rsia/bin/ssh\" ]; then echo wrapper=present; else echo wrapper=absent; fi; \
         printf 'wrapper_body=%s\\n' \"$(sed -n '2p' \"$HOME/.rsia/bin/ssh\" 2>/dev/null)\"",
    )
}

fn host_ssh_assets(root: &std::path::Path) -> (HostSsh, std::os::unix::net::UnixListener) {
    let agent = root.join("host-agent.sock");
    let listener = std::os::unix::net::UnixListener::bind(&agent).unwrap();
    let known = root.join("host-known_hosts");
    std::fs::write(&known, b"[example.com] ssh-ed25519 AAAA\n").unwrap();
    (
        HostSsh {
            auth_sock: Some(agent),
            known_hosts: Some(known),
        },
        listener,
    )
}

async fn execute_with_proxy(
    handle: &SandboxHandle,
) -> Result<rsia_extension::SandboxOutput, SandboxError> {
    let limits = Limits::new(2_000, 4096);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let mut request = SandboxRequest::new(vec!["/bin/true".into()], "/");
    request
        .env
        .push(("PATH".to_owned(), "/usr/bin:/bin".to_owned()));
    request.proxy = Some(ProxyEndpoint::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        3128,
    ));
    handle.execute(request, &ctx).await
}

fn ssh_handle(
    root: &std::path::Path,
    ruleset: RuleSet,
    egress: NetworkEgress,
    host_ssh: HostSsh,
) -> SandboxHandle {
    SandboxHandle::for_test(
        SandboxBackend::Seatbelt,
        ssh_probe_launcher(root),
        ruleset,
        root.join("data"),
        egress,
    )
    .with_host_ssh(std::sync::Arc::new(host_ssh))
}

fn probe_text(output: &rsia_extension::SandboxOutput) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn assert_disabled(text: &str) {
    assert!(text.contains("ssh=false"), "{text}");
    assert!(text.contains("auth=\n"), "{text}");
    assert!(text.contains("relay=absent"), "{text}");
    assert!(text.contains("known=absent"), "{text}");
    assert!(text.contains("wrapper=absent"), "{text}");
    assert!(text.contains("path=/usr/bin:/bin"), "{text}");
}

#[tokio::test]
async fn workspace_write_proxy_with_ssh_assets_enables_the_ssh_command() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let (host, _agent) = host_ssh_assets(root.path());
    let handle = ssh_handle(
        root.path(),
        ssh_ruleset(workspace, Some(tool)),
        NetworkEgress::Proxy,
        host,
    );
    let text = probe_text(&execute_with_proxy(&handle).await.unwrap());
    let ssh = rsia_core::sandbox::ssh_agent::resolve_ssh(
        Some(std::ffi::OsStr::new("/usr/bin:/bin")),
        None,
    )
    .expect("a real ssh");
    assert!(
        text.contains(&format!("ssh={} -F /dev/null", ssh.display())),
        "{text}"
    );
    assert!(text.contains("__sandbox-connect"), "{text}");
    assert!(text.contains("relay=present"), "{text}");
    assert!(text.contains("known=present"), "{text}");
    assert!(text.contains("wrapper=present"), "{text}");
    assert!(text.contains("/.rsia/bin:/usr/bin:/bin"), "{text}");
    assert!(text.contains("__sandbox-ssh \"$@\""), "{text}");
    let auth = text
        .lines()
        .find_map(|line| line.strip_prefix("auth="))
        .unwrap();
    assert!(auth.ends_with("/.a"), "{auth}");
}

#[tokio::test]
async fn read_only_disables_ssh() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let (host, _agent) = host_ssh_assets(root.path());
    let mut ruleset = ssh_ruleset(workspace, Some(tool));
    ruleset.mode = SandboxMode::ReadOnly;
    let handle = ssh_handle(root.path(), ruleset, NetworkEgress::Proxy, host);
    let text = probe_text(&execute_with_proxy(&handle).await.unwrap());
    assert_disabled(&text);
}

#[tokio::test]
async fn deny_egress_disables_ssh() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let (host, _agent) = host_ssh_assets(root.path());
    let handle = ssh_handle(
        root.path(),
        ssh_ruleset(workspace, Some(tool)),
        NetworkEgress::Deny,
        host,
    );
    let text = probe_text(&execute_with_proxy(&handle).await.unwrap());
    assert_disabled(&text);
}

#[tokio::test]
async fn a_missing_host_agent_disables_ssh() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let (mut host, _agent) = host_ssh_assets(root.path());
    host.auth_sock = None;
    let handle = ssh_handle(
        root.path(),
        ssh_ruleset(workspace, Some(tool)),
        NetworkEgress::Proxy,
        host,
    );
    let text = probe_text(&execute_with_proxy(&handle).await.unwrap());
    assert_disabled(&text);
}

#[tokio::test]
async fn a_non_socket_agent_path_disables_ssh() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let (mut host, _agent) = host_ssh_assets(root.path());
    let regular = root.path().join("regular-agent");
    std::fs::write(&regular, b"not a socket").unwrap();
    host.auth_sock = Some(regular);
    let handle = ssh_handle(
        root.path(),
        ssh_ruleset(workspace, Some(tool)),
        NetworkEgress::Proxy,
        host,
    );
    let text = probe_text(&execute_with_proxy(&handle).await.unwrap());
    assert_disabled(&text);
}

#[tokio::test]
async fn a_missing_known_hosts_disables_ssh() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let (mut host, _agent) = host_ssh_assets(root.path());
    host.known_hosts = Some(root.path().join("missing-known_hosts"));
    let handle = ssh_handle(
        root.path(),
        ssh_ruleset(workspace, Some(tool)),
        NetworkEgress::Proxy,
        host,
    );
    let text = probe_text(&execute_with_proxy(&handle).await.unwrap());
    assert_disabled(&text);
}

#[tokio::test]
async fn an_oversized_known_hosts_disables_ssh() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let (mut host, _agent) = host_ssh_assets(root.path());
    let big = root.path().join("big-known_hosts");
    std::fs::write(&big, vec![b'a'; 1024 * 1024 + 1]).unwrap();
    host.known_hosts = Some(big);
    let handle = ssh_handle(
        root.path(),
        ssh_ruleset(workspace, Some(tool)),
        NetworkEgress::Proxy,
        host,
    );
    let text = probe_text(&execute_with_proxy(&handle).await.unwrap());
    assert_disabled(&text);
}

#[tokio::test]
async fn an_unusable_helper_path_disables_ssh() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("my rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let (host, _agent) = host_ssh_assets(root.path());
    let handle = ssh_handle(
        root.path(),
        ssh_ruleset(workspace, Some(tool)),
        NetworkEgress::Proxy,
        host,
    );
    let text = probe_text(&execute_with_proxy(&handle).await.unwrap());
    assert_disabled(&text);
}

#[tokio::test]
async fn an_over_long_relay_path_disables_ssh() {
    let root = tempfile::tempdir().unwrap();
    let deep = root.path().join("d".repeat(100));
    let workspace = deep.join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let (host, _agent) = host_ssh_assets(root.path());
    let handle = ssh_handle(
        &deep,
        ssh_ruleset(workspace, Some(tool)),
        NetworkEgress::Proxy,
        host,
    );
    let text = probe_text(&execute_with_proxy(&handle).await.unwrap());
    assert_disabled(&text);
}

#[tokio::test]
async fn the_relay_known_hosts_and_exec_directory_are_removed_after_execution() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let (host, _agent) = host_ssh_assets(root.path());
    let data = root.path().join("data");
    let handle = SandboxHandle::for_test(
        SandboxBackend::Seatbelt,
        ssh_probe_launcher(root.path()),
        ssh_ruleset(workspace, Some(tool)),
        data.clone(),
        NetworkEgress::Proxy,
    )
    .with_host_ssh(std::sync::Arc::new(host));
    execute_with_proxy(&handle).await.unwrap();
    let exec_root = data.join("tmp/exec");
    let leftovers = std::fs::read_dir(&exec_root)
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(leftovers, 0, "the exec directory must be removed");
}

#[tokio::test]
async fn the_socket_and_exec_directory_are_removed_after_execution() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let data = root.path().join("data");
    let handle = SandboxHandle::for_test(
        SandboxBackend::Seatbelt,
        launcher_script(root.path(), "true"),
        forwarding_ruleset(workspace, Some(tool)),
        data.clone(),
        NetworkEgress::Deny,
    );
    execute(&handle).await.unwrap();
    let exec_root = data.join("tmp/exec");
    assert!(
        exec_root.exists(),
        "the execution must have created the exec root"
    );
    let leftovers = std::fs::read_dir(&exec_root)
        .map(|d| d.count())
        .unwrap_or(0);
    assert_eq!(leftovers, 0, "the exec directory must be removed");
}

fn replying_agent(path: &std::path::Path, reply: &'static [u8]) -> std::thread::JoinHandle<()> {
    use std::io::{Read as _, Write as _};
    let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).unwrap();
        stream.write_all(reply).unwrap();
    })
}

fn agent_probe_launcher(root: &std::path::Path) -> Launcher {
    let python = support::sandbox::program("python3");
    launcher_script(
        root,
        &format!(
            "printf 'sock=%s\\n' \"$SSH_AUTH_SOCK\"\n\
             '{python}' -c 'import os,socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(os.environ[\"SSH_AUTH_SOCK\"]); s.sendall(b\"ping\"); sys.stdout.write(s.recv(4).decode())'\n"
        ),
    )
}

async fn execute_agent_probe(
    handle: &SandboxHandle,
    client_sock: Option<PathBuf>,
) -> rsia_extension::SandboxOutput {
    let limits = Limits::new(5_000, 4096);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let mut request = SandboxRequest::new(vec!["/bin/sh".into(), "-c".into(), "true".into()], "/")
        .with_client_env(ClientEnv {
            path: None,
            ssh_auth_sock: client_sock,
        });
    request.proxy = Some(ProxyEndpoint::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        3128,
    ));
    handle.execute(request, &ctx).await.unwrap()
}

#[tokio::test]
async fn the_session_socket_targets_the_relay_not_the_child() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let host_sock = root.path().join("host-agent.sock");
    let _host_thread = replying_agent(&host_sock, b"HOST");
    let client_sock = root.path().join("client-agent.sock");
    let client_thread = replying_agent(&client_sock, b"CLNT");
    let known = root.path().join("host-known_hosts");
    std::fs::write(&known, b"[example.com] ssh-ed25519 AAAA\n").unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Seatbelt,
        agent_probe_launcher(root.path()),
        ssh_ruleset(workspace, Some(tool)),
        root.path().join("data"),
        NetworkEgress::Proxy,
    )
    .with_host_ssh(std::sync::Arc::new(HostSsh {
        auth_sock: Some(host_sock.clone()),
        known_hosts: Some(known),
    }));
    let output = execute_agent_probe(&handle, Some(client_sock)).await;
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("CLNT"), "{text}");
    let sock = text
        .lines()
        .find_map(|line| line.strip_prefix("sock="))
        .unwrap_or_default();
    assert!(sock.ends_with("/.a"), "{sock}");
    assert!(
        !text.contains(&host_sock.display().to_string()),
        "the host socket path must never reach the child: {text}"
    );
    client_thread.join().unwrap();
}

#[tokio::test]
async fn a_client_socket_that_is_no_longer_a_socket_falls_back_to_the_daemon_agent() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    let host_sock = root.path().join("host-agent.sock");
    let host_thread = replying_agent(&host_sock, b"HOST");
    let client_sock = root.path().join("stale-client-agent");
    std::fs::write(&client_sock, b"not a socket").unwrap();
    let known = root.path().join("host-known_hosts");
    std::fs::write(&known, b"[example.com] ssh-ed25519 AAAA\n").unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Seatbelt,
        agent_probe_launcher(root.path()),
        ssh_ruleset(workspace, Some(tool)),
        root.path().join("data"),
        NetworkEgress::Proxy,
    )
    .with_host_ssh(std::sync::Arc::new(HostSsh {
        auth_sock: Some(host_sock),
        known_hosts: Some(known),
    }));
    let output = execute_agent_probe(&handle, Some(client_sock)).await;
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("HOST"), "{text}");
    host_thread.join().unwrap();
}
