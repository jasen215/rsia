#![allow(dead_code, unused_imports)]
use crate::support;

use std::path::PathBuf;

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
        workspace_roots: Vec::new(),
        temp_root: PathBuf::from("/tmp"),
        mode: SandboxMode::WorkspaceWrite,
        read_scope: rsia_protocol::security::ReadScope::Scoped,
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
        launcher_script(
            root.path(),
            "printf '%s\\n%s\\n%s\\n%s' \"$TMPDIR\" \"$TMP\" \"$TEMP\" \"$HOME\"",
        ),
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
        ("TMP".to_owned(), "/host-tmp".to_owned()),
        ("TEMP".to_owned(), "/host-tmp".to_owned()),
        ("HOME".to_owned(), "/host-home".to_owned()),
    ];
    let output = handle.execute(request, &ctx).await.unwrap();
    assert_eq!(
        output.stdout,
        b"/tmp/rsia-exec\n/tmp/rsia-exec\n/tmp/rsia-exec\n/tmp/rsia-exec"
    );
}

#[tokio::test]
async fn a_failed_private_directory_creation_fails_closed() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    // Make the exec base impossible to create without touching host `/tmp`.
    std::fs::write(data.join("tmp"), b"not a directory").unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        launcher_script(root.path(), "exit 0"),
        ruleset(root.path().to_path_buf()),
        data,
        NetworkEgress::Deny,
    );
    assert_eq!(
        execute(&handle).await,
        Err(SandboxError::SandboxUnavailable)
    );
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
        workspace_roots: Vec::new(),
        temp_root: PathBuf::from("/tmp"),
        mode: SandboxMode::WorkspaceWrite,
        read_scope: rsia_protocol::security::ReadScope::Scoped,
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
        workspace_roots: Vec::new(),
        temp_root: PathBuf::from("/tmp"),
        mode: SandboxMode::WorkspaceWrite,
        read_scope: rsia_protocol::security::ReadScope::Scoped,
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
         if [ -x \"$HOME/.rsia/bin/ssh\" ]; then echo wrapper=present; else echo wrapper=absent; fi; \
         printf 'path=%s\\n' \"$PATH\"",
    )
}

fn ssh_handle(root: &std::path::Path, ruleset: RuleSet, egress: NetworkEgress) -> SandboxHandle {
    SandboxHandle::for_test(
        SandboxBackend::Seatbelt,
        ssh_probe_launcher(root),
        ruleset,
        root.join("data"),
        egress,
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

fn workspace_and_tool(root: &std::path::Path) -> (PathBuf, PathBuf) {
    let workspace = root.join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let tool = root.join("rsia");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    (workspace, tool)
}

#[tokio::test]
async fn ssh_is_never_enabled_in_a_sandbox_execution() {
    let root = tempfile::tempdir().unwrap();
    let (workspace, tool) = workspace_and_tool(root.path());
    let handle = ssh_handle(
        root.path(),
        ssh_ruleset(workspace, Some(tool)),
        NetworkEgress::Proxy,
    );
    let text = probe_text(&execute_with_proxy(&handle).await.unwrap());
    assert_disabled(&text);
}

#[tokio::test]
async fn read_only_also_leaves_ssh_disabled() {
    let root = tempfile::tempdir().unwrap();
    let (workspace, tool) = workspace_and_tool(root.path());
    let mut ruleset = ssh_ruleset(workspace, Some(tool));
    ruleset.mode = SandboxMode::ReadOnly;
    let handle = ssh_handle(root.path(), ruleset, NetworkEgress::Proxy);
    let text = probe_text(&execute_with_proxy(&handle).await.unwrap());
    assert_disabled(&text);
}

#[tokio::test]
async fn deny_egress_also_leaves_ssh_disabled() {
    let root = tempfile::tempdir().unwrap();
    let (workspace, tool) = workspace_and_tool(root.path());
    let handle = ssh_handle(
        root.path(),
        ssh_ruleset(workspace, Some(tool)),
        NetworkEgress::Deny,
    );
    let text = probe_text(&execute_with_proxy(&handle).await.unwrap());
    assert_disabled(&text);
}

#[tokio::test]
async fn allow_egress_also_leaves_ssh_disabled() {
    let root = tempfile::tempdir().unwrap();
    let (workspace, tool) = workspace_and_tool(root.path());
    let handle = ssh_handle(
        root.path(),
        ssh_ruleset(workspace, Some(tool)),
        NetworkEgress::Allow,
    );
    let text = probe_text(&execute_with_proxy(&handle).await.unwrap());
    assert_disabled(&text);
}

fn gh_probe_launcher(root: &std::path::Path) -> Launcher {
    launcher_script(
        root,
        "printf 'gh=%s|github=%s' \"${GH_TOKEN-unset}\" \"${GITHUB_TOKEN-unset}\"",
    )
}

fn fake_gh(root: &std::path::Path, body: &str) -> PathBuf {
    let path = root.join("gh");
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path
}

#[tokio::test]
async fn workspace_write_with_a_gh_injects_the_token() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let gh = fake_gh(root.path(), "echo host-token");
    let handle = SandboxHandle::for_test(
        SandboxBackend::Seatbelt,
        gh_probe_launcher(root.path()),
        forwarding_ruleset(workspace, None),
        root.path().join("data"),
        NetworkEgress::Deny,
    )
    .with_credential_gh(Some(gh));
    let text = String::from_utf8_lossy(&execute(&handle).await.unwrap().stdout).into_owned();
    assert_eq!(text, "gh=host-token|github=unset", "{text}");
}

#[tokio::test]
async fn read_only_never_injects_the_token() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let gh = fake_gh(root.path(), "echo host-token");
    let mut set = forwarding_ruleset(workspace, None);
    set.mode = SandboxMode::ReadOnly;
    let handle = SandboxHandle::for_test(
        SandboxBackend::Seatbelt,
        gh_probe_launcher(root.path()),
        set,
        root.path().join("data"),
        NetworkEgress::Deny,
    )
    .with_credential_gh(Some(gh));
    let text = String::from_utf8_lossy(&execute(&handle).await.unwrap().stdout).into_owned();
    assert_eq!(text, "gh=unset|github=unset", "{text}");
}

#[tokio::test]
async fn a_missing_gh_injects_nothing() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Seatbelt,
        gh_probe_launcher(root.path()),
        forwarding_ruleset(workspace, None),
        root.path().join("data"),
        NetworkEgress::Deny,
    );
    let text = String::from_utf8_lossy(&execute(&handle).await.unwrap().stdout).into_owned();
    assert_eq!(text, "gh=unset|github=unset", "{text}");
}

#[tokio::test]
async fn a_failing_or_empty_gh_injects_nothing() {
    for body in ["exit 1", "true"] {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("w");
        std::fs::create_dir_all(&workspace).unwrap();
        let gh = fake_gh(root.path(), body);
        let handle = SandboxHandle::for_test(
            SandboxBackend::Seatbelt,
            gh_probe_launcher(root.path()),
            forwarding_ruleset(workspace, None),
            root.path().join("data"),
            NetworkEgress::Deny,
        )
        .with_credential_gh(Some(gh));
        let text = String::from_utf8_lossy(&execute(&handle).await.unwrap().stdout).into_owned();
        assert_eq!(text, "gh=unset|github=unset", "body: {body}");
    }
}

#[tokio::test]
async fn a_forged_client_token_never_survives() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let handle = SandboxHandle::for_test(
        SandboxBackend::Seatbelt,
        gh_probe_launcher(root.path()),
        forwarding_ruleset(workspace, None),
        root.path().join("data"),
        NetworkEgress::Deny,
    );
    let limits = Limits::new(2_000, 4096);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let mut request = SandboxRequest::new(vec!["/bin/echo".into(), "hi".into()], "/");
    request.env = vec![
        ("GH_TOKEN".to_owned(), "forged".to_owned()),
        ("GITHUB_TOKEN".to_owned(), "forged".to_owned()),
    ];
    let text =
        String::from_utf8_lossy(&handle.execute(request, &ctx).await.unwrap().stdout).into_owned();
    assert_eq!(text, "gh=unset|github=unset", "{text}");
}

#[tokio::test]
async fn injection_does_not_depend_on_the_forwarder() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let gh = fake_gh(root.path(), "echo host-token");
    // tool: None means credential_plan refuses (cli_missing); the injection
    // must still run.
    let handle = SandboxHandle::for_test(
        SandboxBackend::Seatbelt,
        gh_probe_launcher(root.path()),
        forwarding_ruleset(workspace, None),
        root.path().join("data"),
        NetworkEgress::Deny,
    )
    .with_credential_gh(Some(gh));
    let text = String::from_utf8_lossy(&execute(&handle).await.unwrap().stdout).into_owned();
    assert_eq!(text, "gh=host-token|github=unset", "{text}");
}
