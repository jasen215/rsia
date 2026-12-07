use std::path::PathBuf;

use rsia_core::sandbox::{
    Launcher, LauncherKind, NetworkEgress, RuleSet, SandboxBackend, SandboxHandle,
};
use rsia_core::tools::shell::MAX_CAPTURE_BYTES_PER_STREAM;
use rsia_extension::{CallCtx, CancelToken, Limits, Sandbox, SandboxError, SandboxRequest};
use rsia_protocol::SandboxMode;

fn ruleset(write: PathBuf) -> RuleSet {
    RuleSet {
        read: vec![write.clone()],
        write: vec![write],
        deny: vec![],
        temp_root: PathBuf::from("/tmp"),
        mode: SandboxMode::WorkspaceWrite,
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
async fn the_fallback_gitconfig_is_written_private() {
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
    );
    let output = execute(&handle).await.unwrap();
    assert_eq!(output.status, 0);

    let content = std::fs::read_to_string(&captured).unwrap();
    assert_eq!(
        content,
        format!(
            "[user]\n\tname = {}\n\temail = {}\n",
            rsia_core::sandbox::FALLBACK_GIT_AUTHOR_NAME,
            rsia_core::sandbox::FALLBACK_GIT_AUTHOR_EMAIL
        )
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
