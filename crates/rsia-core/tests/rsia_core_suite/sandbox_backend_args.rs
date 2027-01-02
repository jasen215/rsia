#![allow(dead_code, unused_imports)]
use std::path::{Path, PathBuf};

use rsia_core::sandbox::backend::{bwrap, seatbelt};
use rsia_core::sandbox::{
    DenyKind, DenyPath, Launcher, LauncherKind, NetworkEgress, NetworkOutbound, RuleSet,
    SandboxBackend, ScratchTmp,
};
use rsia_extension::SandboxRequest;
use rsia_protocol::SandboxMode;

fn ruleset() -> RuleSet {
    RuleSet {
        read: vec![PathBuf::from("/work/proj"), PathBuf::from("/usr")],
        write: vec![PathBuf::from("/work/proj")],
        deny: vec![
            DenyPath {
                path: PathBuf::from("/home/u/.ssh"),
                kind: DenyKind::Dir,
            },
            DenyPath {
                path: PathBuf::from("/home/u/.ssh/id_rsa"),
                kind: DenyKind::File,
            },
        ],
        workspace_roots: Vec::new(),
        temp_root: PathBuf::from("/data/tmp"),
        mode: SandboxMode::WorkspaceWrite,
        read_scope: rsia_protocol::security::ReadScope::Scoped,
        tool: None,
    }
}

fn launcher(version: Option<&str>) -> Launcher {
    Launcher {
        path: PathBuf::from("/usr/bin/bwrap"),
        kind: LauncherKind::Bubblewrap,
        version: version.map(str::to_owned),
    }
}

#[test]
fn bwrap_uses_the_frozen_baseline_and_bind_order() {
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset(),
        &SandboxRequest::new(vec!["/bin/echo".into(), "hi".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    for required in [
        "--new-session",
        "--die-with-parent",
        "--unshare-pid",
        "--unshare-net",
        "--cap-drop",
        "ALL",
    ] {
        assert!(
            args.contains(&required.to_owned()),
            "missing {required}: {args:?}"
        );
    }
    for mount in [("--proc", "/proc"), ("--dev", "/dev"), ("--tmpfs", "/tmp")] {
        assert!(
            adjacent(&args, mount.0, mount.1).is_some(),
            "missing {} {}: {args:?}",
            mount.0,
            mount.1
        );
    }
    let ro_bind = args.iter().position(|arg| arg == "--ro-bind").unwrap();
    let writable = args.iter().position(|arg| arg == "--bind").unwrap();
    assert!(ro_bind < writable);
    let payload = args.iter().position(|arg| arg == "--").unwrap() + 1;
    assert_eq!(&args[payload..], &["/bin/echo", "hi"]);
}

fn adjacent(args: &[String], flag: &str, value: &str) -> Option<usize> {
    args.windows(2)
        .position(|pair| pair[0] == flag && pair[1] == value)
}

#[test]
fn bwrap_mounts_proc_dev_and_tmp_only_after_binding_the_host_root() {
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset(),
        &SandboxRequest::new(vec!["/bin/true".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    let host_root = adjacent(&args, "--ro-bind", "/").expect("host root bind");
    let proc_mount = adjacent(&args, "--proc", "/proc").expect("proc mount");
    let dev_mount = adjacent(&args, "--dev", "/dev").expect("dev mount");
    let tmp_mount = adjacent(&args, "--tmpfs", "/tmp").expect("tmp mount");
    assert!(
        host_root < proc_mount,
        "a later --ro-bind / would shadow the new /proc: {args:?}"
    );
    assert!(
        host_root < dev_mount,
        "a later --ro-bind / would shadow the new /dev: {args:?}"
    );
    assert!(
        host_root < tmp_mount,
        "a later --ro-bind / would shadow the private /tmp: {args:?}"
    );
    assert_eq!(
        args.windows(2)
            .filter(|pair| pair[0] == "--ro-bind" && pair[1] == "/")
            .count(),
        1,
        "the host root may only be bound once: {args:?}"
    );
}

#[test]
fn bwrap_keeps_the_namespace_flags_in_the_baseline_before_any_mount() {
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset(),
        &SandboxRequest::new(vec!["/bin/true".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    for flag in [
        "--new-session",
        "--die-with-parent",
        "--unshare-pid",
        "--unshare-net",
    ] {
        assert!(
            args.iter().any(|arg| arg == flag),
            "missing {flag}: {args:?}"
        );
    }
    let first_mount = args
        .iter()
        .position(|arg| {
            matches!(
                arg.as_str(),
                "--ro-bind" | "--bind" | "--dev" | "--proc" | "--tmpfs"
            )
        })
        .unwrap();
    let baseline_end = adjacent(&args, "--cap-drop", "ALL").expect("cap drop");
    assert!(
        baseline_end < first_mount,
        "the baseline must precede every mount: {args:?}"
    );
}

#[test]
fn bwrap_proxy_keeps_the_namespace_open_and_reports_the_bridge_row() {
    let capabilities = bwrap::capabilities(NetworkEgress::Proxy);
    assert!(!capabilities.unshare_net);
    assert_eq!(
        capabilities.network_outbound,
        NetworkOutbound::ProxyEndpoint
    );
    let dimensions = rsia_core::sandbox::SandboxDimensions::for_backend(
        rsia_core::sandbox::SandboxBackend::Bubblewrap,
        capabilities,
    );
    assert_eq!(
        dimensions.network,
        rsia_core::sandbox::DimensionState::Partial
    );
    assert_eq!(dimensions.sockets, rsia_core::sandbox::DimensionState::Full);
    assert_eq!(dimensions.files, rsia_core::sandbox::DimensionState::Full);
    assert_eq!(
        dimensions.enforcement(),
        rsia_extension::SandboxEnforcement::Partial
    );
}

#[test]
fn bwrap_proxy_argv_never_carries_unshare_net() {
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset(),
        &SandboxRequest::new(vec!["/bin/true".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Proxy,
    );
    assert!(!args.contains(&"--unshare-net".to_owned()));
    for required in [
        "--new-session",
        "--die-with-parent",
        "--unshare-pid",
        "--cap-drop",
    ] {
        assert!(args.contains(&required.to_owned()), "missing {required}");
    }
}

fn proxy_handle(supervisor: Option<&str>) -> rsia_core::sandbox::SandboxHandle {
    rsia_core::sandbox::SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        launcher(Some("0.9.0")),
        ruleset(),
        PathBuf::from("/data"),
        NetworkEgress::Proxy,
    )
    .with_supervisor(supervisor.map(PathBuf::from))
}

#[test]
fn a_proxy_bubblewrap_command_wraps_bwrap_in_the_supervisor() {
    let handle = proxy_handle(Some("/usr/bin/rsia"));
    let mut request = SandboxRequest::new(vec!["/bin/echo".into(), "hi".into()], "/work/proj");
    request.env = vec![(
        "RSIA_BRIDGE_SOCKET".into(),
        "/data/tmp/proxy/s/proxy.sock".into(),
    )];
    let child_env =
        rsia_core::sandbox::env::sanitize(&request.env, Path::new("/tmp/rsia-exec"), request.proxy);
    let parts = handle
        .command_parts(&request, Path::new("/data/tmp/exec/1"), &child_env)
        .unwrap();
    assert_eq!(parts.program, PathBuf::from("/usr/bin/rsia"));
    assert_eq!(
        &parts.args[..5],
        &["__sandbox-bridge", "--port", "3128", "--", "/usr/bin/bwrap"]
    );
    assert!(!parts.args.iter().any(|arg| arg == "--unshare-net"));
    assert_eq!(
        parts.bridge_socket.as_deref(),
        Some("/data/tmp/proxy/s/proxy.sock")
    );
    assert!(!child_env.iter().any(|(key, _)| key == "RSIA_BRIDGE_SOCKET"));
}

#[test]
fn a_proxy_bubblewrap_command_without_a_socket_fails_closed() {
    let handle = proxy_handle(Some("/usr/bin/rsia"));
    let request = SandboxRequest::new(vec!["/bin/true".into()], "/");
    let error = handle
        .command_parts(&request, Path::new("/data/tmp/exec/1"), &[])
        .expect_err("a bridged backend needs a socket");
    assert_eq!(error, rsia_extension::SandboxError::SandboxUnavailable);
}

#[test]
fn deny_and_allow_commands_still_run_the_launcher_directly() {
    for egress in [NetworkEgress::Deny, NetworkEgress::Allow] {
        let handle = rsia_core::sandbox::SandboxHandle::for_test(
            SandboxBackend::Bubblewrap,
            launcher(Some("0.9.0")),
            ruleset(),
            PathBuf::from("/data"),
            egress,
        );
        let request = SandboxRequest::new(vec!["/bin/true".into()], "/");
        let parts = handle
            .command_parts(&request, Path::new("/data/tmp/exec/1"), &[])
            .unwrap();
        assert_eq!(parts.program, PathBuf::from("/usr/bin/bwrap"));
        assert!(parts.bridge_socket.is_none());
    }
}

#[test]
fn bwrap_does_not_rebind_devices_the_private_dev_already_owns() {
    let ruleset = RuleSet {
        read: vec![PathBuf::from("/usr"), PathBuf::from("/dev/null")],
        write: Vec::new(),
        deny: Vec::new(),
        workspace_roots: Vec::new(),
        temp_root: PathBuf::from("/data/tmp"),
        mode: SandboxMode::WorkspaceWrite,
        read_scope: rsia_protocol::security::ReadScope::Scoped,
        tool: None,
    };
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset,
        &SandboxRequest::new(vec!["/bin/true".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    assert!(
        adjacent(&args, "--ro-bind", "/dev/null").is_none(),
        "rebinding the host /dev/null makes every write fail: {args:?}"
    );
    assert!(adjacent(&args, "--ro-bind", "/usr").is_some());
}

#[test]
fn bwrap_sets_argv0_for_a_supported_launcher() {
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset(),
        &SandboxRequest::new(vec!["/bin/echo".into(), "hi".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    let argv0 = adjacent(&args, "--argv0", "/bin/echo").expect("argv0");
    assert_eq!(args[argv0 + 2], "--");
    assert_eq!(&args[argv0 + 3..], &["/bin/echo", "hi"]);
}

#[test]
fn bwrap_gates_argv0_at_version_0_5_0() {
    for (version, expected) in [
        (Some("0.5.0"), true),
        (Some("0.4.9"), false),
        (Some("not-a-version"), false),
        (None, false),
    ] {
        let args = bwrap::arguments(
            &launcher(version),
            &ruleset(),
            &SandboxRequest::new(vec!["/bin/true".into()], "/work/proj"),
            "/tmp/rsia-exec",
            NetworkEgress::Deny,
        );
        assert_eq!(
            args.contains(&"--argv0".to_owned()),
            expected,
            "version {version:?}"
        );
    }
}

#[test]
fn bwrap_masks_the_workspace_parent_before_rebinding_the_root() {
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset(),
        &SandboxRequest::new(vec!["/bin/true".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    let mask = adjacent(&args, "--tmpfs", "/work").expect("parent mask");
    let rebind = adjacent(&args, "--bind", "/work/proj").expect("workspace rebind");
    assert!(mask < rebind);
}

#[test]
fn linux_bubblewrap_args_are_unchanged_for_a_requested_full_disk() {
    use rsia_core::security::{CompileInputs, compile};
    use rsia_protocol::security::{PolicyIntent, ReadScope as PolicyReadScope, SourceTrust};
    use rsia_protocol::{ApprovalPolicy, RootMode, WorkspaceRootView, WorkspaceTrust};

    let requested = PolicyIntent {
        profile: SandboxMode::WorkspaceWrite,
        read_scope: PolicyReadScope::FullDisk,
        approval: ApprovalPolicy::Ask,
    };
    let roots = [WorkspaceRootView {
        path: "/work/proj".to_owned(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let trust = WorkspaceTrust::Trusted;
    let inputs = CompileInputs {
        source: SourceTrust::LocalInteractive,
        requested: &requested,
        read_scope_explicit: true,
        ceiling_profile: SandboxMode::DangerFullAccess,
        trust: &trust,
        roots: &roots,
        denied_paths: &[],
        read_scope_ceiling: PolicyReadScope::Scoped,
        parent_policy: None,
    };
    let compiled = compile(&inputs).expect("the scoped ceiling compiles");
    assert_eq!(compiled.effective.read_scope, PolicyReadScope::Scoped);

    let mut ruleset = ruleset();
    ruleset.read_scope = compiled.effective.read_scope;
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset,
        &SandboxRequest::new(vec!["/bin/true".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    assert!(
        adjacent(&args, "--tmpfs", "/work").is_some(),
        "bubblewrap still masks the workspace parent under a requested full disk"
    );
}

#[test]
fn bwrap_applies_file_denies_after_every_allow() {
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset(),
        &SandboxRequest::new(vec!["/bin/true".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    let last_allow = args
        .iter()
        .rposition(|arg| arg == "--bind" || arg == "--ro-bind")
        .unwrap();
    let deny = args
        .iter()
        .position(|arg| arg == "/home/u/.ssh/id_rsa")
        .unwrap();
    assert!(deny > last_allow);
    assert_eq!(args[deny - 1], "/dev/null");
}

#[test]
fn bwrap_reopens_a_read_only_parent_before_its_nested_write_root() {
    let ruleset = RuleSet {
        read: vec![PathBuf::from("/work"), PathBuf::from("/work/proj")],
        write: vec![PathBuf::from("/work/proj")],
        deny: Vec::new(),
        workspace_roots: Vec::new(),
        temp_root: PathBuf::from("/data/tmp"),
        mode: SandboxMode::WorkspaceWrite,
        read_scope: rsia_protocol::security::ReadScope::Scoped,
        tool: None,
    };
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset,
        &SandboxRequest::new(vec!["/bin/true".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    let mask = adjacent(&args, "--tmpfs", "/work").expect("parent mask");
    let parent_read = adjacent(&args, "--ro-bind", "/work").expect("parent read bind");
    let child_write = adjacent(&args, "--bind", "/work/proj").expect("child write bind");
    assert!(mask < parent_read);
    assert!(parent_read < child_write, "the write bind must win");
    assert_eq!(
        args.windows(2)
            .rposition(|pair| pair[0] == "--ro-bind" && pair[1] == "/work"),
        Some(parent_read),
        "no later read bind may shadow the nested write root"
    );
}

#[test]
fn bwrap_read_only_binds_git_after_every_write_root() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join(".git")).unwrap();
    // The rule set is compared through canonical paths (`RuleSet::access`,
    // which is_writable delegates to, canonicalizes its query), so the fixture
    // must store canonical paths too.
    let workspace = std::fs::canonicalize(root.path()).expect("workspace exists");
    let ruleset = RuleSet {
        read: vec![workspace.clone()],
        write: vec![workspace.clone()],
        deny: Vec::new(),
        workspace_roots: Vec::new(),
        temp_root: PathBuf::from("/data/tmp"),
        mode: SandboxMode::WorkspaceWrite,
        read_scope: rsia_protocol::security::ReadScope::Scoped,
        tool: None,
    };
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset,
        &SandboxRequest::new(vec!["/bin/true".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    let workspace = workspace.to_string_lossy().into_owned();
    let git = format!("{workspace}/.git");
    let bind = adjacent(&args, "--bind", &workspace).expect("write bind");
    let overlay = adjacent(&args, "--ro-bind", &git).expect("git overlay");
    assert!(overlay > bind);
}

#[test]
fn bwrap_does_not_ro_bind_a_forged_gitdir_pointer_target() {
    let root = tempfile::tempdir().unwrap();
    let workspace = std::fs::canonicalize(root.path()).expect("workspace exists");
    let evil = workspace.join("evil");
    std::fs::create_dir_all(&evil).unwrap();
    std::fs::write(
        workspace.join(".git"),
        format!("gitdir: {}\n", evil.display()),
    )
    .unwrap();
    let ruleset = RuleSet {
        read: vec![workspace.clone()],
        write: vec![workspace.clone()],
        deny: Vec::new(),
        workspace_roots: Vec::new(),
        temp_root: PathBuf::from("/data/tmp"),
        mode: SandboxMode::WorkspaceWrite,
        read_scope: rsia_protocol::security::ReadScope::Scoped,
        tool: None,
    };
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset,
        &SandboxRequest::new(vec!["/bin/true".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    let workspace = workspace.to_string_lossy().into_owned();
    let evil = evil.to_string_lossy().into_owned();
    assert!(
        adjacent(&args, "--ro-bind", &evil).is_none(),
        "a forged gitdir target must never be ro-bound: {args:?}"
    );
    let git = format!("{workspace}/.git");
    assert!(
        adjacent(&args, "--ro-bind", &git).is_some(),
        "the top-level .git pointer file overlay stays: {args:?}"
    );
}

#[test]
fn bwrap_ro_binds_validated_worktree_metadata_read_roots() {
    let root = tempfile::tempdir().unwrap();
    let workspace = std::fs::canonicalize(root.path()).expect("workspace exists");
    let gitdir = workspace.join("deep/gitdir");
    let common = workspace.join("deep/common");
    std::fs::create_dir_all(&gitdir).unwrap();
    std::fs::create_dir_all(&common).unwrap();
    std::fs::write(workspace.join(".git"), "gitdir: deep/gitdir\n").unwrap();
    let gitdir = std::fs::canonicalize(&gitdir).unwrap();
    let common = std::fs::canonicalize(&common).unwrap();
    let ruleset = RuleSet {
        read: vec![workspace.clone(), gitdir.clone(), common.clone()],
        write: vec![workspace.clone()],
        deny: Vec::new(),
        workspace_roots: Vec::new(),
        temp_root: PathBuf::from("/data/tmp"),
        mode: SandboxMode::WorkspaceWrite,
        read_scope: rsia_protocol::security::ReadScope::Scoped,
        tool: None,
    };
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset,
        &SandboxRequest::new(vec!["/bin/true".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    let workspace = workspace.to_string_lossy().into_owned();
    let bind = adjacent(&args, "--bind", &workspace).expect("write bind");
    for target in [
        gitdir.to_string_lossy().into_owned(),
        common.to_string_lossy().into_owned(),
    ] {
        let overlay = adjacent(&args, "--ro-bind", &target)
            .unwrap_or_else(|| panic!("missing ro-bind for {target}: {args:?}"));
        assert!(overlay > bind, "read root must follow the write bind");
        let count = args
            .windows(2)
            .filter(|pair| pair[0] == "--ro-bind" && pair[1] == target)
            .count();
        assert_eq!(count, 1, "expected one ro-bind for {target}: {args:?}");
    }
    let git = format!("{workspace}/.git");
    let overlay = adjacent(&args, "--ro-bind", &git).expect("top-level .git overlay");
    assert!(overlay > bind);
    let last_read = args
        .windows(2)
        .rposition(|pair| pair[0] == "--ro-bind" && pair[1] == gitdir.to_string_lossy())
        .unwrap();
    assert!(overlay > last_read, "the top-level .git overlay stays last");
}

#[test]
fn seatbelt_reads_validated_worktree_metadata_as_read_only_roots() {
    let mut ruleset = ruleset();
    ruleset.read = vec![
        PathBuf::from("/work/proj"),
        PathBuf::from("/work/gitdir"),
        PathBuf::from("/work/common"),
    ];
    let profile = seatbelt::profile(
        &ruleset,
        "/nonexistent/rsia-exec",
        NetworkEgress::Deny,
        None,
        false,
        ScratchTmp::Deny,
    );
    for root in ["/work/gitdir", "/work/common"] {
        assert!(
            profile.contains(&format!("(allow file-read* (subpath \"{root}\"))")),
            "{profile}"
        );
        assert!(
            !profile.contains(&format!(
                "(allow file-read* file-write* (subpath \"{root}\"))"
            )),
            "{profile}"
        );
    }
}

#[test]
fn the_default_seatbelt_profile_matches_the_golden_fixture() {
    let profile = seatbelt::profile(
        &ruleset(),
        "/nonexistent/rsia-exec",
        NetworkEgress::Deny,
        None,
        false,
        ScratchTmp::Deny,
    );
    assert_eq!(
        profile,
        include_str!("fixtures/sandbox_seatbelt_profile.golden")
    );
}

#[test]
fn the_default_bwrap_argv_matches_the_golden_fixture() {
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset(),
        &SandboxRequest::new(vec!["/bin/echo".into(), "hi".into()], "/work/proj"),
        "/nonexistent/rsia-exec",
        NetworkEgress::Deny,
    );
    let mut actual = args.join("\n");
    actual.push('\n');
    assert_eq!(actual, include_str!("fixtures/sandbox_bwrap_args.golden"));
}

fn nested(read: &[&str], write: &[&str]) -> RuleSet {
    RuleSet {
        read: read.iter().map(PathBuf::from).collect(),
        write: write.iter().map(PathBuf::from).collect(),
        deny: Vec::new(),
        workspace_roots: Vec::new(),
        temp_root: PathBuf::from("/data/tmp"),
        mode: SandboxMode::WorkspaceWrite,
        read_scope: rsia_protocol::security::ReadScope::Scoped,
        tool: None,
    }
}

#[test]
fn bwrap_mounts_a_nested_read_only_child_after_its_read_write_parent() {
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &nested(&["/data", "/data/secret"], &["/data"]),
        &SandboxRequest::new(vec!["/bin/true".into()], "/data"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    let parent = adjacent(&args, "--bind", "/data").expect("the parent is writable");
    let child = adjacent(&args, "--ro-bind", "/data/secret").expect("the child is read-only");
    assert!(
        parent < child,
        "the child must be mounted last and win: {args:?}"
    );
    assert!(
        adjacent(&args, "--bind", "/data/secret").is_none(),
        "the parent's write grant must not widen the child: {args:?}"
    );
}

#[test]
fn bwrap_mounts_a_nested_read_write_child_after_its_read_only_parent() {
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &nested(&["/data"], &["/data/secret"]),
        &SandboxRequest::new(vec!["/bin/true".into()], "/data"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    let parent = adjacent(&args, "--ro-bind", "/data").expect("the parent is read-only");
    let child = adjacent(&args, "--bind", "/data/secret").expect("the child is writable");
    assert!(
        parent < child,
        "the child must be mounted last and win: {args:?}"
    );
}

#[test]
fn bwrap_omits_argv0_for_an_old_launcher() {
    let args = bwrap::arguments(
        &launcher(Some("0.4.1")),
        &ruleset(),
        &SandboxRequest::new(vec!["/bin/true".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    assert!(!args.contains(&"--argv0".to_owned()));
}

#[test]
fn bwrap_passes_the_sanitized_environment_only() {
    let mut request = SandboxRequest::new(vec!["/usr/bin/env".into()], "/work/proj");
    request.env = vec![
        ("PATH".to_owned(), "/usr/bin".to_owned()),
        ("HOME".to_owned(), "/sandbox/home".to_owned()),
    ];
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset(),
        &request,
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    let clear = args.iter().position(|arg| arg == "--clearenv").unwrap();
    assert!(
        args[clear..]
            .windows(2)
            .any(|pair| pair == ["--setenv", "PATH"])
    );
    assert!(
        args[clear..]
            .windows(2)
            .any(|pair| pair == ["--setenv", "HOME"])
    );
}

#[test]
fn seatbelt_profile_starts_with_deny_default_and_names_the_required_permissions() {
    let profile = seatbelt::profile(
        &ruleset(),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
        None,
        false,
        ScratchTmp::Deny,
    );
    assert!(profile.starts_with("(version 1)\n(deny default)"));
    for required in [
        "(allow process-exec)",
        "(allow process-fork)",
        "(allow process-info*",
        "(allow signal",
        "(allow sysctl-read)",
        "(allow file-read-metadata",
        "(allow file-read* (literal \"/\"))",
        "com.apple.system.opendirectoryd.libinfo",
        "(allow ipc-posix-sem)",
        "(allow ipc-posix-shm)",
        "RootDomainUserClient",
        "(allow pseudo-tty)",
        "/dev/ptmx",
        "(allow file-read*",
        "(allow file-write*",
    ] {
        assert!(profile.contains(required), "missing {required}");
    }
    assert!(
        !profile.contains("remote ip")
            && !profile.contains("local ip")
            && !profile.contains("network-inbound"),
        "IP network must stay denied by default"
    );
}

#[test]
fn seatbelt_profile_adds_real_and_ancestor_paths_and_denies_last() {
    let profile = seatbelt::profile(
        &ruleset(),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
        None,
        false,
        ScratchTmp::Deny,
    );
    assert!(profile.contains("/work/proj"));
    assert!(
        profile.contains("/work"),
        "the ancestor needs file-read-metadata"
    );
    let parent_deny = profile
        .find("(deny file-read* file-write* (subpath \"/work\")")
        .unwrap();
    let workspace_allow = profile
        .find("(allow file-read* file-write* (subpath \"/work/proj\")")
        .unwrap();
    assert!(
        parent_deny < workspace_allow,
        "the parent deny must precede the workspace allow"
    );
    let ssh_deny = profile
        .rfind("(deny file-read* file-write* (subpath \"/home/u/.ssh\")")
        .unwrap();
    assert!(ssh_deny > workspace_allow);
}

#[test]
fn seatbelt_arguments_use_a_profile_file_and_a_literal_payload() {
    let args = seatbelt::arguments(
        "/tmp/rsia-exec/profile.sb",
        &SandboxRequest::new(vec!["/bin/echo".into(), "hi".into()], "/work/proj"),
    );
    assert_eq!(
        args,
        vec!["-f", "/tmp/rsia-exec/profile.sb", "--", "/bin/echo", "hi"]
    );
}

#[test]
fn seatbelt_opens_a_nested_read_only_child_after_its_read_write_parent() {
    let profile = seatbelt::profile(
        &nested(&["/data", "/data/secret"], &["/data"]),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
        None,
        false,
        ScratchTmp::Deny,
    );
    let parent = profile
        .find("(allow file-read* file-write* (subpath \"/data\"))")
        .expect("the parent is writable");
    let child = profile
        .find("(allow file-read* (subpath \"/data/secret\"))")
        .expect("the child is read-only");
    assert!(
        parent < child,
        "the deeper read-only rule must come last and win:\n{profile}"
    );
    assert!(!profile.contains("(allow file-read* file-write* (subpath \"/data/secret\"))"));
}

#[test]
fn seatbelt_opens_a_nested_read_write_child_after_its_read_only_parent() {
    let profile = seatbelt::profile(
        &nested(&["/data"], &["/data/secret"]),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
        None,
        false,
        ScratchTmp::Deny,
    );
    let parent = profile
        .find("(allow file-read* (subpath \"/data\"))")
        .expect("the parent is read-only");
    let child = profile
        .find("(allow file-read* file-write* (subpath \"/data/secret\"))")
        .expect("the child is writable");
    assert!(
        parent < child,
        "the deeper write rule must come last and win:\n{profile}"
    );
}

#[test]
fn deny_keeps_unshare_net_and_pid() {
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset(),
        &SandboxRequest::new(vec!["/bin/echo".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    assert!(args.contains(&"--unshare-net".to_owned()));
    assert!(args.contains(&"--unshare-pid".to_owned()));
}

#[test]
fn allow_drops_only_unshare_net() {
    let args = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset(),
        &SandboxRequest::new(vec!["/bin/echo".into()], "/work/proj"),
        "/tmp/rsia-exec",
        NetworkEgress::Allow,
    );
    assert!(!args.contains(&"--unshare-net".to_owned()));
    assert!(args.contains(&"--unshare-pid".to_owned()));
    assert!(args.contains(&"--cap-drop".to_owned()));
    let capabilities = bwrap::capabilities(NetworkEgress::Allow);
    assert!(!capabilities.unshare_net);
    assert!(capabilities.unshare_pid);
    assert_eq!(capabilities.network_outbound, NetworkOutbound::Open);
}

fn seatbelt_launcher() -> Launcher {
    Launcher {
        path: PathBuf::from("/usr/bin/sandbox-exec"),
        kind: LauncherKind::Seatbelt,
        version: None,
    }
}

#[test]
fn a_proxy_profile_emits_only_the_endpoint_ip_rule() {
    let endpoint = rsia_extension::ProxyEndpoint::new("127.0.0.1".parse().unwrap(), 41000);
    let profile = seatbelt::profile(
        &ruleset(),
        "/tmp/rsia-exec",
        NetworkEgress::Proxy,
        Some(endpoint),
        false,
        ScratchTmp::Deny,
    );
    assert!(
        profile.contains("(allow network-outbound (remote ip \"localhost:41000\"))"),
        "{profile}"
    );
    assert!(!profile.contains("(remote ip \"*:*\")"), "{profile}");
    assert!(!profile.contains("mDNSResponder"), "{profile}");
    assert!(
        profile.contains("(allow network-bind (local unix-socket (subpath \"/tmp/rsia-exec\")))"),
        "{profile}"
    );
    assert!(
        profile
            .contains("(allow network-outbound (remote unix-socket (subpath \"/tmp/rsia-exec\")))"),
        "{profile}"
    );
    assert!(
        !profile.contains("(allow network-bind (local ip"),
        "{profile}"
    );
    assert!(!profile.contains("network-inbound"), "{profile}");
}

#[test]
fn a_proxy_profile_with_local_bind_adds_exactly_two_listen_rules() {
    let endpoint = rsia_extension::ProxyEndpoint::new("127.0.0.1".parse().unwrap(), 41000);
    let profile = seatbelt::profile(
        &ruleset(),
        "/tmp/rsia-exec",
        NetworkEgress::Proxy,
        Some(endpoint),
        true,
        ScratchTmp::Deny,
    );
    assert!(
        profile.contains("(allow network-bind (local ip \"localhost:*\"))"),
        "{profile}"
    );
    assert!(
        profile.contains("(allow network-inbound (local ip \"localhost:*\"))"),
        "{profile}"
    );
    assert_eq!(
        profile
            .matches("(allow network-bind (local ip \"localhost:*\"))")
            .count(),
        1,
        "{profile}"
    );
    assert_eq!(
        profile
            .matches("(allow network-inbound (local ip \"localhost:*\"))")
            .count(),
        1,
        "{profile}"
    );
}

#[test]
fn a_proxy_execution_without_an_endpoint_fails_closed() {
    use rsia_core::sandbox::{NetworkPolicy, SandboxBackend, SandboxConfig, SandboxHandle};

    let handle = SandboxHandle::for_test_with_config(
        SandboxBackend::Seatbelt,
        seatbelt_launcher(),
        ruleset(),
        PathBuf::from("/data"),
        &SandboxConfig {
            network_egress: NetworkEgress::Proxy,
            policy: Some(NetworkPolicy::default()),
            ..SandboxConfig::default()
        },
    );
    let request = SandboxRequest::new(vec!["/bin/echo".to_owned()], "/");
    let error = handle
        .backend_arguments(&request, std::path::Path::new("/data/tmp/exec/1"), &[])
        .unwrap_err();
    assert_eq!(error, rsia_extension::SandboxError::SandboxUnavailable);
}

#[test]
fn a_proxy_execution_writes_a_profile_for_its_own_endpoint() {
    use rsia_core::sandbox::{NetworkPolicy, SandboxBackend, SandboxConfig, SandboxHandle};

    let handle = SandboxHandle::for_test_with_config(
        SandboxBackend::Seatbelt,
        seatbelt_launcher(),
        ruleset(),
        PathBuf::from("/data"),
        &SandboxConfig {
            network_egress: NetworkEgress::Proxy,
            policy: Some(NetworkPolicy::default()),
            ..SandboxConfig::default()
        },
    );
    let dir = tempfile::tempdir().unwrap();
    let request = SandboxRequest::new(vec!["/bin/echo".to_owned()], "/").with_proxy(
        rsia_extension::ProxyEndpoint::new("127.0.0.1".parse().unwrap(), 41001),
    );
    let _ = handle.backend_arguments(&request, dir.path(), &[]).unwrap();
    let profile = std::fs::read_to_string(dir.path().join("profile.sb")).unwrap();
    assert!(profile.contains("localhost:41001"));
    assert!(!profile.contains("localhost:41000"));
}

#[test]
fn a_deny_rule_beats_the_scratch_root() {
    let mut set = ruleset();
    set.deny.push(DenyPath {
        path: PathBuf::from("/private/tmp/secret"),
        kind: DenyKind::Dir,
    });
    let profile = seatbelt::profile(
        &set,
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
        None,
        false,
        ScratchTmp::Allow,
    );
    let allow = profile
        .find("(allow file-read* file-write* (subpath \"/private/tmp\"))")
        .expect("the scratch root is allowed");
    let deny = profile
        .find("(deny file-read* file-write* (subpath \"/private/tmp/secret\"))")
        .expect("the deny rule is emitted");
    assert!(
        allow < deny,
        "the last matching rule must be the deny:\n{profile}"
    );
}

#[test]
fn bwrap_args_ignore_the_scratch_key() {
    use rsia_core::sandbox::{SandboxBackend, SandboxConfig, SandboxHandle};
    let request = SandboxRequest::new(vec!["/bin/true".into()], "/work/proj");
    let run = |scratch: ScratchTmp| {
        let config = SandboxConfig {
            scratch_tmp: scratch,
            ..SandboxConfig::default()
        };
        SandboxHandle::for_test_with_config(
            SandboxBackend::Bubblewrap,
            launcher(Some("0.9.0")),
            ruleset(),
            PathBuf::from("/data"),
            &config,
        )
        .backend_arguments(&request, Path::new("/data/tmp/exec/1"), &[])
        .unwrap()
    };
    assert_eq!(run(ScratchTmp::Deny), run(ScratchTmp::Allow));
}

#[test]
fn a_deny_rule_beats_private_ipc() {
    let exec = "/data/tmp/exec/1";
    let mut set = ruleset();
    set.deny.push(DenyPath {
        path: PathBuf::from("/data/tmp/exec/1/blocked"),
        kind: DenyKind::Dir,
    });
    let profile = seatbelt::profile(
        &set,
        exec,
        NetworkEgress::Deny,
        None,
        false,
        ScratchTmp::Deny,
    );
    let allow = profile
        .find("(allow network-bind (local unix-socket (subpath \"/data/tmp/exec/1\")))")
        .expect("the private bind rule is emitted");
    let deny = profile
        .find("(deny file-read* file-write* (subpath \"/data/tmp/exec/1/blocked\"))")
        .expect("the deny rule is emitted");
    assert!(allow < deny, "the deny must come last and win:\n{profile}");
}

#[test]
fn bwrap_args_ignore_private_ipc() {
    use rsia_core::sandbox::{SandboxBackend, SandboxConfig, SandboxHandle};

    let request = SandboxRequest::new(vec!["/bin/true".into()], "/work/proj");
    let exec = Path::new("/data/tmp/exec/1");
    let handle = SandboxHandle::for_test_with_config(
        SandboxBackend::Bubblewrap,
        launcher(Some("0.9.0")),
        ruleset(),
        PathBuf::from("/data"),
        &SandboxConfig::default(),
    );
    let args = handle.backend_arguments(&request, exec, &[]).unwrap();
    let mut expected = bwrap::arguments(
        &launcher(Some("0.9.0")),
        &ruleset(),
        &request,
        "/tmp/rsia-exec",
        NetworkEgress::Deny,
    );
    bwrap::insert_exec_bind(&mut expected, exec, "/tmp/rsia-exec");
    assert_eq!(args, expected, "bwrap argv must not change");
    assert!(
        !args
            .iter()
            .any(|arg| arg.contains("unix-socket") || arg.contains("file-write-mode")),
        "{args:?}"
    );
}

#[test]
fn protected_mounts_land_after_the_deny_masks_and_before_the_exec_bind() {
    use rsia_core::sandbox::{SandboxBackend, SandboxConfig, SandboxHandle};

    let request = SandboxRequest::new(vec!["/bin/true".into()], "/work/proj");
    let exec = Path::new("/data/tmp/exec/1");
    let handle = SandboxHandle::for_test_with_config(
        SandboxBackend::Bubblewrap,
        launcher(Some("0.9.0")),
        ruleset(),
        PathBuf::from("/data"),
        &SandboxConfig::default(),
    );
    let protected = vec![
        "--ro-bind".to_owned(),
        "/work/proj/.git".to_owned(),
        "/work/proj/.git".to_owned(),
    ];
    let args = handle
        .backend_arguments_with_plan(&request, exec, &[], Some(&protected))
        .unwrap();

    let last_deny = adjacent(&args, "--ro-bind", "/dev/null").expect("deny mask");
    let protected_pos = adjacent(&args, "--ro-bind", "/work/proj/.git").expect("protected mount");
    let exec_bind = adjacent(&args, "--bind", "/data/tmp/exec/1").expect("exec bind");
    let chdir = adjacent(&args, "--chdir", "/work/proj").expect("chdir");

    assert!(
        last_deny < protected_pos,
        "protected mounts must land after deny masks: {args:?}"
    );
    assert!(
        protected_pos < exec_bind,
        "protected mounts must land before exec bind so private temp wins: {args:?}"
    );
    assert!(
        exec_bind < chdir,
        "exec bind must land before --chdir: {args:?}"
    );
}
