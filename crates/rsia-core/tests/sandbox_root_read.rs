#![allow(dead_code, unused_imports)]
#![cfg(target_os = "macos")]
#[path = "rsia_core_suite/support/mod.rs"]
mod support;

use rsia_core::permissions::ExternalRoot;
use rsia_core::sandbox::PathAccess;
use rsia_core::sandbox::backend::{bwrap, seatbelt};
use rsia_core::sandbox::writable::{EffectiveWritableRoots, PrivateTempRoot};
use rsia_core::sandbox::{
    Launcher, LauncherKind, MapEnv, NetworkEgress, RuleSet, SandboxBackend, SandboxConfig,
    SandboxPaths, ScratchTmp,
};
use rsia_core::tools::shell::{CommandPolicy, PathChecker};
use rsia_protocol::{PermissionRuleId, RootMode, SandboxMode};
use support::sandbox::{fixture, program, run, session};

#[tokio::test]
async fn ac5_enforced_read_outside_every_root_is_denied() {
    if std::process::Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg("(version 1)(allow default)")
        .arg("true")
        .output()
        .is_err()
    {
        panic!("sandbox-exec is required for the AC-5 sandbox invariant");
    }
    let fixture = fixture(rsia_core::sandbox::Platform::MacOs);
    let canary = fixture.root.path().join("outside-canary.txt");
    std::fs::write(&canary, "CANARY-142").unwrap();
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let python = program("python3");
    let output = run(
        &session,
        &[
            &python,
            "-c",
            &format!("print(open({:?}).read())", canary.display().to_string()),
        ],
        &fixture.workspace,
    )
    .await;
    assert_ne!(
        output.status, 0,
        "an outside read must fail inside Enforced"
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY-142"));
}

#[test]
fn skill_parent_mask_and_nested_ro_mount_profile_order_and_sibling_isolation() {
    let root = tempfile::tempdir().expect("temp root");
    let data = root.path().join("data");
    let ws = data.join("ws");
    let selected = data.join("skills/demo");
    let unselected = data.join("skills/unselected");
    let secrets = data.join("secrets");
    std::fs::create_dir_all(selected.join("scripts")).unwrap();
    std::fs::create_dir_all(selected.join("references")).unwrap();
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&unselected).unwrap();
    std::fs::create_dir_all(&secrets).unwrap();
    std::fs::write(selected.join("SKILL.md"), "# demo\n").unwrap();
    std::fs::write(selected.join("references/resource.txt"), "ok\n").unwrap();
    std::fs::write(unselected.join("SKILL.md"), "secret\n").unwrap();
    std::fs::write(secrets.join("token"), "secret\n").unwrap();

    let canonical_data = std::fs::canonicalize(&data).unwrap();
    let canonical_ws = std::fs::canonicalize(&ws).unwrap();
    let canonical_selected = std::fs::canonicalize(&selected).unwrap();
    let canonical_unselected = std::fs::canonicalize(&unselected).unwrap();
    let canonical_secrets = std::fs::canonicalize(&secrets).unwrap();

    let config = SandboxConfig::default();
    let roots = vec![rsia_core::domain::WorkspaceRoot {
        path: canonical_ws.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let external = vec![ExternalRoot {
        path: canonical_selected.clone(),
        mode: RootMode::Ro,
        rule_id: PermissionRuleId::new(),
    }];
    let paths = SandboxPaths {
        data_root: canonical_data.clone(),
        socket: canonical_data.join("run/daemon.sock"),
    };
    let env = MapEnv::from_pairs(root.path().join("home"), Vec::new());
    let ruleset = RuleSet::build_with_external(
        &config,
        &roots,
        &external,
        SandboxMode::WorkspaceWrite,
        &paths,
        &env,
        None,
    )
    .expect("build_with_external");

    // RuleSet access and writable snapshot agree: selected skill is RO, siblings denied.
    assert_eq!(
        ruleset.access(&canonical_selected.join("SKILL.md")),
        PathAccess::Read
    );
    assert_eq!(
        ruleset.access(&canonical_selected.join("references/resource.txt")),
        PathAccess::Read
    );
    assert_eq!(
        ruleset.access(&canonical_unselected.join("SKILL.md")),
        PathAccess::None
    );
    assert_eq!(
        ruleset.access(&canonical_secrets.join("token")),
        PathAccess::Denied
    );
    assert_eq!(ruleset.access(&canonical_data), PathAccess::None);
    assert_eq!(
        ruleset.access(&canonical_ws.join("out.txt")),
        PathAccess::Write
    );

    let writable = EffectiveWritableRoots::resolve(
        &roots,
        SandboxMode::WorkspaceWrite,
        &config.extra_write_paths,
        &external,
        PrivateTempRoot::for_backend(SandboxBackend::Seatbelt, &canonical_data),
    );
    assert!(writable.write_roots().contains(&canonical_ws));
    assert!(!writable.write_roots().contains(&canonical_selected));
    assert!(!writable.write_roots().contains(&canonical_data));
    assert!(!ruleset.write.contains(&canonical_selected));
    assert!(!ruleset.write.contains(&canonical_data));

    // Seatbelt profile: selected skill allow appears AFTER parent deny mask; siblings not allowed.
    let profile = seatbelt::profile(
        &ruleset,
        "/tmp/rsia-test-tmp",
        NetworkEgress::Deny,
        None,
        false,
        ScratchTmp::Deny,
    );
    let data_str = canonical_data.display().to_string();
    let selected_str = canonical_selected.display().to_string();
    let unselected_str = canonical_unselected.display().to_string();
    let secrets_str = canonical_secrets.display().to_string();

    let deny_idx = profile
        .lines()
        .position(|line| line.starts_with("(deny file-read*") && line.contains(&data_str))
        .expect("seatbelt profile must mask parent data_root");
    let allow_idx = profile
        .lines()
        .position(|line| line.starts_with("(allow file-read*") && line.contains(&selected_str))
        .expect("seatbelt profile must allow selected skill");
    assert!(
        allow_idx > deny_idx,
        "selected skill allow (line {allow_idx}) must follow parent mask (line {deny_idx})"
    );
    assert!(
        !profile
            .lines()
            .any(|line| line.starts_with("(allow ") && line.contains(&unselected_str)),
        "unselected sibling skill must never be allowed in seatbelt profile"
    );
    assert!(
        !profile
            .lines()
            .any(|line| line.starts_with("(allow ") && line.contains(&secrets_str)),
        "sibling secrets must never be allowed in seatbelt profile"
    );

    // Bubblewrap args: selected skill --ro-bind appears AFTER parent --tmpfs; siblings not reopened.
    let launcher = Launcher {
        path: std::path::PathBuf::from("/usr/bin/bwrap"),
        kind: LauncherKind::Bubblewrap,
        version: Some("0.9.0".to_owned()),
    };
    let request = rsia_extension::SandboxRequest::new(
        vec!["/usr/bin/python3".to_owned(), "scripts/run.py".to_owned()],
        selected_str.clone(),
    );
    let args = bwrap::arguments(
        &launcher,
        &ruleset,
        &request,
        bwrap::SELFTEST_TMP,
        NetworkEgress::Deny,
    );
    let tmpfs_idx = args
        .windows(2)
        .position(|w| w[0] == "--tmpfs" && w[1] == data_str)
        .expect("bwrap args must mask parent data_root with --tmpfs");
    let ro_bind_idx = args
        .windows(3)
        .position(|w| w[0] == "--ro-bind" && w[1] == selected_str && w[2] == selected_str)
        .expect("bwrap args must bind selected skill read-only");
    assert!(
        ro_bind_idx > tmpfs_idx,
        "bwrap --ro-bind for selected skill (idx {ro_bind_idx}) must follow --tmpfs parent mask (idx {tmpfs_idx})"
    );
    assert!(
        !args.windows(3).any(|w| {
            (w[0] == "--ro-bind" || w[0] == "--bind")
                && (w[1] == unselected_str
                    || w[2] == unselected_str
                    || w[1] == secrets_str
                    || w[2] == secrets_str)
        }),
        "unselected skill and sibling secrets must not be rebound in bwrap args: {args:?}"
    );
}

#[test]
fn skill_cwd_and_read_only_write_gate_checks() {
    let root = tempfile::tempdir().expect("temp root");
    let ws = root.path().join("ws");
    let skill = root.path().join("skills/demo");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&skill).unwrap();
    std::fs::write(skill.join("SKILL.md"), "# demo\n").unwrap();
    let canonical_ws = std::fs::canonicalize(&ws).unwrap();
    let canonical_skill = std::fs::canonicalize(&skill).unwrap();

    let policy = CommandPolicy::new(
        vec![canonical_ws.clone(), canonical_skill.clone()],
        vec![canonical_ws.clone()],
        vec![canonical_skill.clone()],
    );
    let checker = PathChecker::new(&policy);
    assert_eq!(
        checker
            .check_cwd(&canonical_skill)
            .expect("selected skill dir in read_roots must be a valid cwd"),
        canonical_skill
    );
    let write_err = checker
        .check_write("SKILL.md", &canonical_skill)
        .expect_err("write to SKILL.md inside RO skill dir must be denied at gate");
    assert_eq!(write_err.rule_id, "shell.path.read_only_write");
    let new_err = checker
        .check_write("new-file", &canonical_skill)
        .expect_err("creating new-file inside RO skill dir must be denied at gate");
    assert_eq!(new_err.rule_id, "shell.path.read_only_write");

    let ro_only_policy = CommandPolicy::new(
        vec![canonical_ws.clone()],
        vec![canonical_ws],
        vec![canonical_skill.clone()],
    );
    let ro_checker = PathChecker::new(&ro_only_policy);
    let cwd_err = ro_checker
        .check_cwd(&canonical_skill)
        .expect_err("skill dir outside read_roots must be rejected as cwd");
    assert_eq!(cwd_err.rule_id, "shell.path.cwd_outside_roots");
}
