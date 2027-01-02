#![allow(dead_code, unused_imports)]
//! Per-turn spill writer, directory validation, and audit vocabulary tests
//! (spec 52.3 §3.2, §3.1).

use std::path::{Path, PathBuf};

use rsia_core::process::lifecycle::GroupKill;
use rsia_core::tools::shell::{
    ApprovalDisclosure, ExecutionBackend, OutputSpill, RiskLevel, RiskSummary, ShellAuditEvent,
    ShellAuditKind, ShellOrigin, ShellOutcome, SpillAudit, SpillFailure, spill,
};
use rsia_protocol::TurnId;

fn concrete(root: &Path, name: &str) -> PathBuf {
    let path = root.join(name);
    std::fs::create_dir_all(path.parent().expect("parent")).expect("parent");
    path
}

fn prepared(root: &Path) -> PathBuf {
    let dir = spill::turn_spill_dir(root, TurnId::new());
    spill::prepare_turn_dir(&dir).expect("the turn directory prepares");
    dir
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::symlink_metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

#[cfg(unix)]
fn set_mode(path: &Path, value: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(value)).expect("chmod");
}

#[cfg(unix)]
fn running_as_root() -> bool {
    rustix::process::geteuid().as_raw() == 0
}

#[test]
fn a_capture_spill_writes_one_private_file_with_a_random_name() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = std::fs::canonicalize(temp.path()).expect("canonical");
    let dir = prepared(&root);
    let saved = spill::write_capture(Some(&dir), "abc\n").expect("spill writes");
    assert_eq!(saved.bytes, 4);
    let path = Path::new(&saved.path);
    assert!(path.is_absolute());
    assert_eq!(path.parent(), Some(dir.as_path()));
    let name = path.file_name().expect("file name").to_str().expect("utf8");
    assert_eq!(name.len(), 36, "{name}");
    assert!(name.ends_with(".log"));
    assert!(
        name[..32]
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
        "{name}"
    );
    assert_eq!(std::fs::read(path).expect("read"), b"abc\n");
    #[cfg(unix)]
    assert_eq!(mode(path), 0o600);

    let second = spill::write_capture(Some(&dir), "abc\n").expect("second spill");
    assert_ne!(second.path, saved.path);
    assert!(Path::new(&second.path).exists());
}

#[test]
fn a_missing_spill_dir_is_no_turn() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = std::fs::canonicalize(temp.path()).expect("canonical");
    let dir = prepared(&root);
    assert_eq!(spill::write_capture(None, "x"), Err(SpillFailure::NoTurn));
    assert_eq!(
        std::fs::read_dir(&dir).expect("read dir").count(),
        0,
        "no file is created"
    );
}

#[test]
fn an_invalid_spill_dir_is_private_dir() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = std::fs::canonicalize(temp.path()).expect("canonical");

    let missing = spill::turn_spill_dir(&root, TurnId::new());
    assert_eq!(
        spill::write_capture(Some(&missing), "x"),
        Err(SpillFailure::PrivateDir)
    );

    #[cfg(unix)]
    {
        let perms = prepared(&root);
        set_mode(&perms, 0o755);
        assert_eq!(
            spill::write_capture(Some(&perms), "x"),
            Err(SpillFailure::PrivateDir)
        );
        set_mode(&perms, 0o700);

        let target = concrete(&root.join("real"), "turn");
        spill::prepare_turn_dir(&target).expect("real turn dir");
        let link = spill::turn_spill_dir(&root, TurnId::new());
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert_eq!(
            spill::write_capture(Some(&link), "x"),
            Err(SpillFailure::PrivateDir)
        );

        let file = spill::turn_spill_dir(&root, TurnId::new());
        std::fs::write(&file, b"not a directory").expect("file");
        assert_eq!(
            spill::write_capture(Some(&file), "x"),
            Err(SpillFailure::PrivateDir)
        );
    }
}

#[cfg(unix)]
#[test]
fn a_write_failure_leaves_no_partial_file_and_reports_write() {
    // A privileged process ignores the directory mode; nothing to observe.
    if running_as_root() {
        return;
    }
    let temp = tempfile::tempdir().expect("tempdir");
    let root = std::fs::canonicalize(temp.path()).expect("canonical");
    let dir = prepared(&root);
    set_mode(&dir, 0o500);
    let result = spill::write_capture(Some(&dir), "x");
    set_mode(&dir, 0o700);
    assert_eq!(result, Err(SpillFailure::Write));
    assert_eq!(
        std::fs::read_dir(&dir).expect("read dir").count(),
        0,
        "no partial file is left"
    );
}

#[cfg(unix)]
#[test]
fn prepare_turn_dir_creates_the_base_and_turn_directory_with_owner_only_modes() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = std::fs::canonicalize(temp.path()).expect("canonical");
    let dir = spill::turn_spill_dir(&root, TurnId::new());
    spill::prepare_turn_dir(&dir).expect("prepares");
    assert_eq!(mode(&spill::spill_base(&root)), 0o700);
    assert_eq!(mode(&dir), 0o700);
    assert!(spill::validate_turn_dir(&dir));
    spill::prepare_turn_dir(&dir).expect("idempotent");
    spill::remove_turn_dir(&dir).expect("removes");
    assert!(!spill::validate_turn_dir(&dir));
}

#[cfg(unix)]
#[test]
fn clear_base_removes_every_residual_entry_without_following_symlinks() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = std::fs::canonicalize(temp.path()).expect("canonical");
    let base = spill::spill_base(&root);
    let turn = base.join("old-turn");
    std::fs::create_dir_all(&turn).expect("turn dir");
    std::fs::write(turn.join("x.log"), b"x").expect("file");
    std::fs::write(base.join("stray.txt"), b"s").expect("stray");
    let outside = concrete(&root, "outside");
    std::fs::create_dir_all(&outside).expect("outside dir");
    std::fs::write(outside.join("keep.txt"), b"keep").expect("outside file");
    std::os::unix::fs::symlink(&outside, base.join("link")).expect("symlink");

    assert_eq!(spill::clear_base(&base).expect("clears"), 3);
    assert!(std::fs::read_dir(&base).expect("read dir").next().is_none());
    assert_eq!(
        std::fs::read(outside.join("keep.txt")).expect("keep"),
        b"keep"
    );

    let missing = root.join("missing-spill");
    assert_eq!(spill::clear_base(&missing).expect("missing clears"), 0);
}

fn audit_event(spill: Option<SpillAudit>) -> ShellAuditEvent {
    ShellAuditEvent {
        kind: ShellAuditKind::OutputSpill,
        origin: ShellOrigin::Agent,
        backend: ExecutionBackend::Process,
        isolation: "process".into(),
        approval: ApprovalDisclosure::NotRequired,
        started: true,
        group_kill: GroupKill::Ok,
        policy_writes: Vec::new(),
        run_id: None,
        authorization: None,
        roots_fingerprint: None,
        generation: None,
        policy_baseline_gen: None,
        level: RiskLevel::Low,
        ruleset: "rsia.shell.risk.v4".into(),
        rule_ids: Vec::new(),
        fingerprint: "fp".into(),
        spill,
        session_write: None,
        session_lifecycle: None,
    }
}

fn outcome(spill: Option<OutputSpill>) -> ShellOutcome {
    ShellOutcome {
        session: None,
        exit_code: 0,
        timed_out: false,
        duration_ms: 1,
        denied: false,
        denial: None,
        denial_reason: None,
        denied_hosts: Vec::new(),
        output: "out".into(),
        backend: "process",
        isolation: "process",
        risk: RiskSummary {
            level: "low".into(),
            ruleset: "rsia.shell.risk.v4".into(),
            rule_ids: Vec::new(),
        },
        output_spill: spill,
    }
}

#[test]
fn a_spill_failure_serializes_to_the_fixed_vocabulary() {
    for (failure, word) in [
        (SpillFailure::NoTurn, "no_turn"),
        (SpillFailure::PrivateDir, "private_dir"),
        (SpillFailure::Write, "write"),
    ] {
        assert_eq!(failure.as_str(), word);
        assert_eq!(serde_json::to_value(failure).expect("json"), word);
        assert_eq!(
            serde_json::from_value::<SpillFailure>(serde_json::json!(word)).expect("back"),
            failure
        );
    }

    for audit in [
        SpillAudit::Saved(OutputSpill {
            path: "/x/a.log".into(),
            bytes: 12,
        }),
        SpillAudit::Failed {
            kind: SpillFailure::Write,
        },
    ] {
        let event = audit_event(Some(audit.clone()));
        let json = serde_json::to_value(&event).expect("json");
        let back: ShellAuditEvent = serde_json::from_value(json).expect("back");
        assert_eq!(back, event);
    }
    assert_eq!(
        serde_json::to_value(audit_event(None))
            .expect("json")
            .get("spill"),
        None
    );
    assert_eq!(
        serde_json::to_value(ShellAuditKind::OutputSpill).expect("json"),
        "output_spill"
    );

    let without = serde_json::to_value(outcome(None)).expect("json");
    assert!(without.get("output_spill").is_none());
    let with = serde_json::to_value(outcome(Some(OutputSpill {
        path: "/x/a.log".into(),
        bytes: 4,
    })))
    .expect("json");
    assert_eq!(
        with["output_spill"],
        serde_json::json!({"path": "/x/a.log", "bytes": 4})
    );
}
