#![allow(dead_code, unused_imports)]
//! The fs `reason` note on the gate approval surface (spec 301.1 §3.2, §7).

use crate::support;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::{
    ExternalDefault, PathAccess, PermissionDefaults, PermissionEffect, PermissionMatcher,
    PermissionRule, PermissionScope, PermissionSnapshot, RuleAuthor, WorkspaceWriteDefault,
};
use rsia_core::tools::policy::{ApprovalRequirement, PathDenySet};
use rsia_core::turn::AbortCell;
use rsia_extension::Capability;
use rsia_protocol::{
    ApprovalAction, ApprovalDecision, ApprovalDisplayView, ApprovalPolicy, ErrorCode,
    PermissionRuleId, RootMode, Timestamp,
};
use serde_json::json;
use support::gate_fixtures::{
    FakeDeps, FixedPermissions, fake_deps_with_paths, invocation_with_caps,
    invocation_with_caps_and_always_ask,
};
use support::policy::turn_context;

const PREFIX: &str = " Model note: ";

/// A temporary world with a writable workspace root and an external directory.
struct World {
    _dir: tempfile::TempDir,
    work: PathBuf,
    data: PathBuf,
    home: PathBuf,
    outside: PathBuf,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("a temporary test directory");
        let base = std::fs::canonicalize(dir.path()).expect("canonical test directory");
        let work = ensure_dir(&base.join("work"));
        let data = ensure_dir(&base.join("data"));
        let home = ensure_dir(&base.join("home"));
        let outside = ensure_dir(&base.join("outside"));
        ensure_file(&work.join("read.txt"));
        ensure_file(&outside.join("file.txt"));
        Self {
            _dir: dir,
            work,
            data,
            home,
            outside,
        }
    }
}

fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(World::new)
}

fn ensure_dir(path: &Path) -> PathBuf {
    std::fs::create_dir_all(path).expect("a test directory");
    std::fs::canonicalize(path).expect("a canonical test directory")
}

fn ensure_file(path: &Path) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("a test parent");
    }
    std::fs::write(path, b"x\n").expect("a test file");
}

fn roots() -> Vec<WorkspaceRoot> {
    vec![WorkspaceRoot {
        path: world().work.clone(),
        mode: RootMode::Rw,
        primary: true,
    }]
}

fn ask_defaults() -> PermissionDefaults {
    PermissionDefaults {
        workspace_write: WorkspaceWriteDefault::Ask,
        external: ExternalDefault::Ask,
    }
}

fn deps_with_defaults(defaults: PermissionDefaults) -> FakeDeps {
    fake_deps_with_paths(roots())
        .with_deny_set(PathDenySet::from_environment(
            &world().data,
            Some(&world().home),
        ))
        .with_permissions(Box::new(FixedPermissions::from_defaults(defaults)))
}

fn rule(effect: PermissionEffect, matcher: PermissionMatcher) -> PermissionRule {
    PermissionRule {
        id: PermissionRuleId::new(),
        effect,
        matcher,
        scope: PermissionScope::Project,
        created_at: Timestamp::from_millis(1),
        created_by: RuleAuthor::User,
        source_session: None,
        expires_at: None,
    }
}

fn path_rule(effect: PermissionEffect, path: &Path, access: PathAccess) -> PermissionRule {
    rule(
        effect,
        PermissionMatcher::Path {
            path: path.to_path_buf(),
            access,
        },
    )
}

fn deps_with_rules(rules: &[PermissionRule], defaults: PermissionDefaults) -> FakeDeps {
    let snapshot = PermissionSnapshot {
        generation: 1,
        user: Vec::new(),
        project: rules.to_vec(),
        errors: Vec::new(),
        warnings: Vec::new(),
    };
    fake_deps_with_paths(roots())
        .with_deny_set(PathDenySet::from_environment(
            &world().data,
            Some(&world().home),
        ))
        .with_permissions(Box::new(FixedPermissions::new(snapshot, defaults)))
}

fn fs_invocation(
    id: &str,
    spec_caps: Vec<Capability>,
    policy_caps: Vec<Capability>,
    args: serde_json::Value,
) -> rsia_core::tools::policy::ToolInvocation<'static> {
    invocation_with_caps(id, spec_caps, policy_caps, ApprovalPolicy::Ask, args)
}

fn read_path(path: &Path, reason: Option<&str>) -> serde_json::Value {
    let mut args = json!({ "path": path.to_str().expect("a UTF-8 test path") });
    if let Some(reason) = reason {
        args["reason"] = json!(reason);
    }
    args
}

fn write_path(path: &Path, reason: Option<&str>) -> serde_json::Value {
    let mut args = json!({
        "path": path.to_str().expect("a UTF-8 test path"),
        "content": "x\n",
    });
    if let Some(reason) = reason {
        args["reason"] = json!(reason);
    }
    args
}

fn external_read(reason: Option<&str>) -> rsia_core::tools::policy::ToolInvocation<'static> {
    fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        read_path(&world().outside.join("file.txt"), reason),
    )
}

/// The one approval payload the gate sent, after one answered invocation.
fn sent_payload(
    deps: &FakeDeps,
    inv: rsia_core::tools::policy::ToolInvocation<'static>,
) -> rsia_protocol::ApprovalRequestedPayload {
    deps.sender.answer_next(ApprovalDecision::Allow, false);
    let _ = deps.invoke(inv, &AbortCell::new());
    deps.sender
        .requests
        .lock()
        .unwrap()
        .first()
        .map(|(_, payload)| payload.clone())
        .expect("one approval request")
}

#[test]
fn an_external_read_summary_appends_the_model_note_and_keeps_the_display_target() {
    let deps = deps_with_defaults(PermissionDefaults::default());
    let with_note = sent_payload(&deps, external_read(Some("Need it for the answer")));
    assert_eq!(
        with_note.summary,
        format!("read access outside the workspace{PREFIX}Need it for the answer")
    );
    assert_eq!(
        with_note.display,
        Some(ApprovalDisplayView {
            action: ApprovalAction::ReadFile,
            target: world().outside.join("file.txt").display().to_string(),
        })
    );

    let deps = deps_with_defaults(PermissionDefaults::default());
    let without_note = sent_payload(&deps, external_read(None));
    assert_eq!(with_note.display, without_note.display);
    assert_eq!(
        without_note.summary, "read access outside the workspace",
        "no note without a reason"
    );
}

#[test]
fn a_force_write_summary_appends_the_model_note_after_the_force_write_line() {
    let deps = deps_with_defaults(PermissionDefaults::default());
    let inv = fs_invocation(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        {
            let mut args = write_path(&world().work.join("a.txt"), Some("explain"));
            args["force_write"] = json!(true);
            args
        },
    );
    let payload = sent_payload(&deps, inv);
    assert!(
        payload
            .summary
            .starts_with("write a file without a prior read"),
        "{}",
        payload.summary
    );
    assert!(
        payload.summary.contains(&format!("{PREFIX}explain")),
        "{}",
        payload.summary
    );
    assert_eq!(
        payload.display,
        Some(ApprovalDisplayView {
            action: ApprovalAction::WriteFile,
            target: world().work.join("a.txt").display().to_string(),
        })
    );
}

#[test]
fn an_explicit_ask_rule_summary_appends_the_model_note() {
    let outside = world().outside.clone();
    let rule = path_rule(PermissionEffect::Ask, &outside, PathAccess::Read);
    let rule_id = rule.id;
    let deps = deps_with_rules(&[rule], PermissionDefaults::default());
    let payload = sent_payload(&deps, external_read(Some("rule note")));
    assert!(
        payload.summary.contains(&format!("{PREFIX}rule note")),
        "{}",
        payload.summary
    );
    assert_eq!(deps.observer.requested_rules(), vec![Some(rule_id)]);
}

#[test]
fn a_workspace_write_ask_summary_appends_the_model_note() {
    let deps = deps_with_defaults(ask_defaults());
    let inv = fs_invocation(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        write_path(&world().work.join("a.txt"), Some("workspace note")),
    );
    let payload = sent_payload(&deps, inv);
    assert!(
        payload.summary.contains(&format!("{PREFIX}workspace note")),
        "{}",
        payload.summary
    );
}

#[test]
fn an_always_ask_summary_appends_the_model_note() {
    let deps = deps_with_defaults(PermissionDefaults::default());
    let inv = invocation_with_caps_and_always_ask(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        ApprovalPolicy::Ask,
        vec!["fs.read".into()],
        read_path(&world().work.join("read.txt"), Some("always note")),
    );
    let payload = sent_payload(&deps, inv);
    assert!(
        payload.summary.contains(&format!("{PREFIX}always note")),
        "{}",
        payload.summary
    );
}

#[test]
fn a_non_fs_tool_reason_never_reaches_the_summary() {
    let deps = deps_with_defaults(PermissionDefaults::default());
    let inv = fs_invocation(
        "shell.exec",
        vec![Capability::CodeExecute],
        vec![Capability::CodeExecute],
        json!({ "command": "a | b", "reason": "why" }),
    );
    let payload = sent_payload(&deps, inv);
    assert!(
        !payload.summary.contains("Model note"),
        "{}",
        payload.summary
    );
}

#[test]
fn blank_control_and_overlong_reasons_follow_the_summary_rules() {
    let deps = deps_with_defaults(PermissionDefaults::default());
    let blank = sent_payload(&deps, external_read(Some("  \n\t  ")));
    assert_eq!(blank.summary, "read access outside the workspace");

    let deps = deps_with_defaults(PermissionDefaults::default());
    let control = sent_payload(&deps, external_read(Some("a\nb\u{7}")));
    assert!(!control.summary.contains('\n'), "{}", control.summary);
    assert!(!control.summary.contains('\u{7}'), "{}", control.summary);
    assert!(
        control.summary.contains(&format!("{PREFIX}a")),
        "{}",
        control.summary
    );

    let long = "x".repeat(300);
    let deps = deps_with_defaults(PermissionDefaults::default());
    let overlong = sent_payload(&deps, external_read(Some(&long)));
    let suffix = overlong
        .summary
        .split_once(PREFIX)
        .map(|(_, rest)| rest)
        .expect("the prefix");
    assert_eq!(suffix.len(), 256, "{}", overlong.summary);
}

#[test]
fn a_reason_never_changes_the_decision_or_the_audit_targets() {
    let abort = AbortCell::new();
    let deps = deps_with_defaults(PermissionDefaults::default());
    let with_reason = deps
        .pre_approval(&external_read(Some("why")), &abort)
        .unwrap();
    let without_reason = deps.pre_approval(&external_read(None), &abort).unwrap();
    let (
        ApprovalRequirement::Required {
            reason: with_reason_code,
            ..
        },
        ApprovalRequirement::Required {
            reason: without_reason_code,
            ..
        },
    ) = (with_reason.requirement, without_reason.requirement)
    else {
        panic!("an external read must ask")
    };
    assert_eq!(with_reason_code.code, without_reason_code.code);
    assert_eq!(with_reason.display, without_reason.display);
    assert_eq!(with_reason.audit.targets, without_reason.audit.targets);
    assert!(with_reason.audit.targets.is_empty());
    assert!(
        with_reason.approval_key.is_some() && without_reason.approval_key.is_some(),
        "the external ask path is cacheable when it suggests a rule"
    );
    assert_ne!(
        with_reason.approval_key, without_reason.approval_key,
        "the key still covers the whole args (behavior 5)"
    );
}

#[test]
fn a_reason_is_ignored_on_a_call_that_never_prompts() {
    let abort = AbortCell::new();
    let deps = deps_with_defaults(PermissionDefaults::default());
    let inside = fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        read_path(&world().work.join("read.txt"), Some("ignored")),
    );
    let pre = deps.pre_approval(&inside, &abort).unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));
    assert!(deps.sender.requests.lock().unwrap().is_empty());

    let outside = world().outside.clone();
    let deps = deps_with_rules(
        &[path_rule(
            PermissionEffect::Allow,
            &outside,
            PathAccess::Read,
        )],
        PermissionDefaults::default(),
    );
    let pre = deps
        .pre_approval(&external_read(Some("allowed")), &abort)
        .unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));
    assert!(deps.sender.requests.lock().unwrap().is_empty());
}

#[test]
fn a_hardline_denied_call_with_reason_fails_without_an_approval_and_without_the_reason() {
    let abort = AbortCell::new();
    let deps = deps_with_defaults(PermissionDefaults::default());
    let inv = fs_invocation(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        write_path(&world().data.join("secret.txt"), Some("leak-me-not")),
    );
    let failure = deps.pre_approval(&inv, &abort).unwrap_err();
    assert_eq!(failure.code, ErrorCode::PathEscaped);
    assert!(
        !failure.message.contains("leak-me-not"),
        "{}",
        failure.message
    );
    assert!(
        !failure.details.to_string().contains("leak-me-not"),
        "{}",
        failure.details
    );
    assert_eq!(deps.broker.pending_count(turn_context().session_id()), 0);
}

#[test]
fn changing_only_the_reason_changes_the_cacheable_approval_key() {
    let abort = AbortCell::new();
    let deps = deps_with_defaults(ask_defaults());
    let inv = |reason: Option<&str>| {
        fs_invocation(
            "fs.write",
            vec![Capability::FsWrite],
            vec![Capability::FsRead, Capability::FsWrite],
            write_path(&world().work.join("a.txt"), reason),
        )
    };
    let first = deps.pre_approval(&inv(Some("one")), &abort).unwrap();
    let second = deps.pre_approval(&inv(Some("two")), &abort).unwrap();
    let (Some(first_key), Some(second_key)) = (first.approval_key, second.approval_key) else {
        panic!("both calls are cacheable under workspace_write = ask");
    };
    assert_ne!(first_key, second_key);
    let missing = deps.pre_approval(&inv(None), &abort).unwrap();
    assert!(matches!(
        missing.requirement,
        ApprovalRequirement::Required { .. }
    ));
}
