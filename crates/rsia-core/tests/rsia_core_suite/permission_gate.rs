#![allow(dead_code, unused_imports)]
//! The gate's rule layer and workspace defaults (spec 45.2 §3.3, §3.4).

use crate::support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::OnceLock;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::{
    ExternalDefault, OneShotRoot, PathAccess, PermissionDefaults, PermissionEffect,
    PermissionMatcher, PermissionRule, PermissionScope, PermissionSnapshot, RuleAuthor,
    SessionGrant, SessionGrantKey, WorkspaceWriteDefault,
};
use rsia_core::tools::policy::{ApprovalGrant, ApprovalRequirement, PathDenySet, ToolGateOutcome};
use rsia_core::tools::shell::{
    ShellPolicyHook, ShellToolConfig, UnavailableRebinder, WriteApproval,
};
use rsia_core::turn::AbortCell;
use rsia_extension::{Capability, ToolId};
use rsia_protocol::{
    ApprovalDecision, ApprovalPolicy, ErrorCode, PermissionRuleId, RootMode, Timestamp,
};
use serde_json::json;
use support::gate_fixtures::{
    FakeDeps, FixedPermissions, fake_deps_with_paths, invocation_with_caps,
    invocation_with_caps_and_always_ask,
};
use support::policy::{spec, turn_context};
use support::shell::{
    Fixture as ShellFixture, RecordingAudit, RecordingExecutor, fixture as shell_fixture, redaction,
};

const HARDLINE_REMEDIATION: &str = "This is never authorizable: no approval can unlock it, and the user must handle it outside the agent. Do not retry, and do not reach the same result with a different command.";
const READ_ONLY_ROOT_REMEDIATION: &str = "This workspace root is read-only, and no path rule can \
widen it. Ask the user to make the root writable, or write inside a writable root.";
const NEEDS_RULE_REMEDIATION: &str =
    "Ask the user to authorize this path, then retry this exact call once.";
const GENERIC_FORBIDDEN_REMEDIATION: &str =
    "Ask the user to grant the missing capability or adjust the permission preset.";

/// The immutable test environment: two workspace roots, a data root, a home,
/// and an external directory.
struct World {
    _dir: tempfile::TempDir,
    work: PathBuf,
    ro: PathBuf,
    data: PathBuf,
    home: PathBuf,
    outside: PathBuf,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("a temporary test directory");
        let base = std::fs::canonicalize(dir.path()).expect("canonical test directory");
        let work = ensure_dir(&base.join("work"));
        let ro = ensure_dir(&base.join("ro"));
        let data = ensure_dir(&base.join("data"));
        let home = ensure_dir(&base.join("home"));
        let outside = ensure_dir(&base.join("outside"));
        ensure_file(&work.join("read.txt"));
        ensure_file(&ro.join("read.txt"));
        ensure_file(&outside.join("file.txt"));
        Self {
            _dir: dir,
            work,
            ro,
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
    vec![
        WorkspaceRoot {
            path: world().work.clone(),
            mode: RootMode::Rw,
            primary: true,
        },
        WorkspaceRoot {
            path: world().ro.clone(),
            mode: RootMode::Ro,
            primary: false,
        },
    ]
}

fn default_defaults() -> PermissionDefaults {
    PermissionDefaults::default()
}

fn ask_defaults() -> PermissionDefaults {
    PermissionDefaults {
        workspace_write: WorkspaceWriteDefault::Ask,
        external: ExternalDefault::Ask,
    }
}

fn deny_defaults() -> PermissionDefaults {
    PermissionDefaults {
        workspace_write: WorkspaceWriteDefault::Auto,
        external: ExternalDefault::Deny,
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

fn base_deps() -> FakeDeps {
    deps_with_defaults(default_defaults())
}

fn deps_with_rule(rule: &PermissionRule) -> FakeDeps {
    deps_with_rules(std::slice::from_ref(rule))
}

fn deps_with_rules(rules: &[PermissionRule]) -> FakeDeps {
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
        .with_permissions(Box::new(FixedPermissions::new(
            snapshot,
            default_defaults(),
        )))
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

/// The needs_rule sentence teaches exactly one retry and names no other lever.
fn assert_needs_rule_anchors(text: &str) {
    assert_eq!(text.matches("retry this exact call").count(), 1);
    for anchor in [
        "rsia permissions add",
        "--allow-path",
        "approval settings",
        "shell policy",
    ] {
        assert!(!text.contains(anchor), "{anchor}");
    }
}

fn allow_path(path: &Path, access: PathAccess) -> PermissionRule {
    rule(
        PermissionEffect::Allow,
        PermissionMatcher::Path {
            path: path.to_path_buf(),
            access,
        },
    )
}

fn deny_path(path: &Path, access: PathAccess) -> PermissionRule {
    rule(
        PermissionEffect::Deny,
        PermissionMatcher::Path {
            path: path.to_path_buf(),
            access,
        },
    )
}

fn allow_tool(id: &str) -> PermissionRule {
    rule(
        PermissionEffect::Allow,
        PermissionMatcher::Tool {
            tool_id: ToolId::new(id).expect("a tool id"),
        },
    )
}

fn fs_invocation(
    id: &str,
    spec_caps: Vec<Capability>,
    policy_caps: Vec<Capability>,
    args: serde_json::Value,
) -> rsia_core::tools::policy::ToolInvocation<'static> {
    invocation_with_caps(id, spec_caps, policy_caps, ApprovalPolicy::Ask, args)
}

fn write_args(path: &Path) -> serde_json::Value {
    json!({ "path": path.to_str().expect("a UTF-8 test path") })
}

fn write_in_rw_invocation() -> rsia_core::tools::policy::ToolInvocation<'static> {
    fs_invocation(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        write_args(&world().work.join("a.txt")),
    )
}

fn read_in_rw_invocation() -> rsia_core::tools::policy::ToolInvocation<'static> {
    fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        write_args(&world().work.join("read.txt")),
    )
}

fn shell_low_invocation(argv: &[&str]) -> rsia_core::tools::policy::ToolInvocation<'static> {
    fs_invocation(
        "shell.exec",
        vec![Capability::CodeExecute],
        vec![Capability::CodeExecute],
        json!({ "command": argv.join(" ") }),
    )
}

fn write_to_data_root_invocation() -> rsia_core::tools::policy::ToolInvocation<'static> {
    fs_invocation(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        write_args(&world().data.join("secret.txt")),
    )
}

fn read_in_ro_invocation() -> rsia_core::tools::policy::ToolInvocation<'static> {
    fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        write_args(&world().ro.join("read.txt")),
    )
}

fn write_in_ro_invocation() -> rsia_core::tools::policy::ToolInvocation<'static> {
    fs_invocation(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        write_args(&world().ro.join("new.txt")),
    )
}

fn force_write_invocation() -> rsia_core::tools::policy::ToolInvocation<'static> {
    fs_invocation(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        json!({
            "path": world().work.join("forced.txt").to_str().expect("a UTF-8 test path"),
            "force_write": true,
        }),
    )
}

fn read_outside_invocation() -> rsia_core::tools::policy::ToolInvocation<'static> {
    fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        write_args(&world().outside.join("file.txt")),
    )
}

fn write_outside_invocation() -> rsia_core::tools::policy::ToolInvocation<'static> {
    fs_invocation(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        write_args(&world().outside.join("new.txt")),
    )
}

fn invocation_with_rule_and_always_ask(
    _rule: &PermissionRule,
) -> rsia_core::tools::policy::ToolInvocation<'static> {
    invocation_with_caps_and_always_ask(
        "mcp.x",
        vec![Capability::FsWrite],
        vec![Capability::FsWrite],
        ApprovalPolicy::Ask,
        vec!["mcp.x".to_owned()],
        json!({}),
    )
}

fn session() -> rsia_protocol::SessionId {
    turn_context().session_id()
}

/// A shell hook over a fixture's policy with the given `write_approval`.
fn shell_hook_with(fixture: &ShellFixture, write_approval: WriteApproval) -> ShellPolicyHook {
    let mut policy = fixture.policy.clone();
    policy.write_approval = write_approval;
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy,
        cwd: fixture.rw.clone(),
        executor: Arc::new(RecordingExecutor::new(b"", b"")),
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        remember_git_session: true,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    ShellPolicyHook::from_config(&config)
}

/// A real `shell.exec` hook over a throwaway shell policy.
fn shell_hook() -> (ShellPolicyHook, tempfile::TempDir) {
    let fixture = shell_fixture();
    // These tests exercise gate plumbing, not interpreter containment. `All`
    // keeps the interpreter prompt so a rule, grant, or display can be tested.
    (shell_hook_with(&fixture, WriteApproval::All), fixture.temp)
}

fn python_invocation() -> rsia_core::tools::policy::ToolInvocation<'static> {
    fs_invocation(
        "shell.exec",
        vec![Capability::CodeExecute],
        vec![Capability::CodeExecute],
        json!({ "command": "python script.py" }),
    )
}

fn allow_command(argv: &[&str]) -> PermissionRule {
    rule(
        PermissionEffect::Allow,
        PermissionMatcher::CommandPrefix {
            argv: argv.iter().map(|token| (*token).to_owned()).collect(),
        },
    )
}

#[test]
fn a_command_prefix_rule_matches_the_hooks_expanded_argv_through_the_gate() {
    let (matching, _temp) = shell_hook();
    let deps =
        deps_with_rule(&allow_command(&["python", "script.py"])).with_hook(Box::new(matching));
    let abort = AbortCell::new();
    let pre = deps.pre_approval(&python_invocation(), &abort).unwrap();
    assert!(
        matches!(pre.requirement, ApprovalRequirement::NotRequired { .. }),
        "the allow rule resolves the interpreter through the published argv"
    );

    // A non-matching prefix leaves the interpreter verdict asking. This also
    // proves the gate reads `ApprovalContext.command`: a hard-coded `None`
    // would make the first assertion fail instead.
    let (other, _temp) = shell_hook();
    let deps = deps_with_rule(&allow_command(&["python", "other.py"])).with_hook(Box::new(other));
    let pre = deps.pre_approval(&python_invocation(), &abort).unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::Required { .. }
    ));
}

#[test]
fn a_normal_write_inside_an_rw_root_does_not_ask() {
    let deps = base_deps();
    let abort = AbortCell::new();
    let pre = deps
        .pre_approval(&write_in_rw_invocation(), &abort)
        .unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));
}

#[test]
fn an_rw_read_and_a_low_bounded_shell_write_do_not_ask() {
    let deps = base_deps();
    let abort = AbortCell::new();
    let read = deps.pre_approval(&read_in_rw_invocation(), &abort).unwrap();
    assert!(matches!(
        read.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));
    let touch = deps
        .pre_approval(&shell_low_invocation(&["touch", "a.txt"]), &abort)
        .unwrap();
    assert!(matches!(
        touch.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));
}

#[test]
fn a_read_only_cat_file_and_a_fast_forward_merge_do_not_ask() {
    let abort = AbortCell::new();
    let (deps, _temp) = rule_layer_deps(default_defaults());
    for command in ["git cat-file -t HEAD", "git merge --ff-only origin/main"] {
        let pre = deps
            .pre_approval(&shell_text_invocation(command), &abort)
            .unwrap();
        assert!(
            matches!(pre.requirement, ApprovalRequirement::NotRequired { .. }),
            "{command}"
        );
    }
    // Any other merge form and the driver flag keep asking, so the assertions
    // above cannot pass by grading every merge as a bounded write or every
    // cat-file as read-only.
    for command in ["git merge origin/main", "git cat-file --textconv HEAD:file"] {
        let pre = deps
            .pre_approval(&shell_text_invocation(command), &abort)
            .unwrap();
        assert!(
            matches!(pre.requirement, ApprovalRequirement::Required { .. }),
            "{command}"
        );
    }
}

#[test]
fn an_agent_write_into_the_data_root_is_path_escaped() {
    let deps = base_deps();
    let abort = AbortCell::new();
    let failure = deps
        .pre_approval(&write_to_data_root_invocation(), &abort)
        .unwrap_err();
    assert_eq!(failure.code, ErrorCode::PathEscaped);
    assert_eq!(failure.remediation, Some(HARDLINE_REMEDIATION));
    assert_eq!(failure.message, "path escapes the workspace");
    assert_eq!(deps.broker.pending_count(session()), 0);
}

#[test]
#[cfg(target_os = "macos")]
fn the_keychain_directory_is_a_gate_hardline_not_an_external_ask() {
    let home = ensure_dir(&world().home.join("keychain-home"));
    let keychains = ensure_dir(&home.join("Library/Keychains"));
    let file = keychains.join("login.keychain-db");
    ensure_file(&file);

    let deps = fake_deps_with_paths(roots())
        .with_deny_set(PathDenySet::from_environment(&world().data, Some(&home)))
        .with_permissions(Box::new(FixedPermissions::from_defaults(ask_defaults())));
    let abort = AbortCell::new();

    let read = fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        write_args(&file),
    );
    let failure = deps.pre_approval(&read, &abort).unwrap_err();
    assert_eq!(failure.code, ErrorCode::PathEscaped);
    assert_eq!(failure.remediation, Some(HARDLINE_REMEDIATION));

    let (hook, _temp) = shell_hook();
    let deps = deps.with_hook(Box::new(hook));
    let shell = fs_invocation(
        "shell.exec",
        vec![Capability::CodeExecute],
        vec![Capability::CodeExecute],
        json!({"argv": ["cat", file.to_str().expect("a UTF-8 test path")]}),
    );
    let failure = deps.pre_approval(&shell, &abort).unwrap_err();
    assert_eq!(failure.code, ErrorCode::PathEscaped);
    assert_eq!(
        deps.broker.pending_count(session()),
        0,
        "a hardline path never reaches an approval surface"
    );
}

#[test]
fn a_read_inside_an_ro_root_does_not_ask_but_a_write_is_forbidden_without_approval() {
    let deps = base_deps();
    let abort = AbortCell::new();
    let read = deps.pre_approval(&read_in_ro_invocation(), &abort).unwrap();
    assert!(matches!(
        read.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));
    let write = deps
        .pre_approval(&write_in_ro_invocation(), &abort)
        .unwrap_err();
    assert_eq!(write.code, ErrorCode::Forbidden);
    assert_eq!(write.remediation, Some(READ_ONLY_ROOT_REMEDIATION));
    assert!(
        write
            .remediation
            .is_some_and(|text| text.contains("no path rule can widen it"))
    );
    assert_eq!(write.details, json!({ "capability": "fs_write" }));
    assert_eq!(deps.broker.pending_count(session()), 0);
}

#[test]
fn a_no_rule_layer_read_only_root_write_carries_the_read_only_remediation() {
    let deps = fake_deps_with_paths(roots());
    let abort = AbortCell::new();
    let write = deps
        .pre_approval(&write_in_ro_invocation(), &abort)
        .unwrap_err();
    assert_eq!(write.code, ErrorCode::Forbidden);
    assert_eq!(write.message, "forbidden");
    assert_eq!(write.details, json!({ "capability": "fs_write" }));
    assert_eq!(write.remediation, Some(READ_ONLY_ROOT_REMEDIATION));
    assert_eq!(deps.broker.pending_count(session()), 0);
}

#[test]
fn force_write_asks_without_remember_or_rule_resolution() {
    let deps = base_deps();
    let abort = AbortCell::new();
    let pre = deps
        .pre_approval(&force_write_invocation(), &abort)
        .unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::Required {
            rememberable: false,
            ..
        }
    ));
    assert!(!pre.rule_resolvable);
    assert!(pre.suggestions.is_empty());
}

#[test]
fn workspace_write_ask_turns_the_default_into_an_approval() {
    let deps = deps_with_defaults(ask_defaults());
    let abort = AbortCell::new();
    let pre = deps
        .pre_approval(&write_in_rw_invocation(), &abort)
        .unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::Required {
            rememberable: true,
            ..
        }
    ));
    assert_eq!(
        pre.suggestions.len(),
        1,
        "`a` is offered for the workspace write path"
    );
    assert!(matches!(
        pre.suggestions[0].matcher,
        PermissionMatcher::Path {
            access: PathAccess::Write,
            ..
        }
    ));
}

#[test]
fn a_deny_rule_covers_a_not_yet_existing_child_of_an_allowed_write_parent() {
    let ext = world().outside.clone();
    let prod = ensure_dir(&ext.join("prod"));
    let allow = allow_path(&ext, PathAccess::Write);
    let deny = deny_path(&prod, PathAccess::Write);
    let deny_id = deny.id;
    let deps = deps_with_rules(&[allow, deny]);
    let abort = AbortCell::new();
    let target = prod.join("new.txt");
    assert!(!target.exists(), "the write target must not exist yet");
    let invocation = fs_invocation(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        write_args(&target),
    );
    let failure = deps.pre_approval(&invocation, &abort).unwrap_err();
    assert_eq!(failure.code, ErrorCode::Forbidden);
    assert_eq!(failure.details["rule_id"], deny_id.to_string());
    assert_eq!(deps.broker.pending_count(session()), 0);
}

#[test]
fn an_ask_path_rule_carries_the_path_suggestion_and_names_itself() {
    let outside = world().outside.clone();
    let rule = rule(
        PermissionEffect::Ask,
        PermissionMatcher::Path {
            path: outside.clone(),
            access: PathAccess::Read,
        },
    );
    let rule_id = rule.id;
    let deps = deps_with_rule(&rule);
    let abort = AbortCell::new();
    let pre = deps
        .pre_approval(&read_outside_invocation(), &abort)
        .unwrap();
    let ApprovalRequirement::Required {
        reason,
        rememberable: true,
        ..
    } = pre.requirement
    else {
        panic!("an ask rule must ask")
    };
    assert_eq!(reason.code, "permission_rule");
    assert!(pre.rule_resolvable);
    assert_eq!(pre.suggestions.len(), 1, "`o` needs a one-shot root");
    let PermissionMatcher::Path { path, access } = &pre.suggestions[0].matcher else {
        panic!("an ask path rule must suggest a path rule")
    };
    assert_eq!(*access, PathAccess::Read);
    assert!(path.starts_with(&outside));

    // `o` answers the prompt; the audit line names the ask rule that decided.
    deps.sender.answer_next_grant(
        ApprovalDecision::Allow,
        ApprovalGrant {
            remember: false,
            session: false,
            one_shot: vec![OneShotRoot {
                path: outside.clone(),
                mode: RootMode::Ro,
            }],
            scope: rsia_protocol::ApprovalGrantScope::Once,
        },
    );
    assert!(matches!(
        deps.invoke(read_outside_invocation(), &abort),
        ToolGateOutcome::Executed(_)
    ));
    assert_eq!(deps.observer.requested_rules(), vec![Some(rule_id)]);
}

#[test]
fn an_external_read_without_a_rule_asks_and_suggests_the_target() {
    let deps = base_deps();
    let abort = AbortCell::new();
    let pre = deps
        .pre_approval(&read_outside_invocation(), &abort)
        .unwrap();
    let ApprovalRequirement::Required {
        reason,
        rememberable: true,
        ..
    } = pre.requirement
    else {
        panic!("must ask")
    };
    assert_eq!(reason.code, "external_read");
    assert_eq!(pre.suggestions.len(), 1);
    assert!(matches!(
        pre.suggestions[0].matcher,
        PermissionMatcher::Path {
            access: PathAccess::Read,
            ..
        }
    ));
}

#[test]
fn external_deny_returns_forbidden_without_an_approval() {
    let deps = deps_with_defaults(deny_defaults());
    let abort = AbortCell::new();
    let failure = deps
        .pre_approval(&read_outside_invocation(), &abort)
        .unwrap_err();
    assert_eq!(failure.code, ErrorCode::Forbidden);
    assert_eq!(failure.message, "forbidden");
    assert_eq!(failure.details, json!({ "capability": "fs_read" }));
    assert_eq!(failure.remediation, Some(NEEDS_RULE_REMEDIATION));
    assert_needs_rule_anchors(failure.remediation.expect("the needs_rule sentence"));
    assert_eq!(deps.broker.pending_count(session()), 0);
}

#[test]
fn a_read_only_external_root_write_carries_the_needs_rule_remediation() {
    let outside = world().outside.clone();
    let deps = deps_with_rule(&allow_path(&outside, PathAccess::Read));
    let abort = AbortCell::new();
    let write = fs_invocation(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        write_args(&outside.join("new.txt")),
    );
    let failure = deps.pre_approval(&write, &abort).unwrap_err();
    assert_eq!(failure.code, ErrorCode::Forbidden);
    assert_eq!(failure.details, json!({ "capability": "fs_write" }));
    assert_eq!(failure.remediation, Some(NEEDS_RULE_REMEDIATION));
    assert_needs_rule_anchors(failure.remediation.expect("the needs_rule sentence"));
    assert_eq!(deps.broker.pending_count(session()), 0);
}

#[test]
fn a_matching_allow_rule_skips_the_prompt() {
    let work = world().outside.clone();
    let deps = deps_with_rule(&allow_path(&work, PathAccess::Read));
    let abort = AbortCell::new();
    let pre = deps
        .pre_approval(&read_outside_invocation(), &abort)
        .unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));
}

#[test]
fn a_deny_rule_returns_forbidden_with_the_rule_id_and_never_asks() {
    let work = world().outside.clone();
    let rule = deny_path(&work, PathAccess::Read);
    let rule_id = rule.id;
    let deps = deps_with_rule(&rule);
    let abort = AbortCell::new();
    let failure = deps
        .pre_approval(&read_outside_invocation(), &abort)
        .unwrap_err();
    assert_eq!(failure.code, ErrorCode::Forbidden);
    assert_eq!(failure.details["rule_id"], rule_id.to_string());
    assert_eq!(failure.remediation, None);
    let rendered = failure.into_tool_result(rsia_protocol::ToolCallId::new());
    let body: serde_json::Value =
        serde_json::from_str(&rendered.output).expect("a tool error envelope");
    assert_eq!(body["error"]["remediation"], GENERIC_FORBIDDEN_REMEDIATION);
    assert_eq!(deps.broker.pending_count(session()), 0);
}

#[test]
fn a_missing_capability_keeps_the_generic_forbidden_sentence() {
    let deps = base_deps();
    let abort = AbortCell::new();
    let inv = fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        Vec::new(),
        write_args(&world().work.join("read.txt")),
    );
    let failure = deps.pre_approval(&inv, &abort).unwrap_err();
    assert_eq!(failure.code, ErrorCode::Forbidden);
    assert_eq!(failure.remediation, None);
    let rendered = failure.into_tool_result(rsia_protocol::ToolCallId::new());
    let body: serde_json::Value =
        serde_json::from_str(&rendered.output).expect("a tool error envelope");
    assert_eq!(body["error"]["remediation"], GENERIC_FORBIDDEN_REMEDIATION);
    assert_ne!(body["error"]["remediation"], NEEDS_RULE_REMEDIATION);
    assert_ne!(body["error"]["remediation"], READ_ONLY_ROOT_REMEDIATION);
    assert_ne!(body["error"]["remediation"], HARDLINE_REMEDIATION);
}

#[test]
fn always_ask_and_always_beat_an_allow_rule() {
    let deps = deps_with_rule(&allow_tool("mcp.x"));
    let abort = AbortCell::new();
    let pre = deps
        .pre_approval(
            &invocation_with_rule_and_always_ask(&allow_tool("mcp.x")),
            &abort,
        )
        .unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::Required {
            rememberable: false,
            ..
        }
    ));
}

#[test]
fn the_spec_is_builtin_so_the_side_effect_fallback_still_asks_consistently() {
    // Guard: `spec` marks the fixture tool builtin, so 45's side-effect
    // fallback stays out of the way and the rule layer decides.
    assert_eq!(
        spec("x", 0, vec![]).source,
        rsia_extension::ToolSource::Builtin
    );
}

#[test]
fn an_external_write_to_a_new_file_asks_with_the_parent_directory_suggestion() {
    let deps = base_deps();
    let abort = AbortCell::new();
    let pre = deps
        .pre_approval(&write_outside_invocation(), &abort)
        .unwrap();
    let ApprovalRequirement::Required {
        reason,
        rememberable: true,
        ..
    } = pre.requirement
    else {
        panic!("must ask")
    };
    assert_eq!(reason.code, "external_write");
    assert!(pre.rule_resolvable);
    assert_eq!(pre.suggestions.len(), 1);
    let PermissionMatcher::Path { path, access } = &pre.suggestions[0].matcher else {
        panic!("must suggest a path rule")
    };
    assert_eq!(*access, PathAccess::Write);
    assert_eq!(path, &world().outside);
}

#[test]
fn without_a_rule_layer_an_external_read_does_not_claim_rule_resolution() {
    // `None` passes no `PermissionEvaluator`, so no rule can resolve the call
    // and the metadata must stay empty.
    let deps = fake_deps_with_paths(roots());
    let abort = AbortCell::new();
    let pre = deps
        .pre_approval(&read_outside_invocation(), &abort)
        .unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));
    assert!(!pre.rule_resolvable);
    assert!(pre.suggestions.is_empty());
}

#[test]
fn a_matching_external_allow_reaches_dispatch_with_the_mounted_root() {
    let outside = world().outside.clone();
    let deps = deps_with_rule(&allow_path(&outside, PathAccess::Read));
    let abort = AbortCell::new();
    assert!(matches!(
        deps.invoke(read_outside_invocation(), &abort),
        ToolGateOutcome::Executed(_)
    ));
    let roots = deps.dispatch.roots();
    assert_eq!(roots.len(), 1);
    assert!(
        roots[0]
            .external
            .iter()
            .any(|root| root.path == outside && root.mode == RootMode::Ro),
        "the allow rule's root reaches dispatch"
    );
}

#[test]
fn an_approval_grant_reaches_dispatch_with_the_one_shot_root() {
    let deps = base_deps();
    let one_shot = OneShotRoot {
        path: world().data.clone(),
        mode: RootMode::Rw,
    };
    deps.sender.answer_next_grant(
        ApprovalDecision::Allow,
        ApprovalGrant {
            remember: false,
            session: false,
            one_shot: vec![one_shot.clone()],
            scope: rsia_protocol::ApprovalGrantScope::Once,
        },
    );
    let abort = AbortCell::new();
    assert!(matches!(
        deps.invoke(read_outside_invocation(), &abort),
        ToolGateOutcome::Executed(_)
    ));
    let roots = deps.dispatch.roots();
    assert_eq!(
        roots.last().expect("the call reached dispatch").one_shot,
        vec![one_shot]
    );
}

#[test]
fn a_shell_approval_carries_the_full_command_display() {
    let (hook, _temp) = shell_hook();
    let deps = base_deps().with_hook(Box::new(hook));
    deps.sender.answer_next(ApprovalDecision::Allow, false);
    let inv = fs_invocation(
        "shell.exec",
        vec![Capability::CodeExecute],
        vec![Capability::CodeExecute],
        json!({"command": "python script.py"}),
    );
    let _ = deps.invoke(inv, &AbortCell::new());
    let display = deps.sender.requests.lock().unwrap()[0].1.display.clone();
    let display = display.expect("a display");
    assert_eq!(display.action, rsia_protocol::ApprovalAction::RunCommand);
    assert_eq!(display.target, "python script.py");
}

#[test]
fn a_session_grant_for_the_root_allows_without_a_prompt() {
    let (hook, _temp) = shell_hook();
    let grant = session_grant(turn_context().session_id(), &["python", "script.py"]);
    let deps = base_deps()
        .with_hook(Box::new(hook))
        .with_permissions(Box::new(
            FixedPermissions::from_defaults(default_defaults()).with_grants(vec![grant.clone()]),
        ));
    let approval = deps
        .pre_approval(&python_invocation(), &AbortCell::new())
        .expect("a granted call passes pre-approval");
    assert!(matches!(
        approval.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));
    assert!(deps.sender.requests.lock().unwrap().is_empty());
    assert_eq!(
        deps.observer.allowed_lines(),
        vec![(
            "session_grant".to_owned(),
            "session".to_owned(),
            vec![grant.rule_id.to_string()],
        )],
        "exactly one allowed line names the grant"
    );
}

#[test]
fn a_session_grant_under_another_root_does_not_apply() {
    let (hook, _temp) = shell_hook();
    let grant = session_grant(rsia_protocol::SessionId::new(), &["python", "script.py"]);
    let deps = base_deps()
        .with_hook(Box::new(hook))
        .with_permissions(Box::new(
            FixedPermissions::from_defaults(default_defaults()).with_grants(vec![grant]),
        ));
    let approval = deps
        .pre_approval(&python_invocation(), &AbortCell::new())
        .expect("pre-approval still asks");
    assert!(matches!(
        approval.requirement,
        ApprovalRequirement::Required { .. }
    ));
    assert!(deps.observer.allowed_lines().is_empty());
}

#[test]
fn a_child_approval_root_sees_the_parent_grant() {
    let (hook, _temp) = shell_hook();
    let parent = rsia_protocol::SessionId::new();
    let grant = session_grant(parent, &["python", "script.py"]);
    let deps = base_deps()
        .with_hook(Box::new(hook))
        .with_permissions(Box::new(
            FixedPermissions::from_defaults(default_defaults()).with_grants(vec![grant.clone()]),
        ));
    // A subagent's policy carries the parent root, not its own session.
    let mut invocation = python_invocation();
    let mut child_policy = invocation.policy.clone();
    child_policy.approval_root = parent;
    assert_ne!(child_policy.approval_root, invocation.ctx.session_id());
    invocation.policy = Box::leak(Box::new(child_policy));

    let approval = deps
        .pre_approval(&invocation, &AbortCell::new())
        .expect("a parent grant covers the child approval");
    assert!(matches!(
        approval.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));
    assert_eq!(
        deps.observer.allowed_lines(),
        vec![(
            "session_grant".to_owned(),
            "session".to_owned(),
            vec![grant.rule_id.to_string()],
        )],
        "exactly one allowed line names the parent's grant"
    );
}

/// One in-memory session grant for a command prefix.
fn session_grant(root: rsia_protocol::SessionId, argv: &[&str]) -> SessionGrant {
    SessionGrant {
        key: SessionGrantKey {
            approval_root: root,
            workspace: rsia_protocol::WorkspaceId::parse("workspace-a").unwrap(),
            cwd: PathBuf::from("/work"),
            matcher: PermissionMatcher::CommandPrefix {
                argv: argv.iter().map(|token| (*token).to_owned()).collect(),
            },
        },
        rule_id: PermissionRuleId::new(),
        created_at: Timestamp::from_millis(1),
    }
}

/// One in-memory session grant for a path.
fn session_path_grant(
    root: rsia_protocol::SessionId,
    path: &Path,
    access: PathAccess,
) -> SessionGrant {
    SessionGrant {
        key: SessionGrantKey {
            approval_root: root,
            workspace: rsia_protocol::WorkspaceId::parse("workspace-a").unwrap(),
            cwd: PathBuf::from("/work"),
            matcher: PermissionMatcher::Path {
                path: path.to_path_buf(),
                access,
            },
        },
        rule_id: PermissionRuleId::new(),
        created_at: Timestamp::from_millis(1),
    }
}

/// FIX 1: a path session grant mounts its directory on the call it decides.
///
/// Without the mount the shell gate would return `AllowSession` and then the
/// sandbox would refuse the target with no prompt and no working `a` path.
#[test]
fn a_session_path_grant_mounts_the_directory_and_skips_approval() {
    let outside = world().outside.clone();
    let grant = session_path_grant(turn_context().session_id(), &outside, PathAccess::Read);
    let permissions =
        FixedPermissions::from_defaults(default_defaults()).with_grants(vec![grant.clone()]);
    let (hook, _temp) = shell_hook();
    let deps = base_deps()
        .with_hook(Box::new(hook))
        .with_permissions(Box::new(permissions));

    let abort = AbortCell::new();
    let shell_call = fs_invocation(
        "shell.exec",
        vec![Capability::CodeExecute],
        vec![Capability::CodeExecute],
        json!({"argv": ["ls", outside.to_str().expect("a UTF-8 path")]}),
    );
    let outcome = deps.invoke(shell_call, &abort);
    assert!(
        matches!(outcome, ToolGateOutcome::Executed(_)),
        "the grant allowed the shell read: {outcome:?}"
    );
    assert_eq!(deps.dispatch.calls(), 1);
    assert!(
        deps.sender.requests.lock().unwrap().is_empty(),
        "a granted call sends no approval.requested"
    );
    let dispatch_roots = deps.dispatch.roots();
    assert_eq!(dispatch_roots.len(), 1);
    assert!(
        dispatch_roots[0]
            .external
            .iter()
            .any(|root| root.path == outside && root.mode == RootMode::Ro),
        "the grant's directory is mounted read-only: {dispatch_roots:?}"
    );
    assert_eq!(
        deps.observer.allowed_lines(),
        vec![(
            "session_grant".to_owned(),
            "session".to_owned(),
            vec![grant.rule_id.to_string()],
        )]
    );

    // The same grant also mounts for an `fs.read` under the directory.
    let fs_deps = fake_deps_with_paths(roots()).with_permissions(Box::new(
        FixedPermissions::from_defaults(default_defaults()).with_grants(vec![grant]),
    ));
    let fs_call = fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        json!({"path": outside.join("file.txt").to_str().expect("a UTF-8 path")}),
    );
    let outcome = fs_deps.invoke(fs_call, &abort);
    assert!(
        matches!(outcome, ToolGateOutcome::Executed(_)),
        "the grant allowed the fs read: {outcome:?}"
    );
    assert!(
        fs_deps.dispatch.roots()[0]
            .external
            .iter()
            .any(|root| root.path == outside && root.mode == RootMode::Ro),
        "the fs read carries the grant's mount"
    );
}

fn shell_text_invocation(command: &str) -> rsia_core::tools::policy::ToolInvocation<'static> {
    fs_invocation(
        "shell.exec",
        vec![Capability::CodeExecute],
        vec![Capability::CodeExecute],
        json!({ "command": command }),
    )
}

#[test]
fn git_ssh_url_mutations_fail_closed_and_clone_stays_rule_only() {
    let (hook, _temp) = shell_hook();
    let deps = base_deps().with_hook(Box::new(hook));
    let abort = AbortCell::new();
    for command in [
        "git remote add x ssh://host/org/repo.git",
        "git config core.sshCommand \"ssh -i /tmp/id_rsa\"",
        "git fetch ssh://host/org/repo.git",
    ] {
        let pre = deps
            .pre_approval(&shell_text_invocation(command), &abort)
            .unwrap();
        assert!(
            matches!(
                pre.requirement,
                ApprovalRequirement::Required {
                    rememberable: false,
                    ..
                }
            ),
            "{command}"
        );
        assert!(!pre.rule_resolvable, "{command}");
    }
    for command in [
        "git clone ssh://git@github.com/org/repo.git",
        "git clone -c core.sshCommand=ssh ssh://git@github.com/org/repo.git",
    ] {
        let pre = deps
            .pre_approval(&shell_text_invocation(command), &abort)
            .unwrap();
        assert!(
            matches!(
                pre.requirement,
                ApprovalRequirement::Required {
                    rememberable: false,
                    ..
                }
            ),
            "{command}"
        );
        assert!(pre.rule_resolvable, "{command}");
    }
}

#[test]
fn a_stored_allow_rule_does_not_unlock_a_dangerous_payload_flag() {
    let abort = AbortCell::new();

    // A stored `git diff` allow still reaches a benign diff.
    let (hook, _temp) = shell_hook();
    let deps = deps_with_rule(&allow_command(&["git", "diff"])).with_hook(Box::new(hook));
    let pre = deps
        .pre_approval(
            &shell_low_invocation(&["git", "diff", "--output=/tmp/x"]),
            &abort,
        )
        .unwrap();
    assert!(
        matches!(
            pre.requirement,
            ApprovalRequirement::Required {
                rememberable: false,
                ..
            }
        ),
        "--output writes a file behind a stored `git diff` allow: {:?}",
        pre.requirement
    );
    let pre = deps
        .pre_approval(&shell_low_invocation(&["git", "diff"]), &abort)
        .unwrap();
    assert!(
        matches!(pre.requirement, ApprovalRequirement::NotRequired { .. }),
        "a plain diff stays allowed: {:?}",
        pre.requirement
    );

    // A stored `git branch` allow still reaches a listing branch.
    let (hook, _temp) = shell_hook();
    let deps = deps_with_rule(&allow_command(&["git", "branch"])).with_hook(Box::new(hook));
    let pre = deps
        .pre_approval(
            &shell_low_invocation(&["git", "branch", "-D", "main"]),
            &abort,
        )
        .unwrap();
    assert!(
        matches!(
            pre.requirement,
            ApprovalRequirement::Required {
                rememberable: false,
                ..
            }
        ),
        "branch -D deletes behind a stored `git branch` allow: {:?}",
        pre.requirement
    );
    let pre = deps
        .pre_approval(&shell_low_invocation(&["git", "branch", "-a"]), &abort)
        .unwrap();
    assert!(
        matches!(pre.requirement, ApprovalRequirement::NotRequired { .. }),
        "listing branches stays allowed: {:?}",
        pre.requirement
    );

    // A stored `git diff` allow does not unlock `--no-index` (step 4).
    let (hook, _temp) = shell_hook();
    let deps = deps_with_rule(&allow_command(&["git", "diff"])).with_hook(Box::new(hook));
    let pre = deps
        .pre_approval(
            &shell_low_invocation(&["git", "diff", "--no-index", "a", "b"]),
            &abort,
        )
        .unwrap();
    assert!(
        matches!(
            pre.requirement,
            ApprovalRequirement::Required {
                rememberable: false,
                ..
            }
        ),
        "--no-index asks behind a stored `git diff` allow: {:?}",
        pre.requirement
    );
    assert!(!pre.rule_resolvable);

    // A stored `git -c` allow still reaches a config override through step 4.
    let (hook, _temp) = shell_hook();
    let deps = deps_with_rule(&allow_command(&["git", "-c", "core.pager=cat", "status"]))
        .with_hook(Box::new(hook));
    let pre = deps
        .pre_approval(
            &shell_low_invocation(&["git", "-c", "core.pager=cat", "status"]),
            &abort,
        )
        .unwrap();
    assert!(
        matches!(
            pre.requirement,
            ApprovalRequirement::Required {
                rememberable: false,
                ..
            }
        ),
        "a global config override asks behind its stored allow: {:?}",
        pre.requirement
    );
    assert!(!pre.rule_resolvable);

    // A stored `git branch` allow still reaches branch mutations through step 4.
    let (hook, _temp) = shell_hook();
    let deps = deps_with_rule(&allow_command(&["git", "branch"])).with_hook(Box::new(hook));
    let pre = deps
        .pre_approval(
            &shell_low_invocation(&["git", "branch", "-f", "main", "HEAD"]),
            &abort,
        )
        .unwrap();
    assert!(
        matches!(
            pre.requirement,
            ApprovalRequirement::Required {
                rememberable: false,
                ..
            }
        ),
        "branch -f asks behind a stored `git branch` allow: {:?}",
        pre.requirement
    );
    assert!(!pre.rule_resolvable);

    let pre = deps
        .pre_approval(
            &shell_low_invocation(&["git", "branch", "--delete-merged", "origin/*"]),
            &abort,
        )
        .unwrap();
    assert!(
        matches!(
            pre.requirement,
            ApprovalRequirement::Required {
                rememberable: false,
                ..
            }
        ),
        "branch --delete-merged asks behind a stored `git branch` allow: {:?}",
        pre.requirement
    );
    assert!(!pre.rule_resolvable);
}

#[test]
fn a_git_worktree_add_stays_unresolvable_behind_a_stored_allow() {
    let abort = AbortCell::new();
    let (hook, _temp) = shell_hook();
    let deps = deps_with_rule(&allow_command(&["git", "worktree"])).with_hook(Box::new(hook));
    let pre = deps
        .pre_approval(
            &shell_low_invocation(&["git", "worktree", "add", "w"]),
            &abort,
        )
        .unwrap();
    assert!(
        matches!(
            pre.requirement,
            ApprovalRequirement::Required {
                rememberable: false,
                ..
            }
        ),
        "worktree add asks behind a stored `git worktree` allow: {:?}",
        pre.requirement
    );
    assert!(!pre.rule_resolvable);
}

#[test]
fn a_sensitive_file_outside_the_workspace_is_forbidden_without_an_approval() {
    let env_file = world().outside.join(".env");
    ensure_file(&env_file);
    let deps = base_deps();
    let abort = AbortCell::new();
    let inv = fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        write_args(&env_file),
    );
    let failure = deps.pre_approval(&inv, &abort).unwrap_err();
    assert_eq!(failure.code, ErrorCode::Forbidden);
    assert!(failure.message.contains(".env"), "{}", failure.message);
    assert_eq!(
        failure.details["reason"],
        "sensitive_name_outside_workspace"
    );
    assert_eq!(failure.details["matched"], ".env");
    assert_eq!(failure.details["kind"], "file");
    assert_eq!(failure.remediation, Some(HARDLINE_REMEDIATION));
    for anchor in [
        "no approval can unlock",
        "outside the agent",
        "different command",
    ] {
        assert!(
            failure
                .remediation
                .is_some_and(|text| text.contains(anchor)),
            "{anchor}"
        );
    }
    assert!(
        failure
            .remediation
            .is_some_and(|text| !text.contains("escalate") && !text.contains("permission.request"))
    );
    assert_eq!(deps.broker.pending_count(session()), 0);
    assert!(deps.observer.requested_facts().is_empty());
}

#[test]
fn a_sensitive_directory_outside_the_workspace_reports_dir_kind() {
    let key = world().outside.join(".ssh/authorized_keys");
    ensure_file(&key);
    let deps = base_deps();
    let abort = AbortCell::new();
    let inv = fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        write_args(&key),
    );
    let failure = deps.pre_approval(&inv, &abort).unwrap_err();
    assert_eq!(failure.code, ErrorCode::Forbidden);
    assert_eq!(failure.details["matched"], ".ssh");
    assert_eq!(failure.details["kind"], "dir");
    assert_eq!(failure.remediation, Some(HARDLINE_REMEDIATION));
}

#[test]
fn an_allow_rule_and_a_session_grant_cannot_open_a_sensitive_name_outside() {
    let env_file = world().outside.join(".env");
    ensure_file(&env_file);
    let deps = deps_with_rule(&allow_path(&world().outside, PathAccess::Write));
    let abort = AbortCell::new();
    let inv = fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        write_args(&env_file),
    );
    assert_eq!(
        deps.pre_approval(&inv, &abort).unwrap_err().code,
        ErrorCode::Forbidden
    );

    let grant = session_path_grant(session(), &world().outside, PathAccess::Read);
    let permissions = FixedPermissions::from_defaults(default_defaults()).with_grants(vec![grant]);
    let deps = base_deps()
        .with_permissions(Box::new(permissions))
        .with_deny_set(PathDenySet::from_environment(
            &world().data,
            Some(&world().home),
        ));
    assert_eq!(
        deps.pre_approval(&inv, &abort).unwrap_err().remediation,
        Some(HARDLINE_REMEDIATION)
    );
}

#[test]
#[cfg(unix)]
fn an_unresolvable_symlink_escape_carries_the_default_remediation() {
    let base = tempfile::tempdir().expect("temp dir");
    let base = std::fs::canonicalize(base.path()).expect("canonical temp dir");
    let ws = ensure_dir(&base.join("ws"));
    let outside = ensure_dir(&base.join("outside"));
    ensure_file(&outside.join("secret.txt"));
    std::os::unix::fs::symlink(&outside, ws.join("link")).expect("symlink");
    let deps = fake_deps_with_paths(vec![WorkspaceRoot {
        path: ws.clone(),
        mode: RootMode::Rw,
        primary: true,
    }]);
    let abort = AbortCell::new();
    let escaped = ws.join("link").join("secret.txt");
    let inv = fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        write_args(&escaped),
    );
    let failure = deps.pre_approval(&inv, &abort).unwrap_err();
    assert_eq!(failure.code, ErrorCode::PathEscaped);
    assert_eq!(
        failure.remediation, None,
        "an unresolvable path falls back to the code default"
    );
    assert_eq!(failure.details["path"], escaped.display().to_string());
    let rendered = failure.into_tool_result(rsia_protocol::ToolCallId::new());
    let body: serde_json::Value =
        serde_json::from_str(&rendered.output).expect("a tool error envelope");
    assert_eq!(
        body["error"]["remediation"],
        "The path could not be resolved inside the roots this tool can use. If the path looks correct, report it to the user instead of retrying."
    );
    assert_eq!(deps.broker.pending_count(session()), 0);
}

#[test]
fn a_sensitive_name_inside_the_workspace_keeps_today_behaviour() {
    let env_file = world().work.join(".env");
    ensure_file(&env_file);
    let deps = base_deps();
    let abort = AbortCell::new();
    let read = fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        write_args(&env_file),
    );
    let pre = deps.pre_approval(&read, &abort).unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));
    let write = fs_invocation(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        write_args(&env_file),
    );
    let pre = deps.pre_approval(&write, &abort).unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));
}

#[test]
fn an_ordinary_external_file_still_asks_or_allows_as_before() {
    let notes = world().outside.join("notes.txt");
    ensure_file(&notes);
    let deps = base_deps();
    let abort = AbortCell::new();
    let inv = fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        write_args(&notes),
    );
    let pre = deps.pre_approval(&inv, &abort).unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::Required { .. }
    ));
}

/// A real `shell.exec` hook over the rule layer, rooted at the hook's own rw.
fn known_cli_deps(
    defaults: PermissionDefaults,
    grants: Vec<SessionGrant>,
) -> (FakeDeps, tempfile::TempDir) {
    let (hook, temp) = shell_hook();
    let rw = temp.path().join("rw");
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let deps = fake_deps_with_paths(roots)
        .with_permissions(Box::new(
            FixedPermissions::from_defaults(defaults).with_grants(grants),
        ))
        .with_hook(Box::new(hook));
    (deps, temp)
}

/// A real `shell.exec` hook over the rule layer with the policy's default
/// `write_approval`: the `write_approval = all` lift used by `known_cli_deps`
/// turns every write target into an unlockable `shell_risk` and hides the
/// boundary (spec 302.5 AC-6).
fn rule_layer_deps(defaults: PermissionDefaults) -> (FakeDeps, tempfile::TempDir) {
    rule_layer_deps_with_rules(defaults, &[])
}

/// Like `rule_layer_deps`, with `rules` as the project snapshot.
fn rule_layer_deps_with_rules(
    defaults: PermissionDefaults,
    rules: &[PermissionRule],
) -> (FakeDeps, tempfile::TempDir) {
    let fixture = shell_fixture();
    let hook = shell_hook_with(&fixture, fixture.policy.write_approval);
    let roots = vec![WorkspaceRoot {
        path: fixture.rw.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let snapshot = PermissionSnapshot {
        project: rules.to_vec(),
        ..PermissionSnapshot::default()
    };
    let deps = fake_deps_with_paths(roots)
        .with_permissions(Box::new(FixedPermissions::new(snapshot, defaults)))
        .with_hook(Box::new(hook));
    (deps, fixture.temp)
}

fn known_cli_invocation(
    argv: &[&str],
    approval_policy: ApprovalPolicy,
) -> rsia_core::tools::policy::ToolInvocation<'static> {
    invocation_with_caps(
        "shell.exec",
        vec![Capability::CodeExecute],
        vec![Capability::CodeExecute],
        approval_policy,
        json!({ "argv": argv }),
    )
}

fn command_prefix(tokens: &[&str]) -> PermissionMatcher {
    PermissionMatcher::CommandPrefix {
        argv: tokens.iter().map(|token| (*token).to_owned()).collect(),
    }
}

#[test]
fn a_known_cli_offers_a_prefix_session_grant() {
    let abort = AbortCell::new();
    let (deps, _temp) = known_cli_deps(default_defaults(), Vec::new());
    let pre = deps
        .pre_approval(
            &known_cli_invocation(&["gh", "pr", "list"], ApprovalPolicy::Ask),
            &abort,
        )
        .unwrap();
    assert!(
        matches!(
            pre.requirement,
            ApprovalRequirement::Required {
                rememberable: false,
                ..
            }
        ),
        "{:?}",
        pre.requirement
    );
    assert!(pre.rule_resolvable);
    assert_eq!(pre.suggestions.len(), 1);
    assert_eq!(
        pre.suggestions[0].matcher,
        command_prefix(&["gh", "pr", "list"])
    );
    assert!(pre.session_rememberable);
    assert!(pre.effective_roots.external.is_empty());

    // A session grant for the suggested prefix allows the next call without a
    // prompt and contributes no sandbox mount.
    let (deps, _temp) = known_cli_deps(
        default_defaults(),
        vec![session_grant(
            turn_context().session_id(),
            &["gh", "pr", "list"],
        )],
    );
    let pre = deps
        .pre_approval(
            &known_cli_invocation(&["gh", "pr", "list"], ApprovalPolicy::Ask),
            &abort,
        )
        .unwrap();
    assert!(
        matches!(pre.requirement, ApprovalRequirement::NotRequired { .. }),
        "{:?}",
        pre.requirement
    );
    assert!(pre.effective_roots.external.is_empty());

    // A path invocation keeps the invoked token in the prefix, so the grant
    // matches the same command on the next call.
    let (deps, _temp) = known_cli_deps(default_defaults(), Vec::new());
    let pre = deps
        .pre_approval(
            &known_cli_invocation(&["/opt/homebrew/bin/gh", "pr", "list"], ApprovalPolicy::Ask),
            &abort,
        )
        .unwrap();
    assert_eq!(
        pre.suggestions[0].matcher,
        command_prefix(&["/opt/homebrew/bin/gh", "pr", "list"])
    );
    let (deps, _temp) = known_cli_deps(
        default_defaults(),
        vec![session_grant(
            turn_context().session_id(),
            &["/opt/homebrew/bin/gh", "pr", "list"],
        )],
    );
    let pre = deps
        .pre_approval(
            &known_cli_invocation(&["/opt/homebrew/bin/gh", "pr", "list"], ApprovalPolicy::Ask),
            &abort,
        )
        .unwrap();
    assert!(
        matches!(pre.requirement, ApprovalRequirement::NotRequired { .. }),
        "{:?}",
        pre.requirement
    );
}

#[test]
fn an_off_table_or_web_known_cli_has_no_suggestion() {
    let abort = AbortCell::new();
    let (deps, _temp) = known_cli_deps(default_defaults(), Vec::new());
    for argv in [
        &["gh", "pr", "merge"][..],
        &["gh", "pr", "list", "--web"][..],
        &["definitely-unknown"][..],
    ] {
        let pre = deps
            .pre_approval(&known_cli_invocation(argv, ApprovalPolicy::Ask), &abort)
            .unwrap();
        assert!(
            matches!(
                pre.requirement,
                ApprovalRequirement::Required {
                    rememberable: false,
                    ..
                }
            ),
            "{argv:?}: {:?}",
            pre.requirement
        );
        assert!(pre.rule_resolvable, "{argv:?}");
        assert!(pre.suggestions.is_empty(), "{argv:?}");
        // The card offers no `a` (302.1, unchanged), but the unknown-class
        // verdict now carries an exact-call session-memory key, so `s` is
        // offered without a suggestion (spec 302 §4 item 1).
        assert!(pre.session_rememberable, "{argv:?}");
    }
}

#[test]
fn hf_download_path_boundaries_follow_the_rule_layer() {
    let abort = AbortCell::new();
    let (deps, temp) = known_cli_deps(default_defaults(), Vec::new());
    let rw_models = temp.path().join("rw").join("models");
    let rw_models = rw_models.to_str().expect("a UTF-8 path");

    // In-workspace `--local-dir` with the default `workspace_write = auto`:
    // step 7 treats the write as allowed (p45.2 §3.4), so the gate does not
    // prompt even though the hook verdict is confirm.
    let pre = deps
        .pre_approval(
            &known_cli_invocation(
                &["hf", "download", "x", "--local-dir", rw_models],
                ApprovalPolicy::Ask,
            ),
            &abort,
        )
        .unwrap();
    assert!(
        matches!(pre.requirement, ApprovalRequirement::NotRequired { .. }),
        "{:?}",
        pre.requirement
    );
    assert!(pre.suggestions.is_empty());

    // Without `--local-dir` the call has no path and falls through to the hook.
    let pre = deps
        .pre_approval(
            &known_cli_invocation(&["hf", "download", "x"], ApprovalPolicy::Ask),
            &abort,
        )
        .unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::Required {
            rememberable: false,
            ..
        }
    ));
    assert_eq!(pre.suggestions.len(), 1);
    assert_eq!(
        pre.suggestions[0].matcher,
        command_prefix(&["hf", "download"])
    );
    assert!(pre.session_rememberable);

    // An external `--local-dir` asks as `external_write` with the prefix
    // suggestion; 302.4 is the precondition for keeping the boundary after a
    // session grant hits.
    let outside = tempfile::tempdir().expect("an external directory");
    let outside_models = outside.path().join("models");
    let pre = deps
        .pre_approval(
            &known_cli_invocation(
                &[
                    "hf",
                    "download",
                    "x",
                    "--local-dir",
                    outside_models.to_str().expect("a UTF-8 path"),
                ],
                ApprovalPolicy::Ask,
            ),
            &abort,
        )
        .unwrap();
    let ApprovalRequirement::Required { reason, .. } = &pre.requirement else {
        panic!("an external write asks: {:?}", pre.requirement);
    };
    assert_eq!(reason.code, "external_write");
    assert_eq!(pre.suggestions.len(), 1);
    assert_eq!(
        pre.suggestions[0].matcher,
        command_prefix(&["hf", "download"])
    );
    assert!(pre.session_rememberable);

    // Under `workspace_write = "ask"` step 7 offers a path suggestion for the
    // in-workspace write instead of the command prefix.
    let (deps, temp) = known_cli_deps(ask_defaults(), Vec::new());
    let rw_models = temp.path().join("rw").join("models");
    let pre = deps
        .pre_approval(
            &known_cli_invocation(
                &[
                    "hf",
                    "download",
                    "x",
                    "--local-dir",
                    rw_models.to_str().expect("a UTF-8 path"),
                ],
                ApprovalPolicy::Ask,
            ),
            &abort,
        )
        .unwrap();
    let ApprovalRequirement::Required { reason, .. } = &pre.requirement else {
        panic!("a workspace write asks under ask: {:?}", pre.requirement);
    };
    assert_eq!(reason.code, "workspace_write");
    assert_eq!(pre.suggestions.len(), 1);
    assert!(matches!(
        pre.suggestions[0].matcher,
        PermissionMatcher::Path { .. }
    ));
}

#[test]
fn git_retarget_and_orderfile_paths_reach_the_rule_layer() {
    let abort = AbortCell::new();
    let (deps, temp) = rule_layer_deps(ask_defaults());
    let rw = temp.path().join("rw");
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&outside).expect("an outside directory");
    let rw = rw.to_str().expect("a UTF-8 path");
    let outside = outside.to_str().expect("a UTF-8 path");

    let git = |argv: &[&str]| known_cli_invocation(argv, ApprovalPolicy::Ask);

    // `-C`, `--work-tree`, and `-O` are read targets outside the workspace.
    for argv in [
        vec!["git", "-C", outside, "status"],
        vec!["git", "--work-tree", outside, "diff"],
        vec!["git", "diff", "-O", outside],
    ] {
        let pre = deps.pre_approval(&git(&argv), &abort).unwrap();
        let ApprovalRequirement::Required { reason, .. } = &pre.requirement else {
            panic!("{argv:?} must ask: {:?}", pre.requirement);
        };
        assert_eq!(reason.code, "external_read", "{argv:?}");
    }

    // `--git-dir` and a non-read-only `-C` target are writes.
    for argv in [
        vec!["git", "--git-dir", outside, "status"],
        vec!["git", "-C", outside, "add", "f"],
    ] {
        let pre = deps.pre_approval(&git(&argv), &abort).unwrap();
        let ApprovalRequirement::Required { reason, .. } = &pre.requirement else {
            panic!("{argv:?} must ask: {:?}", pre.requirement);
        };
        assert_eq!(reason.code, "external_write", "{argv:?}");
    }

    // Workspace reads need no prompt; workspace writes ask under
    // `workspace_write = "ask"` with a path suggestion.
    let pre = deps
        .pre_approval(&git(&["git", "-C", rw, "status"]), &abort)
        .unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));
    let pre = deps
        .pre_approval(&git(&["git", "-C", rw, "add", "f"]), &abort)
        .unwrap();
    let ApprovalRequirement::Required { reason, .. } = &pre.requirement else {
        panic!(
            "a workspace write must ask under ask: {:?}",
            pre.requirement
        );
    };
    assert_eq!(reason.code, "workspace_write");
    assert!(
        pre.suggestions
            .iter()
            .any(|suggestion| matches!(suggestion.matcher, PermissionMatcher::Path { .. }))
    );

    // `--no-index` is still a temporary `ExecVehicle` (302.3 §8 D4): step 4
    // answers before the boundary, while both operands are read targets.
    let pre = deps
        .pre_approval(
            &git(&["git", "diff", "--no-index", outside, outside]),
            &abort,
        )
        .unwrap();
    let ApprovalRequirement::Required { reason, .. } = &pre.requirement else {
        panic!("--no-index must ask: {:?}", pre.requirement);
    };
    assert_eq!(reason.code, "shell_risk");
}

#[test]
fn git_and_cargo_external_paths_are_denied_under_deny_defaults() {
    let abort = AbortCell::new();
    let (deps, temp) = rule_layer_deps(deny_defaults());
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&outside).expect("an outside directory");
    let outside = outside.to_str().expect("a UTF-8 path");
    for argv in [
        vec!["git", "-C", outside, "status"],
        vec!["git", "--git-dir", outside, "status"],
        vec!["cargo", "test", "--manifest-path", outside],
    ] {
        let failure = deps
            .pre_approval(&known_cli_invocation(&argv, ApprovalPolicy::Ask), &abort)
            .unwrap_err();
        assert_eq!(failure.code, ErrorCode::Forbidden, "{argv:?}");
    }
    assert_eq!(deps.broker.pending_count(session()), 0);
}

#[test]
fn cargo_manifest_path_is_a_write_boundary() {
    let abort = AbortCell::new();
    let (deps, temp) = rule_layer_deps(ask_defaults());
    let rw = temp.path().join("rw");
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&outside).expect("an outside directory");
    let rw = rw.to_str().expect("a UTF-8 path");
    let outside = outside.to_str().expect("a UTF-8 path");

    let pre = deps
        .pre_approval(
            &known_cli_invocation(
                &["cargo", "test", "--manifest-path", outside],
                ApprovalPolicy::Ask,
            ),
            &abort,
        )
        .unwrap();
    let ApprovalRequirement::Required { reason, .. } = &pre.requirement else {
        panic!("an external manifest path must ask: {:?}", pre.requirement);
    };
    assert_eq!(reason.code, "external_write");

    let pre = deps
        .pre_approval(
            &known_cli_invocation(
                &["cargo", "test", "--manifest-path", rw],
                ApprovalPolicy::Ask,
            ),
            &abort,
        )
        .unwrap();
    let ApprovalRequirement::Required { reason, .. } = &pre.requirement else {
        panic!(
            "a workspace manifest path must ask under ask: {:?}",
            pre.requirement
        );
    };
    assert_eq!(reason.code, "workspace_write");

    // The pre-subcommand form is rejected by cargo and has no path target; it
    // now fails closed as a package-risk ask (spec 302.6).
    let pre = deps
        .pre_approval(
            &known_cli_invocation(
                &["cargo", "--manifest-path", outside, "test"],
                ApprovalPolicy::Ask,
            ),
            &abort,
        )
        .unwrap();
    let ApprovalRequirement::Required { reason, .. } = &pre.requirement else {
        panic!(
            "the pre-subcommand manifest path must ask: {:?}",
            pre.requirement
        );
    };
    assert_eq!(reason.code, "shell_risk");
}

#[test]
fn cargo_config_override_asks_without_a_or_s_behind_a_stored_allow() {
    let abort = AbortCell::new();

    // A stored allow for the exact command cannot unlock the ExecVehicle
    // (step 4 answers before rule lookup).
    let (hook, _temp) = shell_hook();
    let deps = deps_with_rule(&allow_command(&["cargo", "--config", "x", "check"]))
        .with_hook(Box::new(hook));
    let pre = deps
        .pre_approval(
            &shell_low_invocation(&["cargo", "--config", "x", "check"]),
            &abort,
        )
        .unwrap();
    assert!(
        matches!(
            pre.requirement,
            ApprovalRequirement::Required {
                rememberable: false,
                ..
            }
        ),
        "a cargo config override asks behind its stored allow: {:?}",
        pre.requirement
    );
    assert!(!pre.rule_resolvable);
    assert!(pre.suggestions.is_empty());

    // A plain `cargo check` still reaches its stored allow under the policy's
    // default `write_approval`.
    let (deps, _temp) =
        rule_layer_deps_with_rules(default_defaults(), &[allow_command(&["cargo", "check"])]);
    let pre = deps
        .pre_approval(&shell_low_invocation(&["cargo", "check"]), &abort)
        .unwrap();
    assert!(
        matches!(pre.requirement, ApprovalRequirement::NotRequired { .. }),
        "a plain check stays allowed: {:?}",
        pre.requirement
    );
}

#[test]
fn cargo_directory_and_config_targets_reach_the_rule_layer() {
    let abort = AbortCell::new();
    let (deps, temp) = rule_layer_deps(ask_defaults());
    let rw = temp.path().join("rw");
    let outside_dir = temp.path().join("outside");
    std::fs::create_dir_all(&outside_dir).expect("an outside directory");
    let rw = rw.to_str().expect("a UTF-8 path");
    let outside = outside_dir.to_str().expect("a UTF-8 path");
    let cargo = |argv: &[&str]| known_cli_invocation(argv, ApprovalPolicy::Ask);

    // `-C` outside the workspace is a read target.
    let pre = deps
        .pre_approval(&cargo(&["cargo", "-C", outside, "check"]), &abort)
        .unwrap();
    let ApprovalRequirement::Required { reason, .. } = &pre.requirement else {
        panic!("an external -C must ask: {:?}", pre.requirement);
    };
    assert_eq!(reason.code, "external_read");

    // `-C` inside the workspace needs no prompt.
    let pre = deps
        .pre_approval(&cargo(&["cargo", "-C", rw, "check"]), &abort)
        .unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));

    // `--config` asks at step 4 with no path target and no `a` / `s`.
    let pre = deps
        .pre_approval(&cargo(&["cargo", "--config", outside, "check"]), &abort)
        .unwrap();
    let ApprovalRequirement::Required { reason, .. } = &pre.requirement else {
        panic!("a cargo config override must ask: {:?}", pre.requirement);
    };
    assert_eq!(reason.code, "shell_risk");
    assert!(!pre.rule_resolvable);
    assert!(pre.suggestions.is_empty());

    // Under deny defaults the outside `-C` read is forbidden.
    let (deps, temp) = rule_layer_deps(deny_defaults());
    let outside_dir = temp.path().join("outside");
    std::fs::create_dir_all(&outside_dir).expect("an outside directory");
    let outside = outside_dir.to_str().expect("a UTF-8 path");
    let failure = deps
        .pre_approval(&cargo(&["cargo", "-C", outside, "check"]), &abort)
        .unwrap_err();
    assert_eq!(failure.code, ErrorCode::Forbidden);
}

#[test]
fn approval_policy_controls_the_session_option() {
    let abort = AbortCell::new();
    for policy in [ApprovalPolicy::Ask, ApprovalPolicy::Never] {
        let (deps, _temp) = known_cli_deps(default_defaults(), Vec::new());
        let pre = deps
            .pre_approval(&known_cli_invocation(&["gh", "pr", "list"], policy), &abort)
            .unwrap();
        assert!(
            matches!(
                pre.requirement,
                ApprovalRequirement::Required {
                    rememberable: false,
                    ..
                }
            ),
            "{policy:?}: {:?}",
            pre.requirement
        );
        // `Never` still answers a tool-level `Required` (p45 rule 6), so the
        // session option stays available; only `Always` withholds it.
        assert_eq!(pre.suggestions.len(), 1, "{policy:?}");
        assert!(pre.session_rememberable, "{policy:?}");
    }

    let (deps, _temp) = known_cli_deps(default_defaults(), Vec::new());
    let pre = deps
        .pre_approval(
            &known_cli_invocation(&["gh", "pr", "list"], ApprovalPolicy::Always),
            &abort,
        )
        .unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::Required {
            rememberable: false,
            ..
        }
    ));
    assert!(pre.suggestions.is_empty());
    assert!(!pre.session_rememberable);
}

fn host_shell_hook() -> (ShellPolicyHook, tempfile::TempDir) {
    let fixture = shell_fixture();
    let mut policy = fixture.policy;
    policy.write_approval = WriteApproval::All;
    policy.execution = rsia_core::tools::shell::ExecutionBackend::Host;
    policy.capabilities = rsia_core::tools::shell::SandboxCapabilities::host();
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy,
        cwd: fixture.rw,
        executor: Arc::new(RecordingExecutor::new(b"", b"")),
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        remember_git_session: true,
        execution: rsia_core::tools::shell::ExecutionBackend::Host,
        policy_integrity: None,
        spill_dir: None,
    };
    (ShellPolicyHook::from_config(&config), fixture.temp)
}

#[test]
fn a_host_git_ssh_remote_stays_every_time_without_a_or_s() {
    let (hook, _temp) = host_shell_hook();
    let deps = base_deps().with_hook(Box::new(hook));
    let abort = AbortCell::new();
    for command in [
        "git fetch git@github.com:org/repo.git",
        "git push ssh://git@github.com/org/repo.git main",
        "git clone git@github.com:org/repo.git",
    ] {
        let pre = deps
            .pre_approval(&shell_text_invocation(command), &abort)
            .unwrap();
        assert!(
            matches!(
                pre.requirement,
                ApprovalRequirement::Required {
                    rememberable: false,
                    ..
                }
            ),
            "{command}"
        );
        assert!(!pre.rule_resolvable, "{command}");
        assert!(!pre.session_rememberable, "{command}");
        assert!(pre.suggestions.is_empty(), "{command}");
    }
}

#[test]
fn full_disk_read_outside_the_workspace_does_not_prompt() {
    let deps = deps_with_defaults(ask_defaults()).with_full_disk_read(true);
    let abort = AbortCell::new();
    let pre = deps
        .pre_approval(&read_outside_invocation(), &abort)
        .unwrap();
    assert!(
        matches!(pre.requirement, ApprovalRequirement::NotRequired { .. }),
        "full_disk external read must not prompt: {:?}",
        pre.requirement
    );
    assert!(pre.audit.targets.is_empty());
    assert_eq!(deps.broker.pending_count(session()), 0);
    assert!(matches!(
        deps.invoke(read_outside_invocation(), &abort),
        ToolGateOutcome::Executed(_)
    ));
    assert!(deps.observer.requested_rules().is_empty());
}

#[test]
fn full_disk_read_keeps_external_deny_and_system_dirs() {
    let deps = deps_with_defaults(deny_defaults()).with_full_disk_read(true);
    let abort = AbortCell::new();
    let failure = deps
        .pre_approval(&read_outside_invocation(), &abort)
        .unwrap_err();
    assert_eq!(failure.code, ErrorCode::Forbidden);
    assert_eq!(deps.broker.pending_count(session()), 0);

    let hosts = fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        write_args(Path::new("/etc/hosts")),
    );
    let deny_deps = deps_with_defaults(ask_defaults()).with_full_disk_read(true);
    let failure = deny_deps.pre_approval(&hosts, &abort).unwrap_err();
    assert!(
        matches!(failure.code, ErrorCode::Forbidden | ErrorCode::PathEscaped),
        "unexpected code: {:?}",
        failure.code
    );
    assert_eq!(deny_deps.broker.pending_count(session()), 0);

    let keychain = fs_invocation(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        write_args(&world().home.join(".ssh/id_ed25519")),
    );
    let failure = deny_deps.pre_approval(&keychain, &abort).unwrap_err();
    assert!(
        matches!(failure.code, ErrorCode::Forbidden | ErrorCode::PathEscaped),
        "unexpected code: {:?}",
        failure.code
    );
    assert_eq!(deny_deps.broker.pending_count(session()), 0);
}

#[test]
fn full_disk_read_keeps_always_ask_and_ask_rules() {
    let abort = AbortCell::new();
    let always = invocation_with_caps_and_always_ask(
        "fs.read",
        vec![Capability::FsRead],
        vec![Capability::FsRead],
        ApprovalPolicy::Ask,
        vec!["fs.read".to_owned()],
        write_args(&world().outside.join("file.txt")),
    );
    let deps = deps_with_defaults(ask_defaults()).with_full_disk_read(true);
    let pre = deps.pre_approval(&always, &abort).unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::Required { .. }
    ));

    let outside = world().outside.clone();
    let ask = rule(
        PermissionEffect::Ask,
        PermissionMatcher::Path {
            path: outside,
            access: PathAccess::Read,
        },
    );
    let snapshot = PermissionSnapshot {
        project: vec![ask],
        ..PermissionSnapshot::default()
    };
    let deps = fake_deps_with_paths(roots())
        .with_deny_set(PathDenySet::from_environment(
            &world().data,
            Some(&world().home),
        ))
        .with_permissions(Box::new(FixedPermissions::new(snapshot, ask_defaults())))
        .with_full_disk_read(true);
    let pre = deps
        .pre_approval(&read_outside_invocation(), &abort)
        .unwrap();
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::Required { .. }
    ));
}
