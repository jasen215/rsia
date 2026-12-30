#![allow(dead_code, unused_imports)]
//! Resolver ordering (spec 45.2 §3.3), one branch per test.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rsia_core::permissions::{
    BoundaryReason, ClassifiedPath, DenialKind, ExternalDefault, PathAccess, PathClass,
    PermissionDecision, PermissionDefaults, PermissionEffect, PermissionFacts, PermissionMatcher,
    PermissionRule, PermissionScope, PermissionSnapshot, RiskKind, RuleAuthor, SensitiveNameKind,
    SessionGrant, SessionGrantKey, WorkspaceWriteDefault, evaluate,
};
use rsia_core::tools::policy::{
    Access, ApprovalContext, ApprovalNeed, ApprovalReason, ApprovalRequestMeta, ApprovalSuggestion,
    PathCheck,
};
use rsia_extension::ToolId;
use rsia_protocol::{
    ApprovalPolicy, PermissionRuleId, RootMode, SessionId, Timestamp, WorkspaceId,
};

fn root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let dir = tempfile::tempdir().expect("a temporary test directory");
        let path = std::fs::canonicalize(dir.path()).expect("a canonical temporary test directory");
        std::mem::forget(dir);
        path
    })
}

fn logical(path: &str) -> PathBuf {
    root().join(path.trim_start_matches('/'))
}

fn ensure_dir(path: &Path) -> PathBuf {
    std::fs::create_dir_all(path).expect("a test directory");
    std::fs::canonicalize(path).expect("a canonical test directory")
}

fn ensure_file(path: &Path) -> PathBuf {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("a test parent directory");
    }
    if !path.is_file() {
        std::fs::write(path, b"fixture").expect("a test file");
    }
    std::fs::canonicalize(path).expect("a canonical test file")
}

fn tool() -> &'static ToolId {
    static TOOL: OnceLock<ToolId> = OnceLock::new();
    TOOL.get_or_init(|| ToolId::new("mcp.x").expect("a non-empty tool id"))
}

fn hook() -> &'static ApprovalContext {
    static HOOK: OnceLock<ApprovalContext> = OnceLock::new();
    HOOK.get_or_init(|| ApprovalContext {
        need: ApprovalNeed::Required {
            reason: ApprovalReason {
                code: "external_read".to_owned(),
                summary: "read access outside the workspace".to_owned(),
            },
            rememberable: true,
        },
        meta: ApprovalRequestMeta {
            rememberable: true,
            rule_resolvable: true,
            session_rememberable: false,
            suggestions: vec![ApprovalSuggestion {
                scope: PermissionScope::Project,
                matcher: PermissionMatcher::Tool {
                    tool_id: ToolId::new("mcp.x").expect("a tool id"),
                },
                summary: "always allow mcp.x".to_owned(),
            }],
        },
        command: None,
        command_display: None,
    })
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

fn deny_tool(id: &str) -> PermissionRule {
    rule(
        PermissionEffect::Deny,
        PermissionMatcher::Tool {
            tool_id: ToolId::new(id).expect("a tool id"),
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

fn allow_command(argv: &[&str]) -> PermissionRule {
    rule(
        PermissionEffect::Allow,
        PermissionMatcher::CommandPrefix {
            argv: argv.iter().map(|token| (*token).to_owned()).collect(),
        },
    )
}

fn allow_path(path: &str, access: PathAccess) -> PermissionRule {
    rule(
        PermissionEffect::Allow,
        PermissionMatcher::Path {
            path: ensure_dir(&logical(path)),
            access,
        },
    )
}

fn facts() -> PermissionFacts<'static> {
    PermissionFacts {
        tool_id: tool(),
        approval_policy: ApprovalPolicy::Ask,
        always_ask: false,
        always_exempt: false,
        hook: hook(),
        command: None,
        paths: &[],
        force_write: false,
        risk_kinds: &[],
        session_grants: &[],
        workspace_roots: &[],
        require_all_targets: false,
        full_disk_read: false,
    }
}

fn facts_with(rules: &[PermissionRule]) -> (PermissionFacts<'static>, PermissionSnapshot) {
    (
        facts(),
        PermissionSnapshot {
            generation: 1,
            user: Vec::new(),
            project: rules.to_vec(),
            errors: Vec::new(),
            warnings: Vec::new(),
        },
    )
}

fn defaults() -> PermissionDefaults {
    PermissionDefaults::default()
}

fn access(access: PathAccess) -> Access {
    match access {
        PathAccess::Read => Access::Read,
        PathAccess::Write => Access::Write,
    }
}

fn classified(path: &str, requested: PathAccess, class: PathClass) -> ClassifiedPath {
    ClassifiedPath {
        check: PathCheck {
            path: path.to_owned(),
            access: access(requested),
            escalated: false,
        },
        canonical: ensure_file(&logical(path)),
        class,
    }
}

fn leak(paths: Vec<ClassifiedPath>) -> &'static [ClassifiedPath] {
    Box::leak(paths.into_boxed_slice())
}

fn workspace(path: &str, requested: PathAccess, mode: RootMode) -> &'static [ClassifiedPath] {
    let root = path.rsplit_once('/').map_or(path, |(parent, _)| parent);
    let root = if root.is_empty() { "/" } else { root };
    leak(vec![classified(
        path,
        requested,
        PathClass::Workspace {
            root: ensure_dir(&logical(root)),
            mode,
        },
    )])
}

fn workspace_rw(path: &str, requested: PathAccess) -> &'static [ClassifiedPath] {
    workspace(path, requested, RootMode::Rw)
}

fn workspace_ro(path: &str, requested: PathAccess) -> &'static [ClassifiedPath] {
    workspace(path, requested, RootMode::Ro)
}

fn external_read(path: &str) -> &'static [ClassifiedPath] {
    leak(vec![classified(
        path,
        PathAccess::Read,
        PathClass::External,
    )])
}

fn external_under(
    path: &str,
    _root_access: PathAccess,
    requested: PathAccess,
) -> &'static [ClassifiedPath] {
    let target = format!("{}/x", path.trim_end_matches('/'));
    leak(vec![classified(&target, requested, PathClass::External)])
}

#[test]
fn a_deny_rule_beats_always_ask_and_always() {
    let (mut facts, snapshot) = facts_with(&[deny_tool("mcp.x")]);
    facts.always_ask = true;
    facts.approval_policy = ApprovalPolicy::Always;
    assert!(matches!(
        evaluate(&facts, &snapshot, defaults()),
        PermissionDecision::Deny(_)
    ));
}

#[test]
fn always_ask_and_the_always_preset_ask_before_any_allow_rule() {
    let (mut facts, snapshot) = facts_with(&[allow_tool("mcp.x")]);
    facts.always_ask = true;
    assert!(
        matches!(evaluate(&facts, &snapshot, defaults()), PermissionDecision::Ask(ask) if !ask.rememberable && !ask.rule_resolvable)
    );
}

#[test]
fn force_write_and_destructive_shell_verdicts_skip_allow_rules() {
    let (mut force, snapshot) = facts_with(&[allow_path("/tmp/fw", PathAccess::Write)]);
    force.force_write = true;
    assert!(
        matches!(evaluate(&force, &snapshot, defaults()), PermissionDecision::Ask(ask) if !ask.rememberable && !ask.rule_resolvable)
    );

    let (mut destructive, snapshot) = facts_with(&[allow_command(&["rm", "-rf"])]);
    destructive.risk_kinds = &[RiskKind::Destructive];
    assert!(
        matches!(evaluate(&destructive, &snapshot, defaults()), PermissionDecision::Ask(ask) if !ask.rememberable && !ask.rule_resolvable)
    );
}

#[test]
fn a_rule_allow_beats_the_external_boundary_ask() {
    let (mut facts, snapshot) = facts_with(&[allow_path("/tmp/ok", PathAccess::Read)]);
    facts.paths = external_read("/tmp/ok/x");
    assert!(matches!(
        evaluate(&facts, &snapshot, defaults()),
        PermissionDecision::AllowRule(_)
    ));
}

#[test]
fn an_external_path_without_a_rule_takes_the_configured_default() {
    let (mut facts, snapshot) = facts_with(&[]);
    facts.paths = external_read("/tmp/x");
    let ask = evaluate(&facts, &snapshot, defaults());
    assert!(
        matches!(ask, PermissionDecision::Ask(ask) if ask.rememberable && ask.reason.code == "external_read" && ask.suggestions.len() == 1)
    );
    let deny_default = PermissionDefaults {
        external: ExternalDefault::Deny,
        ..defaults()
    };
    let PermissionDecision::Deny(denied) = evaluate(&facts, &snapshot, deny_default) else {
        panic!("external deny must refuse");
    };
    assert!(denied.rule_id.is_none());
    assert_eq!(
        denied.kind,
        DenialKind::Boundary {
            reason: BoundaryReason::ExternalDenied
        }
    );
    assert_eq!(
        denied.message,
        "the target is outside the workspace and no permission rule allows it"
    );
}

#[test]
fn a_workspace_rw_read_or_write_is_allowed_unless_the_default_is_ask() {
    let (mut facts, snapshot) = facts_with(&[]);
    facts.paths = workspace_rw("/ws/x", PathAccess::Write);
    assert!(matches!(
        evaluate(&facts, &snapshot, defaults()),
        PermissionDecision::Allow
    ));
    let ask_default = PermissionDefaults {
        workspace_write: WorkspaceWriteDefault::Ask,
        ..defaults()
    };
    assert!(
        matches!(
            evaluate(&facts, &snapshot, ask_default),
            PermissionDecision::Ask(ask)
                if ask.rememberable && ask.rule_resolvable && ask.suggestions.len() == 1
        ),
        "`workspace_write = ask` offers `a` with the path rule"
    );
}

#[test]
fn a_workspace_ro_write_is_denied_without_a_rule_lookup() {
    let (mut facts, snapshot) = facts_with(&[allow_path("/ws", PathAccess::Write)]);
    facts.paths = workspace_ro("/ws/x", PathAccess::Write);
    let PermissionDecision::Deny(denied) = evaluate(&facts, &snapshot, defaults()) else {
        panic!("a read-only workspace root write must refuse");
    };
    assert!(denied.rule_id.is_none());
    assert_eq!(
        denied.kind,
        DenialKind::Boundary {
            reason: BoundaryReason::ReadOnlyWorkspaceRoot
        }
    );
    assert_eq!(
        denied.message,
        "the target is inside a read-only workspace root"
    );
}

#[test]
fn a_read_only_external_root_forbids_a_write() {
    let (mut facts, snapshot) = facts_with(&[allow_path("/data", PathAccess::Read)]);
    facts.paths = external_under("/data", PathAccess::Read, PathAccess::Write);
    let PermissionDecision::Deny(denied) = evaluate(&facts, &snapshot, defaults()) else {
        panic!("a read-only external root write must refuse");
    };
    assert_eq!(
        denied.kind,
        DenialKind::Boundary {
            reason: BoundaryReason::ReadOnlyExternalRoot
        }
    );
    assert_eq!(
        denied.message,
        "the target is inside a read-only external root"
    );
    assert!(!denied.message.contains("--write"));
    assert!(!denied.message.contains("rsia permissions"));
}

#[test]
fn payload_flag_risk_beats_a_stored_allow_prefix() {
    let cases: &[(&[&str], &[&str], RiskKind)] = &[
        (
            &["git", "diff", "--output=/tmp/x"],
            &["git", "diff"],
            RiskKind::Destructive,
        ),
        (
            &["git", "branch", "-D", "main"],
            &["git", "branch"],
            RiskKind::Destructive,
        ),
        (
            &["git", "-c", "core.pager=cat", "status"],
            &["git", "-c", "core.pager=cat", "status"],
            RiskKind::ExecVehicle,
        ),
        (
            &["git", "--config-env=core.pager=ENV", "log"],
            &["git", "--config-env=core.pager=ENV", "log"],
            RiskKind::ExecVehicle,
        ),
        (
            &["git", "diff", "--no-index", "a", "b"],
            &["git", "diff"],
            RiskKind::ExecVehicle,
        ),
        (
            &["git", "branch", "-f", "main", "HEAD"],
            &["git", "branch"],
            RiskKind::Destructive,
        ),
        (
            &["git", "branch", "--forc", "main", "HEAD"],
            &["git", "branch"],
            RiskKind::Destructive,
        ),
        (
            &["git", "branch", "--delete-merged", "origin/*"],
            &["git", "branch"],
            RiskKind::Destructive,
        ),
        (
            &["git", "diff", "--ext-diff"],
            &["git", "diff"],
            RiskKind::ExecVehicle,
        ),
        (
            &["git", "--exec-path=/tmp/evil", "foo"],
            &["git", "--exec-path=/tmp/evil", "foo"],
            RiskKind::ExecVehicle,
        ),
        (
            &["cargo", "--config", "x", "check"],
            &["cargo"],
            RiskKind::ExecVehicle,
        ),
        (
            &["cargo", "check", "--config", "x"],
            &["cargo", "check"],
            RiskKind::ExecVehicle,
        ),
    ];
    for (command, prefix, kind) in cases {
        let argv: Vec<String> = command.iter().map(|token| (*token).to_owned()).collect();
        let (mut facts, snapshot) = facts_with(&[allow_command(prefix)]);
        facts.command = Some(&argv);
        facts.risk_kinds = std::slice::from_ref(kind);
        let decision = evaluate(&facts, &snapshot, defaults());
        assert!(
            matches!(
                &decision,
                PermissionDecision::Ask(ask)
                    if !ask.rememberable && !ask.rule_resolvable && ask.suggestions.is_empty()
            ),
            "{command:?} with stored prefix {prefix:?} must ask fail-closed, got {decision:?}"
        );
    }

    // Without the risk finding the same stored prefixes still match, proving
    // the verdict (not rule lookup) is what refuses the call.
    // `git diff --output=/tmp/x` carries no risk kind here on purpose: the
    // resolver trusts `facts.risk_kinds` and never re-classifies argv itself.
    for (command, prefix) in [
        (&["git", "diff"][..], &["git", "diff"][..]),
        (&["git", "branch", "-a"][..], &["git", "branch"][..]),
        (&["git", "diff", "-c"][..], &["git", "diff"][..]),
        (&["tree"][..], &["tree"][..]),
        (&["tree", "-o", "out.txt"][..], &["tree"][..]),
        (
            &["git", "diff", "--output=/tmp/x"][..],
            &["git", "diff"][..],
        ),
    ] {
        let argv: Vec<String> = command.iter().map(|token| (*token).to_owned()).collect();
        let (mut facts, snapshot) = facts_with(&[allow_command(prefix)]);
        facts.command = Some(&argv);
        assert!(
            matches!(
                evaluate(&facts, &snapshot, defaults()),
                PermissionDecision::AllowRule(_)
            ),
            "{command:?} with stored prefix {prefix:?} and no risk must allow"
        );
    }
}

#[test]
fn exec_vehicle_risk_kinds_skip_allow_rules() {
    let mut facts = facts();
    facts.risk_kinds = &[RiskKind::ExecVehicle];
    let snapshot = PermissionSnapshot {
        project: vec![allow_command(&["rtk"]), allow_command(&["rtk", "run"])],
        ..PermissionSnapshot::default()
    };
    assert!(matches!(
        evaluate(&facts, &snapshot, defaults()),
        PermissionDecision::Ask(ask) if !ask.rememberable && !ask.rule_resolvable
    ));
}

fn leaked<T: Clone>(items: &[T]) -> &'static [T] {
    Box::leak(items.to_vec().into_boxed_slice())
}

fn external_file(path: &str, access: Access, escalated: bool) -> ClassifiedPath {
    ClassifiedPath {
        check: PathCheck {
            path: logical(path).to_string_lossy().into_owned(),
            access,
            escalated,
        },
        canonical: ensure_file(&logical(path)),
        class: PathClass::External,
    }
}

fn deny_hit(decision: PermissionDecision) -> (String, SensitiveNameKind) {
    let PermissionDecision::Deny(denied) = decision else {
        panic!("expected a sensitive-name denial: {decision:?}");
    };
    assert_eq!(denied.rule_id, None);
    let DenialKind::SensitiveNameOutsideWorkspace { matched, kind } = denied.kind else {
        panic!("expected a sensitive-name denial: {denied:?}");
    };
    assert!(denied.message.contains(&matched), "{}", denied.message);
    (matched, kind)
}

#[test]
fn a_sensitive_file_name_outside_the_workspace_is_denied_before_any_rule() {
    let ws = ensure_dir(&logical("/ws"));
    let rules = [allow_path("/outside", PathAccess::Read)];
    let snapshot = PermissionSnapshot {
        project: rules.to_vec(),
        ..PermissionSnapshot::default()
    };
    let paths = leak(vec![external_file("/outside/.env", Access::Read, false)]);
    let facts = PermissionFacts {
        paths,
        workspace_roots: leaked(std::slice::from_ref(&ws)),
        require_all_targets: false,
        full_disk_read: false,
        ..facts()
    };
    let (matched, kind) = deny_hit(evaluate(&facts, &snapshot, defaults()));
    assert_eq!(matched, ".env");
    assert_eq!(kind, SensitiveNameKind::File);
}

#[test]
fn a_sensitive_directory_outside_the_workspace_is_denied_by_ancestor() {
    let ws = ensure_dir(&logical("/ws"));
    for (path, matched) in [
        ("/outside/.ssh/authorized_keys", ".ssh"),
        ("/outside/deploy/.aws/config", ".aws"),
        ("/outside/.docker/config.json", ".docker"),
        ("/outside/.kube/config", ".kube"),
    ] {
        let paths = leak(vec![external_file(path, Access::Write, true)]);
        let facts = PermissionFacts {
            paths,
            workspace_roots: leaked(std::slice::from_ref(&ws)),
            require_all_targets: false,
            full_disk_read: false,
            ..facts()
        };
        let (hit, kind) = deny_hit(evaluate(&facts, &PermissionSnapshot::default(), defaults()));
        assert_eq!(hit, matched, "{path}");
        assert_eq!(kind, SensitiveNameKind::Dir, "{path}");
    }
}

#[test]
fn a_sensitive_file_example_outside_the_workspace_is_not_denied() {
    let ws = ensure_dir(&logical("/ws"));
    let paths = leak(vec![external_file(
        "/outside/.env.example",
        Access::Read,
        false,
    )]);
    let facts = PermissionFacts {
        paths,
        workspace_roots: leaked(std::slice::from_ref(&ws)),
        require_all_targets: false,
        full_disk_read: false,
        ..facts()
    };
    let decision = evaluate(&facts, &PermissionSnapshot::default(), defaults());
    assert!(
        !matches!(decision, PermissionDecision::Deny(_)),
        "{decision:?}"
    );
}

#[test]
fn a_sensitive_name_inside_a_workspace_root_is_not_denied() {
    let ws = ensure_dir(&logical("/ws"));
    for access in [Access::Read, Access::Write] {
        let paths = leak(vec![ClassifiedPath {
            check: PathCheck {
                path: logical("/ws/.env").to_string_lossy().into_owned(),
                access,
                escalated: false,
            },
            canonical: ensure_file(&logical("/ws/.env")),
            class: PathClass::Workspace {
                root: ws.clone(),
                mode: RootMode::Rw,
            },
        }]);
        let facts = PermissionFacts {
            paths,
            workspace_roots: leaked(std::slice::from_ref(&ws)),
            require_all_targets: false,
            full_disk_read: false,
            ..facts()
        };
        let decision = evaluate(&facts, &PermissionSnapshot::default(), defaults());
        assert_eq!(decision, PermissionDecision::Allow, "{access:?}");
    }
}

#[test]
fn a_session_path_grant_cannot_open_a_sensitive_name_outside_the_workspace() {
    let ws = ensure_dir(&logical("/ws"));
    let grant = SessionGrant {
        key: SessionGrantKey {
            approval_root: SessionId::new(),
            workspace: WorkspaceId::parse("workspace-a").unwrap(),
            cwd: logical("/outside"),
            matcher: PermissionMatcher::Path {
                path: ensure_dir(&logical("/outside")),
                access: PathAccess::Read,
            },
        },
        rule_id: PermissionRuleId::new(),
        created_at: Timestamp::from_millis(1),
    };
    let paths = leak(vec![external_file("/outside/.env", Access::Read, false)]);
    let facts = PermissionFacts {
        paths,
        workspace_roots: leaked(std::slice::from_ref(&ws)),
        require_all_targets: false,
        session_grants: leaked(&[grant]),
        full_disk_read: false,
        ..facts()
    };
    deny_hit(evaluate(&facts, &PermissionSnapshot::default(), defaults()));
}

fn full_disk_facts() -> PermissionFacts<'static> {
    let mut facts = facts();
    facts.full_disk_read = true;
    facts
}

fn ask_path(path: &str, access: PathAccess) -> PermissionRule {
    PermissionRule {
        id: PermissionRuleId::new(),
        effect: PermissionEffect::Ask,
        matcher: PermissionMatcher::Path {
            path: ensure_dir(&logical(path)),
            access,
        },
        scope: PermissionScope::Project,
        created_at: Timestamp::from_millis(1),
        created_by: RuleAuthor::User,
        source_session: None,
        expires_at: None,
    }
}

fn deny_path(path: &str, access: PathAccess) -> PermissionRule {
    PermissionRule {
        id: PermissionRuleId::new(),
        effect: PermissionEffect::Deny,
        matcher: PermissionMatcher::Path {
            path: ensure_dir(&logical(path)),
            access,
        },
        scope: PermissionScope::Project,
        created_at: Timestamp::from_millis(1),
        created_by: RuleAuthor::User,
        source_session: None,
        expires_at: None,
    }
}

#[test]
fn full_disk_allows_an_external_read_without_an_ask() {
    let mut facts = full_disk_facts();
    facts.paths = external_read("/outside/plain");
    assert_eq!(
        evaluate(&facts, &PermissionSnapshot::default(), defaults()),
        PermissionDecision::Allow
    );
}

#[test]
fn full_disk_does_not_override_external_deny() {
    let mut facts = full_disk_facts();
    facts.paths = external_read("/outside/plain");
    let deny = PermissionDefaults {
        external: ExternalDefault::Deny,
        ..defaults()
    };
    let PermissionDecision::Deny(denied) = evaluate(&facts, &PermissionSnapshot::default(), deny)
    else {
        panic!("full_disk must not override external deny");
    };
    assert!(denied.rule_id.is_none());
    assert_eq!(
        denied.kind,
        DenialKind::Boundary {
            reason: BoundaryReason::ExternalDenied
        }
    );
}

#[test]
fn full_disk_keeps_an_external_write_as_ask() {
    let mut facts = full_disk_facts();
    facts.paths = external_under("/outside", PathAccess::Read, PathAccess::Write);
    assert!(matches!(
        evaluate(&facts, &PermissionSnapshot::default(), defaults()),
        PermissionDecision::Ask(ask) if ask.reason.code == "external_write"
    ));
}

#[test]
fn full_disk_keeps_the_read_only_root_write_refusal() {
    let mut facts = full_disk_facts();
    facts.paths = workspace_ro("/ws/x", PathAccess::Write);
    let PermissionDecision::Deny(denied) =
        evaluate(&facts, &PermissionSnapshot::default(), defaults())
    else {
        panic!("a read-only workspace root write must refuse");
    };
    assert!(denied.rule_id.is_none());
    assert_eq!(
        denied.kind,
        DenialKind::Boundary {
            reason: BoundaryReason::ReadOnlyWorkspaceRoot
        }
    );
}

#[test]
fn full_disk_keeps_sensitive_name_and_deny_rules() {
    let ws = ensure_dir(&logical("/ws"));
    let paths = leak(vec![external_file("/outside/.env", Access::Read, false)]);
    let facts = PermissionFacts {
        paths,
        workspace_roots: leaked(std::slice::from_ref(&ws)),
        require_all_targets: false,
        full_disk_read: true,
        ..facts()
    };
    let (matched, _) = deny_hit(evaluate(&facts, &PermissionSnapshot::default(), defaults()));
    assert_eq!(matched, ".env");

    let (mut facts, snapshot) = facts_with(&[deny_path("/outside", PathAccess::Read)]);
    facts.full_disk_read = true;
    facts.paths = external_read("/outside/plain");
    let PermissionDecision::Deny(denied) = evaluate(&facts, &snapshot, defaults()) else {
        panic!("a deny rule must refuse");
    };
    assert!(denied.rule_id.is_some());
    assert_eq!(denied.kind, DenialKind::Other);
}

#[test]
fn a_deny_rule_and_a_sensitive_name_keep_their_kind() {
    let (mut rule_facts, snapshot) = facts_with(&[deny_path("/outside", PathAccess::Read)]);
    rule_facts.paths = external_read("/outside/plain");
    let PermissionDecision::Deny(denied) = evaluate(&rule_facts, &snapshot, defaults()) else {
        panic!("a deny rule must refuse");
    };
    assert!(denied.rule_id.is_some());
    assert_eq!(denied.kind, DenialKind::Other);

    let ws = ensure_dir(&logical("/ws"));
    let paths = leak(vec![external_file("/outside/.env", Access::Read, false)]);
    let facts = PermissionFacts {
        paths,
        workspace_roots: leaked(std::slice::from_ref(&ws)),
        require_all_targets: false,
        full_disk_read: false,
        ..facts()
    };
    let (matched, kind) = deny_hit(evaluate(&facts, &snapshot, defaults()));
    assert_eq!(matched, ".env");
    assert_eq!(kind, SensitiveNameKind::File);
}

#[test]
fn full_disk_keeps_always_ask_and_always_policy() {
    let mut facts = full_disk_facts();
    facts.paths = external_read("/outside/plain");
    facts.always_ask = true;
    assert!(matches!(
        evaluate(&facts, &PermissionSnapshot::default(), defaults()),
        PermissionDecision::Ask(_)
    ));
    facts.always_ask = false;
    facts.approval_policy = ApprovalPolicy::Always;
    assert!(matches!(
        evaluate(&facts, &PermissionSnapshot::default(), defaults()),
        PermissionDecision::Ask(_)
    ));
}

#[test]
fn full_disk_keeps_unlockable_hook_and_ask_rules() {
    let mut facts = full_disk_facts();
    facts.paths = external_read("/outside/plain");
    facts.force_write = true;
    assert!(matches!(
        evaluate(&facts, &PermissionSnapshot::default(), defaults()),
        PermissionDecision::Ask(ask) if !ask.rememberable && !ask.rule_resolvable
    ));

    let rule = ask_path("/outside", PathAccess::Read);
    let rule_id = rule.id;
    let snapshot = PermissionSnapshot {
        project: vec![rule],
        ..PermissionSnapshot::default()
    };
    let mut facts = full_disk_facts();
    facts.paths = external_read("/outside/plain");
    assert!(matches!(
        evaluate(&facts, &snapshot, defaults()),
        PermissionDecision::Ask(ask) if ask.rule_id == Some(rule_id)
    ));
}

#[test]
fn full_disk_keeps_a_covering_read_only_external_root_write_refusal() {
    let rule = allow_path("/data", PathAccess::Read);
    let snapshot = PermissionSnapshot {
        project: vec![rule],
        ..PermissionSnapshot::default()
    };
    let mut facts = full_disk_facts();
    facts.paths = external_under("/data", PathAccess::Read, PathAccess::Write);
    let PermissionDecision::Deny(denied) = evaluate(&facts, &snapshot, defaults()) else {
        panic!("a read-only external root write must refuse");
    };
    assert_eq!(
        denied.kind,
        DenialKind::Boundary {
            reason: BoundaryReason::ReadOnlyExternalRoot
        }
    );
    assert_eq!(
        denied.message,
        "the target is inside a read-only external root"
    );
    assert!(!denied.message.contains("--write"));

    let rw = allow_path("/data", PathAccess::Write);
    let snapshot = PermissionSnapshot {
        project: vec![rw],
        ..PermissionSnapshot::default()
    };
    let mut facts = full_disk_facts();
    facts.paths = external_under("/data", PathAccess::Read, PathAccess::Read);
    assert!(matches!(
        evaluate(&facts, &snapshot, defaults()),
        PermissionDecision::AllowRule(_)
    ));
    facts.paths = external_under("/data", PathAccess::Read, PathAccess::Write);
    assert!(matches!(
        evaluate(&facts, &snapshot, defaults()),
        PermissionDecision::AllowRule(_)
    ));
}

#[test]
fn scoped_facts_keep_the_external_read_ask() {
    let mut facts = facts();
    facts.paths = external_read("/outside/plain");
    assert!(matches!(
        evaluate(&facts, &PermissionSnapshot::default(), defaults()),
        PermissionDecision::Ask(ask) if ask.reason.code == "external_read"
    ));
}

// --- spec 305: require_all_targets for permission.request ---

fn request_tool() -> &'static ToolId {
    static REQUEST: OnceLock<ToolId> = OnceLock::new();
    REQUEST.get_or_init(|| ToolId::new("permission.request").expect("a tool id"))
}

fn path_rule(
    effect: PermissionEffect,
    path: &Path,
    access: PathAccess,
    created_at: i64,
) -> PermissionRule {
    PermissionRule {
        id: PermissionRuleId::new(),
        effect,
        matcher: PermissionMatcher::Path {
            path: path.to_path_buf(),
            access,
        },
        scope: PermissionScope::Project,
        created_at: Timestamp::from_millis(created_at),
        created_by: RuleAuthor::User,
        source_session: None,
        expires_at: None,
    }
}

fn grant_for(path: &Path, access: PathAccess) -> SessionGrant {
    SessionGrant {
        key: SessionGrantKey {
            approval_root: SessionId::new(),
            workspace: WorkspaceId::parse("workspace-a").expect("a workspace id"),
            cwd: root().to_path_buf(),
            matcher: PermissionMatcher::Path {
                path: path.to_path_buf(),
                access,
            },
        },
        rule_id: PermissionRuleId::new(),
        created_at: Timestamp::from_millis(1),
    }
}

fn two_external_reads() -> (&'static [ClassifiedPath], PathBuf, PathBuf) {
    let a = external_file("/outside/a.txt", Access::Read, true);
    let b = external_file("/outside/b.txt", Access::Read, true);
    let (pa, pb) = (a.canonical.clone(), b.canonical.clone());
    (leaked(&[a, b]), pa, pb)
}

fn request_facts(paths: &'static [ClassifiedPath]) -> PermissionFacts<'static> {
    PermissionFacts {
        tool_id: request_tool(),
        paths,
        require_all_targets: true,
        ..facts()
    }
}

#[test]
fn r_01_a_single_session_grant_does_not_allow_a_multi_target_request() {
    let (paths, a, b) = two_external_reads();
    let snapshot = PermissionSnapshot::default();
    let one = request_facts(paths);
    let one = PermissionFacts {
        session_grants: leaked(&[grant_for(&a, PathAccess::Read)]),
        ..one
    };
    assert!(
        matches!(
            evaluate(&one, &snapshot, defaults()),
            PermissionDecision::Ask(_)
        ),
        "one grant must not cover two targets"
    );
    let both = request_facts(paths);
    let both = PermissionFacts {
        session_grants: leaked(&[
            grant_for(&a, PathAccess::Read),
            grant_for(&b, PathAccess::Read),
        ]),
        ..both
    };
    assert!(matches!(
        evaluate(&both, &snapshot, defaults()),
        PermissionDecision::AllowSession(_)
    ));
    // The legacy any semantics stays byte-for-byte: one grant still allows.
    let legacy = PermissionFacts {
        require_all_targets: false,
        session_grants: leaked(&[grant_for(&a, PathAccess::Read)]),
        ..request_facts(paths)
    };
    assert!(matches!(
        evaluate(&legacy, &snapshot, defaults()),
        PermissionDecision::AllowSession(_)
    ));
}

#[test]
fn r_02_a_single_allow_rule_does_not_allow_a_multi_target_request() {
    let (paths, a, b) = two_external_reads();
    let only_a = PermissionSnapshot {
        project: vec![path_rule(PermissionEffect::Allow, &a, PathAccess::Read, 1)],
        ..PermissionSnapshot::default()
    };
    let facts = request_facts(paths);
    assert!(
        matches!(
            evaluate(&facts, &only_a, defaults()),
            PermissionDecision::Ask(_)
        ),
        "one rule must not cover two targets"
    );
    let both_rules = PermissionSnapshot {
        project: vec![
            path_rule(PermissionEffect::Allow, &a, PathAccess::Read, 1),
            path_rule(PermissionEffect::Allow, &b, PathAccess::Read, 1),
        ],
        ..PermissionSnapshot::default()
    };
    assert!(matches!(
        evaluate(&facts, &both_rules, defaults()),
        PermissionDecision::AllowRule(_)
    ));
    let parent = PermissionSnapshot {
        project: vec![path_rule(
            PermissionEffect::Allow,
            &ensure_dir(&logical("/outside")),
            PathAccess::Read,
            1,
        )],
        ..PermissionSnapshot::default()
    };
    assert!(matches!(
        evaluate(&facts, &parent, defaults()),
        PermissionDecision::AllowRule(_)
    ));
    let legacy = PermissionFacts {
        require_all_targets: false,
        ..request_facts(paths)
    };
    assert!(matches!(
        evaluate(&legacy, &only_a, defaults()),
        PermissionDecision::AllowRule(_)
    ));
}

#[test]
fn r_03_an_ask_rule_matching_any_target_keeps_the_request_asking() {
    let (paths, a, b) = two_external_reads();
    let ask = path_rule(PermissionEffect::Ask, &a, PathAccess::Read, 2);
    let ask_id = ask.id;
    let snapshot = PermissionSnapshot {
        project: vec![
            path_rule(PermissionEffect::Allow, &a, PathAccess::Read, 1),
            path_rule(PermissionEffect::Allow, &b, PathAccess::Read, 1),
            ask,
        ],
        ..PermissionSnapshot::default()
    };
    let decision = evaluate(&request_facts(paths), &snapshot, defaults());
    let PermissionDecision::Ask(approval) = decision else {
        panic!("expected Ask: {decision:?}");
    };
    assert_eq!(approval.rule_id, Some(ask_id));
}

#[test]
fn r_04_deny_read_only_and_always_ask_are_unchanged_under_require_all_targets() {
    let (paths, a, _b) = two_external_reads();
    let deny = PermissionSnapshot {
        project: vec![path_rule(PermissionEffect::Deny, &a, PathAccess::Read, 1)],
        ..PermissionSnapshot::default()
    };
    assert!(matches!(
        evaluate(&request_facts(paths), &deny, defaults()),
        PermissionDecision::Deny(_)
    ));

    let ws = ensure_dir(&logical("/ws305"));
    let paths = leak(vec![
        classified(
            "/ws305/a.txt",
            PathAccess::Read,
            PathClass::Workspace {
                root: ws.clone(),
                mode: RootMode::Rw,
            },
        ),
        classified(
            "/ws305/b.txt",
            PathAccess::Write,
            PathClass::Workspace {
                root: ws.clone(),
                mode: RootMode::Ro,
            },
        ),
    ]);
    assert!(matches!(
        evaluate(
            &request_facts(paths),
            &PermissionSnapshot::default(),
            defaults()
        ),
        PermissionDecision::Deny(_)
    ));

    let (always_paths, _a, _b) = two_external_reads();
    let mut always = request_facts(always_paths);
    always.always_ask = true;
    let decision = evaluate(&always, &PermissionSnapshot::default(), defaults());
    let PermissionDecision::Ask(approval) = decision else {
        panic!("expected Ask: {decision:?}");
    };
    assert!(approval.suggestions.is_empty());
    assert!(!approval.session_grantable);
}

#[test]
fn r_05_fully_covered_requests_allow_and_mixed_requests_ask_with_hook_suggestions() {
    let ws = ensure_dir(&logical("/ws305"));
    // Both targets workspace-bounded: Allow without any rule or grant.
    let workspace = leak(vec![
        classified(
            "/ws305/a.txt",
            PathAccess::Read,
            PathClass::Workspace {
                root: ws.clone(),
                mode: RootMode::Rw,
            },
        ),
        classified(
            "/ws305/b.txt",
            PathAccess::Read,
            PathClass::Workspace {
                root: ws.clone(),
                mode: RootMode::Rw,
            },
        ),
    ]);
    assert_eq!(
        evaluate(
            &request_facts(workspace),
            &PermissionSnapshot::default(),
            defaults()
        ),
        PermissionDecision::Allow
    );

    // Full-disk reads allow every external read target.
    let (paths, a, _b) = two_external_reads();
    let mut full_disk = request_facts(paths);
    full_disk.full_disk_read = true;
    assert_eq!(
        evaluate(&full_disk, &PermissionSnapshot::default(), defaults()),
        PermissionDecision::Allow
    );

    // One workspace target and one granted external target: the grant covers
    // the external target, the workspace needs no cover.
    let mixed = leak(vec![
        classified(
            "/ws305/a.txt",
            PathAccess::Read,
            PathClass::Workspace {
                root: ws.clone(),
                mode: RootMode::Rw,
            },
        ),
        external_file("/outside/b.txt", Access::Read, true),
    ]);
    let granted = PermissionFacts {
        session_grants: leaked(&[grant_for(
            &ensure_file(&logical("/outside/b.txt")),
            PathAccess::Read,
        )]),
        ..request_facts(mixed)
    };
    assert!(matches!(
        evaluate(&granted, &PermissionSnapshot::default(), defaults()),
        PermissionDecision::AllowSession(_)
    ));

    // One granted target and one uncovered target still asks, and the card
    // keeps the hook's full suggestion list.
    let partial = PermissionFacts {
        session_grants: leaked(&[grant_for(&a, PathAccess::Read)]),
        ..request_facts(paths)
    };
    let decision = evaluate(&partial, &PermissionSnapshot::default(), defaults());
    let PermissionDecision::Ask(approval) = decision else {
        panic!("expected Ask: {decision:?}");
    };
    assert_eq!(approval.suggestions.len(), 1);
    assert_eq!(approval.suggestions[0].summary, "always allow mcp.x");
}

#[test]
fn r_06_rule_resolvable_keeps_the_suggestions_and_the_session_option() {
    let (paths, a, b) = two_external_reads();
    let suggestions = leaked(&[
        ApprovalSuggestion {
            scope: PermissionScope::Project,
            matcher: PermissionMatcher::Path {
                path: a.clone(),
                access: PathAccess::Read,
            },
            summary: format!("read {}", a.display()),
        },
        ApprovalSuggestion {
            scope: PermissionScope::Project,
            matcher: PermissionMatcher::Path {
                path: b.clone(),
                access: PathAccess::Read,
            },
            summary: format!("read {}", b.display()),
        },
    ]);
    let hook = leak_hook(ApprovalContext {
        need: ApprovalNeed::Required {
            reason: ApprovalReason {
                code: "permission_request".to_owned(),
                summary: "2 path(s): read a; read b".to_owned(),
            },
            rememberable: false,
        },
        meta: ApprovalRequestMeta {
            rememberable: false,
            rule_resolvable: true,
            session_rememberable: false,
            suggestions: suggestions.to_vec(),
        },
        command: None,
        command_display: None,
    });
    let facts = PermissionFacts {
        hook,
        ..request_facts(paths)
    };
    let decision = evaluate(&facts, &PermissionSnapshot::default(), defaults());
    let PermissionDecision::Ask(approval) = decision else {
        panic!("expected Ask: {decision:?}");
    };
    assert_eq!(approval.suggestions.len(), 2);
    assert!(approval.session_grantable);
    assert!(!approval.rememberable);
    assert!(approval.rule_resolvable);

    // The gate maps `Required` + rule_resolvable=false to step 4; reproduce
    // that mapping and confirm it swallows the suggestions and `s`.
    let step4 = PermissionFacts {
        risk_kinds: &[RiskKind::Destructive],
        ..facts
    };
    let decision = evaluate(&step4, &PermissionSnapshot::default(), defaults());
    let PermissionDecision::Ask(approval) = decision else {
        panic!("expected the step 4 Ask: {decision:?}");
    };
    assert!(approval.suggestions.is_empty());
    assert!(!approval.session_grantable);
}

fn leak_hook(context: ApprovalContext) -> &'static ApprovalContext {
    Box::leak(Box::new(context))
}
