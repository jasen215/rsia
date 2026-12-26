#![allow(dead_code, unused_imports)]
//! Resolver ordering (spec 45.2 §3.3), one branch per test.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rsia_core::permissions::{
    ClassifiedPath, DenialKind, ExternalDefault, PathAccess, PathClass, PermissionDecision,
    PermissionDefaults, PermissionEffect, PermissionFacts, PermissionMatcher, PermissionRule,
    PermissionScope, PermissionSnapshot, RiskKind, RuleAuthor, SensitiveNameKind, SessionGrant,
    SessionGrantKey, WorkspaceWriteDefault, evaluate,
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
    assert!(
        matches!(evaluate(&facts, &snapshot, deny_default), PermissionDecision::Deny(denied) if denied.rule_id.is_none())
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
    assert!(
        matches!(evaluate(&facts, &snapshot, defaults()), PermissionDecision::Deny(denied) if denied.rule_id.is_none())
    );
}

#[test]
fn a_read_only_external_root_forbids_a_write() {
    let (mut facts, snapshot) = facts_with(&[allow_path("/data", PathAccess::Read)]);
    facts.paths = external_under("/data", PathAccess::Read, PathAccess::Write);
    assert!(
        matches!(evaluate(&facts, &snapshot, defaults()), PermissionDecision::Deny(denied) if denied.message.contains("--write"))
    );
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
        session_grants: leaked(&[grant]),
        ..facts()
    };
    deny_hit(evaluate(&facts, &PermissionSnapshot::default(), defaults()));
}
