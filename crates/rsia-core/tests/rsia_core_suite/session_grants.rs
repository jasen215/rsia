#![allow(dead_code, unused_imports)]
//! Session grants resolve after preset asks and before persistent rules
//! (spec 142 §3.5).
//!
//! A grant is a per-approval-root, in-memory authorization: it beats a project
//! `Ask` but never a user-scope `Ask`, the `Always` preset, an unlockable
//! verdict, or a `Deny`.

use std::path::PathBuf;

use rsia_core::permissions::{
    ClassifiedPath, ExternalDefault, PathClass, PermissionDecision, PermissionDefaults,
    PermissionEffect, PermissionFacts, PermissionMatcher, PermissionRule, PermissionScope,
    PermissionSnapshot, SessionGrant, SessionGrantKey, evaluate,
};
use rsia_core::tools::policy::{
    Access, ApprovalContext, ApprovalNeed, ApprovalRequestMeta, PathCheck,
};
use rsia_extension::ToolId;
use rsia_protocol::{ApprovalPolicy, PermissionRuleId, SessionId, Timestamp, WorkspaceId};

fn tool() -> ToolId {
    ToolId::new("shell.exec").expect("a static tool id")
}

fn context() -> ApprovalContext {
    ApprovalContext {
        need: ApprovalNeed::NotRequired,
        meta: ApprovalRequestMeta::default(),
        command: None,
        command_display: None,
    }
}

fn argv(tokens: &[&str]) -> Vec<String> {
    tokens.iter().map(|token| (*token).to_owned()).collect()
}

fn cwd() -> PathBuf {
    PathBuf::from("/work")
}

fn root() -> SessionId {
    SessionId::new()
}

fn grant_for_root(approval_root: SessionId, tokens: &[&str]) -> SessionGrant {
    SessionGrant {
        key: SessionGrantKey {
            approval_root,
            workspace: WorkspaceId::parse("workspace-a").unwrap(),
            cwd: cwd(),
            matcher: PermissionMatcher::CommandPrefix { argv: argv(tokens) },
        },
        rule_id: PermissionRuleId::new(),
        created_at: Timestamp::from_millis(1),
    }
}

fn grant_for(tokens: &[&str]) -> SessionGrant {
    grant_for_root(root(), tokens)
}

fn snapshot() -> PermissionSnapshot {
    PermissionSnapshot::default()
}

fn ask_rule(tokens: &[&str], scope: PermissionScope) -> PermissionRule {
    PermissionRule {
        id: PermissionRuleId::new(),
        effect: PermissionEffect::Ask,
        matcher: PermissionMatcher::CommandPrefix { argv: argv(tokens) },
        scope,
        created_at: Timestamp::from_millis(1),
        created_by: rsia_core::permissions::RuleAuthor::User,
        source_session: None,
        expires_at: None,
    }
}

fn snapshot_with_user_ask(tokens: &[&str]) -> PermissionSnapshot {
    PermissionSnapshot {
        generation: 1,
        user: vec![ask_rule(tokens, PermissionScope::User)],
        ..PermissionSnapshot::default()
    }
}

fn snapshot_with_project_ask(tokens: &[&str]) -> PermissionSnapshot {
    PermissionSnapshot {
        generation: 1,
        project: vec![ask_rule(tokens, PermissionScope::Project)],
        ..PermissionSnapshot::default()
    }
}

fn defaults() -> PermissionDefaults {
    PermissionDefaults::default()
}

fn facts_with(
    command: Option<&'static [String]>,
    grants: &'static [SessionGrant],
) -> PermissionFacts<'static> {
    PermissionFacts {
        tool_id: Box::leak(Box::new(tool())),
        approval_policy: ApprovalPolicy::Ask,
        always_ask: false,
        always_exempt: false,
        hook: Box::leak(Box::new(context())),
        command,
        paths: &[],
        force_write: false,
        risk_kinds: &[],
        session_grants: grants,
        workspace_roots: &[],
        require_all_targets: false,
        full_disk_read: false,
    }
}

fn leaked_argv(tokens: &[&str]) -> &'static [String] {
    Box::leak(argv(tokens).into_boxed_slice())
}

fn leaked_grants(grants: &[SessionGrant]) -> &'static [SessionGrant] {
    Box::leak(grants.to_vec().into_boxed_slice())
}

fn facts_for(tokens: &[&str], grants: &[SessionGrant]) -> PermissionFacts<'static> {
    facts_with(Some(leaked_argv(tokens)), leaked_grants(grants))
}

fn facts_always(tokens: &[&str]) -> PermissionFacts<'static> {
    PermissionFacts {
        always_ask: true,
        full_disk_read: false,
        ..facts_for(tokens, &[])
    }
}

fn facts_with_external_path(tokens: &[&str]) -> PermissionFacts<'static> {
    let path: &'static [ClassifiedPath] = Box::leak(
        vec![ClassifiedPath {
            check: PathCheck {
                path: "/outside/file".to_owned(),
                access: Access::Read,
                escalated: false,
            },
            canonical: PathBuf::from("/outside/file"),
            class: PathClass::External,
        }]
        .into_boxed_slice(),
    );
    PermissionFacts {
        paths: path,
        full_disk_read: false,
        ..facts_for(tokens, &[])
    }
}

#[test]
fn a_session_grant_allows_its_matcher() {
    let grant = grant_for(&["rtk", "grep"]);
    let decision = evaluate(
        &facts_for(&["rtk", "grep", "-rn", "x", "."], &[grant]),
        &snapshot(),
        defaults(),
    );
    assert!(matches!(decision, PermissionDecision::AllowSession(_)));
}

#[test]
fn a_path_session_grant_cannot_open_an_outside_sensitive_name() {
    let grant = SessionGrant {
        key: SessionGrantKey {
            approval_root: root(),
            workspace: WorkspaceId::parse("workspace-a").unwrap(),
            cwd: cwd(),
            matcher: PermissionMatcher::Path {
                path: PathBuf::from("/outside"),
                access: rsia_core::permissions::PathAccess::Read,
            },
        },
        rule_id: PermissionRuleId::new(),
        created_at: Timestamp::from_millis(1),
    };
    let path: &'static [ClassifiedPath] = Box::leak(
        vec![ClassifiedPath {
            check: PathCheck {
                path: "/outside/.env".to_owned(),
                access: Access::Read,
                escalated: true,
            },
            canonical: PathBuf::from("/outside/.env"),
            class: PathClass::External,
        }]
        .into_boxed_slice(),
    );
    let facts = PermissionFacts {
        paths: path,
        workspace_roots: &[],
        require_all_targets: false,
        session_grants: leaked_grants(&[grant]),
        full_disk_read: false,
        ..facts_for(&["x"], &[])
    };
    let decision = evaluate(&facts, &snapshot(), defaults());
    assert!(
        matches!(
            decision,
            PermissionDecision::Deny(ref denied)
                if matches!(
                    denied.kind,
                    rsia_core::permissions::DenialKind::SensitiveNameOutsideWorkspace { .. }
                )
        ),
        "{decision:?}"
    );
}

#[test]
fn a_session_grant_covers_only_its_matcher() {
    let grant = grant_for(&["rtk", "grep"]);
    let decision = evaluate(
        &facts_for(&["rtk", "run", "python3"], &[grant]),
        &snapshot(),
        defaults(),
    );
    assert!(
        !matches!(
            decision,
            PermissionDecision::Allow | PermissionDecision::AllowSession(_)
        ),
        "a grant for `rtk grep` must not cover `rtk run`: {decision:?}"
    );
    assert_eq!(decision, PermissionDecision::FallThrough);
}

#[test]
fn a_user_ask_rule_beats_a_session_grant() {
    let snapshot = snapshot_with_user_ask(&["rtk", "grep"]);
    let decision = evaluate(
        &facts_for(&["rtk", "grep", "x"], &[grant_for(&["rtk", "grep"])]),
        &snapshot,
        defaults(),
    );
    assert!(matches!(decision, PermissionDecision::Ask(_)));
}

#[test]
fn a_project_ask_rule_is_beaten_by_a_session_grant() {
    let snapshot = snapshot_with_project_ask(&["rtk", "grep"]);
    let decision = evaluate(
        &facts_for(&["rtk", "grep", "x"], &[grant_for(&["rtk", "grep"])]),
        &snapshot,
        defaults(),
    );
    assert!(matches!(decision, PermissionDecision::AllowSession(_)));
}

#[test]
fn a_session_grant_does_not_override_the_always_preset() {
    let decision = evaluate(&facts_always(&["rtk", "grep"]), &snapshot(), defaults());
    assert!(matches!(decision, PermissionDecision::Ask(_)));
}

#[test]
fn external_deny_never_produces_a_request() {
    let facts = facts_with_external_path(&["cat", "/outside/file"]);
    let decision = evaluate(
        &facts,
        &snapshot(),
        PermissionDefaults {
            external: ExternalDefault::Deny,
            ..PermissionDefaults::default()
        },
    );
    assert!(matches!(decision, PermissionDecision::Deny(_)));
}
