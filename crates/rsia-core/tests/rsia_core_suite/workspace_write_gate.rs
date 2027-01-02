#![allow(dead_code, unused_imports)]
//! Filesystem permission-resolution invariants.
//!
//! A synthetic, non-rememberable approval exercises the generic resolver;
//! it is not a production P250 gate. Real daemon integration lives in
//! workspace_execution_policy.

use crate::support;

use std::path::{Path, PathBuf};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::{
    ExternalDefault, PathAccess, PermissionDefaults, PermissionEffect, PermissionMatcher,
    PermissionRule, PermissionScope, PermissionSnapshot, RuleAuthor, SessionGrant, SessionGrantKey,
    WorkspaceWriteDefault,
};
use rsia_core::tools::policy::{
    Access, ApprovalContext, ApprovalNeed, ApprovalReason, ApprovalRequestMeta,
    ApprovalRequirement, HookFacts, OverlapAdmission, PathCheck, PolicyError, ToolPolicyHook,
};
use rsia_core::turn::AbortCell;
use rsia_extension::{Capability, ToolCall};
use rsia_protocol::{ApprovalPolicy, ErrorCode, PermissionRuleId, RootMode, Timestamp};
use serde_json::json;
use support::gate_fixtures::{FixedPermissions, fake_deps_with_paths, invocation_with_caps};
use support::policy::turn_context;

/// A synthetic approval reason, not a production daemon approval contract.
const SYNTHETIC_APPROVAL_CODE: &str = "synthetic_fs_write_approval";

/// A test-only approval hook with no daemon or grant-store integration.
struct SyntheticApprovalHook;

impl ToolPolicyHook for SyntheticApprovalHook {
    fn approval_context(
        &self,
        _call: &ToolCall,
        _ctx: &rsia_core::context::turn_context::TurnContext,
    ) -> ApprovalContext {
        ApprovalContext {
            need: ApprovalNeed::Required {
                reason: ApprovalReason::new(
                    SYNTHETIC_APPROVAL_CODE,
                    "approve this workspace write once",
                )
                .expect("a valid gate code"),
                rememberable: false,
            },
            meta: ApprovalRequestMeta::none(),
            command: None,
            command_display: None,
        }
    }

    fn path_checks(
        &self,
        call: &ToolCall,
        _ctx: &rsia_core::context::turn_context::TurnContext,
    ) -> Vec<PathCheck> {
        match call.args.get("path").and_then(serde_json::Value::as_str) {
            Some(path) => vec![PathCheck {
                path: path.to_owned(),
                access: Access::Write,
                escalated: false,
            }],
            None => Vec::new(),
        }
    }

    fn hook_facts(
        &self,
        call: &ToolCall,
        ctx: &rsia_core::context::turn_context::TurnContext,
        _roots: &rsia_core::permissions::EffectiveRoots,
    ) -> HookFacts {
        HookFacts {
            context: self.approval_context(call, ctx),
            paths: self.path_checks(call, ctx),
            containment: None,
            rule_ids: Vec::new(),
            overlap: OverlapAdmission::default(),
        }
    }
}

fn root(path: &Path, mode: RootMode) -> WorkspaceRoot {
    WorkspaceRoot {
        path: path.to_path_buf(),
        mode,
        primary: mode == RootMode::Rw,
    }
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

fn path_rule(effect: PermissionEffect, path: &Path) -> PermissionRule {
    rule(
        effect,
        PermissionMatcher::Path {
            path: path.to_path_buf(),
            access: PathAccess::Write,
        },
    )
}

fn snapshot(rules: Vec<PermissionRule>) -> PermissionSnapshot {
    PermissionSnapshot {
        generation: 1,
        user: Vec::new(),
        project: rules,
        errors: Vec::new(),
        warnings: Vec::new(),
    }
}

fn defaults() -> PermissionDefaults {
    PermissionDefaults {
        workspace_write: WorkspaceWriteDefault::Auto,
        external: ExternalDefault::Deny,
    }
}

fn write_invocation(path: &Path) -> rsia_core::tools::policy::ToolInvocation<'static> {
    invocation_with_caps(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
        json!({ "path": path.to_str().expect("a UTF-8 test path") }),
    )
}

#[test]
fn an_explicit_deny_still_wins() {
    let temp = tempfile::tempdir().expect("a temporary workspace");
    let root_path = std::fs::canonicalize(temp.path()).expect("a canonical root");
    let deny = path_rule(PermissionEffect::Deny, &root_path);
    let deny_id = deny.id.to_string();
    let deps = fake_deps_with_paths(vec![root(&root_path, RootMode::Rw)])
        .with_hook(Box::new(SyntheticApprovalHook))
        .with_permissions(Box::new(FixedPermissions::new(
            snapshot(vec![deny]),
            defaults(),
        )));
    let failure = deps
        .pre_approval(
            &write_invocation(&root_path.join("new.txt")),
            &AbortCell::new(),
        )
        .expect_err("an explicit deny must refuse the write");
    assert_eq!(failure.code, ErrorCode::Forbidden);
    assert_eq!(failure.details["rule_id"], deny_id);
}

#[test]
fn a_read_only_profile_still_refuses_the_write() {
    let temp = tempfile::tempdir().expect("a temporary workspace");
    let root_path = std::fs::canonicalize(temp.path()).expect("a canonical root");
    let deps = fake_deps_with_paths(vec![root(&root_path, RootMode::Ro)])
        .with_hook(Box::new(SyntheticApprovalHook))
        .with_permissions(Box::new(FixedPermissions::from_defaults(defaults())));
    let failure = deps
        .pre_approval(
            &write_invocation(&root_path.join("new.txt")),
            &AbortCell::new(),
        )
        .expect_err("a read-only root must refuse the write");
    assert_eq!(failure.code, ErrorCode::Forbidden);
    assert_eq!(
        deps.broker.pending_count(turn_context().session_id()),
        0,
        "the refusal must not reach an approval surface"
    );
}

fn assert_gate_requirement(pre: &rsia_core::tools::policy::PreApproval) {
    let ApprovalRequirement::Required {
        reason,
        rememberable,
        cacheable,
    } = &pre.requirement
    else {
        panic!("the gate reason must survive the resolver as an approval");
    };
    assert_eq!(reason.code, SYNTHETIC_APPROVAL_CODE);
    assert!(!rememberable);
    assert!(!cacheable);
    assert!(!pre.rule_resolvable);
    assert!(!pre.session_rememberable);
    assert!(
        pre.suggestions.is_empty(),
        "the gate may not offer a persistent rule"
    );
}

#[test]
fn a_matching_allow_rule_cannot_suppress_the_gate() {
    let temp = tempfile::tempdir().expect("a temporary workspace");
    let root_path = std::fs::canonicalize(temp.path()).expect("a canonical root");
    let deps = fake_deps_with_paths(vec![root(&root_path, RootMode::Rw)])
        .with_hook(Box::new(SyntheticApprovalHook))
        .with_permissions(Box::new(FixedPermissions::new(
            snapshot(vec![path_rule(PermissionEffect::Allow, &root_path)]),
            defaults(),
        )));
    let pre = deps
        .pre_approval(
            &write_invocation(&root_path.join("new.txt")),
            &AbortCell::new(),
        )
        .expect("the gate asks even when an allow rule matches");
    assert_gate_requirement(&pre);
}

#[test]
fn a_permission_session_grant_cannot_suppress_the_gate() {
    let temp = tempfile::tempdir().expect("a temporary workspace");
    let root_path = std::fs::canonicalize(temp.path()).expect("a canonical root");
    let ctx = turn_context();
    let grant = SessionGrant {
        key: SessionGrantKey {
            approval_root: ctx.session_id(),
            workspace: ctx.workspace_id(),
            cwd: PathBuf::from(ctx.cwd()),
            matcher: PermissionMatcher::Path {
                path: root_path.clone(),
                access: PathAccess::Write,
            },
        },
        rule_id: PermissionRuleId::new(),
        created_at: Timestamp::from_millis(1),
    };
    let deps = fake_deps_with_paths(vec![root(&root_path, RootMode::Rw)])
        .with_hook(Box::new(SyntheticApprovalHook))
        .with_permissions(Box::new(
            FixedPermissions::from_defaults(defaults()).with_grants(vec![grant]),
        ));
    let pre = deps
        .pre_approval(
            &write_invocation(&root_path.join("new.txt")),
            &AbortCell::new(),
        )
        .expect("the gate asks even when a session grant matches");
    assert_gate_requirement(&pre);
}

#[test]
fn a_policy_error_cannot_be_resolved_by_the_gate() {
    // Guard: the gate verdict alone never creates a `PolicyError`; the daemon
    // hook's `policy_error` is the primary hard-forbid. This pins that the
    // resolver's only refusal sources here are deny and the read-only bound.
    let temp = tempfile::tempdir().expect("a temporary workspace");
    let root_path = std::fs::canonicalize(temp.path()).expect("a canonical root");
    let deps = fake_deps_with_paths(vec![root(&root_path, RootMode::Rw)])
        .with_hook(Box::new(SyntheticApprovalHook))
        .with_permissions(Box::new(FixedPermissions::from_defaults(defaults())));
    let pre = deps
        .pre_approval(
            &write_invocation(&root_path.join("new.txt")),
            &AbortCell::new(),
        )
        .expect("no policy error is raised by the fake hook");
    assert_gate_requirement(&pre);
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::Required { .. }
    ));
}

#[test]
fn a_store_failure_precondition_refuses_before_the_gate_prompt() {
    use rsia_core::tools::policy::ToolGateOutcome;

    let deps = support::gate_fixtures::fake_deps_with_precondition(Err(PolicyError::Forbidden {
        capability: Capability::FsWrite,
    }))
    .with_hook(Box::new(SyntheticApprovalHook));
    let outcome = deps.invoke(
        invocation_with_caps(
            "fs.write",
            vec![Capability::FsWrite],
            vec![Capability::FsRead, Capability::FsWrite],
            ApprovalPolicy::Ask,
            json!({ "path": "/work/new.txt" }),
        ),
        &AbortCell::new(),
    );
    let ToolGateOutcome::Failed(failure) = outcome else {
        panic!("the store failure must forbid the call");
    };
    assert_eq!(failure.code, ErrorCode::Forbidden);
    assert_eq!(
        deps.sender.requests.lock().expect("the sender lock").len(),
        0
    );
}
