//! L2 rule-set digest (spec 315.1 §3.5 rule 11).
//!
//! `rule_set_digest` is the digest input that makes `policy_digest` cover the
//! rule set as well as the effective policy: a rule change has to change the
//! digest (and therefore `policy_epoch`), and audit-only or load-diagnostic
//! fields must not.

use std::path::PathBuf;

use rsia_core::permissions::{
    PathAccess as RulePathAccess, PermissionEffect, PermissionMatcher, PermissionRule,
    PermissionScope, PermissionSnapshot, RuleAuthor, RuleFileError, ToolId,
};
use rsia_core::security::{
    MAX_CANONICAL_RULES_BYTES, MAX_RULES, PolicyCanonicalError, rule_set_digest,
};
use rsia_protocol::BlobRef;
use rsia_protocol::{PermissionRuleId, SessionId, Timestamp};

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

fn path_rule(effect: PermissionEffect, path: &str, access: RulePathAccess) -> PermissionRule {
    rule(
        effect,
        PermissionMatcher::Path {
            path: PathBuf::from(path),
            access,
        },
    )
}

fn snapshot(user: Vec<PermissionRule>, project: Vec<PermissionRule>) -> PermissionSnapshot {
    PermissionSnapshot {
        generation: 1,
        user,
        project,
        errors: Vec::new(),
        warnings: Vec::new(),
    }
}

fn digest(rules: &PermissionSnapshot) -> BlobRef {
    rule_set_digest(rules).expect("a valid rule set digests")
}

#[test]
fn an_empty_rule_set_has_one_stable_digest() {
    let empty = snapshot(Vec::new(), Vec::new());
    assert_eq!(digest(&empty), digest(&empty.clone()));
    assert_eq!(
        digest(&empty),
        BlobRef::parse(digest(&empty).as_str()).expect("a valid blob ref")
    );
}

#[test]
fn rule_order_and_scope_list_do_not_change_the_digest() {
    let a = path_rule(
        PermissionEffect::Deny,
        "/Users/dev/project/.env",
        RulePathAccess::Read,
    );
    let b = rule(
        PermissionEffect::Ask,
        PermissionMatcher::CommandPrefix {
            argv: vec!["git".to_owned(), "push".to_owned()],
        },
    );
    let first = snapshot(vec![a.clone()], vec![b.clone()]);
    let reordered = snapshot(vec![b.clone()], vec![a.clone()]);
    let reversed = snapshot(vec![b, a], Vec::new());
    assert_eq!(digest(&first), digest(&reordered));
    assert_eq!(digest(&first), digest(&reversed));
}

#[test]
fn any_decision_field_change_changes_the_digest() {
    let base = snapshot(
        vec![path_rule(
            PermissionEffect::Deny,
            "/Users/dev/project/.env",
            RulePathAccess::Read,
        )],
        Vec::new(),
    );
    let base_digest = digest(&base);

    let mut effect = base.clone();
    effect.user[0].effect = PermissionEffect::Ask;
    assert_ne!(digest(&effect), base_digest, "effect");

    let mut scope = base.clone();
    scope.user[0].scope = PermissionScope::User;
    assert_ne!(digest(&scope), base_digest, "scope");

    let mut matcher = base.clone();
    matcher.user[0].matcher = PermissionMatcher::Path {
        path: PathBuf::from("/Users/dev/project/.env.local"),
        access: RulePathAccess::Read,
    };
    assert_ne!(digest(&matcher), base_digest, "matcher");

    let mut access = base.clone();
    access.user[0].matcher = PermissionMatcher::Path {
        path: PathBuf::from("/Users/dev/project/.env"),
        access: RulePathAccess::Write,
    };
    assert_ne!(digest(&access), base_digest, "access");

    let mut expires = base.clone();
    expires.user[0].expires_at = Some(Timestamp::from_millis(99));
    assert_ne!(digest(&expires), base_digest, "expires_at");

    let added = snapshot(
        vec![
            path_rule(
                PermissionEffect::Deny,
                "/Users/dev/project/.env",
                RulePathAccess::Read,
            ),
            rule(
                PermissionEffect::Allow,
                PermissionMatcher::Tool {
                    tool_id: ToolId::new("fs_read").expect("a valid tool id"),
                },
            ),
        ],
        Vec::new(),
    );
    assert_ne!(digest(&added), base_digest, "added rule");
}

#[test]
fn audit_only_fields_and_load_diagnostics_do_not_change_the_digest() {
    let base = snapshot(
        vec![path_rule(
            PermissionEffect::Deny,
            "/Users/dev/project/.env",
            RulePathAccess::Read,
        )],
        Vec::new(),
    );
    let base_digest = digest(&base);

    let mut audit = base.clone();
    audit.user[0].created_at = Timestamp::from_millis(42);
    audit.user[0].source_session =
        Some(SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1D").expect("a valid session id"));
    assert_eq!(digest(&audit), base_digest);

    let mut reload = base.clone();
    reload.generation = 7;
    reload.errors = vec![RuleFileError {
        path: PathBuf::from("/Users/dev/project/PERMISSIONS.toml"),
        code: "parse".to_owned(),
        message: "unreadable".to_owned(),
    }];
    assert_eq!(digest(&reload), base_digest);
}

#[test]
fn relative_rule_paths_fail_closed() {
    let relative = snapshot(
        vec![path_rule(
            PermissionEffect::Deny,
            "project/.env",
            RulePathAccess::Read,
        )],
        Vec::new(),
    );
    assert_eq!(
        rule_set_digest(&relative),
        Err(PolicyCanonicalError::PathNotAbsolute)
    );
}

#[test]
fn rule_count_and_byte_caps_fail_closed() {
    let mut too_many = snapshot(Vec::new(), Vec::new());
    too_many.project = (0..=MAX_RULES)
        .map(|_| path_rule(PermissionEffect::Allow, "/a", RulePathAccess::Read))
        .collect();
    assert_eq!(
        rule_set_digest(&too_many),
        Err(PolicyCanonicalError::LimitExceeded {
            field: "rules",
            limit: MAX_RULES
        })
    );

    let long_argv = snapshot(
        vec![rule(
            PermissionEffect::Allow,
            PermissionMatcher::CommandPrefix {
                argv: vec!["x".repeat(70_000)],
            },
        )],
        Vec::new(),
    );
    assert_eq!(
        rule_set_digest(&long_argv),
        Err(PolicyCanonicalError::LimitExceeded {
            field: "command_argv",
            limit: rsia_core::tools::shell::types::DEFAULT_MAX_COMMAND_BYTES
        })
    );

    // The byte cap is checked on the encoded rule set, not on the rule count.
    let wide = snapshot(
        Vec::new(),
        (0..MAX_RULES)
            .map(|_| path_rule(PermissionEffect::Allow, "/a", RulePathAccess::Read))
            .collect(),
    );
    assert!(rule_set_digest(&wide).is_ok());
    const { assert!(MAX_CANONICAL_RULES_BYTES >= 1024 * 1024) };
}
