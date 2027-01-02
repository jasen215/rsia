#![allow(dead_code, unused_imports)]
//! Rule matching and ranking (spec 45.2 §3.3).
//!
//! Every logical test path is mapped into one canonical temporary directory so
//! the assertions keep the spec's `/data`-style names without writing outside
//! the test sandbox.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rsia_core::permissions::{
    MatchSubject, PathAccess, PermissionEffect, PermissionMatcher, PermissionRule, PermissionScope,
    RuleAuthor, best_match,
};
use rsia_extension::ToolId;
use rsia_protocol::{PermissionRuleId, Timestamp};

fn root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let dir = tempfile::tempdir().expect("a temporary test directory");
        let path = std::fs::canonicalize(dir.path()).expect("a canonical temporary test directory");
        // The fixture lives for the whole test binary.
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

fn tool_id() -> &'static ToolId {
    static TOOL: OnceLock<ToolId> = OnceLock::new();
    TOOL.get_or_init(|| ToolId::new("mcp.x").expect("a non-empty tool id"))
}

fn rule_command(argv: &[&str]) -> PermissionMatcher {
    PermissionMatcher::CommandPrefix {
        argv: argv.iter().map(|token| (*token).to_owned()).collect(),
    }
}

fn rule_path(path: &str, access: PathAccess) -> PermissionMatcher {
    PermissionMatcher::Path {
        path: ensure_dir(&logical(path)),
        access,
    }
}

fn rule_tool(id: &str) -> PermissionMatcher {
    PermissionMatcher::Tool {
        tool_id: ToolId::new(id).expect("a non-empty tool id"),
    }
}

fn subject_command(command: &str) -> MatchSubject<'static> {
    let argv: &'static [String] = Box::leak(
        command
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    );
    MatchSubject {
        tool_id: tool_id(),
        argv: Some(argv),
        targets: &[],
    }
}

fn subject_path(path: &str, access: PathAccess) -> MatchSubject<'static> {
    let targets: &'static [rsia_core::permissions::CanonicalTarget] = Box::leak(
        vec![rsia_core::permissions::CanonicalTarget {
            path: ensure_file(&logical(path)),
            access,
        }]
        .into_boxed_slice(),
    );
    MatchSubject {
        tool_id: tool_id(),
        argv: None,
        targets,
    }
}

fn rule_id(seed: u8) -> PermissionRuleId {
    PermissionRuleId::parse(&format!("prm_01JCE7Y8Z6QK4M2N8V3T5B9X{seed:02}"))
        .expect("a deterministic rule id")
}

fn rule(
    seed: u8,
    effect: PermissionEffect,
    scope: PermissionScope,
    matcher: PermissionMatcher,
    created_at: i64,
) -> PermissionRule {
    PermissionRule {
        id: rule_id(seed),
        effect,
        matcher,
        scope,
        created_at: Timestamp::from_millis(created_at),
        created_by: RuleAuthor::User,
        source_session: None,
        expires_at: None,
    }
}

fn rule_at(
    seed: u64,
    created_at: i64,
    effect: PermissionEffect,
    argv: Vec<&str>,
) -> PermissionRule {
    rule(
        seed as u8,
        effect,
        PermissionScope::Project,
        rule_command(&argv),
        created_at,
    )
}

fn rank(rules: &[&PermissionRule]) -> PermissionRuleId {
    rank_for(&subject_command("cargo test --release"), rules)
}

fn rank_for(subject: &MatchSubject<'_>, rules: &[&PermissionRule]) -> PermissionRuleId {
    let owned: Vec<PermissionRule> = rules.iter().map(|rule| (*rule).clone()).collect();
    best_match(&owned, subject).expect("a matching rule").id
}

fn user_deny() -> PermissionRule {
    rule(
        21,
        PermissionEffect::Deny,
        PermissionScope::User,
        rule_command(&["cargo"]),
        10,
    )
}

fn user_ask() -> PermissionRule {
    rule(
        22,
        PermissionEffect::Ask,
        PermissionScope::User,
        rule_command(&["cargo"]),
        10,
    )
}

fn project_allow() -> PermissionRule {
    rule(
        23,
        PermissionEffect::Allow,
        PermissionScope::Project,
        rule_command(&["cargo", "test"]),
        1,
    )
}

fn project_allow_more_specific() -> PermissionRule {
    rule(
        24,
        PermissionEffect::Allow,
        PermissionScope::Project,
        rule_command(&["cargo", "test"]),
        1,
    )
}

#[test]
fn a_command_prefix_matches_whole_tokens_only() {
    let rule = rule_command(&["cargo", "test"]);
    assert!(rule.matches(&subject_command("cargo test --release")));
    assert!(!rule.matches(&subject_command("cargo testx")));
    assert!(!rule.matches(&subject_command("cargo build")));
    assert!(!rule.matches(&subject_command("cargo test; rm x")));
}

#[test]
fn a_tool_rule_matches_only_the_exact_tool_id() {
    let rule = rule_tool("mcp.x");
    assert!(rule.matches(&MatchSubject {
        tool_id: &ToolId::new("mcp.x").expect("a tool id"),
        argv: None,
        targets: &[],
    }));
    assert!(!rule.matches(&MatchSubject {
        tool_id: &ToolId::new("mcp.x2").expect("a tool id"),
        argv: None,
        targets: &[],
    }));
}

#[test]
fn a_write_path_rule_covers_new_files_and_read_access_but_a_read_rule_does_not_cover_writes() {
    let write = rule_path("/data", PathAccess::Write);
    assert!(write.matches(&subject_path("/data/new.txt", PathAccess::Write)));
    assert!(write.matches(&subject_path("/data/old.txt", PathAccess::Read)));
    let read = rule_path("/data", PathAccess::Read);
    assert!(read.matches(&subject_path("/data/old.txt", PathAccess::Read)));
    assert!(!read.matches(&subject_path("/data/old.txt", PathAccess::Write)));
    assert!(!read.matches(&subject_path("/database/x", PathAccess::Read)));
}

#[test]
fn the_most_specific_then_newest_rule_wins_and_any_deny_wins_regardless() {
    let broad = rule_at(1, 10, PermissionEffect::Allow, vec!["cargo"]);
    let narrow = rule_at(2, 5, PermissionEffect::Allow, vec!["cargo", "test"]);
    assert_eq!(rank(&[&broad, &narrow]), narrow.id);
    // Same specificity: the newer rule wins even though it is an `Allow` and
    // the older one is an `Ask`.
    let older = rule_at(3, 4, PermissionEffect::Ask, vec!["cargo", "test"]);
    assert_eq!(rank(&[&older, &narrow]), narrow.id);
    let deny = PermissionRule {
        effect: PermissionEffect::Deny,
        ..broad.clone()
    };
    assert_eq!(rank(&[&broad, &deny]), deny.id);
}

#[test]
fn an_equal_timestamp_tie_makes_ask_beat_allow() {
    let ask = rule_at(1, 5, PermissionEffect::Ask, vec!["cargo", "test"]);
    let allow = rule_at(2, 5, PermissionEffect::Allow, vec!["cargo", "test"]);
    assert_eq!(rank(&[&allow, &ask]), ask.id);
}

#[test]
fn scope_does_not_outrank_specificity_or_deny() {
    assert_eq!(rank(&[&user_deny(), &project_allow()]), user_deny().id);
    assert_eq!(
        rank(&[&user_ask(), &project_allow_more_specific()]),
        project_allow_more_specific().id
    );
}

#[test]
fn a_command_or_path_rule_outranks_a_matching_tool_rule() {
    let tool = rule(
        30,
        PermissionEffect::Allow,
        PermissionScope::Project,
        rule_tool("mcp.x"),
        10,
    );
    let command = rule(
        31,
        PermissionEffect::Allow,
        PermissionScope::Project,
        rule_command(&["cargo", "test"]),
        1,
    );
    assert_eq!(rank(&[&tool, &command]), command.id);

    let path = rule(
        32,
        PermissionEffect::Allow,
        PermissionScope::Project,
        rule_path("/data", PathAccess::Read),
        1,
    );
    assert_eq!(
        rank_for(
            &subject_path("/data/old.txt", PathAccess::Read),
            &[&tool, &path]
        ),
        path.id
    );
}

#[test]
fn an_expired_allow_matches_nothing_and_an_expired_deny_does_not_deny() {
    let expired = Timestamp::from_millis(1);
    let mut allow = rule_at(1, 10, PermissionEffect::Allow, vec!["cargo"]);
    allow.expires_at = Some(expired);
    let subject = subject_command("cargo test");
    assert!(
        best_match(&[allow.clone()], &subject).is_none(),
        "an expired allow must not match"
    );

    let mut deny = rule_at(2, 10, PermissionEffect::Deny, vec!["cargo"]);
    deny.expires_at = Some(expired);
    let still_allowed = rule_at(3, 5, PermissionEffect::Allow, vec!["cargo"]);
    assert_eq!(
        best_match(&[deny, still_allowed.clone()], &subject)
            .expect("the live allow matches")
            .id,
        still_allowed.id,
        "an expired deny must not deny"
    );
}

#[test]
fn a_live_expiry_in_the_future_still_matches() {
    let future = Timestamp::from_millis(i64::MAX / 2);
    let mut allow = rule_at(1, 10, PermissionEffect::Allow, vec!["cargo"]);
    allow.expires_at = Some(future);
    assert!(best_match(&[allow], &subject_command("cargo test")).is_some());
}

#[cfg(unix)]
#[test]
fn a_retargeted_symlink_rule_does_not_widen() {
    use std::os::unix::fs::symlink;

    let inside = ensure_dir(&logical("/tmp/inside"));
    let outside = ensure_dir(&logical("/tmp/outside"));
    ensure_file(&logical("/tmp/inside/x"));
    ensure_file(&logical("/tmp/outside/x"));

    let a = logical("/tmp/a");
    let b = logical("/tmp/b");
    let _ = std::fs::remove_file(&a);
    let _ = std::fs::remove_file(&b);
    // /tmp/a -> /tmp/inside, /tmp/b -> /tmp/outside.
    symlink(&inside, &a).expect("a symlink");
    symlink(&outside, &b).expect("a symlink");

    // A production rule is canonicalized when created; store that canonical
    // inside directory, not the symlink itself.
    let stored = std::fs::canonicalize(&a).expect("the canonical symlink target");
    let rule = PermissionMatcher::Path {
        path: stored,
        access: PathAccess::Read,
    };

    // Retarget /tmp/a to /tmp/b after creation.
    std::fs::remove_file(&a).expect("the old symlink");
    symlink(&b, &a).expect("a retargeted symlink");

    // The stored rule path is fixed: the old inside directory still matches,
    // and the new outside target must not.
    assert!(rule.matches(&subject_path("/tmp/inside/x", PathAccess::Read)));
    assert!(!rule.matches(&subject_path("/tmp/outside/x", PathAccess::Read)));
}
