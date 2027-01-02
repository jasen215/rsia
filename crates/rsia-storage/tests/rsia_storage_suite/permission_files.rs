#![allow(dead_code, unused_imports)]
//! Rule-file persistence, revision, locking, and scope isolation (spec 45.2 §3.2).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};

use rsia_core::permissions::{
    CanonicalTarget, MatchSubject, PathAccess, PermissionEffect, PermissionMatcher, PermissionRule,
    PermissionScope, RuleAuthor,
};
use rsia_extension::ToolId;
use rsia_protocol::{PermissionRuleId, Timestamp, WorkspaceId};
use rsia_storage::permissions::{RuleEnvironmentOwned, RuleFileStore, RuleStoreError};

struct Fixture {
    _root: tempfile::TempDir,
    store: RuleFileStore,
    projects: PathBuf,
    env: RuleEnvironmentOwned,
}

fn fixture() -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().to_path_buf();
    // Created lazily by the store so the 0700 assertion is about the store's
    // own parent-directory handling, not the fixture's.
    let data_root = root.join("data");
    let projects = data_root.join("workspaces");
    let home = root.join("home");
    let workspace = root.join("workspace");
    fs::create_dir(&workspace).unwrap();
    let env = RuleEnvironmentOwned {
        data_root: data_root.clone(),
        home: Some(home.clone()),
        workspace_roots: vec![workspace],
    };
    let store = RuleFileStore::new(
        data_root.join("permissions.toml"),
        projects.clone(),
        env.clone(),
    );
    Fixture {
        _root: directory,
        store,
        projects,
        env,
    }
}

fn rule_command(argv: &[&str]) -> PermissionRule {
    PermissionRule {
        id: PermissionRuleId::new(),
        effect: PermissionEffect::Allow,
        matcher: PermissionMatcher::CommandPrefix {
            argv: argv.iter().map(|token| (*token).to_owned()).collect(),
        },
        scope: PermissionScope::User,
        created_at: Timestamp::from_millis(1),
        created_by: RuleAuthor::User,
        source_session: None,
        expires_at: None,
    }
}

fn rule_path(path: &Path, access: PathAccess) -> PermissionRule {
    PermissionRule {
        id: PermissionRuleId::new(),
        effect: PermissionEffect::Allow,
        matcher: PermissionMatcher::Path {
            path: path.to_path_buf(),
            access,
        },
        scope: PermissionScope::User,
        created_at: Timestamp::from_millis(1),
        created_by: RuleAuthor::User,
        source_session: None,
        expires_at: None,
    }
}

#[derive(serde::Deserialize)]
struct WireFile {
    schema: String,
    revision: u64,
    updated_at: i64,
    #[serde(default)]
    rules: Vec<WireRule>,
}

#[derive(serde::Deserialize)]
struct WireRule {
    id: String,
    effect: String,
    scope: String,
    created_at: i64,
    created_by: String,
    source_session: Option<String>,
    expires_at: Option<i64>,
    matcher: WireMatcher,
}

#[derive(Debug, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(dead_code)]
enum WireMatcher {
    Tool { tool_id: String },
    CommandPrefix { argv: Vec<String> },
    Path { path: String, access: String },
}

fn read_wire(path: &Path) -> WireFile {
    let text = fs::read_to_string(path).unwrap();
    toml::from_str(&text).unwrap()
}

fn write_file(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

const RULE_ID: &str = "prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2W";

fn path_rule_body(scope: &str, path: &Path, access: &str) -> String {
    format!(
        "schema = \"rsia.permissions/v1\"\nrevision = 1\nupdated_at = 1\n\n\
         [[rules]]\nid = \"{RULE_ID}\"\neffect = \"allow\"\nscope = \"{scope}\"\n\
         created_at = 1\ncreated_by = \"user\"\n\n\
         [rules.matcher]\ntype = \"path\"\npath = '{path}'\naccess = \"{access}\"\n",
        path = path.display()
    )
}

#[test]
fn a_missing_file_is_an_empty_set() {
    let fixture = fixture();
    let snapshot = fixture.store.load(None);
    assert!(snapshot.user.is_empty());
    assert!(snapshot.project.is_empty());
    assert!(snapshot.errors.is_empty());
}

#[test]
fn a_rule_round_trips_through_the_exact_toml_shape() {
    let fixture = fixture();
    let snapshot = fixture
        .store
        .add(
            PermissionScope::User,
            None,
            rule_command(&["cargo", "test"]),
        )
        .unwrap();

    let text = fs::read_to_string(fixture.store.user_path()).unwrap();
    assert!(text.contains("[[rules]]"), "rules are an array of tables");
    assert!(text.contains("[rules.matcher]"), "the matcher is a table");
    assert!(text.contains("type = \"command_prefix\""));
    let wire = read_wire(&fixture.store.user_path());
    assert_eq!(wire.schema, "rsia.permissions/v1");
    assert_eq!(wire.revision, 1);
    assert!(wire.updated_at > 0);
    assert_eq!(wire.rules.len(), 1);
    let rule = &wire.rules[0];
    assert_eq!(rule.id, snapshot.user[0].id.to_string());
    assert!(rule.id.starts_with("prm_"));
    assert_eq!(rule.effect, "allow");
    assert_eq!(rule.scope, "user");
    assert_eq!(rule.created_by, "user");
    assert!(rule.created_at > 0);
    assert!(rule.source_session.is_none());
    assert!(rule.expires_at.is_none());
    match &rule.matcher {
        WireMatcher::CommandPrefix { argv } => assert_eq!(argv, &["cargo", "test"]),
        other => panic!("expected a command_prefix matcher, got {other:?}"),
    }
}

#[test]
fn a_tool_rule_round_trips() {
    let fixture = fixture();
    let rule = PermissionRule {
        matcher: PermissionMatcher::Tool {
            tool_id: ToolId::new("mcp__github__create_issue").unwrap(),
        },
        // Spec 341 C1 accepts only a deny rule for an MCP tool id.
        effect: PermissionEffect::Deny,
        ..rule_command(&["unused"])
    };
    fixture
        .store
        .add(PermissionScope::User, None, rule)
        .unwrap();

    let snapshot = fixture.store.load(None);
    assert_eq!(snapshot.user.len(), 1);
    assert_eq!(snapshot.user[0].effect, PermissionEffect::Deny);
    match &snapshot.user[0].matcher {
        PermissionMatcher::Tool { tool_id } => {
            assert_eq!(tool_id.as_str(), "mcp__github__create_issue");
        }
        other => panic!("expected a tool matcher, got {other:?}"),
    }
}

#[test]
fn each_write_bumps_revision_and_keeps_every_rule() {
    let fixture = fixture();
    for i in 1..=3 {
        fixture
            .store
            .add(
                PermissionScope::User,
                None,
                rule_command(&[&format!("cmd{i}")]),
            )
            .unwrap();
    }
    let wire = read_wire(&fixture.store.user_path());
    assert_eq!(wire.revision, 3);
    assert_eq!(wire.rules.len(), 3);
}

#[test]
fn a_duplicate_matcher_updates_the_existing_rule_and_keeps_its_id() {
    let fixture = fixture();
    let first = fixture
        .store
        .add(
            PermissionScope::User,
            None,
            rule_command(&["cargo", "test"]),
        )
        .unwrap();
    let id = first.user[0].id;
    let second = fixture
        .store
        .add(
            PermissionScope::User,
            None,
            rule_command(&["cargo", "test"]),
        )
        .unwrap();
    assert_eq!(second.user.len(), 1);
    assert_eq!(second.user[0].id, id);
    assert!(second.user[0].created_at >= first.user[0].created_at);
}

#[test]
fn a_corrupt_or_unknown_file_is_inert_and_reported() {
    let cases = [
        ("not toml", "parse"),
        (
            "schema = \"rsia.permissions/v1\"\nrevision = 1\nupdated_at = 1\nbogus = 1\n",
            "schema",
        ),
        (
            "schema = \"rsia.permissions/v1\"\nrevision = 1\nupdated_at = 1\n\n\
             [[rules]]\nid = \"prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2W\"\neffect = \"allow\"\n\
             scope = \"user\"\ncreated_at = 1\ncreated_by = \"user\"\n\n\
             [rules.matcher]\ntype = \"regex\"\npattern = \".*\"\n",
            "schema",
        ),
    ];

    for (body, code) in cases {
        let fixture = fixture();
        let path = fixture.store.user_path();
        write_file(&path, body);
        let snapshot = fixture.store.load(None);
        assert!(
            snapshot.user.is_empty(),
            "expected no rules for {code} case"
        );
        assert_eq!(snapshot.errors.len(), 1, "one error for {code} case");
        assert_eq!(snapshot.errors[0].code, code);
        assert_eq!(snapshot.errors[0].path, path);
    }
}

#[test]
fn a_hand_edited_rule_covering_the_data_root_is_rejected_as_validation() {
    let fixture = fixture();
    let path = fixture.store.user_path();
    write_file(
        &path,
        "schema = \"rsia.permissions/v1\"\nrevision = 1\nupdated_at = 1\n\n\
         [[rules]]\nid = \"prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2W\"\neffect = \"allow\"\n\
         scope = \"user\"\ncreated_at = 1\ncreated_by = \"user\"\n\n\
         [rules.matcher]\ntype = \"path\"\npath = \"/\"\naccess = \"read\"\n",
    );

    let snapshot = fixture.store.load(None);
    assert!(snapshot.user.is_empty());
    assert_eq!(snapshot.errors.len(), 1);
    assert_eq!(snapshot.errors[0].code, "validation");
}

#[test]
fn concurrent_adds_keep_both_rules_and_monotonic_revision() {
    let fixture = fixture();
    let store = Arc::new(fixture.store);
    let barrier = Arc::new(Barrier::new(2));

    let mut handles = Vec::new();
    for token in ["alpha", "beta"] {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            store
                .add(PermissionScope::User, None, rule_command(&[token]))
                .unwrap();
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let snapshot = store.load(None);
    assert_eq!(snapshot.user.len(), 2);
    let wire = read_wire(&store.user_path());
    assert_eq!(wire.revision, 2);
}

#[test]
fn project_and_user_files_are_independent_and_project_is_keyed_by_workspace_id() {
    let fixture = fixture();
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let other = WorkspaceId::parse("workspace-b").unwrap();

    fixture
        .store
        .add(PermissionScope::User, None, rule_command(&["user-cmd"]))
        .unwrap();
    fixture
        .store
        .add(
            PermissionScope::Project,
            Some(workspace.clone()),
            rule_command(&["project-cmd"]),
        )
        .unwrap();

    let snapshot = fixture.store.load(Some(workspace.clone()));
    assert_eq!(snapshot.user.len(), 1);
    assert_eq!(snapshot.project.len(), 1);

    let other_snapshot = fixture.store.load(Some(other));
    assert_eq!(other_snapshot.user.len(), 1);
    assert!(other_snapshot.project.is_empty());

    // The same workspace id with a moved repository root still sees its rule:
    // project files are keyed by identity, not by a checkout path.
    let moved = RuleFileStore::new(
        fixture.store.user_path(),
        fixture.projects.clone(),
        RuleEnvironmentOwned {
            data_root: fixture._root.path().join("moved-data"),
            home: Some(fixture._root.path().join("moved-home")),
            workspace_roots: Vec::new(),
        },
    );
    assert_eq!(moved.load(Some(workspace)).project.len(), 1);
}

#[test]
fn a_deleted_rule_path_never_matches() {
    let fixture = fixture();
    // The rule path lives outside the data root: a path inside it is refused
    // outright by the hard line (spec 45.2 §3.7).
    let outside = tempfile::tempdir().unwrap();
    let rule_dir = outside.path().join("rule-dir");
    fs::create_dir_all(&rule_dir).unwrap();
    let target = rule_dir.join("data.txt");
    fs::write(&target, b"x").unwrap();

    // A write rule normalizes a file target to its parent directory.
    fixture
        .store
        .add(
            PermissionScope::User,
            None,
            rule_path(&target, PathAccess::Write),
        )
        .unwrap();

    fs::remove_dir_all(&rule_dir).unwrap();

    let snapshot = fixture.store.load(None);
    assert_eq!(snapshot.user.len(), 1, "the stale rule is still listed");
    assert!(snapshot.errors.is_empty());
    let rule = &snapshot.user[0];

    // A symlink planted at the stored path resolves somewhere else. The rule
    // path is canonical and the target is canonical, so the retained rule
    // cannot match a directory it never authorized (spec 45.2 §3.3).
    #[cfg(unix)]
    {
        let elsewhere = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), &rule_dir).unwrap();
        let target = fs::canonicalize(elsewhere.path()).unwrap().join("data.txt");
        let tool = ToolId::new("fs.write").unwrap();
        let subject = MatchSubject {
            tool_id: &tool,
            argv: None,
            targets: &[CanonicalTarget {
                path: target,
                access: PathAccess::Write,
            }],
        };
        assert!(!rule.matcher.matches(&subject));
    }

    // Reloading again still lists the rule: deletion does not erase it.
    assert_eq!(fixture.store.load(None).user.len(), 1);
}

#[test]
fn a_cold_load_retains_a_stale_path_rule_that_matches_nothing() {
    let fixture = fixture();
    let outside = tempfile::tempdir().unwrap();
    let rule_dir = outside.path().join("cold-rule-dir");
    fs::create_dir_all(&rule_dir).unwrap();
    let canonical = fs::canonicalize(&rule_dir).unwrap();
    let user = fixture.store.user_path();
    write_file(&user, &path_rule_body("user", &canonical, "read"));

    fs::remove_dir_all(&rule_dir).unwrap();

    // A fresh store means a cold cache: the file must be parsed and validated,
    // not served from the warm entry a write would leave behind.
    let cold = RuleFileStore::new(user, fixture.projects.clone(), fixture.env.clone());
    let snapshot = cold.load(None);
    assert_eq!(snapshot.user.len(), 1, "the stale rule is retained");
    assert!(snapshot.errors.is_empty());
    let rule = &snapshot.user[0];

    // The stored directory itself is intact again, so the retained rule covers
    // a file created inside it: retention is not the same as inertness.
    fs::create_dir(&rule_dir).unwrap();
    let recreated = rule_dir.join("same-name.txt");
    fs::write(&recreated, b"x").unwrap();
    let canonical = fs::canonicalize(&recreated).unwrap();
    let tool = ToolId::new("fs.read").unwrap();
    let subject = MatchSubject {
        tool_id: &tool,
        argv: None,
        targets: &[CanonicalTarget {
            path: canonical,
            access: PathAccess::Read,
        }],
    };
    assert!(rule.matcher.matches(&subject));
}

#[test]
fn a_hand_written_stale_rule_covering_a_protected_root_is_rejected() {
    // An existing system root fails canonical path validation.
    let fixture = fixture();
    let user = fixture.store.user_path();
    write_file(&user, &path_rule_body("user", Path::new("/etc"), "read"));
    let snapshot = fixture.store.load(None);
    assert!(snapshot.user.is_empty());
    assert_eq!(snapshot.errors.len(), 1);
    assert_eq!(snapshot.errors[0].code, "validation");

    // A missing directory that would cover the data root fails the stale-path
    // check even though it cannot be canonicalized.
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("missing");
    let user = root.path().join("permissions.toml");
    let store = RuleFileStore::new(
        user.clone(),
        root.path().join("workspaces"),
        RuleEnvironmentOwned {
            data_root: missing.join("data"),
            home: None,
            workspace_roots: Vec::new(),
        },
    );
    write_file(&user, &path_rule_body("user", &missing, "read"));
    let snapshot = store.load(None);
    assert!(snapshot.user.is_empty());
    assert_eq!(snapshot.errors.len(), 1);
    assert_eq!(snapshot.errors[0].code, "validation");
}

#[test]
fn a_project_rule_without_a_workspace_is_refused() {
    let fixture = fixture();
    let error = fixture
        .store
        .add(PermissionScope::Project, None, rule_command(&["cargo"]))
        .unwrap_err();
    assert!(matches!(error, RuleStoreError::MissingProject));
}

#[test]
fn a_stale_rule_inside_the_data_root_is_rejected() {
    let root = tempfile::tempdir().unwrap();
    let data_root = root.path().join("data");
    std::fs::create_dir_all(&data_root).unwrap();
    let user = data_root.join("permissions.toml");
    let store = RuleFileStore::new(
        user.clone(),
        data_root.join("workspaces"),
        RuleEnvironmentOwned {
            data_root: data_root.clone(),
            home: None,
            workspace_roots: Vec::new(),
        },
    );

    // A missing path below the data root is not storable: the stale-path
    // branch must keep the same hard line as creation-time validation.
    let inside = data_root.join("secrets").join("gone");
    write_file(&user, &path_rule_body("user", &inside, "read"));
    let snapshot = store.load(None);
    assert!(snapshot.user.is_empty());
    assert_eq!(snapshot.errors.len(), 1);
    assert_eq!(snapshot.errors[0].code, "validation");

    // The old agent-workspace carve-out and the new internal workspace are
    // both below the data root, so neither is storable.
    for workspace in [
        data_root.join("agents").join("agent_1").join("workspace"),
        data_root.join("workspaces").join("article"),
    ] {
        write_file(&user, &path_rule_body("user", &workspace, "read"));
        let snapshot = store.load(None);
        assert!(snapshot.user.is_empty(), "{}", workspace.display());
        assert_eq!(snapshot.errors.len(), 1, "{}", workspace.display());
        assert_eq!(snapshot.errors[0].code, "validation");
    }
}

#[test]
fn revoke_removes_one_rule_and_revoke_all_clears_the_scope() {
    let fixture = fixture();
    let first = fixture
        .store
        .add(PermissionScope::User, None, rule_command(&["one"]))
        .unwrap();
    fixture
        .store
        .add(PermissionScope::User, None, rule_command(&["two"]))
        .unwrap();

    assert!(
        fixture
            .store
            .revoke(PermissionScope::User, None, first.user[0].id)
            .unwrap()
            .is_some()
    );
    assert_eq!(fixture.store.load(None).user.len(), 1);
    assert!(
        fixture
            .store
            .revoke(PermissionScope::User, None, first.user[0].id)
            .unwrap()
            .is_none()
    );

    let (removed, written) = fixture
        .store
        .revoke_all(PermissionScope::User, None)
        .unwrap();
    assert_eq!(removed, 1);
    assert!(written.is_some(), "emptying the file reports what it wrote");
    assert!(fixture.store.load(None).user.is_empty());
}

#[test]
fn a_rule_write_reports_the_bytes_it_wrote() {
    let fixture = fixture();
    let (_snapshot, written) = fixture
        .store
        .add_with_roots(
            PermissionScope::User,
            None,
            rule_command(&["one"]),
            &fixture.env.workspace_roots,
        )
        .unwrap();
    assert_eq!(
        written.path,
        fs::canonicalize(fixture.store.user_path()).unwrap()
    );
    let bytes = fs::read(&written.path).unwrap();
    assert_eq!(written.size, bytes.len() as u64);
    assert_eq!(
        written.digest,
        rsia_core::security::integrity::hex_digest(&bytes)
    );

    let added = fixture
        .store
        .add(PermissionScope::User, None, rule_command(&["two"]))
        .unwrap();
    let revoked = fixture
        .store
        .revoke(PermissionScope::User, None, added.user[0].id)
        .unwrap()
        .expect("a revoke reports the bytes it wrote");
    assert_eq!(
        revoked.digest,
        rsia_core::security::integrity::hex_digest(&fs::read(&revoked.path).unwrap())
    );
    let (count, written) = fixture
        .store
        .revoke_all(PermissionScope::User, None)
        .unwrap();
    assert_eq!(count, 1);
    let written = written.expect("a revoke of all reports the bytes it wrote");
    assert_eq!(
        written.digest,
        rsia_core::security::integrity::hex_digest(&fs::read(&written.path).unwrap())
    );
    let (count, written) = fixture
        .store
        .revoke_all(PermissionScope::User, None)
        .unwrap();
    assert_eq!(count, 0);
    assert!(written.is_none(), "an empty scope writes nothing");
}

#[test]
fn invalidate_cache_drops_a_stale_rule_file() {
    let fixture = fixture();
    fixture
        .store
        .add(PermissionScope::User, None, rule_command(&["one"]))
        .unwrap();
    let before = fixture.store.load(None);
    assert_eq!(before.user.len(), 1);
    let path = fixture.store.user_path();
    let original = fs::read(&path).unwrap();
    // Rewrite the file outside the store with the same length and, where the
    // platform allows it, the same modification time, so only the cache can
    // tell the difference.
    let text = String::from_utf8(original.clone()).unwrap();
    let edited = text.replace("one", "two");
    assert_eq!(edited.len(), text.len());
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    fs::write(&path, edited.as_bytes()).unwrap();
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(modified)
        .unwrap();
    let stale = fixture.store.load(None);
    assert_eq!(
        stale.generation, before.generation,
        "the cache still answers"
    );
    fixture.store.invalidate_cache();
    let fresh = fixture.store.load(None);
    assert!(
        fresh
            .user
            .iter()
            .any(|rule| rule.matcher != before.user[0].matcher),
        "the reload sees the rewritten rule: {fresh:?}"
    );
    assert!(fresh.generation > before.generation);
}

#[test]
fn files_are_0600_and_parent_directories_0700() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let fixture = fixture();
        fixture
            .store
            .add(
                PermissionScope::User,
                None,
                rule_command(&["cargo", "test"]),
            )
            .unwrap();
        let file = fixture.store.user_path();
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(file.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
}

#[test]
fn a_legacy_rtk_rule_is_dropped_and_the_rest_of_the_file_still_loads() {
    let fixture = fixture();
    let path = fixture.store.user_path();
    write_file(
        &path,
        "schema = \"rsia.permissions/v1\"\nrevision = 1\nupdated_at = 1\n\n\
         [[rules]]\nid = \"prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2W\"\neffect = \"allow\"\n\
         scope = \"user\"\ncreated_at = 1\ncreated_by = \"user\"\n\n\
         [rules.matcher]\ntype = \"command_prefix\"\nargv = [\"rtk\"]\n\n\
         [[rules]]\nid = \"prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2X\"\neffect = \"allow\"\n\
         scope = \"user\"\ncreated_at = 2\ncreated_by = \"user\"\n\n\
         [rules.matcher]\ntype = \"command_prefix\"\nargv = [\"cargo\", \"test\"]\n",
    );

    let snapshot = fixture.store.load(None);
    assert_eq!(snapshot.user.len(), 1, "the cargo rule still loads");
    assert!(matches!(
        &snapshot.user[0].matcher,
        PermissionMatcher::CommandPrefix { argv } if argv == &["cargo".to_owned(), "test".to_owned()]
    ));
    assert!(snapshot.errors.is_empty());
    assert_eq!(snapshot.warnings.len(), 1);
    assert_eq!(snapshot.warnings[0].code, "validation");
    assert!(snapshot.warnings[0].message.contains("rtk"));
}

/// A three-rule file: two rules that must be dropped, one that must survive.
///
/// `first` and `second` should both cover a credential path; `allowed` must not.
fn three_rule_body(first: &Path, second: &Path, allowed: &Path) -> String {
    format!(
        "schema = \"rsia.permissions/v1\"\nrevision = 1\nupdated_at = 1\n\n\
         [[rules]]\nid = \"prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2W\"\neffect = \"allow\"\n\
         scope = \"user\"\ncreated_at = 1\ncreated_by = \"user\"\n\n\
         [rules.matcher]\ntype = \"path\"\npath = '{first}'\naccess = \"read\"\n\n\
         [[rules]]\nid = \"prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2X\"\neffect = \"allow\"\n\
         scope = \"user\"\ncreated_at = 1\ncreated_by = \"user\"\n\n\
         [rules.matcher]\ntype = \"path\"\npath = '{second}'\naccess = \"read\"\n\n\
         [[rules]]\nid = \"prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2Y\"\neffect = \"allow\"\n\
         scope = \"user\"\ncreated_at = 1\ncreated_by = \"user\"\n\n\
         [rules.matcher]\ntype = \"path\"\npath = '{allowed}'\naccess = \"read\"\n",
        first = first.display(),
        second = second.display(),
        allowed = allowed.display()
    )
}

/// Load a file whose first two rules cover `first` and `second`: both must be
/// dropped with a warning, and the third rule must survive untouched.
fn assert_two_rules_dropped(fixture: &Fixture, first: &Path, second: &Path) {
    let allowed_dir = fixture._root.path().join("allowed");
    fs::create_dir_all(&allowed_dir).unwrap();
    let allowed = fs::canonicalize(&allowed_dir).unwrap();

    let user = fixture.store.user_path();
    write_file(&user, &three_rule_body(first, second, &allowed));

    let snapshot = fixture.store.load(None);
    assert!(snapshot.errors.is_empty(), "{:?}", snapshot.errors);
    assert_eq!(snapshot.warnings.len(), 2, "{:?}", snapshot.warnings);
    assert!(
        snapshot
            .warnings
            .iter()
            .all(|warning| warning.code == "validation")
    );
    assert_eq!(snapshot.user.len(), 1, "only the allowed rule survives");
    match &snapshot.user[0].matcher {
        PermissionMatcher::Path { path, .. } => assert_eq!(path, &allowed),
        other => panic!("expected a path matcher, got {other:?}"),
    }
}

#[test]
fn a_loaded_cargo_rule_is_dropped_without_rejecting_the_file() {
    let fixture = fixture();
    let home = fixture.env.home.as_ref().unwrap().clone();
    fs::create_dir_all(&home).unwrap();
    let home = fs::canonicalize(&home).unwrap();
    let cargo = home.join(".cargo");
    fs::create_dir_all(&cargo).unwrap();
    assert_two_rules_dropped(&fixture, &cargo, &cargo.join("credentials.toml"));
}

#[test]
fn rules_covering_login_token_paths_are_dropped_and_the_rest_loads() {
    let fixture = fixture();
    let home = fixture.env.home.as_ref().unwrap().clone();
    fs::create_dir_all(home.join(".config/git")).unwrap();
    fs::create_dir_all(home.join(".kube")).unwrap();
    let home = fs::canonicalize(&home).unwrap();
    assert_two_rules_dropped(&fixture, &home.join(".config/git"), &home.join(".kube"));
}

#[test]
fn a_loaded_allow_rule_with_a_payload_flag_or_script_prefix_is_kept() {
    let fixture = fixture();
    let path = fixture.store.user_path();
    write_file(
        &path,
        "schema = \"rsia.permissions/v1\"\nrevision = 1\nupdated_at = 1\n\n\
         [[rules]]\nid = \"prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2W\"\neffect = \"allow\"\n\
         scope = \"user\"\ncreated_at = 1\ncreated_by = \"user\"\n\n\
         [rules.matcher]\ntype = \"command_prefix\"\nargv = [\"git\", \"-c\", \"core.pager=cat\", \"status\"]\n\n\
         [[rules]]\nid = \"prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2X\"\neffect = \"allow\"\n\
         scope = \"user\"\ncreated_at = 1\ncreated_by = \"user\"\n\n\
         [rules.matcher]\ntype = \"command_prefix\"\nargv = [\"npm\", \"run\", \"build\"]\n\n\
         [[rules]]\nid = \"prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2Y\"\neffect = \"deny\"\n\
         scope = \"user\"\ncreated_at = 1\ncreated_by = \"user\"\n\n\
         [rules.matcher]\ntype = \"command_prefix\"\nargv = [\"git\", \"-c\", \"core.pager=cat\", \"status\"]\n\n\
         [[rules]]\nid = \"prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2Z\"\neffect = \"ask\"\n\
         scope = \"user\"\ncreated_at = 1\ncreated_by = \"user\"\n\n\
         [rules.matcher]\ntype = \"command_prefix\"\nargv = [\"git\", \"branch\", \"-D\", \"x\"]\n\n\
         [[rules]]\nid = \"prm_01JB7Y8Z0K9V3Q2M4N6P8R0T30\"\neffect = \"allow\"\n\
         scope = \"user\"\ncreated_at = 1\ncreated_by = \"user\"\n\n\
         [rules.matcher]\ntype = \"command_prefix\"\nargv = [\"cargo\", \"test\"]\n",
    );

    let snapshot = fixture.store.load(None);
    assert!(snapshot.errors.is_empty(), "{:?}", snapshot.errors);
    assert!(snapshot.warnings.is_empty(), "{:?}", snapshot.warnings);
    let surviving: Vec<String> = snapshot
        .user
        .iter()
        .map(|rule| rule.id.to_string())
        .collect();
    assert_eq!(
        surviving,
        [
            "prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2W",
            "prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2X",
            "prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2Y",
            "prm_01JB7Y8Z0K9V3Q2M4N6P8R0T2Z",
            "prm_01JB7Y8Z0K9V3Q2M4N6P8R0T30",
        ],
        "all five rules must survive"
    );
}
