#![allow(dead_code, unused_imports)]
//! Rule creation validation and server-side suggestions (spec 45.2 §3.2, §3.6).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rsia_core::permissions::{
    PathAccess, PermissionEffect, PermissionMatcher, PermissionRule, PermissionScope, RuleAuthor,
    RuleEnvironment, RuleValidationError, SuggestInput, loaded_credential_rejection,
    loaded_rule_rejection, payload_runner, payload_takes_argument, prefix_ends_with_payload_runner,
    render_matcher, suggest_command_from, suggest_command_prefix, suggest_path, suggest_tool,
    validate_loaded_rule, validate_rule,
};
use rsia_core::tools::policy::{Access, ApprovalSuggestion, PathCheck};
use rsia_core::tools::shell::{CommandClass, UnwrappedKind, class_of};
use rsia_extension::ToolId;
use rsia_protocol::{PermissionRuleId, Timestamp};

/// A data root and home that live under a real temporary directory.
fn env() -> &'static (PathBuf, PathBuf) {
    static ENV: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();
    ENV.get_or_init(|| {
        let dir = tempfile::tempdir().expect("a temporary test directory");
        let root = fs::canonicalize(dir.path()).expect("a canonical temporary test directory");
        std::mem::forget(dir);
        let data_root = root.join(".rsia");
        fs::create_dir_all(&data_root).expect("a data root");
        let home = root.join("home");
        fs::create_dir_all(&home).expect("a home");
        (data_root, home)
    })
}

fn environment<'a>() -> RuleEnvironment<'a> {
    let (data_root, home) = env();
    RuleEnvironment {
        data_root,
        home: Some(home),
        workspace_roots: &[],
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

fn path_rule(path: &Path, access: PathAccess) -> PermissionRule {
    rule(
        PermissionEffect::Allow,
        PermissionMatcher::Path {
            path: path.to_path_buf(),
            access,
        },
    )
}

/// Creates the fixture a test path names, when the filesystem lets the test
/// create it. Paths that cannot be created stay missing, which is itself a
/// validation failure.
fn prepare(path: &str) {
    let path = Path::new(path);
    if fs::symlink_metadata(path).is_ok() {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if fs::write(path, b"fixture").is_err() {
        let _ = fs::create_dir_all(path);
    }
}

fn validate_path(path: &str, access: PathAccess) -> Result<PermissionRule, RuleValidationError> {
    prepare(path);
    let env = environment();
    validate_rule(&path_rule(Path::new(path), access), &env)
}

fn validate_tool(id: &str) -> Result<PermissionRule, RuleValidationError> {
    let env = environment();
    let rule = rule(
        PermissionEffect::Allow,
        PermissionMatcher::Tool {
            tool_id: ToolId::new(id).expect("a non-empty tool id"),
        },
    );
    validate_rule(&rule, &env)
}

fn validate_command(argv: &[&str]) -> Result<(), RuleValidationError> {
    let env = environment();
    let rule = rule(
        PermissionEffect::Allow,
        PermissionMatcher::CommandPrefix {
            argv: argv.iter().map(|token| (*token).to_owned()).collect(),
        },
    );
    validate_rule(&rule, &env).map(|_| ())
}

#[test]
fn payload_runner_detection_covers_interpreters_and_runners() {
    for program in [
        "python3",
        "python3.12",
        "node20",
        "perl",
        "npm",
        "cargo",
        "make",
        "just",
        "npx",
        "bunx",
        "uv",
        "go",
        "docker",
    ] {
        assert!(payload_runner(program, &[]), "{program}");
    }
    assert!(!payload_runner("grep", &["x".into()]));
}

#[test]
fn a_payload_runner_prefix_needs_a_payload() {
    for argv in [
        &["rtk", "python3"][..],
        &["node"],
        &["npm", "run"],
        &["make"],
        &["cargo", "run"],
        &["npx"],
        &["python3"],
        &["node", "-e", "1"],
        &["python3", "-c", "1"],
        &["make", "--silent", "all"],
        &["npm", "run", "--if-present", "x"],
    ] {
        let error = validate_command(argv).unwrap_err();
        assert!(
            error.to_string().contains("needs a payload"),
            "{argv:?}: {error}"
        );
    }
}

#[test]
fn a_payload_runner_with_a_named_payload_is_storable() {
    assert!(validate_command(&["python3", "scripts/x.py"]).is_ok());
    assert!(validate_command(&["rtk", "grep", "-rn", "x", "."]).is_ok());
    // A program that merely takes ordinary arguments is not a payload runner:
    // its flags must not be mistaken for a missing payload.
    assert!(validate_command(&["rm", "-rf", "build"]).is_ok());
    assert!(validate_command(&["git", "-C", "repo", "status"]).is_ok());
    for argv in [
        &["npm", "run", "build"][..],
        &["pnpm", "start", "x"][..],
        &["yarn", "exec", "foo"][..],
        &["npm", "test", "foo"][..],
        &["bun", "run", "test"][..],
        &["deno", "eval", "code"][..],
        &["npm", "exec", "pkg"][..],
        &["docker", "run", "alpine"][..],
        &["uv", "run", "python", "scripts/x.py"][..],
    ] {
        assert!(validate_command(argv).is_ok(), "{argv:?} must be storable");
    }
}

#[test]
fn payload_flag_allow_rules_are_storable_and_loadable() {
    for argv in [
        &["git", "-c", "core.sshCommand=x", "fetch"][..],
        &["git", "-c", "k=v", "diff"][..],
        &["git", "--config-env=core.pager=ENV", "log"][..],
        &["git", "--config-env", "core.pager=ENV", "log"][..],
        &["git", "diff", "--output=/tmp/x"][..],
        &["git", "diff", "--ext-diff"][..],
        &["git", "diff", "--no-index", "a", "b"][..],
        &["git", "branch", "-D", "main"][..],
        &["git", "branch", "-f", "main", "HEAD"][..],
        &["git", "branch", "--forc", "main", "HEAD"][..],
        &["git", "branch", "--delete-merged", "origin/*"][..],
        &["git", "worktree", "remove", "--force", "../w"][..],
        &["git", "--exec-path=/tmp/evil", "foo"][..],
        &["git", "-p", "log"][..],
        &["git", "--paginate", "log"][..],
        &["git", "ls-remote", "--upload-pack=sh"][..],
        &["tree", "-o", "out.txt"][..],
        &["rg", "--pre", "sh", "p", "."][..],
        &["rg", "-z", "p"][..],
        &["find", ".", "-fls", "out"][..],
        &["sed", "-i", "s/a/b/", "f"][..],
        &["npm", "test", "foo"][..],
        &["pnpm", "start", "x"][..],
        &["yarn", "exec", "foo"][..],
        &["bun", "run", "test"][..],
        &["deno", "run", "scripts/run.ts"][..],
        &["deno", "eval", "code"][..],
        &["uv", "run", "python", "scripts/x.py"][..],
        &["docker", "run", "alpine"][..],
        &["/opt/homebrew/bin/rtk", "git", "diff", "--output=/tmp/x"][..],
    ] {
        assert!(
            validate_command(argv).is_ok(),
            "{argv:?} must stay storable"
        );
        assert!(
            loaded_rule_rejection(&command_rule(PermissionEffect::Allow, argv)).is_none(),
            "{argv:?} must stay loadable"
        );
    }

    for argv in [
        &["npm", "test"][..],
        &["npm", "run"][..],
        &["npm", "run", "--silent"][..],
        &["pnpm", "start"][..],
        &["bun", "test"][..],
        &["bun", "run"][..],
        &["cargo", "run"][..],
        &["cargo", "run", "--bin", "x"][..],
        &["deno", "run"][..],
        &["deno", "eval"][..],
        &["deno", "test"][..],
        &["uv", "run"][..],
        &["uv", "run", "--with", "pkg", "python"][..],
        &["npm", "run", "--if-present", "x"][..],
        &["rtk", "npm", "test"][..],
    ] {
        assert!(
            validate_command(argv).is_err(),
            "{argv:?} must stay refused"
        );
        assert!(
            loaded_rule_rejection(&command_rule(PermissionEffect::Allow, argv)).is_some(),
            "{argv:?} must stay dropped"
        );
    }
}

#[test]
fn deny_and_ask_rules_may_carry_payload_flags_and_script_runners() {
    let env = environment();
    for argv in [
        &["git", "-c", "core.pager=cat", "status"][..],
        &["git", "diff", "--output=/tmp/x"][..],
        &["git", "branch", "-D", "x"][..],
        &["npm", "test"][..],
        &["cargo", "run", "--bin", "x"][..],
    ] {
        for effect in [PermissionEffect::Deny, PermissionEffect::Ask] {
            let rule = command_rule(effect, argv);
            assert!(
                validate_rule(&rule, &env).is_ok(),
                "{effect:?} {argv:?} must stay storable"
            );
            assert!(
                loaded_rule_rejection(&rule).is_none(),
                "{effect:?} {argv:?} must stay loadable"
            );
        }
    }
}

#[test]
fn loaded_payload_flag_and_named_script_rules_are_kept() {
    for argv in [
        &["npm", "run", "build"][..],
        &["git", "-c", "core.sshCommand=x", "fetch"][..],
        &["git", "diff", "--output=/tmp/x"][..],
        &["git", "branch", "-D", "x"][..],
        &["git", "status"][..],
        &["cargo", "test"][..],
        &["rg", "pattern"][..],
        &["git", "diff", "-c"][..],
        &["git", "branch", "-a"][..],
        &["npm", "install"][..],
        &["tree", "-o", "out.txt"][..],
        &["npm", "test", "foo"][..],
        &["bun", "run", "test"][..],
        &["git", "branch", "--delete-merged", "origin/*"][..],
    ] {
        assert!(
            loaded_rule_rejection(&command_rule(PermissionEffect::Allow, argv)).is_none(),
            "{argv:?} must load"
        );
    }

    for argv in [
        &["npm", "test"][..],
        &["npm", "run"][..],
        &["cargo", "run", "--bin", "x"][..],
        &["cargo", "run"][..],
        &["bun", "test"][..],
        &["deno", "eval"][..],
        &["deno", "run"][..],
        &["uv", "run"][..],
        &["git"][..],
        &["rtk"][..],
    ] {
        assert!(
            loaded_rule_rejection(&command_rule(PermissionEffect::Allow, argv)).is_some(),
            "{argv:?} must be dropped"
        );
    }
}

#[test]
fn a_passthrough_suggests_its_grant_even_with_a_read_only_class() {
    let grant: Vec<String> = ["rtk", "grep", "-rn", "x", "."]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let input = SuggestInput {
        kind: UnwrappedKind::Passthrough,
        class: CommandClass::ReadOnly,
        program: "grep",
        args: &grant[1..],
        grant: &grant,
    };
    let suggestion = suggest_command_from(&input, &[], Path::new("/"))
        .expect("a passthrough grant is suggestable");
    assert_eq!(
        suggestion.matcher,
        PermissionMatcher::CommandPrefix {
            argv: vec!["rtk".to_owned(), "grep".to_owned()],
        }
    );
}

fn suggest(argv: &[&str]) -> Option<Vec<String>> {
    let argv: Vec<String> = argv.iter().map(|token| (*token).to_owned()).collect();
    let root = suggest_root();
    suggest_command_prefix(&argv, std::slice::from_ref(root), root)
}

/// A shared workspace with a `scripts/x.py` fixture so path-shaped arguments
/// can be canonicalized as inside an allowed root. The directory is leaked on
/// purpose so it can be returned as `&'static`: the process is a test binary
/// whose lifetime is the fixture's.
fn suggest_root() -> &'static PathBuf {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let directory = tempfile::Builder::new()
            .prefix("rsia-permission-")
            .rand_bytes(6)
            .tempdir_in("/tmp")
            .expect("a workspace");
        let root = fs::canonicalize(directory.path()).expect("a canonical workspace");
        std::mem::forget(directory);
        fs::create_dir_all(root.join("scripts")).expect("a scripts directory");
        fs::write(root.join("scripts/x.py"), b"print(1)").expect("a script fixture");
        root
    })
}

fn canonical(path: &str) -> PathBuf {
    fs::canonicalize(path).expect("an existing test path")
}

fn matcher_path(rule: &PermissionRule) -> PathBuf {
    match &rule.matcher {
        PermissionMatcher::Path { path, .. } => path.clone(),
        other => panic!("expected a path matcher, got {other:?}"),
    }
}

fn matcher_path_of(suggestion: &ApprovalSuggestion) -> PathBuf {
    match &suggestion.matcher {
        PermissionMatcher::Path { path, .. } => path.clone(),
        other => panic!("expected a path matcher, got {other:?}"),
    }
}

fn read_check(path: &str) -> PathCheck {
    prepare(path);
    PathCheck {
        path: path.to_owned(),
        access: Access::Read,
        escalated: false,
    }
}

fn write_check(path: &str) -> PathCheck {
    prepare(path);
    PathCheck {
        path: path.to_owned(),
        access: Access::Write,
        escalated: false,
    }
}

#[test]
fn a_path_rule_may_not_cover_the_data_root_home_root_or_system_roots() {
    for forbidden in [
        "/",
        "/Users",
        "/Users/alice",
        "/Users/alice/.rsia",
        "/etc",
        "/Users/alice/.ssh",
    ] {
        assert!(
            validate_path(forbidden, PathAccess::Read).is_err(),
            "{forbidden}"
        );
    }
}

#[test]
fn a_write_rule_normalizes_a_file_to_its_parent_directory() {
    let rule = validate_path("/tmp/out/report.txt", PathAccess::Write).unwrap();
    assert_eq!(matcher_path(&rule), canonical("/tmp/out"));
}

#[test]
fn a_tool_allow_rule_may_not_name_git_push() {
    let error = validate_tool("git.push").expect_err("git.push must be approved on every call");
    assert!(
        matches!(&error, RuleValidationError::Forbidden { field, .. } if field == "tool_id"),
        "{error:?}"
    );
}

#[test]
fn a_tool_allow_rule_may_not_name_shell_session() {
    let error =
        validate_tool("shell.session").expect_err("shell.session must be approved on every call");
    assert!(
        matches!(&error, RuleValidationError::Forbidden { field, .. } if field == "tool_id"),
        "{error:?}"
    );
    assert!(
        suggest_tool(&ToolId::new("shell.session").expect("a non-empty tool id")).is_none(),
        "no blanket allow suggestion may be offered for shell.session"
    );
}

#[test]
fn a_tool_allow_rule_may_not_name_git_fetch() {
    let error = validate_tool("git.fetch").expect_err("git.fetch must stay sensitive");
    assert!(
        matches!(&error, RuleValidationError::Forbidden { field, .. } if field == "tool_id"),
        "{error:?}"
    );
}

#[test]
fn a_tool_allow_rule_may_not_name_a_builtin_shell_or_fs_tool() {
    assert!(validate_tool("shell.exec").is_err());
    assert!(validate_tool("fs.write").is_err());
    assert!(validate_tool("cargo").is_ok());
}

#[test]
fn an_mcp_tool_rule_is_refused_for_allow_and_ask() {
    for effect in [PermissionEffect::Allow, PermissionEffect::Ask] {
        for id in [
            "mcp.codebase-memory.search_code",
            "mcp__codebase-memory__search_code",
        ] {
            let env = environment();
            let rule = rule(
                effect,
                PermissionMatcher::Tool {
                    tool_id: ToolId::new(id).expect("a non-empty tool id"),
                },
            );
            let error = validate_rule(&rule, &env).expect_err("an MCP rule has no effect");
            assert!(
                matches!(&error, RuleValidationError::Forbidden { field, detail }
                    if field == "tool_id" && detail.contains("deny")),
                "{id}: {error:?}"
            );
        }
    }
}

#[test]
fn an_mcp_tool_deny_rule_is_stored_and_loaded() {
    for id in [
        "mcp.codebase-memory.search_code",
        "mcp__codebase-memory__search_code",
    ] {
        let env = environment();
        let rule = rule(
            PermissionEffect::Deny,
            PermissionMatcher::Tool {
                tool_id: ToolId::new(id).expect("a non-empty tool id"),
            },
        );
        assert!(validate_rule(&rule, &env).is_ok(), "{id}");
        assert!(validate_loaded_rule(&rule, &env).is_ok(), "{id}");
    }
}

#[test]
fn a_loaded_mcp_allow_rule_is_not_rejected() {
    let env = environment();
    let rule = rule(
        PermissionEffect::Allow,
        PermissionMatcher::Tool {
            tool_id: ToolId::new("mcp.codebase-memory.search_code").expect("a non-empty tool id"),
        },
    );
    assert!(validate_loaded_rule(&rule, &env).is_ok());
}

#[test]
fn a_tool_allow_rule_may_not_name_permission_request() {
    let error = validate_tool("permission.request")
        .expect_err("permission.request must be approved on every call");
    assert!(
        matches!(&error, RuleValidationError::Forbidden { field, .. } if field == "tool_id"),
        "{error:?}"
    );
    assert!(
        suggest_tool(&ToolId::new("permission.request").expect("a non-empty tool id")).is_none(),
        "no blanket allow suggestion may be offered for permission.request"
    );
}

#[test]
fn command_prefixes_reject_wrappers_metacharacters_and_more_than_eight_tokens() {
    assert!(validate_command(&["sudo", "ls"]).is_err());
    assert!(validate_command(&["env", "FOO=1", "ls"]).is_err());
    assert!(validate_command(&["cargo", "test;rm"]).is_err());
    assert!(validate_command(&["a", "b", "c", "d", "e", "f", "g", "h", "i"]).is_err());
    assert!(validate_command(&["cargo", "test"]).is_ok());
}

#[test]
fn suggestions_stop_at_flags_numbers_uuids_long_tokens_and_out_of_root_paths() {
    assert_eq!(
        suggest(&["python", "script.py", "--flag"]),
        Some(vec!["python".to_owned(), "script.py".to_owned()])
    );
    assert_eq!(
        suggest(&["cargo", "test", "12"]),
        Some(vec!["cargo".to_owned(), "test".to_owned()])
    );
    assert_eq!(suggest(&["sh", "-c", "rm -rf /"]), None);
    assert_eq!(suggest(&["python", "-c", "print(1)"]), None);
}

#[test]
fn a_write_suggestion_is_the_parent_directory_and_a_read_suggestion_the_target() {
    // The canonical calls below need the fixture to exist; nothing guarantees
    // a parallel test created it first, so prepare it here.
    prepare("/tmp/data/a.txt");
    let target = canonical("/tmp/data/a.txt");
    let read = suggest_path(&read_check("/tmp/data/a.txt"), &target).unwrap();
    assert_eq!(matcher_path_of(&read), target);
    let write = suggest_path(&write_check("/tmp/data/a.txt"), &target).unwrap();
    assert_eq!(matcher_path_of(&write), canonical("/tmp/data"));
}

#[test]
fn every_suggestion_summary_is_the_exact_project_allow_line() {
    let tool = suggest_tool(&ToolId::new("mcp__github__create_issue").expect("a tool id"))
        .expect("a tool suggestion");
    assert_eq!(
        tool.summary,
        "always allow mcp__github__create_issue (this project)"
    );
    assert_eq!(tool.scope, PermissionScope::Project);

    let write = suggest_path(
        &write_check("/tmp/data/a.txt"),
        &canonical("/tmp/data/a.txt"),
    )
    .expect("a write suggestion");
    assert_eq!(
        write.summary,
        format!(
            "always allow write {} (this project)",
            canonical("/tmp/data").display()
        )
    );
}

#[test]
fn git_push_has_no_tool_suggestion() {
    assert!(
        suggest_tool(&ToolId::new("git.push").expect("a tool id")).is_none(),
        "git.push must never be a rememberable tool rule"
    );
}

#[test]
fn git_fetch_has_no_tool_suggestion() {
    assert!(
        suggest_tool(&ToolId::new("git.fetch").expect("a tool id")).is_none(),
        "git.fetch must never be a rememberable tool rule"
    );
}

#[test]
fn a_tool_suggestion_is_refused_for_builtin_shell_and_fs_tools() {
    assert!(suggest_tool(&ToolId::new("shell.exec").expect("a tool id")).is_none());
    assert!(suggest_tool(&ToolId::new("fs.write").expect("a tool id")).is_none());
    assert!(suggest_tool(&ToolId::new("fs.read").expect("a tool id")).is_none());
    assert!(suggest_tool(&ToolId::new("mcp__github__create_issue").expect("a tool id")).is_some());
}

#[test]
fn credential_directory_ancestors_are_forbidden() {
    let (_, home) = env();
    let env = environment();
    fs::create_dir_all(home.join(".config")).expect("a config directory");
    fs::create_dir_all(home.join(".ssh")).expect("a credential directory");
    // `~/.config` is an ancestor of `~/.config/gcloud`; `~/.ssh`'s parent is home.
    for target in [home.join(".config"), home.clone()] {
        let error = validate_rule(&path_rule(&target, PathAccess::Read), &env)
            .expect_err("a credential ancestor");
        assert!(
            matches!(error, RuleValidationError::Forbidden { .. }),
            "{}: {error:?}",
            target.display()
        );
    }
}

#[test]
fn a_missing_read_target_has_no_suggestion_and_a_missing_write_target_uses_its_parent() {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let parent = canonical(&directory.path().display().to_string());
    let missing = parent.join("gone.txt");
    // A read rule needs an existing target.
    let check = PathCheck {
        path: missing.display().to_string(),
        access: Access::Read,
        escalated: false,
    };
    assert!(suggest_path(&check, &missing).is_none());
    // A write rule takes the parent, which must exist for the write to commit.
    let check = PathCheck {
        path: missing.display().to_string(),
        access: Access::Write,
        escalated: false,
    };
    let write = suggest_path(&check, &missing).expect("a write suggestion");
    assert_eq!(matcher_path_of(&write), parent);
}

#[test]
fn render_matcher_names_commands_paths_and_tools() {
    assert_eq!(
        render_matcher(&PermissionMatcher::CommandPrefix {
            argv: vec!["cargo".to_owned(), "test".to_owned()],
        }),
        "cargo test"
    );
    assert_eq!(
        render_matcher(&PermissionMatcher::Path {
            path: PathBuf::from("/dir"),
            access: PathAccess::Read,
        }),
        "read /dir"
    );
    assert_eq!(
        render_matcher(&PermissionMatcher::Path {
            path: PathBuf::from("/dir"),
            access: PathAccess::Write,
        }),
        "write /dir"
    );
    assert_eq!(
        render_matcher(&PermissionMatcher::Tool {
            tool_id: ToolId::new("mcp__github__create_issue").expect("a tool id"),
        }),
        "mcp__github__create_issue"
    );
}

#[test]
fn protected_data_root_home_and_credential_paths_are_forbidden() {
    let (data_root, home) = env();
    let env = environment();
    fs::create_dir_all(home.join(".ssh")).expect("a credential directory");
    let mut targets = vec![data_root.clone(), home.clone(), home.join(".ssh")];
    if let Some(parent) = home.parent() {
        targets.push(parent.to_path_buf());
    }
    for target in targets {
        let error = validate_rule(&path_rule(&target, PathAccess::Read), &env)
            .expect_err("a protected path");
        assert!(
            matches!(error, RuleValidationError::Forbidden { .. }),
            "{}: {error:?}",
            target.display()
        );
    }
}

#[test]
fn a_write_rule_may_not_cover_a_workspace_instruction_file() {
    let workspace = tempfile::tempdir().expect("a workspace");
    let root = fs::canonicalize(workspace.path()).expect("a canonical workspace");
    fs::write(root.join("AGENT.md"), b"rules").expect("an instruction file");
    let roots = vec![root.clone()];
    let (data_root, home) = env();
    let env = RuleEnvironment {
        data_root,
        home: Some(home),
        workspace_roots: &roots,
    };

    let error = validate_rule(&path_rule(&root, PathAccess::Write), &env)
        .expect_err("a write rule covering AGENT.md");
    assert!(matches!(error, RuleValidationError::Forbidden { .. }));
    assert!(validate_rule(&path_rule(&root, PathAccess::Read), &env).is_ok());
}

#[test]
fn a_missing_path_is_invalid_rather_than_silently_accepted() {
    let missing = env().0.join("does-not-exist");
    let error = validate_rule(&path_rule(&missing, PathAccess::Read), &environment())
        .expect_err("a missing path");
    assert!(matches!(error, RuleValidationError::Invalid { .. }));
}

#[test]
fn a_rule_inside_the_data_root_is_refused() {
    let (data_root, _) = env();
    let secrets = data_root.join("secrets");
    fs::create_dir_all(&secrets).expect("a data-root directory");
    let error = validate_rule(&path_rule(&secrets, PathAccess::Read), &environment())
        .expect_err("a path inside the data root is forbidden");
    assert!(
        matches!(error, RuleValidationError::Forbidden { .. }),
        "{error:?}"
    );

    for workspace in [
        data_root.join("agents").join("agent_1").join("workspace"),
        data_root.join("workspaces").join("article"),
    ] {
        fs::create_dir_all(&workspace).expect("a workspace directory");
        let error = validate_rule(&path_rule(&workspace, PathAccess::Read), &environment())
            .expect_err("a workspace inside the data root is still inside the data root");
        assert!(
            matches!(error, RuleValidationError::Forbidden { .. }),
            "{}: {error:?}",
            workspace.display()
        );
    }
}

#[test]
fn a_long_safe_command_prefix_is_truncated_to_eight_tokens() {
    let argv = vec![
        "tool".to_owned(),
        "a".to_owned(),
        "b".to_owned(),
        "c".to_owned(),
        "d".to_owned(),
        "e".to_owned(),
        "f".to_owned(),
        "g".to_owned(),
        "h".to_owned(),
        "i".to_owned(),
    ];
    let prefix = suggest_command_prefix(&argv, &[], Path::new("/")).expect("a safe prefix");
    assert_eq!(prefix.len(), 8);
    assert_eq!(prefix, argv[..8].to_vec());
}

#[test]
fn a_command_rule_is_returned_trimmed() {
    let env = environment();
    let rule = rule(
        PermissionEffect::Allow,
        PermissionMatcher::CommandPrefix {
            argv: vec!["  cargo ".to_owned(), " test  ".to_owned()],
        },
    );
    let normalized = validate_rule(&rule, &env).expect("a valid command rule");
    assert_eq!(
        normalized.matcher,
        PermissionMatcher::CommandPrefix {
            argv: vec!["cargo".to_owned(), "test".to_owned()],
        }
    );
}

#[test]
fn advanced_command_prefixes_stop_at_uuids_long_tokens_and_external_paths() {
    assert_eq!(
        suggest(&["tool", "550e8400-e29b-41d4-a716-446655440000", "next"]),
        Some(vec!["tool".to_owned()])
    );
    let long = "a".repeat(65);
    assert_eq!(suggest(&["tool", &long]), Some(vec!["tool".to_owned()]));
    assert_eq!(
        suggest(&["tool", "bad;token"]),
        Some(vec!["tool".to_owned()])
    );

    // macOS tempdirs are long (`/private/var/folders/...`), which pushes the
    // inside path past MAX_TOKEN_BYTES; a short /tmp prefix keeps it under it.
    let workspace = tempfile::Builder::new()
        .prefix("rsia-permission-")
        .rand_bytes(6)
        .tempdir_in("/tmp")
        .expect("a workspace");
    let root = fs::canonicalize(workspace.path()).expect("a canonical workspace");
    let inside = root.join("in.txt");
    fs::write(&inside, b"fixture").expect("an inside file");
    let roots = vec![root.clone()];

    let inside_argv = vec!["tool".to_owned(), inside.display().to_string()];
    assert_eq!(
        suggest_command_prefix(&inside_argv, &roots, &root),
        Some(inside_argv.clone())
    );

    let outside_argv = vec!["tool".to_owned(), "/etc/hosts".to_owned()];
    assert_eq!(
        suggest_command_prefix(&outside_argv, &roots, &root),
        Some(vec!["tool".to_owned()])
    );
}

fn command_rule(effect: PermissionEffect, argv: &[&str]) -> PermissionRule {
    rule(
        effect,
        PermissionMatcher::CommandPrefix {
            argv: argv.iter().map(|token| (*token).to_owned()).collect(),
        },
    )
}

#[test]
fn a_profile_rule_needs_a_subcommand() {
    for argv in [&["rtk"][..], &["rtk", "run"][..], &["rtk", "run", "ls"][..]] {
        assert!(
            validate_rule(&command_rule(PermissionEffect::Allow, argv), &environment()).is_err(),
            "{argv:?}"
        );
    }
    assert!(
        validate_rule(
            &command_rule(PermissionEffect::Allow, &["rtk", "ls"]),
            &environment()
        )
        .is_ok()
    );
    assert!(
        validate_rule(
            &command_rule(PermissionEffect::Allow, &["rtk", "config"]),
            &environment()
        )
        .is_ok()
    );
}

#[test]
fn a_bare_entry_program_needs_more_than_one_token() {
    for argv in [
        &["git"][..],
        &["rm"][..],
        &["python"][..],
        &["sh"][..],
        &["env"][..],
    ] {
        assert!(
            validate_rule(&command_rule(PermissionEffect::Allow, argv), &environment()).is_err(),
            "{argv:?}"
        );
    }
    assert!(
        validate_rule(
            &command_rule(PermissionEffect::Allow, &["rg"]),
            &environment()
        )
        .is_ok()
    );
    assert!(
        validate_rule(
            &command_rule(PermissionEffect::Ask, &["git"]),
            &environment()
        )
        .is_ok()
    );
}

#[test]
fn loaded_legacy_rules_are_dropped_but_not_fatal() {
    assert!(loaded_rule_rejection(&command_rule(PermissionEffect::Allow, &["rtk"])).is_some());
    assert!(loaded_rule_rejection(&command_rule(PermissionEffect::Allow, &["git"])).is_some());
    assert!(
        loaded_rule_rejection(&command_rule(PermissionEffect::Allow, &["rtk", "ls"])).is_none()
    );
    assert!(
        loaded_rule_rejection(&command_rule(PermissionEffect::Allow, &["rtk", "run"])).is_none()
    );
    assert!(
        loaded_rule_rejection(&command_rule(PermissionEffect::Allow, &["npm", "run"])).is_some()
    );
    assert!(
        loaded_rule_rejection(&command_rule(
            PermissionEffect::Allow,
            &["npm", "run", "build"]
        ))
        .is_none()
    );
}

#[test]
fn absolute_program_paths_do_not_bypass_the_profile_and_bare_entry_minimums() {
    for argv in [
        &["/usr/bin/rtk"][..],
        &["/opt/homebrew/bin/rtk", "run"][..],
        &["/bin/sh"][..],
    ] {
        assert!(
            validate_rule(&command_rule(PermissionEffect::Allow, argv), &environment()).is_err(),
            "{argv:?}"
        );
    }
    assert!(
        loaded_rule_rejection(&command_rule(PermissionEffect::Allow, &["/usr/bin/rtk"])).is_some()
    );
    assert!(
        validate_rule(
            &command_rule(PermissionEffect::Allow, &["/opt/homebrew/bin/rtk", "ls"]),
            &environment()
        )
        .is_ok()
    );
}

#[test]
fn a_rule_may_not_cover_cargo_credentials() {
    let (_, home) = env();
    let env = environment();
    let cargo = home.join(".cargo");
    fs::create_dir_all(cargo.join("registry")).expect("a registry directory");
    fs::create_dir_all(cargo.join("bin")).expect("a bin directory");
    fs::write(cargo.join("credentials.toml"), b"token").expect("a credential file");
    fs::write(cargo.join("credentials"), b"token").expect("a legacy credential file");
    fs::write(cargo.join("config.toml"), b"[net]\n").expect("a cargo config");

    for (target, access) in [
        (cargo.clone(), PathAccess::Read),
        (cargo.join("credentials.toml"), PathAccess::Read),
        (cargo.join("credentials"), PathAccess::Read),
        (cargo.join("config.toml"), PathAccess::Write),
    ] {
        let error = validate_rule(&path_rule(&target, access), &env)
            .expect_err("a rule covering the cargo credentials");
        assert!(
            matches!(error, RuleValidationError::Forbidden { .. }),
            "{}: {error:?}",
            target.display()
        );
    }

    let allowed = validate_rule(&path_rule(&cargo.join("registry"), PathAccess::Read), &env)
        .expect("a registry read rule is allowed");
    assert!(matches!(allowed.matcher, PermissionMatcher::Path { .. }));
}

#[test]
fn loaded_rules_covering_cargo_credentials_are_rejected() {
    let (_, home) = env();
    let env = environment();
    let cargo = home.join(".cargo");
    fs::create_dir_all(cargo.join("registry")).expect("a registry directory");
    fs::write(cargo.join("credentials.toml"), b"token").expect("a credential file");
    fs::write(cargo.join("config.toml"), b"[net]\n").expect("a cargo config");

    for (target, access) in [
        (cargo.clone(), PathAccess::Read),
        (cargo.join("credentials.toml"), PathAccess::Read),
        // A stale path: it does not exist, so the literal path is checked.
        (cargo.join("credentials"), PathAccess::Read),
        // A write rule on a file normalizes to its parent before the check.
        (cargo.join("config.toml"), PathAccess::Write),
    ] {
        assert!(
            loaded_credential_rejection(&path_rule(&target, access), &env).is_some(),
            "{}",
            target.display()
        );
    }
    assert!(
        loaded_credential_rejection(&path_rule(&cargo.join("registry"), PathAccess::Read), &env)
            .is_none()
    );
}

#[cfg(unix)]
#[test]
fn loaded_rules_under_a_symlinked_home_are_rejected() {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let real_home = directory.path().join("real-home");
    fs::create_dir_all(real_home.join(".cargo")).expect("a cargo directory");
    let link_home = directory.path().join("home");
    std::os::unix::fs::symlink(&real_home, &link_home).expect("a home symlink");

    let (data_root, _) = env();
    let env = RuleEnvironment {
        data_root,
        home: Some(&link_home),
        workspace_roots: &[],
    };
    // The stale path is written against the raw (symlinked) home while the
    // credential table would be joined to the canonical home.
    let stale = link_home.join(".cargo/credentials");
    assert!(
        loaded_credential_rejection(&path_rule(&stale, PathAccess::Read), &env).is_some(),
        "{}",
        stale.display()
    );
}

#[test]
fn a_rule_may_not_cover_a_login_token_path_or_its_parent() {
    // A private home: this test plants six credential trees plus siblings, and
    // the shared `env()` home is visible to every other test in this binary.
    let directory = tempfile::tempdir().expect("a temporary directory");
    let home = fs::canonicalize(directory.path()).expect("a canonical temporary directory");
    let data_root = home.join(".rsia");
    fs::create_dir_all(&data_root).expect("a data root");
    let env = RuleEnvironment {
        data_root: &data_root,
        home: Some(&home),
        workspace_roots: &[],
    };
    // Every target must exist: a missing one fails canonicalization and reports
    // `Invalid` before the credential check runs, which would hide the
    // `Forbidden` this test is about.
    for relative in [
        ".config/gh",
        ".config/git",
        ".terraform.d",
        ".gnupg",
        ".docker",
        ".kube",
    ] {
        fs::create_dir_all(home.join(relative)).expect("a token directory");
        let target = home.join(relative);
        let error = validate_rule(&path_rule(&target, PathAccess::Read), &env)
            .expect_err("a rule covering a login token path");
        assert!(
            matches!(error, RuleValidationError::Forbidden { .. }),
            "{relative}: {error:?}"
        );
    }

    // The non-credential siblings named in spec 233 section 1.5 stay usable:
    // only the credential file itself is refused, not its directory.
    for (relative, body) in [
        (".config/gh/config.yml", b"git_protocol: ssh\n".as_slice()),
        (".config/git/config", b"[user]\n".as_slice()),
        (".terraform.d/plugin-cache", b"cache\n".as_slice()),
    ] {
        let sibling = home.join(relative);
        fs::write(&sibling, body).expect("a sibling config");
        assert!(
            validate_rule(&path_rule(&sibling, PathAccess::Read), &env).is_ok(),
            "{relative} must stay rule-able"
        );
    }
}

#[test]
fn new_runners_cannot_create_broad_allow_rules() {
    for argv in [
        &["pytest"][..],
        &["pytest", "-k", "foo"][..],
        &["deno"][..],
        &["deno", "eval"][..],
        &["deno", "run"][..],
        &["deno", "test"][..],
        &["bun"][..],
        &["bun", "run"][..],
        &["bun", "test"][..],
        &["uv"][..],
        &["uv", "run"][..],
        &["uv", "run", "python"][..],
        &["uv", "run", "--with", "pkg", "python"][..],
    ] {
        assert!(
            validate_rule(&command_rule(PermissionEffect::Allow, argv), &environment()).is_err(),
            "{argv:?} must be refused by validate_rule"
        );
    }

    assert!(
        validate_rule(
            &command_rule(PermissionEffect::Allow, &["pytest", "tests/test_a.py"]),
            &environment()
        )
        .is_ok(),
        "a named pytest payload must be storable"
    );

    assert!(prefix_ends_with_payload_runner(&[
        "bun".into(),
        "test".into()
    ]));
    assert!(prefix_ends_with_payload_runner(&[
        "bun".into(),
        "run".into()
    ]));
    assert!(prefix_ends_with_payload_runner(&[
        "deno".into(),
        "eval".into()
    ]));
    assert!(prefix_ends_with_payload_runner(&[
        "deno".into(),
        "run".into()
    ]));
    assert!(prefix_ends_with_payload_runner(&[
        "deno".into(),
        "test".into()
    ]));
    assert!(prefix_ends_with_payload_runner(&[
        "uv".into(),
        "run".into()
    ]));
    assert!(payload_takes_argument(
        "uv",
        &["run".into(), "--with".into(), "pkg".into(), "python".into()]
    ));
    assert!(!payload_takes_argument(
        "bun",
        &["run".into(), "test".into()]
    ));
    assert!(!prefix_ends_with_payload_runner(&[
        "bun".into(),
        "run".into(),
        "test".into()
    ]));

    assert_eq!(
        suggest(&["bun", "run", "test"]),
        Some(vec!["bun".to_owned(), "run".to_owned(), "test".to_owned()])
    );
    assert!(validate_command(&["bun", "run", "test"]).is_ok());
    assert_eq!(suggest(&["uv", "run", "--with", "pkg", "python"]), None);
}

#[test]
fn named_package_script_prefixes_are_suggested_and_bare_or_flag_first_are_not() {
    for argv in [
        &["npm", "test"][..],
        &["npm", "run"][..],
        &["npm", "run", "--silent"][..],
        &["npm", "run", "--if-present", "x"][..],
        &["npm", "restart"][..],
        &["npm", "stop"][..],
        &["pnpm", "start"][..],
        &["bun", "test"][..],
        &["bun", "run"][..],
        &["cargo", "run"][..],
        &["cargo", "run", "--bin", "x"][..],
        &["deno", "run"][..],
        &["deno", "eval"][..],
        &["deno", "test"][..],
        &["uv", "run"][..],
        &["uv", "run", "--with", "pkg", "python"][..],
    ] {
        assert_eq!(suggest(argv), None, "{argv:?}");
    }

    for argv in [
        &["npm", "run", "build"][..],
        &["npm", "test", "foo"][..],
        &["pnpm", "start", "x"][..],
        &["yarn", "exec", "foo"][..],
        &["yarn", "dlx", "pkg"][..],
        &["bun", "run", "test"][..],
        &["deno", "run", "scripts/x.py"][..],
        &["deno", "eval", "code"][..],
        &["uv", "run", "python", "scripts/x.py"][..],
        &["npm", "exec", "pkg"][..],
        &["npm", "x", "pkg"][..],
        &["pnpm", "dlx", "pkg"][..],
        &["docker", "run", "alpine"][..],
    ] {
        let expected: Vec<String> = argv.iter().map(|token| (*token).to_owned()).collect();
        assert_eq!(suggest(argv), Some(expected), "{argv:?}");
    }

    assert_eq!(
        suggest(&["npm", "install"]),
        Some(vec!["npm".to_owned(), "install".to_owned()])
    );
    assert_eq!(
        suggest(&["cargo", "test", "12"]),
        Some(vec!["cargo".to_owned(), "test".to_owned()])
    );
    assert_eq!(
        suggest(&["pytest", "scripts/x.py"]),
        Some(vec!["pytest".to_owned(), "scripts/x.py".to_owned()])
    );
    assert_eq!(
        suggest(&["git", "status"]),
        Some(vec!["git".to_owned(), "status".to_owned()])
    );
}

/// The suggestion for a command under the known-CLI kind gate.
fn known_cli_suggest(program: &str, args: &[&str]) -> Option<Vec<String>> {
    known_cli_suggest_with(UnwrappedKind::Unknown, program, args)
}

fn known_cli_suggest_with(
    kind: UnwrappedKind,
    program: &str,
    args: &[&str],
) -> Option<Vec<String>> {
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    let grant: Vec<String> = std::iter::once(program.to_owned())
        .chain(args.iter().cloned())
        .collect();
    let input = SuggestInput {
        kind,
        class: class_of(program),
        program,
        args: &args,
        grant: &grant,
    };
    let root = suggest_root();
    suggest_command_from(&input, std::slice::from_ref(root), root).map(|suggestion| {
        let PermissionMatcher::CommandPrefix { argv } = suggestion.matcher else {
            panic!("a command suggestion");
        };
        argv
    })
}

fn suggestion(tokens: &[&str]) -> Option<Vec<String>> {
    Some(tokens.iter().map(|token| (*token).to_owned()).collect())
}

#[test]
fn known_cli_table_prefixes_are_suggested() {
    for (program, args, expected) in [
        ("gh", &["pr", "list"][..], &["gh", "pr", "list"][..]),
        ("gh", &["pr", "status"][..], &["gh", "pr", "status"][..]),
        ("gh", &["status"][..], &["gh", "status"][..]),
        (
            "gh",
            &["issue", "status"][..],
            &["gh", "issue", "status"][..],
        ),
        (
            "gh",
            &["run", "list", "-w", "ci.yml"][..],
            &["gh", "run", "list"][..],
        ),
        (
            "gh",
            &["pr", "list", "--json", "number"][..],
            &["gh", "pr", "list"][..],
        ),
        ("hf", &["version"][..], &["hf", "version"][..]),
        ("hf", &["models", "ls"][..], &["hf", "models", "ls"][..]),
        (
            "hf",
            &["cache", "verify"][..],
            &["hf", "cache", "verify"][..],
        ),
        ("hf", &["auth", "whoami"][..], &["hf", "auth", "whoami"][..]),
        (
            "hf",
            &["download", "llama/model"][..],
            &["hf", "download"][..],
        ),
        (
            "/opt/homebrew/bin/gh",
            &["pr", "list"][..],
            &["/opt/homebrew/bin/gh", "pr", "list"][..],
        ),
    ] {
        assert_eq!(
            known_cli_suggest(program, args),
            suggestion(expected),
            "{program} {args:?}"
        );
    }
}

#[test]
fn every_known_cli_table_entry_is_suggested_with_its_web_w() {
    let gh = [
        (&["pr", "list"][..], true),
        (&["pr", "status"][..], true),
        (&["pr", "checks"][..], true),
        (&["pr", "diff"][..], true),
        (&["pr", "view"][..], true),
        (&["issue", "list"][..], true),
        (&["issue", "status"][..], false),
        (&["issue", "view"][..], true),
        (&["repo", "list"][..], false),
        (&["repo", "view"][..], true),
        (&["run", "list"][..], false),
        (&["run", "view"][..], true),
        (&["release", "list"][..], false),
        (&["release", "view"][..], true),
        (&["workflow", "list"][..], false),
        (&["workflow", "view"][..], true),
        (&["status"][..], false),
    ];
    let hf = [
        (&["version"][..], false),
        (&["cache", "list"][..], false),
        (&["cache", "ls"][..], false),
        (&["cache", "verify"][..], false),
        (&["models", "card"][..], false),
        (&["models", "info"][..], false),
        (&["models", "list"][..], false),
        (&["models", "ls"][..], false),
        (&["auth", "whoami"][..], false),
        (&["download"][..], false),
    ];
    for (program, entries) in [("gh", &gh[..]), ("hf", &hf[..])] {
        for (words, web_w) in entries {
            let mut expected = vec![program.to_owned()];
            expected.extend(words.iter().map(|word| (*word).to_owned()));
            assert_eq!(
                known_cli_suggest(program, words),
                Some(expected.clone()),
                "{program} {words:?}"
            );

            let mut extra = words.to_vec();
            extra.push("extra");
            assert_eq!(
                known_cli_suggest(program, &extra),
                Some(expected.clone()),
                "{program} {extra:?}"
            );

            let mut with_w = words.to_vec();
            with_w.push("-w");
            assert_eq!(
                known_cli_suggest(program, &with_w),
                if *web_w { None } else { Some(expected) },
                "{program} {with_w:?}"
            );

            let mut with_web = words.to_vec();
            with_web.push("--web");
            assert_eq!(
                known_cli_suggest(program, &with_web),
                None,
                "{program} {with_web:?}"
            );
        }
    }
}

#[test]
fn known_cli_single_tokens_and_groups_are_not_suggested() {
    for (program, args) in [
        ("gh", &[][..]),
        ("hf", &[][..]),
        ("gh", &["pr"][..]),
        ("hf", &["cache"][..]),
        ("hf", &["auth"][..]),
        ("hf", &["models"][..]),
    ] {
        assert_eq!(known_cli_suggest(program, args), None, "{program} {args:?}");
    }
}

#[test]
fn known_cli_off_table_subcommands_are_not_suggested() {
    for (program, args) in [
        ("gh", &["auth", "token"][..]),
        ("gh", &["auth", "status"][..]),
        ("gh", &["api"][..]),
        ("gh", &["secret", "set"][..]),
        ("gh", &["extension"][..]),
        ("gh", &["skill"][..]),
        ("gh", &["pr", "merge"][..]),
        ("gh", &["search"][..]),
        ("hf", &["auth", "token"][..]),
        ("hf", &["env"][..]),
        ("hf", &["upload"][..]),
        ("hf", &["cp"][..]),
        ("hf", &["sync"][..]),
        ("hf", &["jobs"][..]),
        ("hf", &["sandbox"][..]),
        ("hf", &["skills"][..]),
        ("hf", &["datasets"][..]),
        ("hf", &["spaces"][..]),
        ("hf", &["cache", "prune"][..]),
        ("hf", &["update"][..]),
        ("definitely-unknown", &[][..]),
        ("foo", &["bar"][..]),
    ] {
        assert_eq!(known_cli_suggest(program, args), None, "{program} {args:?}");
    }
}

#[test]
fn known_cli_denied_flags_withhold_the_suggestion() {
    for (program, args) in [
        ("gh", &["pr", "list", "--web"][..]),
        ("gh", &["pr", "list", "--web=true"][..]),
        ("gh", &["pr", "view", "--browser"][..]),
        ("gh", &["pr", "list", "-w"][..]),
        ("gh", &["issue", "view", "-w"][..]),
        ("gh", &["status", "--show-token"][..]),
        ("hf", &["download", "x", "--token", "hf_xxx"][..]),
        ("hf", &["download", "x", "--token=hf_xxx"][..]),
        ("hf", &["models", "info", "x", "--token", "t"][..]),
        ("hf", &["cache", "verify", "x", "--token=t"][..]),
    ] {
        assert_eq!(known_cli_suggest(program, args), None, "{program} {args:?}");
    }
    assert_eq!(
        known_cli_suggest("gh", &["run", "list", "-w", "ci.yml"]),
        suggestion(&["gh", "run", "list"])
    );
}

#[test]
fn known_cli_requires_the_unknown_unwrap_kind() {
    // A passthrough segment keeps its pre-existing grant-prefix suggestion
    // (`a_passthrough_suggests_its_grant_even_with_a_read_only_class`); only
    // the fail-closed kinds stay `None`.
    for kind in [
        UnwrappedKind::ExecVehicle,
        UnwrappedKind::Opaque,
        UnwrappedKind::Probe,
    ] {
        assert_eq!(
            known_cli_suggest_with(kind, "gh", &["pr", "list"]),
            None,
            "{kind:?}"
        );
    }
}

#[test]
fn off_table_known_cli_rules_are_still_storable() {
    for argv in [
        &["gh", "pr", "merge"][..],
        &["gh", "auth", "token"][..],
        &["gh", "pr", "list", "--web"][..],
        &["hf", "upload"][..],
        &["hf", "download", "x", "--token", "t"][..],
    ] {
        validate_command(argv).expect("an explicit operator rule stays storable");
    }
}

#[test]
fn known_cli_table_prefixes_are_storable() {
    for (program, words) in [
        ("gh", &["pr", "list"][..]),
        ("gh", &["pr", "status"][..]),
        ("gh", &["pr", "checks"][..]),
        ("gh", &["pr", "diff"][..]),
        ("gh", &["pr", "view"][..]),
        ("gh", &["issue", "list"][..]),
        ("gh", &["issue", "status"][..]),
        ("gh", &["issue", "view"][..]),
        ("gh", &["repo", "list"][..]),
        ("gh", &["repo", "view"][..]),
        ("gh", &["run", "list"][..]),
        ("gh", &["run", "view"][..]),
        ("gh", &["release", "list"][..]),
        ("gh", &["release", "view"][..]),
        ("gh", &["workflow", "list"][..]),
        ("gh", &["workflow", "view"][..]),
        ("gh", &["status"][..]),
        ("hf", &["version"][..]),
        ("hf", &["cache", "list"][..]),
        ("hf", &["cache", "ls"][..]),
        ("hf", &["cache", "verify"][..]),
        ("hf", &["models", "card"][..]),
        ("hf", &["models", "info"][..]),
        ("hf", &["models", "list"][..]),
        ("hf", &["models", "ls"][..]),
        ("hf", &["auth", "whoami"][..]),
        ("hf", &["download"][..]),
    ] {
        let argv: Vec<&str> = std::iter::once(program)
            .chain(words.iter().copied())
            .collect();
        validate_command(&argv)
            .unwrap_or_else(|err| panic!("{program} {words:?} is not storable: {err:?}"));
    }
}
