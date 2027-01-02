#![allow(dead_code, unused_imports)]
//! Per-verdict approval metadata for `shell.exec` (spec 45.2 §3.6).

use crate::support;

use std::path::PathBuf;
use std::sync::Arc;

use rsia_core::permissions::{
    ClassifiedPath, EffectiveRoots, ExternalDefault, GitNetworkSubcommand, PathClass,
    PermissionDecision, PermissionDefaults, PermissionEffect, PermissionFacts, PermissionMatcher,
    PermissionRule, PermissionScope, PermissionSnapshot, RiskKind, RuleAuthor, SessionMemoryKey,
    ShellGitSessionKey, WorkspaceWriteDefault, evaluate,
};
use rsia_core::tools::policy::{
    Access, ApprovalContext, ApprovalNeed, ApprovalRequestMeta, PathCheck, ToolPolicyHook,
};
use rsia_core::tools::shell::{
    Launch, Plan, RiskFinding, RiskLevel, RiskVerdict, SandboxCapabilities, ShellPolicyHook,
    ShellToolConfig, Unwrapped, UnwrappedKind, approval_meta,
};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{ApprovalPolicy, PermissionRuleId, RootMode, Timestamp, ToolCallId};
use serde_json::json;
use support::policy::turn_context;
use support::shell::{RecordingAudit, RecordingExecutor, fixture, redaction};

fn config() -> (ShellToolConfig, tempfile::TempDir) {
    let fixture = fixture();
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy: fixture.policy,
        cwd: fixture.rw,
        executor: Arc::new(RecordingExecutor::new(b"", b"")),
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(rsia_core::tools::shell::UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        remember_git_session: true,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    (config, fixture.temp)
}

fn call(args: serde_json::Value) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new("shell.exec").expect("a tool id"),
        args,
    )
}

fn context(hook: &ShellPolicyHook, args: serde_json::Value) -> ApprovalContext {
    hook.approval_context(&call(args), &turn_context())
}

fn assert_fail_closed(meta: &ApprovalRequestMeta) {
    assert_eq!(
        (meta.rememberable, meta.rule_resolvable),
        (false, false),
        "a fail-closed verdict may not be remembered or rule-resolved"
    );
    assert!(meta.suggestions.is_empty());
}

fn suggested_argv(meta: &ApprovalRequestMeta) -> Vec<String> {
    assert_eq!(meta.suggestions.len(), 1, "exactly one suggestion");
    let PermissionMatcher::CommandPrefix { argv } = &meta.suggestions[0].matcher else {
        panic!("a shell suggestion is a command prefix");
    };
    argv.clone()
}

fn meta_for(args: serde_json::Value) -> ApprovalRequestMeta {
    let (config, _temp) = config();
    // A suggestable relative path must resolve under an allowed root.
    std::fs::create_dir_all(config.cwd.join("scripts")).expect("a scripts directory");
    std::fs::write(config.cwd.join("scripts/x.py"), b"print(1)").expect("a script fixture");
    let hook = ShellPolicyHook::from_config(&config);
    context(&hook, args).meta
}

fn plan_with_findings(findings: Vec<RiskFinding>, expanded_argv: Option<Vec<String>>) -> Plan {
    Plan {
        launch: Launch::Argv(expanded_argv.clone().unwrap_or_default()),
        cwd: PathBuf::from("/"),
        env: Vec::new(),
        timeout_ms: 1_000,
        verdict: RiskVerdict {
            level: RiskLevel::Confirm,
            findings,
            protected_targets: Vec::new(),
            ruleset: rsia_core::tools::shell::RULESET_V1.to_owned(),
        },
        expanded_argv,
        unwrapped: None,
        paths: Vec::new(),
        destructive_targets: Vec::new(),
        policy_writes: Vec::new(),
    }
}

fn allow_command(argv: &[&str]) -> PermissionRule {
    PermissionRule {
        id: PermissionRuleId::new(),
        effect: PermissionEffect::Allow,
        matcher: PermissionMatcher::CommandPrefix {
            argv: argv.iter().map(|token| (*token).to_owned()).collect(),
        },
        scope: PermissionScope::Project,
        created_at: Timestamp::from_millis(1),
        created_by: RuleAuthor::User,
        source_session: None,
        expires_at: None,
    }
}

#[test]
fn destructive_operator_and_network_verdicts_are_not_rememberable_and_not_rule_resolvable() {
    let (config, _temp) = config();
    let hook = ShellPolicyHook::from_config(&config);

    let destructive = context(&hook, json!({"argv": ["rm", "-rf", "build"]}));
    let ApprovalNeed::Required {
        reason,
        rememberable,
    } = destructive.need
    else {
        panic!("rm must ask")
    };
    assert_eq!(reason.code, "shell_risk");
    assert!(!rememberable);
    assert_fail_closed(&destructive.meta);

    let operator = context(&hook, json!({"command": "definitely-unknown &"}));
    let ApprovalNeed::Required {
        rememberable: operator_rememberable,
        ..
    } = operator.need
    else {
        panic!("a background unknown command must ask")
    };
    assert!(!operator_rememberable);
    assert_fail_closed(&operator.meta);
}

#[test]
fn a_script_interpreter_suggests_its_script_path() {
    assert_eq!(
        suggested_argv(&meta_for(json!({"argv": ["python3", "scripts/x.py"]}))),
        vec!["python3", "scripts/x.py"]
    );
}

#[test]
fn inline_payload_and_payload_runners_have_no_suggestion() {
    for command in [
        json!({"argv": ["python3", "-c", "print(1)"]}),
        json!({"argv": ["node", "-e", "1"]}),
        json!({"argv": ["npm", "run", "--if-present", "x"]}),
        json!({"argv": ["make", "--silent", "all"]}),
        json!({"argv": ["rtk", "run", "python3", "-c", "1"]}),
    ] {
        let meta = meta_for(command.clone());
        assert!(meta.suggestions.is_empty(), "{command}");
        assert!(!meta.rememberable, "{command}");
    }
}

#[test]
fn named_package_script_commands_restore_suggestions() {
    let (config, _temp) = config();
    let hook = ShellPolicyHook::from_config(&config);

    for argv in [
        json!({"argv": ["npm", "test"]}),
        json!({"argv": ["pnpm", "start"]}),
        json!({"argv": ["cargo", "run", "--bin", "x"]}),
        json!({"argv": ["npm", "run", "--silent", "x"]}),
        json!({"argv": ["bun", "test"]}),
        json!({"argv": ["deno", "eval"]}),
        json!({"argv": ["deno", "run"]}),
        json!({"argv": ["uv", "run"]}),
    ] {
        let meta = meta_for(argv.clone());
        assert_fail_closed(&meta);
    }

    for (argv, expected) in [
        (
            json!({"argv": ["npm", "run", "build"]}),
            vec!["npm", "run", "build"],
        ),
        (
            json!({"argv": ["npm", "run", "test"]}),
            vec!["npm", "run", "test"],
        ),
        (
            json!({"argv": ["pnpm", "start", "x"]}),
            vec!["pnpm", "start", "x"],
        ),
        (
            json!({"argv": ["yarn", "exec", "foo"]}),
            vec!["yarn", "exec", "foo"],
        ),
        (
            json!({"argv": ["bun", "run", "test"]}),
            vec!["bun", "run", "test"],
        ),
        (
            json!({"argv": ["npm", "exec", "pkg"]}),
            vec!["npm", "exec", "pkg"],
        ),
    ] {
        let meta = meta_for(argv.clone());
        assert!(!meta.rememberable, "{argv}");
        assert!(meta.rule_resolvable, "{argv}");
        assert_eq!(suggested_argv(&meta), expected, "{argv}");
    }

    for (argv, expected) in [
        (
            json!({"argv": ["uv", "run", "python", "scripts/x.py"]}),
            vec!["uv", "run", "python", "scripts/x.py"],
        ),
        (
            json!({"argv": ["deno", "eval", "code"]}),
            vec!["deno", "eval", "code"],
        ),
    ] {
        let meta = meta_for(argv.clone());
        assert!(meta.rememberable, "{argv}");
        assert!(meta.rule_resolvable, "{argv}");
        assert_eq!(suggested_argv(&meta), expected, "{argv}");
    }

    let meta = meta_for(json!({"argv": ["docker", "run", "alpine"]}));
    assert_eq!(
        (meta.rememberable, meta.rule_resolvable),
        (false, true),
        "docker stays an unknown rule-only row"
    );
    assert!(meta.suggestions.is_empty());

    for command in [
        json!({"argv": ["npm", "run", "build"]}),
        json!({"argv": ["npm", "test"]}),
    ] {
        let context = context(&hook, command.clone());
        assert!(
            matches!(context.need, ApprovalNeed::Required { .. }),
            "{command}"
        );
    }
}

#[test]
fn package_commands_are_rule_resolvable_but_not_rememberable() {
    let (config, _temp) = config();
    let hook = ShellPolicyHook::from_config(&config);

    let package = context(&hook, json!({"argv": ["npm", "install"]}));
    let ApprovalNeed::Required { rememberable, .. } = package.need else {
        panic!("npm install must ask")
    };
    assert!(!rememberable);
    assert!(!package.meta.rememberable);
    assert!(package.meta.rule_resolvable);
    assert_eq!(suggested_argv(&package.meta), vec!["npm", "install"]);

    let named = context(&hook, json!({"argv": ["npm", "run", "test"]}));
    let ApprovalNeed::Required { rememberable, .. } = named.need else {
        panic!("npm run test must ask")
    };
    assert!(!rememberable);
    assert!(!named.meta.rememberable);
    assert!(named.meta.rule_resolvable);
    assert_eq!(suggested_argv(&named.meta), vec!["npm", "run", "test"]);

    let bare = context(&hook, json!({"argv": ["npm", "test"]}));
    assert_eq!(bare.meta, ApprovalRequestMeta::none());
}

#[test]
fn a_legacy_finding_without_a_kind_fails_closed() {
    let finding: RiskFinding =
        serde_json::from_value(json!({"rule_id": "shell.risk.legacy", "reason": "old"}))
            .expect("a legacy finding deserializes");
    assert_eq!(finding.kind, RiskKind::Other);

    let (config, _temp) = config();
    let plan = plan_with_findings(vec![finding], Some(vec!["legacy".to_owned()]));
    let meta = rsia_core::tools::shell::approval_meta(&plan, &config.policy);
    assert!(!meta.rememberable);
    assert!(!meta.rule_resolvable);
    assert!(meta.suggestions.is_empty());
}

#[test]
fn an_mcp_tool_suggests_an_exact_tool_rule_and_a_builtin_fs_tool_suggests_none() {
    let mcp = ToolId::new("mcp__github__create_issue").expect("a tool id");
    let meta = ApprovalRequestMeta::tool_suggestion(&mcp);
    assert!(meta.rememberable);
    assert!(meta.rule_resolvable);
    assert_eq!(meta.suggestions.len(), 1);
    assert!(matches!(
        &meta.suggestions[0].matcher,
        PermissionMatcher::Tool { tool_id } if tool_id == &mcp
    ));

    let builtin = ToolId::new("fs.write").expect("a tool id");
    assert_eq!(
        ApprovalRequestMeta::tool_suggestion(&builtin),
        ApprovalRequestMeta::none()
    );
}

#[test]
fn a_command_prefix_rule_matches_the_hooks_expanded_argv() {
    let (config, _temp) = config();
    let hook = ShellPolicyHook::from_config(&config);
    let context = context(&hook, json!({"argv": ["cargo", "test"]}));
    let expanded = context
        .command
        .clone()
        .expect("the hook publishes the expanded argv");
    assert_eq!(expanded, vec!["cargo".to_owned(), "test".to_owned()]);

    let rule = allow_command(&["cargo", "test"]);
    let snapshot = PermissionSnapshot {
        generation: 1,
        user: Vec::new(),
        project: vec![rule],
        errors: Vec::new(),
        warnings: Vec::new(),
    };
    let defaults = PermissionDefaults {
        workspace_write: WorkspaceWriteDefault::Auto,
        external: ExternalDefault::Ask,
    };
    let tool = ToolId::new("shell.exec").expect("a tool id");

    let with_command = PermissionFacts {
        tool_id: &tool,
        approval_policy: ApprovalPolicy::Ask,
        always_ask: false,
        always_exempt: false,
        hook: &context,
        command: context.command.as_deref(),
        paths: &[],
        force_write: false,
        risk_kinds: &[],
        session_grants: &[],
        workspace_roots: &[],
        require_all_targets: false,
        full_disk_read: false,
    };
    assert!(matches!(
        evaluate(&with_command, &snapshot, defaults),
        PermissionDecision::AllowRule(_)
    ));

    // Without the published argv the same rule can never match.
    let without_command = PermissionFacts {
        command: None,
        full_disk_read: false,
        ..with_command
    };
    assert_eq!(
        evaluate(&without_command, &snapshot, defaults),
        PermissionDecision::FallThrough
    );
}

#[test]
fn a_multi_segment_command_launch_publishes_no_expanded_argv() {
    let (config, _temp) = config();
    let hook = ShellPolicyHook::from_config(&config);
    let context = context(&hook, json!({"command": "printf x | cat"}));
    assert!(context.command.is_none());
}

#[test]
fn projection_and_suggestion_follow_the_single_program_segment() {
    let (config, _temp) = config();
    std::fs::create_dir_all(config.cwd.join("repo")).expect("a repo directory");
    let hook = ShellPolicyHook::from_config(&config);

    let multi = context(&hook, json!({"command": "gh pr list && gh pr view"}));
    assert!(multi.command.is_none());
    assert!(multi.meta.suggestions.is_empty());
    assert!(matches!(multi.need, ApprovalNeed::Required { .. }));
    assert_eq!(
        (multi.meta.rememberable, multi.meta.rule_resolvable),
        (false, true)
    );

    let background = context(&hook, json!({"command": "echo x &"}));
    assert!(background.command.is_none());
    assert_fail_closed(&background.meta);

    let opaque = context(&hook, json!({"command": "case $x in a) ls; esac"}));
    assert!(opaque.command.is_none());
    assert_fail_closed(&opaque.meta);

    let single = context(&hook, json!({"command": "cd repo && gh pr list"}));
    assert_eq!(
        single.command,
        Some(vec!["gh".to_owned(), "pr".to_owned(), "list".to_owned()])
    );
    assert_eq!(
        suggested_argv(&single.meta),
        vec!["gh".to_owned(), "pr".to_owned(), "list".to_owned()]
    );
    assert_eq!(
        (single.meta.rememberable, single.meta.rule_resolvable),
        (false, true)
    );
}

#[test]
fn a_direct_argv_request_keeps_no_paths_and_asks_without_a_kind() {
    // Guard for the fixture: `cwd` is inside the `Rw` root, so `touch` is a
    // bounded write and the hook does not ask.
    let (config, _temp) = config();
    let hook = ShellPolicyHook::from_config(&config);
    let context = context(&hook, json!({"argv": ["touch", "a.txt"]}));
    assert!(matches!(context.need, ApprovalNeed::NotRequired));
    assert_eq!(context.meta, ApprovalRequestMeta::none());
}

#[test]
fn a_shell_context_publishes_the_full_command_for_both_launch_forms() {
    let (config, _temp) = config();
    let hook = ShellPolicyHook::from_config(&config);
    let argv = context(&hook, serde_json::json!({"command": "echo 'hello world'"}));
    assert_eq!(argv.command_display.as_deref(), Some("echo 'hello world'"));

    let shell = context(&hook, serde_json::json!({"command": "echo hi | cat"}));
    assert_eq!(shell.command_display.as_deref(), Some("echo hi | cat"));
}

#[test]
fn exec_vehicle_meta_fails_closed() {
    let (config, _temp) = config();
    let plan = plan_with_findings(
        vec![RiskFinding {
            rule_id: "shell.risk.exec_vehicle".to_owned(),
            reason: "payload".to_owned(),
            kind: RiskKind::ExecVehicle,
        }],
        Some(vec!["rtk".to_owned(), "run".to_owned()]),
    );
    assert_eq!(
        approval_meta(&plan, &config.policy),
        ApprovalRequestMeta::none()
    );
}

#[test]
fn opaque_is_rule_only() {
    let (config, _temp) = config();
    let plan = plan_with_findings(
        vec![RiskFinding {
            rule_id: "shell.risk.opaque".to_owned(),
            reason: "opaque".to_owned(),
            kind: RiskKind::Other,
        }],
        Some(vec!["rtk".to_owned(), "config".to_owned()]),
    );
    let meta = approval_meta(&plan, &config.policy);
    assert_eq!((meta.rememberable, meta.rule_resolvable), (false, true));
    assert!(meta.suggestions.is_empty());
}

#[test]
fn a_passthrough_still_suggests_the_grant_prefix() {
    let (config, _temp) = config();
    let mut plan = plan_with_findings(
        vec![
            RiskFinding {
                rule_id: "shell.risk.passthrough".to_owned(),
                reason: "profile".to_owned(),
                kind: RiskKind::Other,
            },
            RiskFinding {
                rule_id: "shell.risk.interpreter".to_owned(),
                reason: "interpreter".to_owned(),
                kind: RiskKind::Interpreter,
            },
        ],
        Some(vec![
            "rtk".to_owned(),
            "python3".to_owned(),
            "x.py".to_owned(),
        ]),
    );
    plan.unwrapped = Some(Unwrapped {
        chain: vec!["rtk".to_owned()],
        program: "python3".to_owned(),
        raw_program: "rtk".to_owned(),
        args: vec!["x.py".to_owned()],
        grant: vec!["rtk".to_owned(), "python3".to_owned(), "x.py".to_owned()],
        kind: UnwrappedKind::Passthrough,
        forced: None,
        findings: Vec::new(),
    });
    let meta = approval_meta(&plan, &config.policy);
    assert!(meta.rememberable && meta.rule_resolvable);
    assert_eq!(suggested_argv(&meta), vec!["rtk", "python3", "x.py"]);
}

#[test]
fn a_passthrough_unknown_class_has_no_suggestion() {
    let (config, _temp) = config();
    for (program, args) in [("gh", vec!["pr", "list"]), ("definitely-unknown", vec![])] {
        let grant: Vec<String> = std::iter::once("rtk".to_owned())
            .chain(std::iter::once(program.to_owned()))
            .chain(args.iter().map(|arg| (*arg).to_owned()))
            .collect();
        let mut plan = plan_with_findings(
            vec![
                RiskFinding {
                    rule_id: "shell.risk.passthrough".to_owned(),
                    reason: "profile".to_owned(),
                    kind: RiskKind::Other,
                },
                RiskFinding {
                    rule_id: "shell.risk.unknown".to_owned(),
                    reason: "unknown".to_owned(),
                    kind: RiskKind::Unknown,
                },
            ],
            Some(grant.clone()),
        );
        plan.unwrapped = Some(Unwrapped {
            chain: vec!["rtk".to_owned()],
            program: program.to_owned(),
            raw_program: "rtk".to_owned(),
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            grant,
            kind: UnwrappedKind::Passthrough,
            forced: None,
            findings: Vec::new(),
        });
        assert_eq!(
            approval_meta(&plan, &config.policy),
            ApprovalRequestMeta::rule_only(),
            "{program} {args:?}"
        );
    }
}

#[test]
fn an_unavailable_sandbox_never_asks() {
    let (mut config, _temp) = config();
    config.policy.capabilities = SandboxCapabilities::unavailable();
    let hook = ShellPolicyHook::from_config(&config);
    let context = context(&hook, json!({"argv": ["definitely-unknown"]}));
    assert!(matches!(context.need, ApprovalNeed::NotRequired));
    assert_eq!(context.meta, ApprovalRequestMeta::none());
}

#[test]
fn danger_full_access_keeps_unknown_at_confirm_with_rule_only_meta() {
    let (mut config, _temp) = config();
    config.policy.capabilities = SandboxCapabilities::danger_full_access();
    let hook = ShellPolicyHook::from_config(&config);
    let context = context(&hook, json!({"argv": ["definitely-unknown"]}));
    assert!(matches!(context.need, ApprovalNeed::Required { .. }));
    assert_eq!(
        (context.meta.rememberable, context.meta.rule_resolvable),
        (false, true)
    );
}

#[test]
fn a_plan_publishes_its_path_targets_as_absolute_checks() {
    let (config, _temp) = config();
    let hook = ShellPolicyHook::from_config(&config);
    let facts = hook.hook_facts(
        &call(json!({"argv": ["ls", "src"]})),
        &turn_context(),
        &EffectiveRoots {
            workspace: vec![],
            external: vec![],
            one_shot: vec![],
        },
    );
    assert_eq!(facts.paths.len(), 1);
    assert_eq!(
        facts.paths[0].access,
        rsia_core::tools::policy::Access::Read
    );
    assert!(std::path::Path::new(&facts.paths[0].path).is_absolute());
    assert!(facts.paths[0].path.ends_with("src"));
}

#[test]
fn a_copy_publishes_one_read_source_and_one_write_destination() {
    let (config, _temp) = config();
    let hook = ShellPolicyHook::from_config(&config);
    let facts = hook.hook_facts(
        &call(json!({"argv": ["cp", "a", "b"]})),
        &turn_context(),
        &EffectiveRoots {
            workspace: vec![],
            external: vec![],
            one_shot: vec![],
        },
    );
    assert_eq!(facts.paths.len(), 2);
    assert!(
        facts
            .paths
            .iter()
            .any(|check| check.access == rsia_core::tools::policy::Access::Read)
    );
    assert!(
        facts
            .paths
            .iter()
            .any(|check| check.access == rsia_core::tools::policy::Access::Write)
    );
}

#[test]
fn runner_suggestions_require_named_payloads_and_never_blanket_run_or_eval() {
    assert_eq!(
        suggested_argv(&meta_for(json!({"argv": ["pytest", "scripts/x.py"]}))),
        vec!["pytest", "scripts/x.py"]
    );
    for (command, expected) in [
        (
            json!({"argv": ["npm", "run", "test"]}),
            vec!["npm", "run", "test"],
        ),
        (
            json!({"argv": ["deno", "eval", "code"]}),
            vec!["deno", "eval", "code"],
        ),
    ] {
        assert_eq!(suggested_argv(&meta_for(command)), expected);
    }
    for argv in [
        json!({"argv": ["deno", "eval", "console.log(1)"]}),
        json!({"argv": ["deno", "eval"]}),
        json!({"argv": ["deno", "run"]}),
        json!({"argv": ["uv", "run", "--with", "pkg", "python", "scripts/x.py"]}),
        json!({"argv": ["bun", "test"]}),
        json!({"argv": ["npm", "test"]}),
        json!({"argv": ["cargo", "run", "--bin", "x"]}),
    ] {
        let meta = meta_for(argv.clone());
        assert!(meta.suggestions.is_empty(), "{argv}");
    }
}

#[test]
fn git_ssh_url_mutations_fail_closed_while_clone_stays_rule_only() {
    for command in [
        "git remote add x ssh://host/org/repo.git",
        "git config core.sshCommand \"ssh -i /tmp/id_rsa\"",
        "git fetch ssh://host/org/repo.git",
    ] {
        let meta = meta_for(json!({"command": command}));
        assert_eq!(
            (meta.rememberable, meta.rule_resolvable),
            (false, false),
            "{command}"
        );
        assert!(meta.suggestions.is_empty(), "{command}");
    }
    for command in [
        "git clone ssh://git@github.com/org/repo.git",
        "git clone -c core.sshCommand=ssh ssh://git@github.com/org/repo.git",
    ] {
        let meta = meta_for(json!({"command": command}));
        assert_eq!(
            (meta.rememberable, meta.rule_resolvable),
            (false, true),
            "{command}"
        );
        assert!(meta.suggestions.is_empty(), "{command}");
    }
}

#[test]
fn dangerous_payload_flags_fail_closed() {
    for argv in [
        json!({"argv": ["git", "diff", "--output=/tmp/x"]}),
        json!({"argv": ["git", "--exec-path=/tmp/evil", "foo"]}),
        json!({"argv": ["git", "branch", "-D", "main"]}),
        json!({"argv": ["git", "diff", "--no-index", "a", "b"]}),
        json!({"argv": ["git", "branch", "-f", "main", "HEAD"]}),
        json!({"argv": ["git", "branch", "--forc", "main", "HEAD"]}),
        json!({"argv": ["git", "branch", "--delete-merged", "origin/*"]}),
        json!({"argv": ["git", "--config-env=core.pager=ENV", "log"]}),
    ] {
        let meta = meta_for(argv.clone());
        assert_fail_closed(&meta);
    }

    let meta = meta_for(json!({"argv": ["git", "-c", "core.pager=cat", "status"]}));
    assert_fail_closed(&meta);
}

#[test]
fn known_cli_prefixes_are_suggested_without_a() {
    let (config, _temp) = config();
    let hook = ShellPolicyHook::from_config(&config);
    for (argv, expected) in [
        (
            json!({"argv": ["gh", "pr", "list"]}),
            vec!["gh", "pr", "list"],
        ),
        (
            json!({"argv": ["hf", "models", "ls"]}),
            vec!["hf", "models", "ls"],
        ),
        (
            json!({"argv": ["hf", "download", "llama/x", "--local-dir", "models"]}),
            vec!["hf", "download"],
        ),
        (
            json!({"argv": ["gh", "run", "list", "-w", "ci.yml"]}),
            vec!["gh", "run", "list"],
        ),
    ] {
        let context = context(&hook, argv.clone());
        assert!(
            matches!(
                context.need,
                ApprovalNeed::Required {
                    rememberable: false,
                    ..
                }
            ),
            "{argv}"
        );
        assert!(!context.meta.rememberable, "{argv}");
        assert!(context.meta.rule_resolvable, "{argv}");
        assert!(!context.meta.session_rememberable, "{argv}");
        assert_eq!(suggested_argv(&context.meta), expected, "{argv}");
    }
}

#[test]
fn rejected_known_cli_forms_stay_rule_only() {
    let (config, _temp) = config();
    let hook = ShellPolicyHook::from_config(&config);
    for argv in [
        json!({"argv": ["gh", "auth", "token"]}),
        json!({"argv": ["gh", "auth", "status"]}),
        json!({"argv": ["gh", "auth", "status", "--show-token"]}),
        json!({"argv": ["gh", "api"]}),
        json!({"argv": ["gh", "secret", "set"]}),
        json!({"argv": ["gh", "pr", "merge"]}),
        json!({"argv": ["gh", "search"]}),
        json!({"argv": ["hf", "auth", "token"]}),
        json!({"argv": ["hf", "env"]}),
        json!({"argv": ["hf", "upload"]}),
        json!({"argv": ["hf", "jobs"]}),
        json!({"argv": ["hf", "sandbox"]}),
        json!({"argv": ["hf", "skills"]}),
        json!({"argv": ["gh", "pr", "list", "--web"]}),
        json!({"argv": ["gh", "pr", "view", "--browser"]}),
        json!({"argv": ["gh", "pr", "list", "-w"]}),
        json!({"argv": ["hf", "download", "x", "--token", "hf_xxx"]}),
        json!({"argv": ["hf", "models", "info", "x", "--token=t"]}),
    ] {
        let context = context(&hook, argv.clone());
        assert!(
            matches!(
                context.need,
                ApprovalNeed::Required {
                    rememberable: false,
                    ..
                }
            ),
            "{argv}"
        );
        assert_eq!(context.meta, ApprovalRequestMeta::rule_only(), "{argv}");
    }
}

fn host_meta_for(args: serde_json::Value) -> ApprovalRequestMeta {
    let (mut config, _temp) = config();
    config.policy.execution = rsia_core::tools::shell::ExecutionBackend::Host;
    config.policy.capabilities = SandboxCapabilities::host();
    config.execution = rsia_core::tools::shell::ExecutionBackend::Host;
    let hook = ShellPolicyHook::from_config(&config);
    context(&hook, args).meta
}

#[test]
fn host_git_ssh_remotes_fail_closed_while_sandbox_clone_stays_rule_only() {
    for command in [
        "git fetch git@github.com:org/repo.git",
        "git push ssh://git@github.com/org/repo.git main",
        "git clone git@github.com:org/repo.git",
    ] {
        let meta = host_meta_for(json!({"command": command}));
        assert_eq!(
            (
                meta.rememberable,
                meta.rule_resolvable,
                meta.session_rememberable
            ),
            (false, false, false),
            "{command}"
        );
        assert!(meta.suggestions.is_empty(), "{command}");
    }
    let meta = meta_for(json!({"command": "git clone ssh://git@github.com/org/repo.git"}));
    assert_eq!((meta.rememberable, meta.rule_resolvable), (false, true));
}

#[test]
fn an_opaque_script_finding_is_never_rememberable_or_rule_resolvable() {
    let (config, _temp) = config();
    let plan = plan_with_findings(
        vec![RiskFinding {
            rule_id: "shell.risk.opaque_script".to_owned(),
            reason: "opaque shell script".to_owned(),
            kind: RiskKind::Interpreter,
        }],
        Some(vec!["if".to_owned()]),
    );
    let meta = approval_meta(&plan, &config.policy);
    assert_eq!(meta, ApprovalRequestMeta::none());
}

fn session_key(hook: &ShellPolicyHook, command: &str) -> Option<SessionMemoryKey> {
    hook.session_grant_key(&call(json!({ "command": command })), &turn_context(), &[])
}

fn git_key(repo: PathBuf, subcommand: GitNetworkSubcommand) -> Option<SessionMemoryKey> {
    Some(SessionMemoryKey::ShellGit(ShellGitSessionKey {
        tool_id: ToolId::new("shell.exec").expect("a tool id"),
        repo,
        subcommand,
    }))
}

#[test]
fn git_fetch_and_pull_derive_a_session_memory_key() {
    let (config, _temp) = config();
    let repo = std::fs::canonicalize(&config.cwd).expect("the fixture cwd");
    let hook = ShellPolicyHook::from_config(&config);
    for line in [
        "git fetch",
        "git fetch origin",
        "git fetch origin main",
        "git fetch origin main:tmp",
        "git --prune fetch origin",
        "git fetch --prune origin --tags",
    ] {
        assert_eq!(
            session_key(&hook, line),
            git_key(repo.clone(), GitNetworkSubcommand::Fetch),
            "{line}"
        );
    }
    assert_eq!(
        session_key(&hook, "git pull --rebase"),
        git_key(repo.clone(), GitNetworkSubcommand::Pull)
    );
    // The `-C` retarget folds into the canonical repository, so it is the
    // same key as the same call made from that repository.
    let absolute = format!("git -C {} fetch origin", repo.display());
    assert_eq!(
        session_key(&hook, &absolute),
        git_key(repo.clone(), GitNetworkSubcommand::Fetch)
    );
    assert_eq!(
        session_key(&hook, "git -C . fetch origin"),
        git_key(repo, GitNetworkSubcommand::Fetch)
    );
}

#[test]
fn git_forms_outside_the_session_memory_key_fail_closed() {
    let (config, _temp) = config();
    let hook = ShellPolicyHook::from_config(&config);
    for line in [
        "git push origin",
        "git clone https://host/x",
        "git clean -fd",
        "git restore .",
        "git checkout main",
        "git config user.name x",
        "git remote set-url origin https://host/x",
        "git status",
        "git -c core.sshCommand=x fetch origin",
        "git --config-env=core.sshCommand=SSH fetch origin",
        "GIT_SSH_COMMAND=x git fetch origin",
        "GIT_CONFIG_COUNT=1 git fetch origin",
        "git fetch https://host/x",
        "git fetch /abs/path",
        "git pull ../sib",
        "git fetch .",
        "git fetch origin && git log",
        "git fetch origin ; git log",
        "git fetch origin &",
        "echo hi && git fetch origin",
        "sh -c 'git fetch origin'",
    ] {
        // None of these is a git network session-memory key (spec 314.1
        // AC-3). Since spec 302 a one-segment form may still derive an
        // exact-call key; whether that key is remembered is the gate's
        // decision (spec 302 §2.1 item 4), not the hook's.
        assert!(
            !matches!(
                session_key(&hook, line),
                Some(SessionMemoryKey::ShellGit(_))
            ),
            "{line} must not derive a git session-memory key"
        );
    }
    // A line that is not one program segment, or an opaque script, derives no
    // key of either kind (spec 302 §2.1 item 2). `sh -c '<script>'` is one
    // program segment whose argv carries the script, so it may derive an
    // exact-call key; the assertion above holds it to no git key.
    for line in [
        "git fetch origin && git log",
        "git fetch origin ; git log",
        "git fetch origin &",
        "echo hi && git fetch origin",
        "echo ( b )",
    ] {
        assert_eq!(session_key(&hook, line), None, "{line}");
    }
}

#[test]
fn a_disabled_or_cron_hook_derives_no_session_memory_key() {
    let (mut disabled, _temp) = config();
    disabled.remember_git_session = false;
    let hook = ShellPolicyHook::from_config(&disabled);
    // The switch turns the git memory off; a one-segment form may still
    // derive an exact-call key, which the gate rejects for a git network
    // subcommand (spec 302 §2.1 item 4).
    assert!(!matches!(
        session_key(&hook, "git fetch origin"),
        Some(SessionMemoryKey::ShellGit(_))
    ));
    let (mut cron, _temp) = config();
    cron.origin = rsia_core::tools::shell::ShellOrigin::Cron;
    let hook = ShellPolicyHook::from_config(&cron);
    assert_eq!(session_key(&hook, "git fetch origin"), None);
}

fn exact_classified(
    canonical: &std::path::Path,
    access: Access,
    class: PathClass,
    escalated: bool,
) -> ClassifiedPath {
    ClassifiedPath {
        check: PathCheck {
            path: canonical.display().to_string(),
            access,
            escalated,
        },
        canonical: canonical.to_path_buf(),
        class,
    }
}

fn exact_key(
    hook: &ShellPolicyHook,
    command: &str,
    classified: &[ClassifiedPath],
) -> Option<SessionMemoryKey> {
    hook.session_grant_key(
        &call(json!({ "command": command })),
        &turn_context(),
        classified,
    )
}

/// AC-2 (key side): the exact-call key is the frozen argv, the canonical
/// effective cwd, and the classified path targets (spec 302 §2.1 items 1-2).
#[test]
fn an_exact_session_key_is_the_argv_cwd_and_targets() {
    let (config, temp) = config();
    let cwd = std::fs::canonicalize(&config.cwd).expect("the fixture cwd");
    let hook = ShellPolicyHook::from_config(&config);
    let external = exact_classified(
        std::path::Path::new("/ext/a"),
        Access::Read,
        PathClass::External,
        false,
    );
    let inside = exact_classified(
        &cwd.join("a"),
        Access::Write,
        PathClass::Workspace {
            root: cwd.clone(),
            mode: RootMode::Rw,
        },
        false,
    );
    let one = [external.clone()];

    let exact = exact_key(&hook, "gh api repos/foo/bar", &one);
    let Some(SessionMemoryKey::ShellExact(key)) = &exact else {
        panic!("an unknown one-segment program derives an exact key: {exact:?}");
    };
    assert_eq!(key.argv, ["gh", "api", "repos/foo/bar"]);
    assert_eq!(key.cwd, cwd);
    assert_eq!(key.targets.len(), 1);
    assert_eq!(exact, exact_key(&hook, "gh api repos/foo/bar", &one));

    // Every fact the key names is part of its identity.
    assert_ne!(
        exact,
        exact_key(&hook, "gh api repos/foo/baz", &one),
        "argv"
    );
    let moved = exact_classified(
        std::path::Path::new("/ext/b"),
        Access::Read,
        PathClass::External,
        false,
    );
    assert_ne!(
        exact,
        exact_key(&hook, "gh api repos/foo/bar", &[moved]),
        "target canonical"
    );
    let widened = exact_classified(
        std::path::Path::new("/ext/a"),
        Access::Read,
        PathClass::Workspace {
            root: cwd.clone(),
            mode: RootMode::Rw,
        },
        false,
    );
    assert_ne!(
        exact,
        exact_key(&hook, "gh api repos/foo/bar", &[widened]),
        "target class"
    );
    let write = exact_classified(
        std::path::Path::new("/ext/a"),
        Access::Write,
        PathClass::External,
        false,
    );
    assert_ne!(
        exact,
        exact_key(&hook, "gh api repos/foo/bar", &[write]),
        "target access"
    );
    let escalated = exact_classified(
        std::path::Path::new("/ext/a"),
        Access::Read,
        PathClass::External,
        true,
    );
    assert_ne!(
        exact,
        exact_key(&hook, "gh api repos/foo/bar", &[escalated]),
        "target escalation"
    );
    assert_ne!(
        exact,
        exact_key(
            &hook,
            "gh api repos/foo/bar",
            &[external.clone(), inside.clone()]
        ),
        "targets"
    );

    // Targets are a set: order and repeats do not change the key.
    assert_eq!(
        exact_key(
            &hook,
            "gh api repos/foo/bar",
            &[inside.clone(), external.clone(), external.clone()]
        ),
        exact_key(
            &hook,
            "gh api repos/foo/bar",
            &[external.clone(), inside.clone()]
        ),
    );

    // A different effective cwd is a different key.
    std::fs::create_dir_all(cwd.join("sub")).expect("a subdirectory");
    let mut moved_config = config.clone();
    moved_config.cwd = cwd.join("sub");
    let moved_hook = ShellPolicyHook::from_config(&moved_config);
    assert_ne!(
        exact,
        exact_key(&moved_hook, "gh api repos/foo/bar", &one),
        "cwd"
    );
    // The key holds the canonical effective cwd, so a symlinked spelling of
    // the same directory is the same call (spec 302 §2.1 item 2).
    let link = temp.path().join("cwd-link");
    std::os::unix::fs::symlink(&cwd, &link).expect("a symlink to the workspace");
    let mut linked_config = config.clone();
    linked_config.cwd = link;
    let linked_hook = ShellPolicyHook::from_config(&linked_config);
    assert_eq!(exact_key(&linked_hook, "gh api repos/foo/bar", &one), exact);

    // One program segment with no background `&` only.
    for line in ["gh api repos/foo/bar && echo hi", "gh api repos/foo/bar &"] {
        assert_eq!(exact_key(&hook, line, &one), None, "{line}");
    }
    // An opaque script has no grant projection to key on (spec 338 C4).
    assert_eq!(exact_key(&hook, "echo ( b )", &one), None, "opaque script");
    // `sh -c '<script>'` is one program segment whose argv carries the script,
    // so it derives a key that changes with the script.
    let wrapped = exact_key(&hook, "sh -c 'gh api repos/foo/bar'", &one);
    assert!(wrapped.is_some());
    assert_ne!(
        wrapped,
        exact_key(&hook, "sh -c 'gh api repos/foo/baz'", &one)
    );
}

#[test]
fn a_cron_call_derives_no_exact_session_key() {
    let (mut cron, _temp) = config();
    cron.origin = rsia_core::tools::shell::ShellOrigin::Cron;
    let hook = ShellPolicyHook::from_config(&cron);
    assert_eq!(exact_key(&hook, "gh api repos/foo/bar", &[]), None);
}
