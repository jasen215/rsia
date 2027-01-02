#![allow(dead_code, unused_imports)]
//! `rsia --help`, `<command> --help`, and `rsia help`: clap's declaration,
//! stdout, exit 0.
//!
//! Help must not need a daemon: every test here runs without one, and the
//! socket in the help tests does not exist.

#![cfg(unix)]

use std::process::Output;

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

fn run(args: &[&str]) -> Output {
    std::process::Command::new(BIN)
        .args(args)
        .output()
        .expect("spawn rsia")
}

/// Run a help request that must succeed and print nothing on stderr.
fn help(args: &[&str]) -> String {
    let output = run(args);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{args:?} stderr: {}",
        stderr(&output)
    );
    assert!(
        output.stderr.is_empty(),
        "{args:?} wrote to stderr: {}",
        stderr(&output)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn help_prints_every_command_and_exits_zero() {
    let text = help(&["--help"]);
    assert!(
        text.starts_with("rsia - local-first agent client"),
        "{text}"
    );
    assert!(text.contains("Usage: rsia [OPTIONS] [COMMAND]"), "{text}");
    assert!(text.contains("Commands:"), "{text}");
    assert!(text.contains("Options:"), "{text}");
    // A listed command is a line that starts with two spaces and the name.
    for command in ROOT_COMMANDS {
        assert!(
            text.contains(&format!("\n  {command}")),
            "missing {command} in:\n{text}"
        );
    }
    assert!(
        text.contains("\n  help"),
        "missing the built-in help row in:\n{text}"
    );
    assert!(text.contains("--approval <ask|deny|allow>"), "{text}");
    assert!(text.contains("--no-start"), "{text}");
}

#[test]
fn short_help_is_the_short_form() {
    let short = help(&["-h"]);
    let long = help(&["--help"]);
    assert!(short.contains("Usage: rsia"), "{short}");
    assert!(
        long.contains("Run without a command to open the TUI"),
        "{long}"
    );
    assert!(
        !short.contains("Run without a command to open the TUI"),
        "{short}"
    );
}

#[test]
fn chat_help_names_the_chat_command() {
    let text = help(&["chat", "--help"]);
    assert!(text.contains("Usage: rsia chat"), "{text}");
}

#[test]
fn the_help_subcommand_prints_top_level_and_topic_help() {
    let top = help(&["help"]);
    assert!(top.contains("Usage: rsia"), "{top}");
    let chat = help(&["help", "chat"]);
    assert!(chat.contains("Usage: rsia chat"), "{chat}");
    let permissions = help(&["help", "permissions"]);
    assert!(
        permissions.contains("Usage: rsia permissions"),
        "{permissions}"
    );
    let add = help(&["help", "permissions", "add"]);
    assert!(add.contains("Usage: rsia permissions add"), "{add}");
    assert!(add.contains("--effect deny"), "{add}");
}

#[test]
fn an_error_before_help_wins() {
    let output = run(&["--badflag", "--help"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let text = stderr(&output);
    assert!(text.starts_with("error: "), "{text}");
    assert!(
        text.contains("unexpected argument '--badflag' found"),
        "{text}"
    );
    assert!(
        text.contains("For more information, try '--help'."),
        "{text}"
    );
}

#[test]
fn help_lists_the_builtin_help_and_version_flags() {
    let text = help(&["--help"]);
    assert!(text.contains("-h, --help"), "{text}");
    assert!(text.contains("-V, --version"), "{text}");
}

#[test]
fn every_command_help_names_itself() {
    // Each root command needs its own help topic; a missing one would render
    // the top-level page instead, whose usage line is `Usage: rsia`.
    for command in ROOT_COMMANDS {
        let text = help(&[command, "--help"]);
        assert!(
            text.contains(&format!("Usage: rsia {command}")),
            "{command} rendered:\n{text}"
        );
    }
}

#[test]
fn a_subcommand_help_names_that_command() {
    let text = help(&["workspace", "add", "--help"]);
    assert!(text.contains("Usage: rsia workspace add"), "{text}");
    assert!(text.contains("--name"), "{text}");
    assert!(!text.contains("--marker"), "{text}");
}

#[test]
fn help_is_rendered_from_the_declaration() {
    // The retired hand-written text used lowercase headings and a
    // "Shared flags are listed by" footer.
    let text = help(&["workspace", "add", "--help"]);
    assert!(text.contains("Options:"), "{text}");
    assert!(!text.contains("Shared flags are listed by"), "{text}");
}

#[test]
fn cron_help_lists_the_ten_subcommands() {
    let text = help(&["cron", "--help"]);
    // `clap` prints the about line before the usage line for a long help.
    assert!(text.contains("Usage: rsia cron"), "{text}");
    for subcommand in [
        "list", "add", "show", "edit", "pause", "resume", "remove", "run", "runs", "status",
    ] {
        assert!(
            text.lines()
                .any(|line| line.trim_start().starts_with(&format!("{subcommand} "))),
            "missing a {subcommand} row in:\n{text}"
        );
    }
}

#[test]
fn cron_add_help_documents_the_rule_and_delivery_flags() {
    let text = help(&["cron", "add", "--help"]);
    assert!(text.contains("Usage: rsia cron add"), "{text}");
    for flag in [
        "--title",
        "--prompt",
        "--command",
        "--output-format",
        "--timeout-seconds",
        "--kind",
        "--none",
        "--session",
        "--at",
        "--in",
        "--every",
        "--daily",
        "--weekly",
        "--cron",
        "--tz",
        "--isolated",
        "--channel",
        "--chat",
        "--bot",
        "--paused",
    ] {
        assert!(text.contains(flag), "missing {flag} in:\n{text}");
    }
}

#[test]
fn cron_list_and_edit_help_document_the_restored_flags() {
    let list = help(&["cron", "list", "--help"]);
    assert!(list.contains("--kind"), "{list}");
    let edit = help(&["cron", "edit", "--help"]);
    for flag in [
        "--command",
        "--output-format",
        "--timeout-seconds",
        "--kind",
    ] {
        assert!(edit.contains(flag), "missing {flag} in:\n{edit}");
    }
}

#[test]
fn agent_create_help_documents_personal() {
    let text = help(&["agent", "create", "--help"]);
    assert!(text.contains("Usage: rsia agent create"), "{text}");
    assert!(text.contains("Omitting --bind-workspace"), "{text}");
    assert!(text.contains("--bind-workspace <id|name|path>"), "{text}");
    assert!(text.contains("--personal"), "{text}");
    assert!(
        text.contains("cannot be combined with --bind-workspace"),
        "{text}"
    );
    assert!(!text.contains("--workspace <id|name|path>"), "{text}");
}

#[test]
fn init_help_names_the_workspace_root_flag() {
    let text = help(&["init", "--help"]);
    assert!(text.contains("--workspace-root <path>"), "{text}");
    assert!(!text.contains("--workspace <path>"), "{text}");
    assert!(!text.contains("not the shared workspace name"), "{text}");
}

#[test]
fn workspace_help_names_the_workspace_root_flag() {
    let text = help(&["workspace", "rename", "--help"]);
    assert!(text.contains("Usage: rsia workspace rename"), "{text}");
    assert!(text.contains("new-name"), "{text}");
    assert!(!text.contains("--data-root"), "{text}");
}

#[test]
fn top_help_keeps_the_shared_names() {
    let text = help(&["--help"]);
    assert!(text.contains("--root <path>"), "{text}");
    assert!(text.contains("--workspace <name>"), "{text}");
    assert!(!text.contains("--workspace-root"), "{text}");
    assert!(!text.contains("--bind-workspace"), "{text}");
    assert!(!text.contains("--data-root"), "{text}");
}

#[test]
fn help_does_not_connect_to_the_daemon() {
    let text = help(&[
        "ask",
        "hello",
        "--socket",
        "/nonexistent/rsia-help-test.sock",
        "--help",
    ]);
    assert!(text.contains("Usage: rsia ask"), "{text}");
}

#[test]
fn permissions_help_names_the_cli_command() {
    let text = help(&["permissions", "--help"]);
    assert!(text.contains("Usage: rsia permissions"), "{text}");
    assert!(
        text.contains("list")
            && text.contains("add")
            && text.contains("revoke")
            && text.contains("suggest")
            && text.contains("confirm"),
        "{text}"
    );
}

#[test]
fn permissions_add_help_documents_the_boundary() {
    let text = help(&["permissions", "add", "--help"]);
    assert!(text.contains("-- <words>"), "{text}");
    assert!(text.contains("--allow-path <path>"), "{text}");
    assert!(text.contains("--tool <tool_id>"), "{text}");
    assert!(text.contains("--write"), "{text}");
    assert!(text.contains("--effect <allow|ask|deny>"), "{text}");
    assert!(!text.contains("--allow-command"), "{text}");
}

#[test]
fn permissions_help_matches_the_parser_grammar() {
    // The declaration is render-only; `rsia-client` parses the same command for
    // the CLI and the TUI. A flag renamed on one side only would otherwise show
    // up in help as a flag nobody accepts.
    let grammar = rsia_client::permissions::USAGE_ARGS;
    assert!(grammar.contains("add [--scope project|user] [--effect allow|ask|deny] -- <words...>"));
    assert!(grammar.contains("--tool <tool_id>"));
    assert!(help(&["permissions", "add", "--help"]).contains("-- <words>"));
    assert!(help(&["permissions", "add", "--help"]).contains("--tool <tool_id>"));
    for (subcommand, flags) in [
        (
            "add",
            &["--allow-path", "--write", "--effect", "--scope", "--tool"][..],
        ),
        ("list", &["--scope", "--session"][..]),
        ("revoke", &["--all", "--scope", "--session"][..]),
        ("suggest", &["--days", "--min-count", "--limit"][..]),
    ] {
        let text = help(&["permissions", subcommand, "--help"]);
        for flag in flags {
            assert!(grammar.contains(flag), "{flag} is not in {grammar}");
            assert!(text.contains(flag), "{flag} is not in:\n{text}");
        }
    }
}

#[test]
fn ask_help_documents_add_dir() {
    let text = help(&["ask", "--help"]);
    assert!(text.contains("--add-dir <path>"), "{text}");
    assert!(text.contains(":rw"), "{text}");
}

#[test]
fn permissions_usage_names_the_cli_not_the_tui() {
    let output = run(&["permissions"]);
    assert_eq!(output.status.code(), Some(2));
    let text = stderr(&output);
    assert!(text.starts_with("usage: rsia permissions"), "{text}");
    assert!(!text.contains("/permissions"), "{text}");
}

#[test]
fn approvals_help_is_an_unknown_command() {
    let output = run(&["approvals", "--help"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("unknown command: approvals; use permissions"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn approvals_is_an_unknown_command_with_a_hint() {
    let output = run(&["approvals", "list"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("unknown command: approvals; use permissions"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn help_does_not_list_the_sandbox_bridge() {
    let text = help(&["--help"]);
    assert!(!text.contains("__sandbox-bridge"), "{text}");
}

/// Every command the top-level help lists.
const ROOT_COMMANDS: [&str; 19] = [
    "init",
    "ask",
    "chat",
    "tui",
    "status",
    "doctor",
    "session",
    "workspace",
    "agent",
    "provider",
    "config",
    "skills",
    "permissions",
    "channel",
    "cron",
    "goal",
    "daemon",
    "service",
    "mcp",
];

#[test]
fn root_help_lists_commands_in_the_declared_order() {
    let text = help(&["--help"]);
    let mut lines = text.lines().skip_while(|line| *line != "Commands:").skip(1);
    let mut commands = Vec::new();
    for line in lines.by_ref() {
        if line.trim().is_empty() {
            break;
        }
        commands.push(line.split_whitespace().next().expect("a command name"));
    }
    assert_eq!(
        commands,
        [
            "init",
            "ask",
            "chat",
            "tui",
            "status",
            "doctor",
            "session",
            "workspace",
            "agent",
            "trust",
            "provider",
            "config",
            "skills",
            "channel",
            "cron",
            "goal",
            "daemon",
            "service",
            "mcp",
            "permissions",
            "help",
        ]
    );
}

#[test]
fn doctor_help_explains_statuses_and_exit_codes() {
    let raw = help(&["doctor", "--help"]);
    let text = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    for needle in [
        "ok",
        "warn",
        "fail",
        "unavailable",
        "exits 1",
        "exits 3",
        "otherwise 0",
        "copyable",
    ] {
        assert!(text.contains(needle), "missing {needle} in:\n{raw}");
    }
}
