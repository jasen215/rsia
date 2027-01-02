#![allow(dead_code, unused_imports)]
//! Parsing the entry subcommands (spec 41 §2).

use std::path::Path;

use rsia_cli::cli::{
    self, Command, ConfigCommand, DaemonCommand, OutputMode, ProviderCommand, ServiceCommand,
    SessionCommand, SkillsCommand,
};
use rsia_client::permissions::PermissionsRequest;
use rsia_protocol::{AgentId, PermissionEffect, PermissionMatcherView, PermissionScope};

fn parse(words: &str) -> Result<Command, cli::UsageError> {
    cli::parse_args(words.split_whitespace().map(str::to_string))
}

#[test]
fn parses_the_entry_commands() {
    assert!(
        matches!(parse("ask hello world --json"), Ok(Command::Ask { words, connection, .. })
        if words == ["hello", "world"] && connection.output.mode == OutputMode::Json)
    );
    assert!(matches!(
        parse("chat --root /srv"),
        Ok(Command::Chat { .. })
    ));
    assert!(matches!(parse("status --json"), Ok(Command::Status { .. })));
    assert!(matches!(
        parse("doctor --plain"),
        Ok(Command::Doctor { .. })
    ));
    assert!(matches!(
        parse("config path"),
        Ok(Command::Config {
            command: Some(ConfigCommand::Path),
            ..
        })
    ));
    assert!(matches!(
        parse("provider test --model m"),
        Ok(Command::Provider { command: ProviderCommand::Test { model, .. }, .. })
            if model == ["m"]
    ));
}

#[test]
fn no_start_is_carried_on_every_entry_command() {
    assert!(matches!(
        parse("tui --no-start"),
        Ok(Command::Tui { connection }) if connection.no_start
    ));
    assert!(matches!(
        parse("chat --no-start"),
        Ok(Command::Chat { connection }) if connection.no_start
    ));
    assert!(matches!(
        parse("--no-start"),
        Ok(Command::Tui { connection }) if connection.no_start
    ));
    assert!(matches!(
        parse("--no-start permissions list"),
        Ok(Command::Permissions { .. })
    ));
}

#[test]
fn parses_daemon_and_service_commands() {
    assert!(matches!(
        parse("daemon run --foreground"),
        Ok(Command::Daemon {
            command: DaemonCommand::Run { foreground: 1 },
            ..
        })
    ));
    assert!(matches!(
        parse("daemon stop --force"),
        Ok(Command::Daemon {
            command: DaemonCommand::Stop { force: 1 },
            ..
        })
    ));
    assert!(matches!(
        parse("daemon restart"),
        Ok(Command::Daemon {
            command: DaemonCommand::Restart,
            ..
        })
    ));
    assert_eq!(
        parse("daemon restart --socket /tmp/x")
            .unwrap_err()
            .exit_code(),
        2
    );
    assert!(matches!(
        parse("daemon gc --dry-run"),
        Ok(Command::Daemon {
            command: DaemonCommand::Gc { dry_run: 1 },
            ..
        })
    ));
    assert!(matches!(
        parse("service install --force"),
        Ok(Command::Service {
            command: ServiceCommand::Install { force: 1, .. },
            ..
        })
    ));
    assert!(matches!(
        parse("service uninstall"),
        Ok(Command::Service {
            command: ServiceCommand::Uninstall,
            ..
        })
    ));
    assert!(matches!(
        parse("service start"),
        Ok(Command::Service {
            command: ServiceCommand::Start,
            ..
        })
    ));
}

#[test]
fn daemon_run_requires_foreground() {
    let error = parse("daemon run").unwrap_err();
    assert_eq!(error.to_string(), "usage: rsia daemon run --foreground");
}

#[test]
fn system_and_user_services_are_exclusive() {
    let error = parse("service install --user --system").unwrap_err();
    assert_eq!(
        error.to_string(),
        "--user and --system cannot be used together"
    );
}

#[test]
fn parses_every_session_subcommand() {
    assert!(matches!(
        parse("session list --all --cursor c"),
        Ok(Command::Session { command: Some(SessionCommand::List { all: 1, cursor, .. }), .. })
            if cursor == ["c"]
    ));
    assert!(matches!(
        parse("session attach 01JCE7Y8Z6QK4M2N8V3T5B9X1B --from-seq 4"),
        Ok(Command::Session { command: Some(SessionCommand::Attach { from_seq, .. }), .. })
            if from_seq == [4]
    ));
    assert!(matches!(
        parse("session rm 01JCE7Y8Z6QK4M2N8V3T5B9X1B"),
        Ok(Command::Session {
            command: Some(SessionCommand::Rm { .. }),
            ..
        })
    ));
    assert!(matches!(
        parse("session restore 01JCE7Y8Z6QK4M2N8V3T5B9X1B"),
        Ok(Command::Session {
            command: Some(SessionCommand::Restore { .. }),
            ..
        })
    ));
}

#[test]
fn session_attach_defaults_to_seq_one() {
    let Ok(Command::Session {
        command: Some(command),
        ..
    }) = parse("session attach 01JCE7Y8Z6QK4M2N8V3T5B9X1B")
    else {
        panic!("attach parses");
    };
    assert_eq!(command.start_sequence(), 1);
}

#[test]
fn no_arguments_is_tui_and_missing_prompt_is_usage() {
    assert!(matches!(parse(""), Ok(Command::Tui { .. })));
    assert_eq!(parse("ask").unwrap_err().exit_code(), 2);
}

#[test]
fn ndjson_is_only_accepted_by_streaming_commands() {
    assert!(matches!(parse("ask hi --ndjson"), Ok(Command::Ask { .. })));
    assert!(parse("session attach 01JCE7Y8Z6QK4M2N8V3T5B9X1B --ndjson").is_ok());
    assert_eq!(parse("status --ndjson").unwrap_err().exit_code(), 2);
}

#[test]
fn ask_accepts_stream_and_no_stream() {
    assert!(matches!(
        parse("ask hi"),
        Ok(Command::Ask {
            stream: 0,
            no_stream: 0,
            ..
        })
    ));
    assert!(matches!(
        parse("ask hi --stream"),
        Ok(Command::Ask { stream: 1, .. })
    ));
    assert!(matches!(
        parse("ask hi --no-stream"),
        Ok(Command::Ask { no_stream: 1, .. })
    ));
    assert_eq!(
        parse("ask hi --stream --no-stream")
            .unwrap_err()
            .exit_code(),
        2
    );
    assert_eq!(parse("ask hi --json --stream").unwrap_err().exit_code(), 2);
    assert_eq!(
        parse("ask hi --ndjson --no-stream")
            .unwrap_err()
            .exit_code(),
        2
    );
}

#[test]
fn permissions_parses_a_tool_rule() {
    assert!(matches!(
        parse("permissions add --tool mcp.codebase-memory.get_architecture --effect ask"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Add {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Ask,
                matcher: PermissionMatcherView::Tool { tool_id },
            },
            ..
        }) if tool_id == "mcp.codebase-memory.get_architecture"
    ));
    for text in [
        "permissions add --tool mcp.x.*",
        "permissions add --tool fs_read --allow-path /tmp",
        "permissions add --tool fs_read -- cargo test",
        "permissions add --tool fs_read --write",
    ] {
        assert_eq!(parse(text).unwrap_err().exit_code(), 2, "{text}");
    }
}

#[test]
fn permissions_confirm_parses() {
    assert!(matches!(
        parse("permissions confirm"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Confirm,
            ..
        })
    ));
    assert!(matches!(
        parse("permissions confirm --json"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Confirm,
            connection,
        }) if connection.output.mode == OutputMode::Json
    ));
    for text in [
        "permissions confirm extra",
        "permissions confirm --scope user",
    ] {
        assert_eq!(parse(text).unwrap_err().exit_code(), 2, "{text}");
    }
}

#[test]
fn entry_parses_the_suggest_verb_into_the_shared_request() {
    assert!(matches!(
        parse("permissions suggest --days 7 --min-count 2 --limit 5"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Suggest {
                days: Some(7),
                min_count: Some(2),
                limit: Some(5),
            },
            ..
        })
    ));
    assert!(matches!(
        parse("permissions suggest --json"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Suggest {
                days: None,
                min_count: None,
                limit: None,
            },
            connection,
        }) if connection.output.mode == OutputMode::Json
    ));
    for text in [
        "permissions suggest --scope project",
        "permissions suggest --days abc",
        "permissions suggest --days",
    ] {
        assert_eq!(parse(text).unwrap_err().exit_code(), 2, "{text}");
    }
}

#[test]
fn permissions_parses_every_rule_request() {
    assert!(matches!(
        parse("permissions list"),
        Ok(Command::Permissions {
            request: PermissionsRequest::List {
                scope: None,
                session: None,
            },
            ..
        })
    ));
    assert!(matches!(
        parse("permissions list --scope user"),
        Ok(Command::Permissions {
            request: PermissionsRequest::List {
                scope: Some(PermissionScope::User),
                session: None,
            },
            ..
        })
    ));
    // The default layer is project and the default effect is allow.
    assert!(matches!(
        parse("permissions add -- cargo test"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Add {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::CommandPrefix { argv },
            },
            ..
        }) if argv == ["cargo", "test"]
    ));
    assert!(matches!(
        parse("permissions add -- cargo test --release"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Add { matcher, .. },
            ..
        }) if matcher
            == PermissionMatcherView::CommandPrefix {
                argv: vec!["cargo".into(), "test".into(), "--release".into()]
            }
    ));
    assert!(matches!(
        parse("permissions add --allow-path /tmp/x --scope user"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Add {
                scope: PermissionScope::User,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::Path { path, access },
            },
            ..
        }) if path == "/tmp/x" && access == rsia_protocol::PathAccess::Read
    ));
    assert!(matches!(
        parse("permissions add --allow-path /tmp/x --write --effect deny"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Add {
                effect: PermissionEffect::Deny,
                matcher: PermissionMatcherView::Path { access, .. },
                ..
            },
            ..
        }) if access == rsia_protocol::PathAccess::Write
    ));
    assert!(matches!(
        parse("permissions revoke last"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Revoke {
                rule_id: None,
                scope: Some(PermissionScope::Project),
                all: false,
                session: None,
                grant_id: None,
            },
            ..
        })
    ));
    assert!(matches!(
        parse("permissions revoke --all --scope user"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Revoke {
                all: true,
                scope: Some(PermissionScope::User),
                ..
            },
            ..
        })
    ));
    assert_eq!(
        parse("permissions revoke --all").unwrap_err().exit_code(),
        2
    );
}

#[test]
fn a_command_rule_without_the_boundary_is_a_usage_error() {
    let error = parse("permissions add cargo test").unwrap_err();
    assert_eq!(error.exit_code(), 2);
    assert!(error.to_string().starts_with("usage: rsia permissions"));
    assert!(error.to_string().contains("-- <words...>"));
}

#[test]
fn a_path_rule_rejects_the_boundary() {
    assert_eq!(
        parse("permissions add --allow-path /tmp -- cargo x")
            .unwrap_err()
            .exit_code(),
        2
    );
}

#[test]
fn the_old_approvals_command_is_rejected_with_a_hint() {
    let error = parse("approvals list").unwrap_err();
    assert_eq!(error.exit_code(), 2);
    assert_eq!(
        error.to_string(),
        "unknown command: approvals; use permissions"
    );
}

#[test]
fn the_old_approvals_help_is_rejected_with_a_hint() {
    assert_eq!(
        parse("approvals --help").unwrap_err().to_string(),
        "unknown command: approvals; use permissions"
    );
}

#[test]
fn globals_before_the_boundary_are_cli_flags_and_after_it_are_rule_words() {
    // AC-1: a global prefix before `permissions` reaches the command.
    assert!(matches!(
        parse("--root /srv permissions add -- cargo test --release"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Add {
                matcher: PermissionMatcherView::CommandPrefix { argv },
                ..
            },
            connection,
        }) if connection.root.as_deref() == Some(std::path::Path::new("/srv"))
            && argv == ["cargo", "test", "--release"]
    ));
    // Shared flags are parsed before the subcommand.
    assert!(matches!(
        parse("permissions --json list"),
        Ok(Command::Permissions { connection, .. })
            if connection.output.mode == OutputMode::Json
    ));
    assert!(matches!(
        parse("permissions --plain revoke last"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Revoke { .. },
            connection,
        }) if connection.output.mode == OutputMode::Plain
    ));
    // Shared flags also work after the subcommand.
    assert!(matches!(
        parse("permissions list --json"),
        Ok(Command::Permissions { connection, .. })
            if connection.output.mode == OutputMode::Json
    ));
    // A global between the verb and the boundary belongs to the CLI.
    assert!(matches!(
        parse("permissions add --root /srv -- cargo test --json"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Add {
                matcher: PermissionMatcherView::CommandPrefix { argv },
                ..
            },
            connection,
        }) if connection.root.as_deref() == Some(std::path::Path::new("/srv"))
            && argv == ["cargo", "test", "--json"]
    ));
    // After the boundary `--json` is rule text; the output mode stays Text.
    assert!(matches!(
        parse("permissions add -- cargo test --json"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Add {
                matcher: PermissionMatcherView::CommandPrefix { argv },
                ..
            },
            connection,
        }) if connection.output.mode == OutputMode::Text
            && argv == ["cargo", "test", "--json"]
    ));
    // NDJSON is still rejected for a one-shot command, before or after.
    assert_eq!(
        parse("permissions --ndjson list").unwrap_err().exit_code(),
        2
    );
    assert_eq!(
        parse("permissions list --ndjson").unwrap_err().exit_code(),
        2
    );
}

#[test]
fn a_help_word_in_a_value_or_after_the_boundary_is_not_a_help_request() {
    assert!(matches!(
        parse("permissions add --allow-path --help"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Add {
                matcher: PermissionMatcherView::Path { path, .. },
                ..
            },
            ..
        }) if path == "--help"
    ));
    assert_eq!(
        parse("permissions list --scope --help")
            .unwrap_err()
            .exit_code(),
        2
    );
    assert!(matches!(
        parse("permissions add -- cargo --help"),
        Ok(Command::Permissions {
            request: PermissionsRequest::Add {
                matcher: PermissionMatcherView::CommandPrefix { argv },
                ..
            },
            ..
        }) if argv == ["cargo", "--help"]
    ));
}

#[test]
fn ask_parses_read_only_and_read_write_add_dirs() {
    let Ok(Command::Ask { add_dirs, .. }) = parse("ask hi --add-dir /tmp/x --add-dir /tmp/y:rw")
    else {
        panic!("ask with --add-dir parses");
    };
    assert_eq!(add_dirs.len(), 2);
    assert_eq!(add_dirs[0].path, "/tmp/x");
    assert!(!add_dirs[0].write);
    assert_eq!(add_dirs[1].path, "/tmp/y");
    assert!(add_dirs[1].write);
}

/// An explicit `:ro` names the same read-only root a bare path does.
///
/// Without this, `--add-dir /x:ro` reached the daemon as the directory
/// literally named `/x:ro`, which does not exist, so the turn was refused with
/// `invalid params` — a message that names neither the flag nor the mode.
#[test]
fn ask_parses_an_explicit_read_only_add_dir_suffix() {
    let Ok(Command::Ask { add_dirs, .. }) = parse("ask hi --add-dir /tmp/x:ro") else {
        panic!("ask with --add-dir /tmp/x:ro parses");
    };
    assert_eq!(add_dirs.len(), 1);
    assert_eq!(add_dirs[0].path, "/tmp/x");
    assert!(!add_dirs[0].write);

    // Only the trailing suffix is a mode; an earlier colon stays in the path.
    let Ok(Command::Ask { add_dirs, .. }) = parse("ask hi --add-dir /tmp/a:b:rw") else {
        panic!("a colon inside the path is kept");
    };
    assert_eq!(add_dirs[0].path, "/tmp/a:b");
    assert!(add_dirs[0].write);
}

#[test]
fn parses_provider_login_and_logout() {
    assert!(matches!(
        parse("provider login main"),
        Ok(Command::Provider {
            command: ProviderCommand::Login { provider_id, device: 0 },
            ..
        }) if provider_id == "main"
    ));
    assert!(matches!(
        parse("provider login main --device"),
        Ok(Command::Provider {
            command: ProviderCommand::Login {
                provider_id,
                device: 1
            },
            ..
        }) if provider_id == "main"
    ));
    assert!(matches!(
        parse("provider logout main"),
        Ok(Command::Provider {
            command: ProviderCommand::Logout { provider_id },
            ..
        }) if provider_id == "main"
    ));
    assert_eq!(
        parse("provider login main --ndjson")
            .unwrap_err()
            .exit_code(),
        2
    );
}

#[test]
fn init_parses_every_flag() {
    let command = parse(
        "init --non-interactive --force \
         --provider moonshot --model kimi-k2.7-code-highspeed \
         --base-url https://api.moonshot.cn/v1 \
         --secret-ref keychain:k \
         --workspace-root /tmp/project --agent-name Scout --agent-id scout --root /tmp/data",
    )
    .expect("parse");
    let Command::Init { options } = command else {
        panic!("expected init");
    };
    assert!(options.non_interactive == 1 && options.force == 1);
    assert_eq!(options.provider, ["moonshot"]);
    assert_eq!(options.model, ["kimi-k2.7-code-highspeed"]);
    assert_eq!(options.base_url, ["https://api.moonshot.cn/v1"]);
    assert_eq!(options.secret_ref, ["keychain:k"]);
    assert_eq!(options.workspace, [Path::new("/tmp/project")]);
    assert!(options.connection.workspace.is_none());
    assert_eq!(options.agent_name, ["Scout"]);
    assert_eq!(options.agent_id.first().map(AgentId::as_str), Some("scout"));
    assert_eq!(
        options.connection.root.as_deref(),
        Some(Path::new("/tmp/data"))
    );
}

#[test]
fn init_workspace_is_the_shared_session_selector() {
    let Command::Init { options } = parse("init --workspace project").expect("parse") else {
        panic!("expected init");
    };
    assert!(options.workspace.is_empty());
    assert_eq!(options.connection.workspace.as_deref(), Some("project"));
}

#[test]
fn init_rejects_a_repeated_flag() {
    assert!(parse("init --force --force").is_err());
    assert!(parse("init --agent-id scout --agent-id scout").is_err());
}

#[test]
fn init_parses_check_no_secret_and_preset() {
    let Ok(Command::Init { options }) = parse("init --check --no-secret --preset minimal") else {
        panic!("expected init");
    };
    assert!(options.check == 1);
    assert!(options.no_secret == 1);
    assert_eq!(options.preset, ["minimal"]);
    assert!(options.force == 0);
}

#[test]
fn init_rejects_secret_ref_with_no_secret() {
    let error = parse("init --no-secret --secret-ref keychain:k").expect_err("must reject");
    assert!(error.to_string().contains("--no-secret"));
}

#[test]
fn tui_is_a_known_subcommand() {
    assert!(matches!(parse("tui"), Ok(Command::Tui { .. })));
    // The TUI cannot honour a machine output mode.
    assert_eq!(parse("tui --json").unwrap_err().exit_code(), 2);
    assert_eq!(parse("tui --plain").unwrap_err().exit_code(), 2);
    assert_eq!(parse("tui --ndjson").unwrap_err().exit_code(), 2);
}

#[test]
fn skills_list_parses_and_rejects_everything_else() {
    assert!(matches!(
        cli::parse_args(["skills", "list"].map(String::from)).unwrap(),
        Command::Skills {
            command: Some(SkillsCommand::List),
            ..
        }
    ));
    assert!(cli::parse_args(["skills"].map(String::from)).is_err());
    assert!(cli::parse_args(["skills", "list", "--json"].map(String::from)).is_err());
}

#[test]
fn a_bare_run_with_machine_output_is_refused_for_tui() {
    for words in ["--json", "--ndjson", "--plain"] {
        let error = parse(words).unwrap_err();
        assert_eq!(error.exit_code(), 2, "{words}");
        assert_eq!(
            error.to_string(),
            "--json, --ndjson, and --plain are not supported for tui",
            "{words}"
        );
    }
    assert!(parse("chat --ndjson").is_err());
}

#[test]
fn a_help_flag_after_a_value_flag_is_that_flag_value() {
    assert!(matches!(
        parse("--root --help"),
        Ok(Command::Tui { connection })
            if connection.root.as_deref() == Some(Path::new("--help"))
    ));
}

#[test]
fn global_flags_are_accepted_before_a_subcommand() {
    assert!(matches!(
        parse("--verbose chat"),
        Ok(Command::Chat { connection }) if connection.output.verbose
    ));
    assert!(matches!(
        parse("--verbose ask hello"),
        Ok(Command::Ask { words, connection, .. })
            if words == ["hello"] && connection.output.verbose
    ));
    assert!(matches!(
        parse("--socket /tmp/rsia-test.sock status"),
        Ok(Command::Status { connection })
            if connection.socket.as_deref() == Some(Path::new("/tmp/rsia-test.sock"))
    ));
    assert!(matches!(
        parse("--json status"),
        Ok(Command::Status { connection }) if connection.output.mode == OutputMode::Json
    ));
}

#[test]
fn a_global_flag_before_and_after_a_subcommand_are_equivalent() {
    for words in ["--verbose status", "status --verbose"] {
        assert!(
            matches!(
                parse(words),
                Ok(Command::Status { connection }) if connection.output.verbose
            ),
            "{words}"
        );
    }
    for words in ["--root /srv status", "status --root /srv"] {
        assert!(
            matches!(
                parse(words),
                Ok(Command::Status { connection })
                    if connection.root.as_deref() == Some(Path::new("/srv"))
            ),
            "{words}"
        );
    }
}

#[test]
fn a_bare_run_with_only_flags_opens_the_tui() {
    assert!(matches!(parse(""), Ok(Command::Tui { .. })));
    for words in ["--verbose", "--quiet", "--no-color"] {
        assert!(matches!(parse(words), Ok(Command::Tui { .. })), "{words}");
    }
    assert!(matches!(
        parse("--verbose"),
        Ok(Command::Tui { connection }) if connection.output.verbose
    ));
}

#[test]
fn a_boundary_after_a_value_flag_is_not_a_help_request() {
    // A boundary is never a flag value, so this is a usage error, not `--help`.
    let error = parse("permissions add --allow-path -- --help").unwrap_err();
    assert_eq!(error.exit_code(), 2);
    assert!(error.to_string().starts_with("usage: rsia permissions"));
}

#[test]
fn approvals_is_a_hint_and_permissions_after_a_global_flag_is_a_usage_error() {
    assert_eq!(
        parse("approvals x").unwrap_err().to_string(),
        "unknown command: approvals; use permissions"
    );
    let error = parse("--verbose permissions add x").unwrap_err();
    assert_eq!(error.exit_code(), 2);
    assert!(error.to_string().starts_with("usage: rsia permissions"));
    assert!(error.to_string().contains("-- <words...>"));
}

#[test]
fn a_flag_prefix_does_not_accept_the_separator() {
    assert_eq!(
        parse("ask -- x").unwrap_err().to_string(),
        "unknown argument: --"
    );
}
