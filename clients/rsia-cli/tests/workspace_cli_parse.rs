#![allow(dead_code, unused_imports)]
//! Parsing for `rsia workspace`, `rsia trust`, and `rsia write-auth` (spec 40 §4, spec 280).

use rsia_protocol::RootMode;

use std::path::{Path, PathBuf};

use rsia_cli::cli::{
    AuthorizationLifetimeArg, Command, GlobalArgs, OutputFlags, OutputMode, ProviderCommand,
    TrustCommand, WorkspaceCommand, WriteAuthCommand, parse_args, parse_mode,
};
use rsia_protocol::WorkspaceTrust;

fn parse(line: &str) -> Result<Command, rsia_cli::cli::UsageError> {
    parse_args(line.split_whitespace().map(str::to_string))
}

fn words(line: &str) -> Vec<String> {
    line.split_whitespace().map(str::to_string).collect()
}

#[test]
fn parses_every_workspace_subcommand() {
    assert_eq!(
        parse_args(words("workspace list --json --root /srv/rsia")),
        Ok(Command::Workspace(WorkspaceCommand::List {
            current: false,
            json: true,
            connection: GlobalArgs {
                socket: None,
                root: Some("/srv/rsia".into()),
                workspace: None,
                output: OutputFlags {
                    mode: OutputMode::Json,
                    no_color: true,
                    ..OutputFlags::default()
                },
                ..GlobalArgs::default()
            },
        }))
    );
    assert!(matches!(
        parse("workspace add /w/proj"),
        Ok(Command::Workspace(WorkspaceCommand::Add {
            path,
            name: None,
            ..
        })) if path == Path::new("/w/proj")
    ));
    assert!(matches!(
        parse("workspace add /w/proj --name my-project"),
        Ok(Command::Workspace(WorkspaceCommand::Add {
            path,
            name: Some(name),
            ..
        })) if path == Path::new("/w/proj") && name == "my-project"
    ));
    assert!(matches!(
        parse("workspace remove proj"),
        Ok(Command::Workspace(WorkspaceCommand::Remove { handle, .. })) if handle == "proj"
    ));
    assert!(matches!(
        parse("workspace reorder proj other"),
        Ok(Command::Workspace(WorkspaceCommand::Reorder { handles, .. })) if handles == ["proj", "other"]
    ));
    assert!(matches!(
        parse("workspace rename proj renamed"),
        Ok(Command::Workspace(WorkspaceCommand::Rename { handle, new_name, .. }))
            if handle == "proj" && new_name == "renamed"
    ));
}

#[test]
fn removed_workspace_subcommands_and_add_flags_exit_2_with_replacement_hints() {
    let cases = [
        ("workspace update proj --mode ro", "workspace rename"),
        ("workspace authorize proj --for session", "write-auth grant"),
        ("workspace write-authorization proj", "write-auth status"),
        ("workspace revoke-write proj", "write-auth revoke"),
        ("workspace add /w/proj --to other", "--add-dir"),
        ("workspace add /w/proj --id my-project", "--name"),
        ("workspace add /w/proj --mode ro", "--add-dir"),
        ("workspace add /w/proj --trust trusted", "rsia trust"),
    ];
    for (line, expected_hint) in cases {
        let error = parse(line).unwrap_err();
        assert_eq!(error.exit_code(), 2, "{line}");
        assert!(
            error.to_string().contains(expected_hint),
            "{line} -> {error}"
        );
    }
}

#[test]
fn workspace_help_lists_only_five_subcommands() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["workspace", "--help"])
        .output()
        .expect("spawn rsia");
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8_lossy(&output.stdout);
    for expected in ["list", "add", "remove", "reorder", "rename"] {
        assert!(text.contains(expected), "missing {expected} in:\n{text}");
    }
    for removed in ["update", "authorize", "write-authorization", "revoke-write"] {
        assert!(!text.contains(removed), "unexpected {removed} in:\n{text}");
    }
}

#[test]
fn parses_trust_commands_and_default_status() {
    assert!(matches!(
        parse("trust"),
        Ok(Command::Trust(TrustCommand::Status { handle: None, .. }))
    ));
    assert!(matches!(
        parse("trust /w/proj"),
        Ok(Command::Trust(TrustCommand::Status { handle: Some(h), .. })) if h == "/w/proj"
    ));
    assert!(matches!(
        parse("trust status proj --json"),
        Ok(Command::Trust(TrustCommand::Status {
            handle: Some(h),
            json: true,
            ..
        })) if h == "proj"
    ));
    assert!(matches!(
        parse("trust trusted /w/proj"),
        Ok(Command::Trust(TrustCommand::Set {
            trust: WorkspaceTrust::Trusted,
            handle: Some(h),
            ..
        })) if h == "/w/proj"
    ));
    assert!(matches!(
        parse("trust untrusted proj"),
        Ok(Command::Trust(TrustCommand::Set {
            trust: WorkspaceTrust::Untrusted,
            handle: Some(h),
            ..
        })) if h == "proj"
    ));
    assert_eq!(parse("trust status a b").unwrap_err().exit_code(), 2);
}

#[test]
fn parses_write_auth_commands_and_preserves_lifetime_rules() {
    assert!(matches!(
        parse("write-auth grant proj --for session"),
        Ok(Command::WriteAuth(WriteAuthCommand::Grant {
            handle: Some(h),
            lifetime: AuthorizationLifetimeArg::Session,
            expires_in_seconds: None,
            session: None,
            ..
        })) if h == "proj"
    ));
    assert!(matches!(
        parse("write-auth grant proj --for workspace"),
        Ok(Command::WriteAuth(WriteAuthCommand::Grant {
            lifetime: AuthorizationLifetimeArg::Workspace,
            expires_in_seconds: Some(604_800),
            ..
        }))
    ));
    assert!(matches!(
        parse("write-auth grant proj --for workspace --expires-in 30d"),
        Ok(Command::WriteAuth(WriteAuthCommand::Grant {
            expires_in_seconds: Some(2_592_000),
            ..
        }))
    ));
    assert!(matches!(
        parse("write-auth status proj --session 01JCE7Y8Z6QK4M2N8V3T5B9X1B"),
        Ok(Command::WriteAuth(WriteAuthCommand::Status {
            handle: Some(h),
            session: Some(s),
            ..
        })) if h == "proj" && s == "01JCE7Y8Z6QK4M2N8V3T5B9X1B"
    ));
    assert!(matches!(
        parse("write-auth revoke proj"),
        Ok(Command::WriteAuth(WriteAuthCommand::Revoke {
            handle: Some(h),
            session: None,
            ..
        })) if h == "proj"
    ));
    let conflict =
        parse("write-auth grant proj --for workspace --session 01JCE7Y8Z6QK4M2N8V3T5B9X1B")
            .unwrap_err();
    assert_eq!(conflict.exit_code(), 2);
    assert!(
        conflict
            .to_string()
            .contains("--session is only valid with --for session")
    );
    assert!(parse("write-auth grant proj --for workspace --expires-in 0").is_err());
    assert!(parse("write-auth grant proj --for workspace --expires-in 31d").is_err());
    assert!(parse("write-auth grant proj --for session --expires-in 1d").is_err());
}

#[test]
fn parses_both_root_modes() {
    assert_eq!(parse_mode("ro").unwrap(), RootMode::Ro);
    assert_eq!(parse_mode("read_write").unwrap(), RootMode::Rw);
    assert_eq!(parse_mode("sideways").unwrap_err().exit_code(), 2);
}

#[test]
fn rejects_socket_and_root_together() {
    let error = parse("workspace list --socket /s --root /r").unwrap_err();
    assert_eq!(error.exit_code(), 2);
}

#[test]
fn requires_both_rename_arguments() {
    assert_eq!(parse("workspace rename proj").unwrap_err().exit_code(), 2);
}

#[test]
fn still_parses_provider_test() {
    assert!(matches!(
        parse("provider test --model m"),
        Ok(Command::Provider { command: ProviderCommand::Test { model, .. }, .. })
            if model == ["m"]
    ));
}

#[test]
fn parses_the_workspace_flag() {
    assert!(matches!(
        parse("workspace list --current --workspace proj"),
        Ok(Command::Workspace(WorkspaceCommand::List { current: true, connection: GlobalArgs { workspace: Some(handle), .. }, .. })) if handle == "proj"
    ));
}

#[test]
fn root_selects_the_socket_under_it() {
    let connection = GlobalArgs {
        socket: None,
        root: Some("/srv/rsia".into()),
        workspace: None,
        ..GlobalArgs::default()
    };
    assert_eq!(
        connection.socket().unwrap(),
        PathBuf::from("/srv/rsia/run/rsia.sock")
    );
    assert_eq!(connection.data_root().unwrap(), PathBuf::from("/srv/rsia"));
}

#[test]
fn rejects_repeated_flags_and_empty_reorder() {
    assert_eq!(
        parse("workspace list --current --current")
            .unwrap_err()
            .exit_code(),
        2
    );
    assert_eq!(parse("workspace reorder").unwrap_err().exit_code(), 2);
}
