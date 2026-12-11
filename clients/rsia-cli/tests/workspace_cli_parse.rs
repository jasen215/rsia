//! Parsing for `rsia workspace ...` (spec 40 §4).

use std::path::{Path, PathBuf};

use rsia_cli::cli::{
    AuthorizationLifetimeArg, Command, GlobalArgs, OutputFlags, OutputMode, ProviderCommand,
    WorkspaceCommand, parse_args, parse_mode,
};
use rsia_protocol::{RootMode, WorkspaceTrust};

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
            mode: None,
            ..
        })) if path == Path::new("/w/proj")
    ));
    assert!(matches!(
        parse("workspace update proj --mode ro --default-agent agent-a"),
        Ok(Command::Workspace(WorkspaceCommand::Update {
            mode: Some(RootMode::Ro),
            ..
        }))
    ));
    assert!(matches!(
        parse("workspace remove proj"),
        Ok(Command::Workspace(WorkspaceCommand::Remove { .. }))
    ));
    assert!(matches!(
        parse("workspace reorder proj other"),
        Ok(Command::Workspace(WorkspaceCommand::Reorder { handles, .. })) if handles == ["proj", "other"]
    ));
    assert!(matches!(
        parse("workspace name proj renamed"),
        Ok(Command::Workspace(WorkspaceCommand::Name { .. }))
    ));
}

#[test]
fn parses_workspace_add_id_and_rejects_it_with_to() {
    assert!(matches!(
        parse("workspace add /w/proj --id my-project"),
        Ok(Command::Workspace(WorkspaceCommand::Add {
            id: Some(id),
            ..
        })) if id == "my-project"
    ));
    let error = parse("workspace add /w/proj --id my-project --to other").expect_err("exclusive");
    assert!(error.to_string().contains("mutually exclusive"));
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
fn requires_both_name_arguments() {
    assert_eq!(parse("workspace name proj").unwrap_err().exit_code(), 2);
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
fn update_and_delete_reject_repeated_flags() {
    assert_eq!(
        parse("workspace update proj --mode ro --mode rw")
            .unwrap_err()
            .exit_code(),
        2
    );
    assert_eq!(
        parse("workspace list --current --current")
            .unwrap_err()
            .exit_code(),
        2
    );
    assert_eq!(parse("workspace reorder").unwrap_err().exit_code(), 2);
}

#[test]
fn update_separates_the_workspace_root_from_the_data_root() {
    assert!(matches!(
        parse("workspace update proj --workspace-root /w/proj"),
        Ok(Command::Workspace(WorkspaceCommand::Update {
            workspace_root: Some(path),
            connection: GlobalArgs { root: None, .. },
            ..
        })) if path == Path::new("/w/proj")
    ));
    assert!(matches!(
        parse("workspace update proj --root /srv/rsia"),
        Ok(Command::Workspace(WorkspaceCommand::Update {
            workspace_root: None,
            connection: GlobalArgs { root: Some(root), .. },
            ..
        })) if root == Path::new("/srv/rsia")
    ));
}

#[test]
fn update_accepts_both_roots_in_one_line() {
    assert!(matches!(
        parse("workspace update proj --workspace-root /w/proj --root /srv/rsia"),
        Ok(Command::Workspace(WorkspaceCommand::Update {
            workspace_root: Some(workspace_root),
            connection: GlobalArgs { root: Some(data_root), .. },
            ..
        })) if workspace_root == Path::new("/w/proj")
            && data_root == Path::new("/srv/rsia")
    ));
}

#[test]
fn a_repeated_workspace_root_is_a_usage_error() {
    assert_eq!(
        parse("workspace update proj --workspace-root /a --workspace-root /b")
            .unwrap_err()
            .exit_code(),
        2
    );
}

#[test]
fn parses_workspace_trust_and_rejects_a_bad_value() {
    assert!(matches!(
        parse("workspace add /w/proj --trust trusted"),
        Ok(Command::Workspace(WorkspaceCommand::Add {
            trust: Some(WorkspaceTrust::Trusted),
            ..
        }))
    ));
    assert!(matches!(
        parse("workspace update proj --trust untrusted"),
        Ok(Command::Workspace(WorkspaceCommand::Update {
            trust: Some(WorkspaceTrust::Untrusted),
            ..
        }))
    ));
    assert_eq!(
        parse("workspace update proj --trust maybe")
            .expect_err("bad trust")
            .exit_code(),
        2
    );
    assert!(parse("workspace update proj --trust trusted --trust untrusted").is_err());
}

#[test]
fn authorize_parses_session_and_workspace_lifetimes() {
    assert!(matches!(
        parse("workspace authorize proj --for session"),
        Ok(Command::Workspace(WorkspaceCommand::Authorize {
            handle,
            lifetime: AuthorizationLifetimeArg::Session,
            expires_in_seconds: None,
            session: None,
            ..
        })) if handle == "proj"
    ));
    assert!(matches!(
        parse("workspace authorize proj --for workspace --expires-in 1d"),
        Ok(Command::Workspace(WorkspaceCommand::Authorize {
            lifetime: AuthorizationLifetimeArg::Workspace,
            expires_in_seconds: Some(86_400),
            ..
        }))
    ));
    assert!(matches!(
        parse("workspace authorize proj --for workspace --expires-in 12h"),
        Ok(Command::Workspace(WorkspaceCommand::Authorize {
            expires_in_seconds: Some(43_200),
            ..
        }))
    ));
    assert!(matches!(
        parse("workspace authorize proj --for workspace --expires-in 30m"),
        Ok(Command::Workspace(WorkspaceCommand::Authorize {
            expires_in_seconds: Some(1_800),
            ..
        }))
    ));
    assert!(matches!(
        parse("workspace authorize proj --for workspace --expires-in 90"),
        Ok(Command::Workspace(WorkspaceCommand::Authorize {
            expires_in_seconds: Some(90),
            ..
        }))
    ));
    assert!(matches!(
        parse("workspace authorize proj --for workspace --expires-in 30d"),
        Ok(Command::Workspace(WorkspaceCommand::Authorize {
            expires_in_seconds: Some(2_592_000),
            ..
        }))
    ));
    // A workspace grant without --expires-in defaults to seven days.
    assert!(matches!(
        parse("workspace authorize proj --for workspace"),
        Ok(Command::Workspace(WorkspaceCommand::Authorize {
            expires_in_seconds: Some(604_800),
            ..
        }))
    ));
    assert!(matches!(
        parse("workspace authorize proj --for session --session 01JCE7Y8Z6QK4M2N8V3T5B9X1B"),
        Ok(Command::Workspace(WorkspaceCommand::Authorize {
            lifetime: AuthorizationLifetimeArg::Session,
            session: Some(session),
            ..
        })) if session == "01JCE7Y8Z6QK4M2N8V3T5B9X1B"
    ));
}

#[test]
fn authorize_requires_a_known_for_value() {
    // `--for` is a clap `value_enum`: a missing or unknown value, and a
    // differently-cased one, fail in clap before the converter runs.
    for args in [
        &["workspace", "authorize", "proj"][..],
        &["workspace", "authorize", "proj", "--for", "sometimes"][..],
        &["workspace", "authorize", "proj", "--for", "SESSION"][..],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_rsia"))
            .args(args)
            .output()
            .expect("spawn rsia");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).starts_with("error: "),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // The declared values are listed by `--help`.
    let help = std::process::Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["workspace", "authorize", "--help"])
        .output()
        .expect("spawn rsia");
    assert_eq!(help.status.code(), Some(0));
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("Possible values:"), "{text}");
    assert!(text.contains("session"), "{text}");
    assert!(text.contains("workspace"), "{text}");
}

#[test]
fn authorize_rejects_session_with_a_workspace_grant() {
    let error =
        parse("workspace authorize proj --for workspace --session 01JCE7Y8Z6QK4M2N8V3T5B9X1B")
            .expect_err("--session does not apply to a workspace grant");
    assert_eq!(error.exit_code(), 2);
    assert!(
        error
            .to_string()
            .contains("--session is only valid with --for session"),
        "{error}"
    );
}

#[test]
fn authorize_rejects_an_unbounded_expiry() {
    // Zero and anything over thirty days are refused.
    assert!(parse("workspace authorize proj --for workspace --expires-in 0").is_err());
    assert!(parse("workspace authorize proj --for workspace --expires-in 31d").is_err());
    assert!(parse("workspace authorize proj --for workspace --expires-in -1").is_err());
    assert!(parse("workspace authorize proj --for workspace --expires-in soon").is_err());
    // A session grant never carries an expiry.
    assert!(parse("workspace authorize proj --for session --expires-in 1d").is_err());
    // The handle is required.
    assert!(parse("workspace authorize --for workspace").is_err());
}

#[test]
fn write_authorization_and_revoke_write_parse_their_session_flag() {
    assert!(matches!(
        parse("workspace write-authorization proj"),
        Ok(Command::Workspace(WorkspaceCommand::WriteAuthorization {
            handle,
            session: None,
            ..
        })) if handle == "proj"
    ));
    assert!(matches!(
        parse("workspace write-authorization proj --session 01JCE7Y8Z6QK4M2N8V3T5B9X1B"),
        Ok(Command::Workspace(WorkspaceCommand::WriteAuthorization {
            session: Some(session),
            ..
        })) if session == "01JCE7Y8Z6QK4M2N8V3T5B9X1B"
    ));
    assert!(matches!(
        parse("workspace revoke-write proj"),
        Ok(Command::Workspace(WorkspaceCommand::RevokeWrite {
            handle,
            session: None,
            ..
        })) if handle == "proj"
    ));
    assert_eq!(
        parse("workspace revoke-write proj --session not-a-session")
            .unwrap_err()
            .exit_code(),
        2
    );
}
