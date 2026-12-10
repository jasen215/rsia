//! Parsing for `rsia workspace ...` (spec 40 §4).

use std::path::{Path, PathBuf};

use rsia_cli::cli::{
    Command, GlobalArgs, OutputFlags, OutputMode, ProviderCommand, WorkspaceCommand, parse_args,
    parse_mode,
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
