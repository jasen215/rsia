//! Removal of persistent workspace write grant management from the CLI.

use rsia_cli::cli::{Command, parse_args};
use std::process::Command as Process;

#[test]
fn retired_write_authorization_commands_are_not_accepted() {
    let root = tempfile::tempdir().unwrap();
    for args in [
        vec!["write-auth"],
        vec!["write-auth", "status"],
        vec!["write-auth", "grant", "proj", "--for", "workspace"],
        vec!["workspace", "authorize", "proj"],
        vec!["workspace", "write-authorization", "proj"],
        vec!["workspace", "revoke-write", "proj"],
    ] {
        let output = Process::new(env!("CARGO_BIN_EXE_rsia"))
            .arg("--root")
            .arg(root.path())
            .args(&args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(
            stderr.contains("unrecognized subcommand"),
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn ordinary_workspace_trust_and_permission_commands_still_parse() {
    assert!(matches!(
        parse_args(["workspace", "rename", "w1", "Project"].map(str::to_string)),
        Ok(Command::Workspace(_))
    ));
    assert!(matches!(
        parse_args(["trust", "trusted", "proj"].map(str::to_string)),
        Ok(Command::Trust(_))
    ));
    assert!(matches!(
        parse_args(["permissions", "list"].map(str::to_string)),
        Ok(Command::Permissions { .. })
    ));
}
