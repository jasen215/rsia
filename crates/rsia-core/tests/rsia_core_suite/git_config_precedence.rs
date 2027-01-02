#![allow(dead_code, unused_imports)]
#![cfg(unix)]
//! Command-line git configuration outranks the command-scope block
//! (spec 313.2 §1.2 and §3.3).

use crate::support;

use std::path::Path;
use std::process::Command;

fn git_config_get(env: &[(String, String)], cwd: &Path, args: &[&str]) -> String {
    let output = Command::new(support::sandbox::git_program())
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", cwd)
        .envs(
            env.iter()
                .map(|(key, value)| (key.as_str(), value.as_str())),
        )
        .output()
        .expect("git runs");
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn assert_command_line_overrides_block(env: &[(String, String)], cwd: &Path, pin: &str) {
    let mut with_var = env.to_vec();
    with_var.push(("RSIA_TEST_SSH_COMMAND".to_owned(), "FROM_ENV".to_owned()));
    assert_eq!(
        git_config_get(&with_var, cwd, &["config", "--get", "core.sshCommand"]),
        pin
    );
    assert_eq!(
        git_config_get(
            &with_var,
            cwd,
            &[
                "-c",
                "core.sshCommand=CLI",
                "config",
                "--get",
                "core.sshCommand"
            ]
        ),
        "CLI"
    );
    assert_eq!(
        git_config_get(
            &with_var,
            cwd,
            &[
                "-C",
                ".",
                "-c",
                "core.sshCommand=CLI",
                "config",
                "--get",
                "core.sshCommand",
            ]
        ),
        "CLI"
    );
    assert_eq!(
        git_config_get(
            &with_var,
            cwd,
            &[
                "--config-env=core.sshCommand=RSIA_TEST_SSH_COMMAND",
                "config",
                "--get",
                "core.sshCommand",
            ]
        ),
        "FROM_ENV"
    );
    assert_eq!(
        git_config_get(
            &with_var,
            cwd,
            &[
                "--config-env",
                "core.sshCommand=RSIA_TEST_SSH_COMMAND",
                "config",
                "--get",
                "core.sshCommand",
            ]
        ),
        "FROM_ENV"
    );
}

#[test]
fn command_line_overrides_beat_the_sandbox_block() {
    let root = tempfile::tempdir().expect("temp");
    let exec = root.path().join("exec");
    std::fs::create_dir_all(&exec).expect("exec dir");
    let env = rsia_core::sandbox::env::sanitize(&[], &exec, None);
    assert_command_line_overrides_block(&env, root.path(), "false");
}

#[test]
fn command_line_overrides_beat_the_host_block() {
    let root = tempfile::tempdir().expect("temp");
    let env = rsia_core::process::env::host_env(&[], &[]);
    assert_command_line_overrides_block(
        &env,
        root.path(),
        "ssh -T -o BatchMode=yes -o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes -o PermitLocalCommand=no -o ControlMaster=no -o ControlPath=none -o ConnectTimeout=30",
    );
}
