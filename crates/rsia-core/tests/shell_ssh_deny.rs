#![allow(dead_code, unused_imports)]
//! The sandbox SSH hardline matrix (spec 259 §8).

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use rsia_core::tools::shell::ssh_deny::{SANDBOX_GIT_SSH_RULE, SANDBOX_SSH_RULE};
use rsia_core::tools::shell::{CommandPolicy, RiskLevel, ShellError, ShellRequest, evaluate};
use support::shell::{fixture, request};

fn command_request(command: &str) -> ShellRequest {
    ShellRequest {
        argv: None,
        command: Some(command.to_owned()),
        cwd: None,
        timeout_ms: None,
        escalate: None,
    }
}

fn assert_blocked(request: &ShellRequest, policy: &CommandPolicy, cwd: &Path, rule: &str) {
    let error = evaluate(request, policy, cwd, None).expect_err("sandbox ssh must be denied");
    let ShellError::Blocked { verdict } = error else {
        panic!("expected a blocked verdict, got {error:?}");
    };
    assert_eq!(verdict.level, RiskLevel::Deny);
    assert!(
        verdict.rule_ids().iter().any(|id| id == rule),
        "{verdict:?}"
    );
}

fn init_repo(root: &Path) {
    fs::create_dir_all(root.join(".git")).expect(".git");
    fs::write(root.join(".git").join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
}

#[test]
fn bare_ssh_and_its_common_forms_are_denied() {
    let fixture = fixture();
    for argv in [
        vec!["ssh"],
        vec!["/usr/bin/ssh"],
        vec!["ssh", "-L", "1:2:3"],
        vec!["ssh", "-A"],
    ] {
        assert_blocked(
            &request(&argv),
            &fixture.policy,
            &fixture.rw,
            SANDBOX_SSH_RULE,
        );
    }
}

#[test]
fn scp_sftp_and_rsync_are_denied() {
    let fixture = fixture();
    for argv in [vec!["scp"], vec!["sftp"], vec!["rsync", "-e", "ssh"]] {
        assert_blocked(
            &request(&argv),
            &fixture.policy,
            &fixture.rw,
            SANDBOX_SSH_RULE,
        );
    }
}

#[test]
fn git_ssh_environment_assignments_are_denied() {
    let fixture = fixture();
    for command in [
        "GIT_SSH_COMMAND=ssh git fetch",
        "env GIT_SSH_COMMAND=ssh git fetch",
    ] {
        assert_blocked(
            &command_request(command),
            &fixture.policy,
            &fixture.rw,
            SANDBOX_GIT_SSH_RULE,
        );
    }
}

#[test]
fn git_clone_with_an_ssh_remote_is_denied() {
    let fixture = fixture();
    for command in [
        "git clone git@github.com:org/repo.git",
        "git clone ssh://git@github.com/org/repo.git",
    ] {
        assert_blocked(
            &command_request(command),
            &fixture.policy,
            &fixture.rw,
            SANDBOX_GIT_SSH_RULE,
        );
    }
}

#[test]
fn a_git_ssh_config_override_is_denied() {
    let fixture = fixture();
    for command in [
        "git -c core.sshCommand=ssh fetch",
        "git config url.ssh://x.invalid/.insteadOf https://github.com/",
    ] {
        assert_blocked(
            &command_request(command),
            &fixture.policy,
            &fixture.rw,
            SANDBOX_GIT_SSH_RULE,
        );
    }
}

#[test]
fn an_ssh_remote_in_the_repository_config_denies_git_fetch_origin() {
    let fixture = fixture();
    init_repo(&fixture.rw);
    fs::write(
        fixture.rw.join(".git").join("config"),
        "[remote \"origin\"]\n\turl = git@github.com:org/repo.git\n",
    )
    .expect("config");
    assert_blocked(
        &command_request("git fetch origin"),
        &fixture.policy,
        &fixture.rw,
        SANDBOX_GIT_SSH_RULE,
    );
}

#[test]
fn an_https_remote_in_the_repository_config_is_not_denied_by_this_rule() {
    let fixture = fixture();
    init_repo(&fixture.rw);
    fs::write(
        fixture.rw.join(".git").join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n",
    )
    .expect("config");
    if let Err(ShellError::Blocked { verdict }) = evaluate(
        &command_request("git fetch origin"),
        &fixture.policy,
        &fixture.rw,
        None,
    ) {
        assert!(
            !verdict
                .rule_ids()
                .iter()
                .any(|id| id == SANDBOX_GIT_SSH_RULE),
            "{verdict:?}"
        );
    }
}

#[test]
fn an_explicit_https_fetch_is_not_denied_by_this_rule() {
    let fixture = fixture();
    if let Err(ShellError::Blocked { verdict }) = evaluate(
        &command_request("git fetch https://github.com/org/repo.git"),
        &fixture.policy,
        &fixture.rw,
        None,
    ) {
        assert!(
            !verdict
                .rule_ids()
                .iter()
                .any(|id| id == SANDBOX_GIT_SSH_RULE),
            "{verdict:?}"
        );
    }
}

#[test]
fn a_refspec_is_not_mistaken_for_an_scp_like_remote() {
    let fixture = fixture();
    if let Err(ShellError::Blocked { verdict }) = evaluate(
        &command_request("git fetch refs/heads/x:refs/heads/y"),
        &fixture.policy,
        &fixture.rw,
        None,
    ) {
        assert!(
            !verdict
                .rule_ids()
                .iter()
                .any(|id| id == SANDBOX_GIT_SSH_RULE),
            "{verdict:?}"
        );
    }
}

#[test]
fn proxy_options_are_denied() {
    let fixture = fixture();
    for command in [
        "ssh -o ProxyCommand=nc%h%p host",
        "ssh -o ProxyJump=bastion host",
    ] {
        assert_blocked(
            &command_request(command),
            &fixture.policy,
            &fixture.rw,
            SANDBOX_SSH_RULE,
        );
    }
}

#[test]
fn a_denied_ssh_wrapper_never_creates_its_marker() {
    let fixture = fixture();
    let marker = fixture.rw.join("marker");
    let bin = fixture.rw.join("bin");
    fs::create_dir_all(&bin).expect("bin");
    let wrapper = bin.join("ssh");
    fs::write(
        &wrapper,
        format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
    )
    .expect("wrapper");
    assert_blocked(
        &request(&[wrapper.to_string_lossy().as_ref()]),
        &fixture.policy,
        &fixture.rw,
        SANDBOX_SSH_RULE,
    );
    assert!(!marker.exists(), "the denied wrapper must not run");
}

#[test]
fn a_repo_config_with_a_missing_include_denies_git_fetch_origin() {
    let fixture = fixture();
    init_repo(&fixture.rw);
    fs::write(
        fixture.rw.join(".git").join("config"),
        "[include]\n\tpath = missing\n",
    )
    .expect("config");
    assert_blocked(
        &command_request("git fetch origin"),
        &fixture.policy,
        &fixture.rw,
        SANDBOX_GIT_SSH_RULE,
    );
}

#[test]
fn a_git_dash_c_repository_with_an_ssh_remote_is_denied() {
    let fixture = fixture();
    let repo: PathBuf = fixture.temp.path().join("other");
    init_repo(&repo);
    fs::write(
        repo.join(".git").join("config"),
        "[remote \"origin\"]\n\turl = git@github.com:org/repo.git\n",
    )
    .expect("config");
    let command = format!("git -C {} fetch origin", repo.display());
    assert_blocked(
        &command_request(&command),
        &fixture.policy,
        &fixture.rw,
        SANDBOX_GIT_SSH_RULE,
    );
}

#[test]
fn the_hidden_sandbox_ssh_subcommands_are_denied() {
    let fixture = fixture();
    for argv in [
        vec!["rsia", "__sandbox-ssh", "host"],
        vec!["rsia", "__sandbox-connect", "host", "22"],
    ] {
        assert_blocked(
            &request(&argv),
            &fixture.policy,
            &fixture.rw,
            SANDBOX_SSH_RULE,
        );
    }
}

#[test]
fn git_config_environment_assignments_are_denied() {
    let fixture = fixture();
    assert_blocked(
        &command_request("GIT_CONFIG_KEY_0=core.sshCommand GIT_CONFIG_VALUE_0=ssh git fetch"),
        &fixture.policy,
        &fixture.rw,
        SANDBOX_GIT_SSH_RULE,
    );
}
