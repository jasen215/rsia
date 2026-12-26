#![allow(dead_code, unused_imports)]
//! The sandbox SSH hardline matrix (spec 259.1 §2.1 and spec 313.2 §3.2).

mod support;

use std::fs;
use std::path::Path;

use rsia_core::permissions::RiskKind;
use rsia_core::tools::shell::ssh_deny::{SANDBOX_GIT_SSH_RULE, SANDBOX_SSH_RULE};
use rsia_core::tools::shell::{
    CommandPolicy, RiskLevel, RiskVerdict, ShellError, ShellRequest, evaluate,
};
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

fn assert_allowed_by_ssh_deny(request: &ShellRequest, policy: &CommandPolicy, cwd: &Path) {
    if let Err(ShellError::Blocked { verdict }) = evaluate(request, policy, cwd, None) {
        assert!(
            !verdict
                .rule_ids()
                .iter()
                .any(|id| id == SANDBOX_SSH_RULE || id == SANDBOX_GIT_SSH_RULE),
            "unexpected ssh denial: {verdict:?}"
        );
    }
}

fn verdict_of(command: &str, policy: &CommandPolicy, cwd: &Path) -> RiskVerdict {
    match evaluate(&command_request(command), policy, cwd, None) {
        Ok(plan) => plan.verdict,
        Err(ShellError::Blocked { verdict }) => verdict,
        Err(other) => panic!("unexpected shell error: {other:?}"),
    }
}

fn assert_graded_as(
    command: &str,
    fixture: &support::shell::Fixture,
    level: RiskLevel,
    rule: &str,
) -> RiskVerdict {
    let verdict = verdict_of(command, &fixture.policy, &fixture.rw);
    assert_eq!(verdict.level, level, "{command}: {verdict:?}");
    assert!(
        verdict
            .findings
            .iter()
            .any(|finding| finding.rule_id == rule),
        "{command}: {verdict:?}"
    );
    assert!(
        !verdict
            .rule_ids()
            .iter()
            .any(|id| id == SANDBOX_SSH_RULE || id == SANDBOX_GIT_SSH_RULE),
        "{command}: unexpected ssh denial: {verdict:?}"
    );
    verdict
}

fn init_ssh_repo(root: &Path) {
    fs::create_dir_all(root.join(".git")).expect(".git");
    fs::write(root.join(".git").join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    fs::write(
        root.join(".git").join("config"),
        "[remote \"origin\"]\n\turl = git@github.com:org/repo.git\n",
    )
    .expect("config");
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
fn git_ssh_environment_assignments_are_denied() {
    let fixture = fixture();
    for command in [
        "GIT_SSH_COMMAND=ssh git fetch",
        "env GIT_SSH_COMMAND=ssh git fetch",
        "git_ssh=ssh git fetch",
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
fn git_config_environment_assignments_are_denied() {
    let fixture = fixture();
    assert_blocked(
        &command_request("GIT_CONFIG_KEY_0=core.sshCommand GIT_CONFIG_VALUE_0=ssh git fetch"),
        &fixture.policy,
        &fixture.rw,
        SANDBOX_GIT_SSH_RULE,
    );
}

#[test]
fn git_clone_with_an_ssh_url_is_confirm_unknown() {
    let fixture = fixture();
    for command in [
        "git clone ssh://git@github.com/org/repo.git",
        "git clone -c core.sshCommand=ssh ssh://git@github.com/org/repo.git",
        "git clone --config core.sshCommand=ssh ssh://git@github.com/org/repo.git",
        "git clone -c include.path=/tmp/evil.cfg ssh://git@github.com/org/repo.git",
        "git clone --config include.path=/tmp/evil.cfg ssh://git@github.com/org/repo.git",
    ] {
        let verdict = assert_graded_as(command, &fixture, RiskLevel::Confirm, "shell.risk.unknown");
        assert!(
            verdict
                .findings
                .iter()
                .any(|finding| finding.kind == RiskKind::Unknown),
            "{command}: {verdict:?}"
        );
    }
}

#[test]
fn curl_with_an_ssh_url_is_safe_network() {
    let fixture = fixture();
    let verdict = assert_graded_as(
        "curl ssh://example.com",
        &fixture,
        RiskLevel::Safe,
        "shell.risk.read_only",
    );
    assert!(
        verdict
            .findings
            .iter()
            .any(|finding| finding.kind == RiskKind::Network),
        "{verdict:?}"
    );
}

#[test]
fn a_git_ssh_config_override_is_denied() {
    let fixture = fixture();
    for command in [
        "git -c core.sshCommand=ssh fetch",
        "git -c core.sshCommand fetch",
        "git -ccore.sshCommand=ssh fetch",
        "git -C . -c core.sshCommand=ssh fetch",
        "git -c core.sshCommand=ssh -C . fetch",
        "git --git-dir=/tmp/g -c core.sshCommand=ssh fetch",
        "git --exec-path /x -c core.sshCommand=ssh fetch",
        "git --attr-source=HEAD -c core.sshCommand=ssh fetch",
        "git --no-pager -c core.sshCommand=ssh fetch",
        "git -c CORE.SSHCommand=ssh fetch",
        "git -c core.sshcommand=ssh fetch",
        "git --config-env=core.sshCommand=X fetch",
        "git --config-env core.sshCommand=X fetch",
        "env git -c core.sshCommand=ssh fetch",
        "sh -c 'git -c core.sshCommand=ssh fetch'",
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
fn a_commit_message_containing_core_ssh_command_is_low() {
    let fixture = fixture();
    assert_graded_as(
        "git commit -m \"docs: core.sshCommand\"",
        &fixture,
        RiskLevel::Low,
        "shell.risk.bounded_write",
    );
}

#[test]
fn ssh_url_text_in_read_only_commands_is_safe() {
    let fixture = fixture();
    fs::create_dir_all(fixture.rw.join("src")).expect("src");
    fs::create_dir_all(fixture.rw.join("docs")).expect("docs");
    for command in [
        "grep \"ssh://\" src/",
        "rg \"core.sshCommand\" docs/",
        "grep -c core.sshCommand src/",
    ] {
        assert_graded_as(command, &fixture, RiskLevel::Safe, "shell.risk.read_only");
    }
}

#[test]
fn git_diff_dash_c_is_safe() {
    let fixture = fixture();
    assert_graded_as(
        "git diff -c",
        &fixture,
        RiskLevel::Safe,
        "shell.risk.read_only",
    );
}

#[test]
fn git_mutations_naming_ssh_are_confirm_destructive() {
    let fixture = fixture();
    for command in [
        "git remote add x ssh://host/org/repo.git",
        "git config core.sshCommand \"ssh -i /tmp/id_rsa\"",
        "git config url.ssh://x.invalid/.insteadOf https://github.com/",
        "git fetch ssh://host/org/repo.git",
    ] {
        let verdict = assert_graded_as(
            command,
            &fixture,
            RiskLevel::Confirm,
            "shell.risk.destructive",
        );
        assert!(
            verdict
                .findings
                .iter()
                .any(|finding| finding.kind == RiskKind::Destructive),
            "{command}: {verdict:?}"
        );
    }
}

#[test]
fn config_env_abbreviations_and_later_dash_c_are_not_overrides() {
    let fixture = fixture();
    for command in [
        "git --config-e=core.sshCommand=ssh fetch",
        "git --config-e core.sshCommand=ssh fetch",
        "git status -c core.sshCommand=ssh",
    ] {
        assert_allowed_by_ssh_deny(&command_request(command), &fixture.policy, &fixture.rw);
    }
}

#[test]
fn other_git_config_overrides_are_confirm_exec_vehicle() {
    let fixture = fixture();
    for command in [
        "git -c core.pager=cat status",
        "git --config-env=core.pager=VAR status",
        "git -c core.pager=cat fetch origin",
    ] {
        let verdict = assert_graded_as(
            command,
            &fixture,
            RiskLevel::Confirm,
            "shell.risk.exec_vehicle",
        );
        assert!(
            verdict
                .findings
                .iter()
                .any(|finding| finding.kind == RiskKind::ExecVehicle),
            "{command}: {verdict:?}"
        );
    }
    assert_allowed_by_ssh_deny(
        &command_request("sh -c 'git -c core.pager=cat status'"),
        &fixture.policy,
        &fixture.rw,
    );
}

#[test]
fn git_commit_with_a_conventional_scope_is_allowed() {
    let fixture = fixture();
    assert_allowed_by_ssh_deny(
        &command_request(
            "git commit -m \"feat(daemon): default feishu bot skeleton secret_ref to store\"",
        ),
        &fixture.policy,
        &fixture.rw,
    );
}

#[test]
fn git_show_and_log_with_colons_are_allowed() {
    let fixture = fixture();
    for command in [
        "git show HEAD:clients/rsia-cli/src/main.rs",
        "git log --pretty=format:%h",
    ] {
        assert_allowed_by_ssh_deny(&command_request(command), &fixture.policy, &fixture.rw);
    }
}

#[test]
fn git_branch_rename_with_a_colon_is_allowed() {
    let fixture = fixture();
    assert_allowed_by_ssh_deny(
        &command_request("git branch -m \"feat(api):new-name\""),
        &fixture.policy,
        &fixture.rw,
    );
}

#[test]
fn a_refspec_is_not_mistaken_for_an_scp_like_remote() {
    let fixture = fixture();
    assert_allowed_by_ssh_deny(
        &command_request("git fetch refs/heads/x:refs/heads/y"),
        &fixture.policy,
        &fixture.rw,
    );
}

#[test]
fn an_explicit_https_fetch_is_not_denied_by_this_rule() {
    let fixture = fixture();
    assert_allowed_by_ssh_deny(
        &command_request("git fetch https://github.com/org/repo.git"),
        &fixture.policy,
        &fixture.rw,
    );
}

#[test]
fn an_ssh_repo_and_scp_like_clone_are_allowed_by_policy() {
    let fixture = fixture();
    init_ssh_repo(&fixture.rw);
    for command in [
        "git remote -v",
        "git remote get-url origin",
        "git fetch origin",
        "git remote show origin",
        "git clone git@github.com:org/repo.git",
    ] {
        assert_allowed_by_ssh_deny(&command_request(command), &fixture.policy, &fixture.rw);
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
fn a_global_include_path_override_is_hard_denied() {
    let fixture = fixture();
    for command in [
        "git -c include.path=/tmp/evil.cfg fetch origin",
        "git -c INCLUDE.PATH=/tmp/evil.cfg fetch origin",
        "git -c include.path fetch origin",
        "git -cinclude.path=/tmp/evil.cfg fetch origin",
        "git --config-env=include.path=EVIL fetch origin",
        "git --config-env include.path=EVIL fetch origin",
        "git --config-env=INCLUDE.PATH=EVIL fetch origin",
        "git -C . -c include.path=/tmp/evil.cfg fetch origin",
        "git --no-pager -c include.path=/tmp/evil.cfg fetch origin",
        "env git -c include.path=/tmp/evil.cfg fetch origin",
        "sh -c 'git -c include.path=/tmp/evil.cfg fetch origin'",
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
fn a_global_include_if_path_override_is_hard_denied() {
    let fixture = fixture();
    for command in [
        "git -c includeIf.gitdir:/tmp/w/.git.path=/tmp/evil.cfg fetch origin",
        "git -c includeIf.onbranch:main.path=/tmp/evil.cfg fetch origin",
        "git -c INCLUDEIF.GITDIR:/tmp/w/.git.PATH=/tmp/evil.cfg fetch origin",
        "git -c includeIf.path=/tmp/evil.cfg fetch origin",
        "git --config-env=includeIf.gitdir:/tmp/w/.git.path=EVIL fetch origin",
        "git --config-env includeIf.onbranch:main.path=EVIL fetch origin",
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
fn include_forms_outside_the_command_line_scope_are_not_ssh_denials() {
    let fixture = fixture();
    for command in [
        "git --config-e=include.path=EVIL fetch origin",
        "git --config-e include.path EVIL fetch origin",
        "git -c --config-env=include.path=EVIL fetch origin",
        "git -c -c include.path=/tmp/evil.cfg fetch origin",
        "git -C -c include.path=/tmp/evil.cfg status",
        "git -c includeIf.gitdir:/a=b.path=/tmp/evil.cfg fetch origin",
        "git -c include.path.evil=/tmp/evil.cfg fetch origin",
        "git diff -c include.path=/tmp/evil.cfg",
        "git clone -c include.path=/tmp/evil.cfg ssh://git@github.com/org/repo.git",
        "git clone --config include.path=/tmp/evil.cfg ssh://git@github.com/org/repo.git",
        "git -- -c include.path=/tmp/evil.cfg",
        "grep -c include.path src/",
        "rg \"include.path\" docs/",
    ] {
        assert_allowed_by_ssh_deny(&command_request(command), &fixture.policy, &fixture.rw);
    }
}
