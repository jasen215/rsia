#![allow(dead_code, unused_imports)]
//! The `command` main path, fixed shell resolution, and startup arguments
//! (spec 52.2 §3.2 R4, R5, R8).

use crate::support;

use rsia_core::tools::shell::{
    CommandPolicy, Launch, ShellError, ShellRequest, default_shell, evaluate,
};
use support::shell::fixture;

fn command_request(command: &str) -> ShellRequest {
    ShellRequest {
        yield_ms: None,
        persist: None,
        pty: None,
        argv: None,
        command: Some(command.to_owned()),
        cwd: None,
        timeout_ms: None,
        escalate: None,
        wait_for_previous: false,
    }
}

fn argv_request(argv: &[&str]) -> ShellRequest {
    ShellRequest {
        yield_ms: None,
        persist: None,
        pty: None,
        argv: Some(argv.iter().map(|arg| (*arg).to_owned()).collect()),
        command: None,
        cwd: None,
        timeout_ms: None,
        escalate: None,
        wait_for_previous: false,
    }
}

#[test]
fn a_command_without_operators_runs_through_the_fixed_shell() {
    let fixture = fixture();
    for line in ["ls *.rs", "echo $HOME"] {
        let plan = evaluate(&command_request(line), &fixture.policy, &fixture.rw, None)
            .expect("a plain command evaluates");
        assert_eq!(
            plan.launch,
            Launch::Shell {
                shell: default_shell(),
                command: line.to_owned(),
            },
            "{line}"
        );
    }
}

#[test]
fn argv_stays_a_literal_direct_execution() {
    let fixture = fixture();
    let argv = ["echo", ";", "*", "$VAR"];
    let plan = evaluate(&argv_request(&argv), &fixture.policy, &fixture.rw, None)
        .expect("a literal argv evaluates");
    assert_eq!(
        plan.launch,
        Launch::Argv(argv.iter().map(|arg| (*arg).to_owned()).collect())
    );
}

#[test]
fn a_quoted_paren_is_not_a_process_substitution() {
    let fixture = fixture();
    let plan = evaluate(
        &command_request("echo '('"),
        &fixture.policy,
        &fixture.rw,
        None,
    )
    .expect("quoted parens parse");
    assert!(matches!(plan.launch, Launch::Shell { .. }));
}

#[test]
fn an_assignment_prefix_is_left_to_bash_while_argv_keeps_it_literal() {
    let fixture = fixture();
    let plan = evaluate(
        &command_request("FOO=1 env"),
        &fixture.policy,
        &fixture.rw,
        None,
    )
    .expect("an assignment prefix evaluates");
    assert_eq!(
        plan.launch,
        Launch::Shell {
            shell: default_shell(),
            command: "FOO=1 env".to_owned(),
        }
    );
    assert_eq!(
        evaluate(
            &argv_request(&["FOO=1", "env"]),
            &fixture.policy,
            &fixture.rw,
            None
        )
        .expect("a literal assignment word evaluates")
        .launch,
        Launch::Argv(vec!["FOO=1".to_owned(), "env".to_owned()])
    );
}

#[cfg(unix)]
#[test]
fn bash_accepts_the_fixed_option_order_and_rejects_dash_c_first() {
    use std::process::Command;
    if default_shell() != std::path::Path::new("/bin/bash") {
        return;
    }
    let ok = Command::new("/bin/bash")
        .args(["--noprofile", "--norc", "-c", "echo ok"])
        .output()
        .expect("bash runs");
    assert!(ok.status.success(), "{ok:?}");
    let bad = Command::new("/bin/bash")
        .args(["-c", "--noprofile", "--norc", "echo ok"])
        .output()
        .expect("bash runs");
    assert_eq!(bad.status.code(), Some(2), "{bad:?}");
}

#[cfg(unix)]
#[test]
fn the_resolved_shell_is_bash_or_sh_and_the_sandbox_baseline_covers_it() {
    let shell = default_shell();
    assert!(shell == std::path::Path::new("/bin/bash") || shell == std::path::Path::new("/bin/sh"));
    let baseline = rsia_core::sandbox::roots::system_baseline();
    assert!(
        baseline.iter().any(|root| shell.starts_with(root)),
        "the sandbox baseline {baseline:?} must mount the shell {shell:?}"
    );
}
