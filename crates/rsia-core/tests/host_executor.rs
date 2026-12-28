#![allow(dead_code, unused_imports)]
//! The host executor: argv-first launching, inherited environment, stdin
//! null, deadline, cancellation, and process-group termination.

use std::path::PathBuf;

use rsia_core::process::env::host_env_from_process;
use rsia_core::process::lifecycle::GroupKill;
use rsia_core::tools::shell::{
    CommandCapture, CommandExecutor, ExecRequest, ExecutionBackend, HostExecutor, Launch, Plan,
    RiskLevel, RiskVerdict,
};
use rsia_extension::CancelToken;

fn plan(launch: Launch, cwd: PathBuf, timeout_ms: u64, env: Vec<(String, String)>) -> Plan {
    Plan {
        launch,
        cwd,
        env,
        timeout_ms,
        verdict: RiskVerdict::new(RiskLevel::Safe),
        expanded_argv: None,
        unwrapped: None,
        paths: Vec::new(),
        destructive_targets: Vec::new(),
        policy_writes: Vec::new(),
    }
}

fn request(plan: Plan) -> ExecRequest {
    ExecRequest {
        plan,
        capture_max_bytes: 64 * 1024,
        git_author: None,
        client_env: None,
        grace_ms: 2_000,
        identity_registry: None,
        call_id: None,
        protected_write: None,
    }
}

async fn run(plan: Plan) -> Result<CommandCapture, rsia_core::tools::shell::ShellError> {
    HostExecutor::new(2_000, None)
        .execute(request(plan), CancelToken::new())
        .await
}

fn temp() -> tempfile::TempDir {
    tempfile::tempdir().expect("a temp dir")
}

#[tokio::test]
async fn argv_metacharacters_stay_literal() {
    let root = temp();
    let plan = plan(
        Launch::Argv(vec!["/bin/echo".to_owned(), "$HOME; rm -rf /".to_owned()]),
        root.path().to_path_buf(),
        5_000,
        vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
    );
    let capture = run(plan).await.expect("the command runs");
    assert_eq!(capture.status, 0);
    assert_eq!(
        String::from_utf8_lossy(&capture.stdout.tail).trim(),
        "$HOME; rm -rf /"
    );
    assert_eq!(capture.backend, ExecutionBackend::Host);
    assert!(capture.started);
    assert_eq!(capture.group_kill, GroupKill::Ok);
}

#[tokio::test]
async fn the_host_executor_accepts_bash_and_sh_but_no_other_shell() {
    let root = temp();
    if std::path::Path::new("/bin/bash").is_file() {
        let plan = plan(
            Launch::Shell {
                shell: PathBuf::from("/bin/bash"),
                command: "echo bash-ok".to_owned(),
            },
            root.path().to_path_buf(),
            5_000,
            vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
        );
        let capture = run(plan).await.expect("bash runs");
        assert_eq!(capture.status, 0);
        assert_eq!(
            String::from_utf8_lossy(&capture.stdout.tail).trim(),
            "bash-ok"
        );
    }
    for shell in ["/bin/zsh", "sh"] {
        let plan = plan(
            Launch::Shell {
                shell: PathBuf::from(shell),
                command: "echo nope".to_owned(),
            },
            root.path().to_path_buf(),
            5_000,
            Vec::new(),
        );
        let error = run(plan).await.expect_err("only bash and sh are accepted");
        assert!(
            matches!(error, rsia_core::tools::shell::ShellError::Internal { .. }),
            "{shell}: {error:?}"
        );
    }
}

#[tokio::test]
async fn a_command_text_with_an_operator_uses_bin_sh() {
    let root = temp();
    let plan = plan(
        Launch::Shell {
            shell: PathBuf::from("/bin/sh"),
            command: "echo $((1 + 1))".to_owned(),
        },
        root.path().to_path_buf(),
        5_000,
        vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
    );
    let capture = run(plan).await.expect("the shell runs");
    assert_eq!(capture.status, 0);
    assert_eq!(String::from_utf8_lossy(&capture.stdout.tail).trim(), "2");
}

#[tokio::test]
async fn the_host_executor_inherits_the_daemon_environment() {
    let root = temp();
    let env = host_env_from_process();
    let plan = plan(
        Launch::Shell {
            shell: PathBuf::from("/bin/sh"),
            command: "printf '%s' \"$TERM\"".to_owned(),
        },
        root.path().to_path_buf(),
        5_000,
        env,
    );
    let capture = run(plan).await.expect("the shell runs");
    assert_eq!(String::from_utf8_lossy(&capture.stdout.tail), "dumb");
}

#[tokio::test]
async fn a_timeout_returns_status_124_and_timed_out() {
    let root = temp();
    let plan = plan(
        Launch::Shell {
            shell: PathBuf::from("/bin/sh"),
            command: "sleep 5".to_owned(),
        },
        root.path().to_path_buf(),
        100,
        vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
    );
    let capture = run(plan).await.expect("the timeout is observable");
    assert!(capture.timed_out);
    assert_eq!(capture.status, 124);
    assert_eq!(capture.backend, ExecutionBackend::Host);
}

#[tokio::test]
async fn a_cancel_returns_cancelled() {
    let root = temp();
    let plan = plan(
        Launch::Shell {
            shell: PathBuf::from("/bin/sh"),
            command: "sleep 5".to_owned(),
        },
        root.path().to_path_buf(),
        30_000,
        vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
    );
    let cancel = CancelToken::new();
    let canceller = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        canceller.cancel();
    });
    let error = HostExecutor::new(2_000, None)
        .execute(request(plan), cancel)
        .await
        .expect_err("cancellation is an error");
    assert!(matches!(
        error,
        rsia_core::tools::shell::ShellError::Cancelled
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn a_grandchild_is_killed_with_the_group() {
    let root = temp();
    let plan = plan(
        Launch::Shell {
            shell: PathBuf::from("/bin/sh"),
            command: "sleep 30 & echo $!; wait".to_owned(),
        },
        root.path().to_path_buf(),
        200,
        vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
    );
    let capture = run(plan).await.expect("the timeout is observable");
    assert!(capture.timed_out);
    let pid: i32 = String::from_utf8_lossy(&capture.stdout.tail)
        .trim()
        .parse()
        .expect("the grandchild pid");
    let pid = rustix::process::Pid::from_raw(pid).expect("a positive pid");
    assert!(rustix::process::test_kill_process(pid).is_err());
}

#[tokio::test]
async fn the_host_executor_sets_stdin_to_null() {
    let root = temp();
    let plan = plan(
        Launch::Shell {
            shell: PathBuf::from("/bin/sh"),
            command: "cat; echo done".to_owned(),
        },
        root.path().to_path_buf(),
        5_000,
        vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
    );
    let capture = run(plan).await.expect("the shell runs");
    assert_eq!(capture.status, 0);
    assert_eq!(String::from_utf8_lossy(&capture.stdout.tail).trim(), "done");
}
