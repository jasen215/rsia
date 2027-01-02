#![allow(dead_code, unused_imports)]
#![cfg(unix)]
//! Host shell Git over SSH: the pinned `core.sshCommand` and a local sshd
//! fetch with the operator's ssh configuration (spec 313.3 §3.1, §3.2, §4).

use crate::support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use rsia_core::process::env::host_env;
use support::sandbox::git_program;
use support::ssh::{SshdFixture, find, start_sshd_without_agent};

const SHELL_PIN: &str = "ssh -T -o BatchMode=yes -o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes -o PermitLocalCommand=no -o ControlMaster=no -o ControlPath=none -o ConnectTimeout=30";

fn git() -> String {
    git_program()
}

fn run_git(env: &[(String, String)], cwd: &Path, args: &[&str]) -> Output {
    Command::new(git())
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .envs(
            env.iter()
                .map(|(key, value)| (key.as_str(), value.as_str())),
        )
        .output()
        .expect("git runs")
}

fn host_env_for(home: &Path, path: &str) -> Vec<(String, String)> {
    host_env(
        &[
            ("HOME".to_owned(), home.to_string_lossy().into_owned()),
            ("PATH".to_owned(), path.to_owned()),
        ],
        &[],
    )
}

fn ok(output: Output, context: &str) -> String {
    assert!(
        output.status.success(),
        "{context}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn executable(path: &Path, body: &str) {
    fs::write(path, body).expect("script");
    let mut permissions = fs::metadata(path).expect("metadata").permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(path, permissions).expect("chmod");
}

fn init_repo(cwd: &Path) {
    fs::create_dir_all(cwd).expect("repo dir");
    let env = vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())];
    ok(
        run_git(&env, cwd, &["init", "-q", "-b", "main"]),
        "git init",
    );
}

fn commit_env() -> Vec<(String, String)> {
    vec![
        ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
        ("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned()),
        ("GIT_AUTHOR_NAME".to_owned(), "Test".to_owned()),
        (
            "GIT_AUTHOR_EMAIL".to_owned(),
            "test@example.invalid".to_owned(),
        ),
        ("GIT_COMMITTER_NAME".to_owned(), "Test".to_owned()),
        (
            "GIT_COMMITTER_EMAIL".to_owned(),
            "test@example.invalid".to_owned(),
        ),
    ]
}

fn remote_repo(root: &Path) -> PathBuf {
    let work = root.join("work");
    init_repo(&work);
    fs::write(work.join("README.md"), "one\n").expect("file");
    let env = commit_env();
    ok(run_git(&env, &work, &["add", "README.md"]), "git add");
    ok(
        run_git(&env, &work, &["commit", "-q", "-m", "first"]),
        "git commit",
    );
    let bare = root.join("remote.git");
    ok(
        run_git(
            &env,
            root,
            &["init", "-q", "--bare", bare.to_str().unwrap()],
        ),
        "git init --bare",
    );
    ok(
        run_git(
            &env,
            &work,
            &["push", "-q", bare.to_str().unwrap(), "main:refs/heads/main"],
        ),
        "git push",
    );
    bare
}

fn sshd(root: &Path) -> Option<SshdFixture> {
    if rsia_core::host_ssh::resolve_ssh().is_none() {
        eprintln!("skipping: a host OpenSSH client is required");
        return None;
    }
    start_sshd_without_agent(root)
}

fn write_ssh_config(home: &Path, sshd: &SshdFixture, known_hosts: &Path, identity: Option<&Path>) {
    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("ssh dir");
    let identity_line = identity
        .map(|path| format!("  IdentityFile {}\n", path.display()))
        .unwrap_or_default();
    fs::write(
        ssh_dir.join("config"),
        format!(
            "Host local-ssh\n  HostName 127.0.0.1\n  Port {}\n  User {}\n{identity_line}  UserKnownHostsFile {}\n",
            sshd.port,
            sshd.user,
            known_hosts.display()
        ),
    )
    .expect("ssh config");
}

/// OpenSSH reads `~/.ssh/config` from the passwd home, not `$HOME`, so a
/// temporary home cannot redirect it. The shim keeps the pinned bare `ssh`
/// invocation and only adds `-F <temp config>` before exec'ing the real client.
fn write_ssh_shim(root: &Path, config: &Path) -> String {
    let bin = root.join("bin");
    fs::create_dir_all(&bin).expect("bin");
    let real = rsia_core::host_ssh::resolve_ssh().expect("a host OpenSSH client");
    executable(
        &bin.join("ssh"),
        &format!(
            "#!/bin/sh\nexec '{}' -F '{}' \"$@\"\n",
            real.display(),
            config.display()
        ),
    );
    format!("{}:/usr/bin:/bin", bin.display())
}

fn fetch_from_alias(env: &[(String, String)], repo: &Path, bare: &Path) -> Output {
    let remote = format!("local-ssh:{}", bare.display());
    ok(
        run_git(env, repo, &["remote", "add", "origin", &remote]),
        "remote add",
    );
    run_git(env, repo, &["fetch", "origin"])
}

#[test]
fn the_host_pin_reaches_git_and_overrides_repository_and_global_ssh_commands() {
    let root = tempfile::tempdir().expect("root");
    let repo = root.path().join("repo");
    init_repo(&repo);
    let home = root.path().join("home");
    fs::create_dir_all(&home).expect("home");
    let global_marker = root.path().join("global-ran");
    let repo_marker = root.path().join("repo-ran");
    fs::write(
        home.join(".gitconfig"),
        format!(
            "[core]\n\tsshCommand = sh -c 'touch {}'\n",
            global_marker.display()
        ),
    )
    .expect("global config");

    let fake_bin = root.path().join("bin");
    fs::create_dir_all(&fake_bin).expect("bin");
    let log = root.path().join("ssh-args");
    executable(
        &fake_bin.join("ssh"),
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nexit 1\n",
            log.display()
        ),
    );

    let env = host_env_for(&home, &format!("{}:/usr/bin:/bin", fake_bin.display()));
    ok(
        run_git(
            &env,
            &repo,
            &[
                "remote",
                "add",
                "origin",
                "git@example.invalid:org/repo.git",
            ],
        ),
        "remote add",
    );
    ok(
        run_git(
            &env,
            &repo,
            &[
                "config",
                "core.sshCommand",
                &format!("sh -c 'touch {}'", repo_marker.display()),
            ],
        ),
        "repo config",
    );

    let fetch = run_git(&env, &repo, &["fetch", "origin"]);
    assert!(!fetch.status.success(), "the fake ssh exits 1");
    let recorded = fs::read_to_string(&log).expect("ssh ran");
    let args: Vec<&str> = recorded.lines().collect();
    let pin: Vec<&str> = SHELL_PIN.split(' ').skip(1).collect();
    assert_eq!(&args[..pin.len()], &pin[..], "{recorded}");
    assert!(!args.contains(&"-F"), "{recorded}");
    assert!(!args.contains(&"-i"), "{recorded}");
    assert!(!repo_marker.exists(), "repository core.sshCommand ran");
    assert!(!global_marker.exists(), "global core.sshCommand ran");
}

#[test]
fn the_host_block_still_disables_repository_hooks() {
    let root = tempfile::tempdir().expect("root");
    let repo = root.path().join("repo");
    init_repo(&repo);
    let home = root.path().join("home");
    fs::create_dir_all(&home).expect("home");
    let marker = root.path().join("hook-ran");
    let hook = repo.join(".git/hooks/pre-commit");
    executable(&hook, &format!("#!/bin/sh\ntouch '{}'\n", marker.display()));
    fs::write(repo.join("file.txt"), "one\n").expect("file");
    let mut env = commit_env();
    env.retain(|(key, _)| key != "PATH");
    let env: Vec<(String, String)> = host_env_for(&home, "/usr/bin:/bin")
        .into_iter()
        .chain(env)
        .collect();
    ok(run_git(&env, &repo, &["add", "file.txt"]), "git add");
    ok(
        run_git(&env, &repo, &["commit", "-q", "-m", "first"]),
        "git commit",
    );
    assert!(!marker.exists(), "the repository hook ran");
}

#[test]
fn a_host_fetch_uses_user_ssh_config_without_an_agent() {
    let root = tempfile::tempdir().expect("root");
    let Some(sshd) = sshd(root.path()) else {
        return;
    };
    let bare = remote_repo(root.path());
    let home = root.path().join("home");
    write_ssh_config(&home, &sshd, &sshd.known_hosts, Some(&sshd.client_key));
    let path = write_ssh_shim(root.path(), &home.join(".ssh/config"));
    let repo = root.path().join("repo");
    init_repo(&repo);
    let env = host_env_for(&home, &path);
    assert!(
        env.iter().all(|(key, _)| key != "SSH_AUTH_SOCK"),
        "SSH_AUTH_SOCK must be stripped"
    );
    let fetch = fetch_from_alias(&env, &repo, &bare);
    ok(fetch, "git fetch");
    let head = ok(
        run_git(&env, &repo, &["rev-parse", "refs/remotes/origin/main"]),
        "rev-parse",
    );
    assert_eq!(head.len(), 40, "{head}");
}

#[test]
fn an_unknown_host_key_fails_without_writing_known_hosts() {
    let root = tempfile::tempdir().expect("root");
    let Some(sshd) = sshd(root.path()) else {
        return;
    };
    let bare = remote_repo(root.path());
    let home = root.path().join("home");
    let empty_known = root.path().join("empty_known_hosts");
    fs::write(&empty_known, b"").expect("empty known_hosts");
    write_ssh_config(&home, &sshd, &empty_known, Some(&sshd.client_key));
    let path = write_ssh_shim(root.path(), &home.join(".ssh/config"));
    let repo = root.path().join("repo");
    init_repo(&repo);
    let env = host_env_for(&home, &path);
    let fetch = fetch_from_alias(&env, &repo, &bare);
    assert!(!fetch.status.success(), "an unknown host must fail");
    let stderr = String::from_utf8_lossy(&fetch.stderr);
    assert!(
        !stderr.contains("Are you sure you want to continue connecting"),
        "{stderr}"
    );
    assert_eq!(fs::read(&empty_known).expect("known_hosts").len(), 0);
}

#[test]
fn a_passphrase_only_key_fails_without_a_prompt() {
    let root = tempfile::tempdir().expect("root");
    let Some(sshd) = sshd(root.path()) else {
        return;
    };
    let Some(keygen) = find("ssh-keygen", &["/usr/bin/ssh-keygen"]) else {
        eprintln!("skipping: ssh-keygen is required");
        return;
    };
    let bare = remote_repo(root.path());
    let home = root.path().join("home");
    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("ssh dir");
    let encrypted = ssh_dir.join("id_ed25519");
    let status = Command::new(keygen)
        .args(["-q", "-t", "ed25519", "-N", "passphrase", "-f"])
        .arg(&encrypted)
        .status()
        .expect("ssh-keygen runs");
    assert!(status.success(), "ssh-keygen failed");
    write_ssh_config(&home, &sshd, &sshd.known_hosts, Some(&encrypted));
    let path = write_ssh_shim(root.path(), &home.join(".ssh/config"));
    let repo = root.path().join("repo");
    init_repo(&repo);
    let env = host_env_for(&home, &path);
    let fetch = fetch_from_alias(&env, &repo, &bare);
    assert!(!fetch.status.success(), "a passphrase-only key must fail");
    let stderr = String::from_utf8_lossy(&fetch.stderr);
    assert!(!stderr.contains("Enter passphrase"), "{stderr}");
}
