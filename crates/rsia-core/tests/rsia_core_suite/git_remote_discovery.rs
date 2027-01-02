#![allow(dead_code, unused_imports)]
//! Repository remote discovery contracts (spec 264 §2-§4).
//!
//! These tests use a real Git repository and a scripted `ssh -G`. The script
//! stands in for OpenSSH so the discovery orchestration, deduplication, and
//! failure isolation are exercised without a network or a real server.

use crate::support;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use rsia_core::tools::git::{
    DiscoveryOptions, GitDirection, HostGitRemote, RemoteSource, discover_remotes,
};
use support::sandbox::git_program;

static NEXT: AtomicU64 = AtomicU64::new(0);

fn git() -> PathBuf {
    PathBuf::from(git_program())
}

fn unique(dir: &Path, stem: &str) -> PathBuf {
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    dir.join(format!("{stem}-{}-{number}", std::process::id()))
}

fn executable(path: &Path) {
    let mut permissions = fs::metadata(path).expect("script metadata").permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(path, permissions).expect("script is executable");
}

fn run_git(repo: &Path, args: &[&str]) {
    let status = Command::new(git())
        .current_dir(repo)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .status()
        .expect("git runs");
    assert!(status.success(), "git {args:?} failed");
}

fn fake_ssh(dir: &Path, stdout: &str, exit_code: i32) -> PathBuf {
    let data = unique(dir, "ssh-g");
    fs::write(&data, stdout).expect("ssh output fixture");
    let script = unique(dir, "ssh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"-G\" ]; then cat '{}'; exit 0; fi\nexit {}\n",
            data.display(),
            exit_code
        ),
    )
    .expect("ssh script");
    executable(&script);
    script
}

fn fake_ssh_logging(dir: &Path, marker: &Path, stdout: &str) -> PathBuf {
    let data = unique(dir, "ssh-g");
    fs::write(&data, stdout).expect("ssh output fixture");
    let script = unique(dir, "ssh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nif [ \"$1\" = \"-G\" ]; then cat '{}'; exit 0; fi\nexit 0\n",
            marker.display(),
            data.display()
        ),
    )
    .expect("ssh script");
    executable(&script);
    script
}

fn fake_ssh_selector(dir: &Path, first: (&str, &str, i32), second: (&str, &str, i32)) -> PathBuf {
    let first_data = unique(dir, "ssh-g");
    let second_data = unique(dir, "ssh-g");
    fs::write(&first_data, first.1).expect("ssh output fixture");
    fs::write(&second_data, second.1).expect("ssh output fixture");
    let script = unique(dir, "ssh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"-G\" ]; then case \"$3\" in '{}') cat '{}'; exit {};; '{}') cat '{}'; exit {};; esac; fi\nexit 1\n",
            first.0,
            first_data.display(),
            first.2,
            second.0,
            second_data.display(),
            second.2
        ),
    )
    .expect("ssh script");
    executable(&script);
    script
}

fn fake_ssh_sleeping(dir: &Path) -> PathBuf {
    let script = unique(dir, "ssh");
    fs::write(&script, "#!/bin/sh\nsleep 0.2\nexit 0\n").expect("ssh script");
    executable(&script);
    script
}

struct Fixture {
    temp: tempfile::TempDir,
    repo: PathBuf,
}

impl Fixture {
    fn path(&self) -> &Path {
        self.temp.path()
    }
}

fn repo_with_remote(url: &str) -> Fixture {
    let temp = tempfile::tempdir().expect("temp");
    let repo = temp.path().join("repo");
    fs::create_dir(&repo).expect("repo");
    run_git(&repo, &["init", "-q", "-b", "main"]);
    run_git(&repo, &["remote", "add", "origin", url]);
    Fixture { temp, repo }
}

fn repo_with_two_remotes_sharing_alias() -> Fixture {
    let fixture = repo_with_remote("git@github.test:owner/one.git");
    run_git(
        &fixture.repo,
        &["remote", "add", "upstream", "git@github.test:owner/two.git"],
    );
    fixture
}

fn repo_with_fetch_and_push_urls(fetch: &str, push: &str) -> Fixture {
    let fixture = repo_with_remote(fetch);
    run_git(&fixture.repo, &["config", "remote.origin.pushurl", push]);
    fixture
}

fn options(fixture: &Fixture) -> DiscoveryOptions {
    DiscoveryOptions::from_pairs([
        ("HOME".into(), fixture.path().as_os_str().to_owned()),
        ("PATH".into(), std::env::var_os("PATH").unwrap_or_default()),
    ])
}

async fn discover(fixture: &Fixture, ssh: &Path) -> BTreeMap<String, HostGitRemote> {
    discover_remotes(
        Some(&git()),
        Some(ssh),
        &fixture.repo,
        &BTreeSet::new(),
        &options(fixture),
    )
    .await
}

#[tokio::test]
async fn a_repository_with_one_remote_yields_one_discovered_remote() {
    let fixture = repo_with_remote("git@github.test:owner/repo.git");
    let ssh = fake_ssh(
        fixture.path(),
        "hostname github.test\nuser git\nport 22\n",
        0,
    );
    let discovered = discover(&fixture, &ssh).await;
    let remote = &discovered["origin"];
    assert_eq!(remote.source, RemoteSource::Discovered);
    assert_eq!(
        remote.endpoint(GitDirection::Push).unwrap().url.text,
        "git@github.test:owner/repo.git"
    );
    assert_eq!(
        remote
            .endpoint(GitDirection::Fetch)
            .unwrap()
            .discovery_facts()
            .unwrap()
            .hostname,
        "github.test"
    );
}

#[tokio::test]
async fn a_non_repository_yields_no_remotes() {
    let temp = tempfile::tempdir().expect("temp");
    let ssh = fake_ssh(temp.path(), "hostname x\nuser git\nport 22\n", 0);
    let discovered = discover_remotes(
        Some(&git()),
        Some(&ssh),
        temp.path(),
        &BTreeSet::new(),
        &DiscoveryOptions::from_pairs([
            ("HOME".into(), temp.path().as_os_str().to_owned()),
            ("PATH".into(), std::env::var_os("PATH").unwrap_or_default()),
        ]),
    )
    .await;
    assert!(discovered.is_empty());
}

#[tokio::test]
async fn a_shared_alias_calls_ssh_g_once() {
    let fixture = repo_with_two_remotes_sharing_alias();
    let marker = fixture.path().join("ssh-calls");
    let ssh = fake_ssh_logging(
        fixture.path(),
        &marker,
        "hostname github.test\nuser git\nport 22\n",
    );
    let discovered = discover(&fixture, &ssh).await;
    assert_eq!(discovered.len(), 2);
    let calls = fs::read_to_string(&marker).expect("marker");
    assert_eq!(
        calls.lines().filter(|line| line.contains("-G")).count(),
        1,
        "{calls}"
    );
}

#[tokio::test]
async fn a_failing_ssh_g_makes_only_that_direction_unsupported() {
    let fixture = repo_with_fetch_and_push_urls(
        "git@fetch.test:owner/repo.git",
        "git@push.test:owner/repo.git",
    );
    let ssh = fake_ssh_selector(
        fixture.path(),
        ("fetch.test", "hostname fetch.test\nuser git\nport 22\n", 0),
        ("push.test", "hostname push.test\nuser git\nport 22\n", 1),
    );
    let discovered = discover(&fixture, &ssh).await;
    let remote = &discovered["origin"];
    assert!(remote.endpoint(GitDirection::Fetch).is_ok());
    assert_eq!(
        remote.endpoint(GitDirection::Push).unwrap_err().code,
        "unsupported"
    );
}

#[tokio::test]
async fn an_oversized_ssh_g_output_is_unsupported() {
    let fixture = repo_with_remote("git@github.test:owner/repo.git");
    let huge = "hostname github.test\n".repeat(20_000);
    let ssh = fake_ssh(fixture.path(), &huge, 0);
    let discovered = discover(&fixture, &ssh).await;
    assert_eq!(
        discovered["origin"]
            .endpoint(GitDirection::Fetch)
            .unwrap_err()
            .code,
        "unsupported"
    );
}

#[tokio::test]
async fn a_timed_out_ssh_g_is_unsupported() {
    let fixture = repo_with_remote("git@github.test:owner/repo.git");
    let ssh = fake_ssh_sleeping(fixture.path());
    let discovered = discover_remotes(
        Some(&git()),
        Some(&ssh),
        &fixture.repo,
        &BTreeSet::new(),
        &options(&fixture).with_command_timeout(20),
    )
    .await;
    assert_eq!(
        discovered["origin"]
            .endpoint(GitDirection::Fetch)
            .unwrap_err()
            .code,
        "unsupported"
    );
}

#[tokio::test]
async fn a_configured_remote_is_skipped() {
    let fixture = repo_with_remote("git@github.test:owner/repo.git");
    let marker = fixture.path().join("calls");
    let ssh = fake_ssh_logging(
        fixture.path(),
        &marker,
        "hostname github.test\nuser git\nport 22\n",
    );
    let discovered = discover_remotes(
        Some(&git()),
        Some(&ssh),
        &fixture.repo,
        &BTreeSet::from(["origin".to_owned()]),
        &options(&fixture),
    )
    .await;
    assert!(discovered.is_empty());
    assert!(!marker.exists());
}

#[tokio::test]
async fn an_invalid_remote_name_is_skipped() {
    let fixture = repo_with_remote("git@github.test:owner/repo.git");
    let long = "a".repeat(257);
    run_git(
        &fixture.repo,
        &["remote", "add", &long, "git@github.test:x/y.git"],
    );
    let ssh = fake_ssh(
        fixture.path(),
        "hostname github.test\nuser git\nport 22\n",
        0,
    );
    let discovered = discover(&fixture, &ssh).await;
    assert!(discovered.contains_key("origin"));
    assert!(!discovered.contains_key(&long));
}
