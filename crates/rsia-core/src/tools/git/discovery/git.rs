//! Git-side discovery: environment filtering and repository remote commands
//! (spec 264 §3).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use rsia_extension::CancelToken;
use tokio::process::Command;

use crate::config::{GitUrl, parse_git_url};
use crate::tools::git::plan::{GIT_NOT_CONFIGURED, GIT_UNSUPPORTED};
use crate::tools::git::remote::RemoteRefusal;

use super::DiscoveryOptions;

/// Filter an environment snapshot for a discovery child process.
///
/// The caller still clears the child environment before inserting these pairs.
#[must_use]
pub(super) fn discovery_env(
    pairs: impl IntoIterator<Item = (OsString, OsString)>,
) -> (Vec<(OsString, OsString)>, Option<PathBuf>) {
    let mut env = Vec::new();
    let mut home = None;
    for (key, value) in pairs {
        let key_text = key.to_string_lossy();
        if key_text.starts_with("GIT_")
            || matches!(
                key_text.as_ref(),
                "SSH_ASKPASS" | "SSH_AUTH_SOCK" | "DISPLAY" | "LC_ALL"
            )
        {
            continue;
        }
        if key_text == "HOME" {
            home = Some(PathBuf::from(&value));
        }
        env.push((key, value));
    }
    env.push((OsString::from("LC_ALL"), OsString::from("C")));
    (env, home)
}

/// Enumerate the repository's remote names.
///
/// # Errors
///
/// Returns `Err(())` when the working directory is not a repository, a
/// discovery command fails or times out, or its output exceeds the limit.
pub(super) async fn list_remotes(
    git: &Path,
    cwd: &Path,
    neutral: &Path,
    options: &DiscoveryOptions,
) -> Result<Vec<String>, ()> {
    let mut rev_parse = Command::new(git);
    rev_parse
        .arg("-C")
        .arg(cwd)
        .arg("rev-parse")
        .arg("--absolute-git-dir");
    run(&mut rev_parse, neutral, options).await?;

    let mut remote = Command::new(git);
    remote.arg("-C").arg(cwd).arg("remote");
    let stdout = run(&mut remote, neutral, options).await?;
    let text = String::from_utf8_lossy(&stdout);
    Ok(text
        .lines()
        .map(str::trim_end)
        .filter(|name| !name.is_empty())
        .map(ToOwned::to_owned)
        .collect())
}

/// Resolve one remote's effective fetch or push URL through Git.
///
/// # Errors
///
/// Returns `git_not_configured` when Git fails, times out, prints nothing, or
/// prints more than one line.
pub(super) async fn effective_url(
    git: &Path,
    cwd: &Path,
    name: &str,
    push: bool,
    neutral: &Path,
    options: &DiscoveryOptions,
) -> Result<String, RemoteRefusal> {
    let mut command = Command::new(git);
    command.arg("-C").arg(cwd).arg("remote").arg("get-url");
    if push {
        command.arg("--push");
    }
    command.arg(name);
    let stdout = run(&mut command, neutral, options)
        .await
        .map_err(|()| not_configured("git remote get-url failed"))?;
    let text = String::from_utf8_lossy(&stdout);
    let url = text.trim_end_matches(['\n', '\r']);
    if url.is_empty() || url.contains('\n') || url.contains('\r') {
        return Err(not_configured(
            "git remote get-url did not return exactly one URL",
        ));
    }
    Ok(url.to_owned())
}

/// Classify one effective URL.
///
/// # Errors
///
/// Returns `git_not_configured` for a malformed SSH URL and `unsupported` for
/// every non-SSH protocol.
pub(super) fn classify_url(raw: &str) -> Result<GitUrl, RemoteRefusal> {
    match parse_git_url(raw) {
        Ok(url) => Ok(url),
        Err(message) => Err(RemoteRefusal {
            code: if looks_like_ssh(raw) {
                GIT_NOT_CONFIGURED
            } else {
                GIT_UNSUPPORTED
            },
            message,
        }),
    }
}

/// Whether one remote name is safe to pass back to Git.
#[must_use]
pub(super) fn valid_remote_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.starts_with('-')
        && !name.chars().any(char::is_control)
}

fn looks_like_ssh(raw: &str) -> bool {
    raw.starts_with("ssh://")
        || (!raw.contains("://")
            && raw
                .split_once(':')
                .is_some_and(|(left, _)| left.contains('@')))
}

fn not_configured(message: impl Into<String>) -> RemoteRefusal {
    RemoteRefusal {
        code: GIT_NOT_CONFIGURED,
        message: message.into(),
    }
}

/// Run one discovery command with the filtered environment and fixed bounds.
async fn run(
    command: &mut Command,
    neutral: &Path,
    options: &DiscoveryOptions,
) -> Result<Vec<u8>, ()> {
    command
        .current_dir(neutral)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    for (key, value) in options.env() {
        command.env(key, value);
    }
    let capture = crate::process::exec::run(
        command,
        options.command_timeout_ms(),
        CancelToken::new(),
        options.stdout_limit(),
        2_000,
    )
    .await
    .map_err(|_| ())?;
    if capture.timed_out
        || capture.status != 0
        || capture.stdout.truncated
        || capture.stdout.total > options.stdout_limit() as u64
    {
        return Err(());
    }
    Ok(capture.stdout.tail)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use super::{classify_url, discovery_env, effective_url, valid_remote_name};
    use crate::tools::git::discovery::DiscoveryOptions;

    fn git() -> PathBuf {
        crate::tools::git::host_git(None).expect("git is on PATH")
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

    #[test]
    fn the_discovery_environment_drops_process_overrides() {
        let (env, home) = discovery_env([
            ("HOME".into(), "/home/operator".into()),
            ("PATH".into(), "/usr/bin".into()),
            ("GIT_DIR".into(), "/workspace/.git".into()),
            ("GIT_CONFIG_COUNT".into(), "1".into()),
            ("GIT_CONFIG_KEY_0".into(), "url.x.insteadOf".into()),
            ("GIT_SSH".into(), "/tmp/evil".into()),
            ("GIT_SSH_COMMAND".into(), "/tmp/evil".into()),
            ("SSH_ASKPASS".into(), "/tmp/askpass".into()),
            ("SSH_AUTH_SOCK".into(), "/tmp/agent".into()),
            ("DISPLAY".into(), ":0".into()),
        ]);
        assert_eq!(home.as_deref(), Some(Path::new("/home/operator")));
        let get = |name: &str| {
            env.iter()
                .find(|(key, _)| key.to_string_lossy() == name)
                .map(|(_, value)| value.to_string_lossy().into_owned())
        };
        assert_eq!(get("HOME").as_deref(), Some("/home/operator"));
        assert_eq!(get("PATH").as_deref(), Some("/usr/bin"));
        assert_eq!(get("LC_ALL").as_deref(), Some("C"));
        for dropped in [
            "GIT_DIR",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_SSH",
            "GIT_SSH_COMMAND",
            "SSH_ASKPASS",
            "SSH_AUTH_SOCK",
            "DISPLAY",
        ] {
            assert_eq!(get(dropped), None, "{dropped}");
        }
    }

    #[test]
    fn an_ssh_url_is_accepted_and_a_https_url_is_unsupported() {
        let url = classify_url("git@github.com:owner/repo.git").unwrap();
        assert_eq!(url.host, "github.com");
        assert_eq!(url.user, "git");

        let refused = classify_url("https://github.com/owner/repo.git").unwrap_err();
        assert_eq!(refused.code, "unsupported");

        let refused = classify_url("ext::sh -c touch% /tmp/pwned").unwrap_err();
        assert_eq!(refused.code, "unsupported");
    }

    #[test]
    fn an_option_like_alias_is_not_configured() {
        for raw in [
            "-oProxyCommand=sh -c id@host:owner/repo.git",
            "ssh://git@-oProxyCommand=sh/path",
        ] {
            let refused = classify_url(raw).unwrap_err();
            assert_eq!(refused.code, "git_not_configured", "{raw}");
        }
    }

    #[test]
    fn an_ssh_scheme_without_a_user_is_not_configured() {
        let refused = classify_url("ssh://github.com/owner/repo.git").unwrap_err();
        assert_eq!(refused.code, "git_not_configured");
    }

    #[test]
    fn a_remote_name_is_bounded_and_never_option_like() {
        assert!(valid_remote_name("origin"));
        assert!(valid_remote_name("upstream-1"));
        assert!(!valid_remote_name(""));
        assert!(!valid_remote_name("-origin"));
        assert!(!valid_remote_name("bad\nname"));
        assert!(!valid_remote_name(&"a".repeat(257)));
    }

    #[tokio::test]
    async fn instead_of_is_resolved_by_git_and_not_by_rsia() {
        let temp = tempfile::tempdir().expect("temp");
        let repo = temp.path().join("repo");
        std::fs::create_dir(&repo).expect("repo");
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(
            &repo,
            &[
                "remote",
                "add",
                "origin",
                "https://github.com/owner/repo.git",
            ],
        );
        run_git(
            &repo,
            &[
                "config",
                "url.git@github.test:owner/repo.git.insteadOf",
                "https://github.com/owner/repo.git",
            ],
        );
        let options = DiscoveryOptions::from_pairs([
            ("HOME".into(), temp.path().as_os_str().to_owned()),
            ("PATH".into(), std::env::var_os("PATH").unwrap_or_default()),
        ]);
        let neutral = temp.path().join("neutral");
        std::fs::create_dir(&neutral).expect("neutral");
        let url = effective_url(&git(), &repo, "origin", false, &neutral, &options)
            .await
            .expect("git resolves insteadOf");
        assert_eq!(url, "git@github.test:owner/repo.git");
    }
}
